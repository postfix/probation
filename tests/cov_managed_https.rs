//! Coverage for the managed TLS surfaces that need a real HTTPS peer: the handshake's
//! client-key proof (`managed::certificates`), the live OCSP check
//! (`managed::enterprise_certificate`), certificate admission through it, and the
//! selected-registry paths of `ReqwestTransport`.
//!
//! One local CA is generated with the `openssl` CLI and trusted through `SSL_CERT_FILE`
//! before the first client is built; every server here is a `127.0.0.1` fake.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use axum::routing::any;
use axum_server::tls_rustls::RustlsAcceptor;
use futures_util::StreamExt;
use probation::managed::certificates::{
    DeferredClientVerifier, PeerAcceptor, VerifiedPeer, tls_config,
};
use probation::managed::enterprise_certificate::{
    EnterprisePeer, EnterpriseRefusal, VerifiedIssuerStatus, check_sample_issuer_status,
    resolve_enterprise_certificate,
};
use probation::upstream::{
    ActionRequest, ArtifactRequest, MetadataRequest, MetadataResponse, NamedReadRequest,
    OciRequest, OriginSet, ReqwestTransport, Transport, UpstreamError,
};
use probation_policy::api::EnterpriseStatus;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::ClientCertVerifier as _;
use url::Url;

struct Fixture {
    dir: PathBuf,
    ca_der: Vec<u8>,
    leaf_der: Vec<u8>,
    server_pem: PathBuf,
    server_key: PathBuf,
    client_identity: Vec<u8>,
    client_der: Vec<u8>,
}

fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("openssl is installed for the TLS fixture");
    assert!(
        output.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let dir = tempfile::tempdir().expect("fixture dir").keep();
        let d = dir.as_path();
        let ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"];
        let conf = |name: &str, db: &str| {
            std::fs::write(
                d.join(name),
                format!("[ca]\ndefault_ca=main\n[main]\ndatabase={db}\nserial=serial\nnew_certs_dir=.\ncertificate=ca.pem\nprivate_key=ca.key\ndefault_md=sha256\npolicy=policy\n[policy]\ncommonName=supplied\n"),
            )
            .unwrap();
        };
        conf("ca.conf", "index.txt");
        std::fs::write(d.join("index.txt"), "").unwrap();
        std::fs::write(d.join("serial"), "01\n").unwrap();
        let mut args = vec!["req", "-x509", "-nodes", "-subj", "/CN=issuer", "-days", "2"];
        args.extend(ec);
        args.extend(["-keyout", "ca.key", "-out", "ca.pem"]);
        openssl(d, &args);
        let mut args = vec!["req", "-nodes", "-subj", "/CN=leaf"];
        args.extend(ec);
        args.extend(["-keyout", "leaf.key", "-out", "leaf.csr"]);
        openssl(d, &args);
        openssl(
            d,
            &["ca", "-batch", "-config", "ca.conf", "-days", "2", "-in", "leaf.csr", "-out", "leaf.pem"],
        );
        // The same database with the leaf revoked, for the revoked answer.
        std::fs::copy(d.join("index.txt"), d.join("index-revoked.txt")).unwrap();
        conf("ca-revoked.conf", "index-revoked.txt");
        openssl(d, &["ca", "-config", "ca-revoked.conf", "-revoke", "leaf.pem"]);
        openssl(d, &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"]);
        openssl(d, &["x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der"]);
        // Server and client certificates signed by the same CA.
        std::fs::write(
            d.join("server.ext"),
            "subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n",
        )
        .unwrap();
        std::fs::write(
            d.join("client.ext"),
            "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n",
        )
        .unwrap();
        for (name, subject, ext) in [("server", "/CN=localhost", "server.ext"), ("client", "/CN=client", "client.ext")] {
            let mut args = vec!["req", "-nodes", "-subj", subject];
            args.extend(ec);
            let key = format!("{name}.key");
            let csr = format!("{name}.csr");
            let pem = format!("{name}.pem");
            args.extend(["-keyout", &key, "-out", &csr]);
            openssl(d, &args);
            openssl(
                d,
                &["x509", "-req", "-in", &csr, "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", ext, "-out", &pem],
            );
        }
        openssl(d, &["x509", "-in", "client.pem", "-outform", "DER", "-out", "client.der"]);
        let mut identity = std::fs::read(d.join("client.pem")).unwrap();
        identity.extend(std::fs::read(d.join("client.key")).unwrap());
        // Trust the CA before any client is built: the platform verifier reads this once.
        // SAFETY: every test calls `fixture()` first, and this runs once before they proceed.
        unsafe { std::env::set_var("SSL_CERT_FILE", d.join("ca.pem")) };
        Fixture {
            ca_der: std::fs::read(d.join("ca.der")).unwrap(),
            leaf_der: std::fs::read(d.join("leaf.der")).unwrap(),
            server_pem: d.join("server.pem"),
            server_key: d.join("server.key"),
            client_identity: identity,
            client_der: std::fs::read(d.join("client.der")).unwrap(),
            dir,
        }
    })
}

/// An HTTPS server on loopback, behind the production acceptor.
async fn serve(router: Router) -> SocketAddr {
    let f = fixture();
    let config = tls_config(&f.server_pem, &f.server_key).expect("tls config");
    let handle = axum_server::Handle::new();
    let running = handle.clone();
    tokio::spawn(async move {
        let _ = axum_server::bind("127.0.0.1:0".parse().unwrap())
            .acceptor(PeerAcceptor(RustlsAcceptor::new(config)))
            .handle(running)
            .serve(router.into_make_service())
            .await;
    });
    handle.listening().await.expect("listening")
}

fn reply(status: u16, body: impl Into<Body>) -> Response {
    Response::builder()
        .status(status)
        .body(body.into())
        .unwrap()
}

// ---- certificates.rs: the handshake's client-key proof ----

async fn peer_probe(identity: bool, tls12: bool) -> String {
    let addr = serve(Router::new().fallback(any(|request: Request| async move {
        match request.extensions().get::<VerifiedPeer>() {
            Some(peer) => format!("chain={} first={}", peer.chain.len(), peer.chain[0].len()),
            None => "anonymous".to_owned(),
        }
    })))
    .await;
    let mut builder = reqwest::Client::builder().tls_backend_rustls();
    if identity {
        builder =
            builder.identity(reqwest::Identity::from_pem(&fixture().client_identity).unwrap());
    }
    if tls12 {
        builder = builder.max_tls_version(reqwest::tls::Version::TLS_1_2);
    }
    builder
        .build()
        .unwrap()
        .get(format!("https://127.0.0.1:{}/", addr.port()))
        .send()
        .await
        .expect("handshake")
        .text()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_presented_client_chain_reaches_the_request_after_a_tls13_handshake() {
    let der_len = fixture().client_der.len();
    assert_eq!(
        peer_probe(true, false).await,
        format!("chain=1 first={der_len}")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_presented_client_chain_reaches_the_request_after_a_tls12_handshake() {
    let der_len = fixture().client_der.len();
    assert_eq!(
        peer_probe(true, true).await,
        format!("chain=1 first={der_len}")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_without_a_certificate_is_served_anonymously() {
    assert_eq!(peer_probe(false, false).await, "anonymous");
}

/// An acceptor that records how the connection's service describes itself.
#[derive(Clone)]
struct Spy(PeerAcceptor, Arc<Mutex<Vec<String>>>);

impl<S> axum_server::accept::Accept<tokio::net::TcpStream, S> for Spy
where
    S: Send + std::fmt::Debug + 'static,
{
    type Stream = <PeerAcceptor as axum_server::accept::Accept<tokio::net::TcpStream, S>>::Stream;
    type Service = <PeerAcceptor as axum_server::accept::Accept<tokio::net::TcpStream, S>>::Service;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send,
        >,
    >;

    fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
        let (inner, seen) = (self.0.clone(), Arc::clone(&self.1));
        Box::pin(async move {
            let (stream, service) = inner.accept(stream, service).await?;
            seen.lock().unwrap().push(format!("{service:?}"));
            Ok((stream, service))
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_service_describes_itself_without_its_peer() {
    let f = fixture();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let acceptor = Spy(
        PeerAcceptor(RustlsAcceptor::new(
            tls_config(&f.server_pem, &f.server_key).unwrap(),
        )),
        Arc::clone(&seen),
    );
    let handle = axum_server::Handle::<SocketAddr>::new();
    let running = handle.clone();
    let router = Router::new().fallback(any(|| async { "ok" }));
    tokio::spawn(async move {
        let _ = axum_server::bind("127.0.0.1:0".parse().unwrap())
            .acceptor(acceptor)
            .handle(running)
            .serve(router.into_make_service())
            .await;
    });
    let addr = handle.listening().await.unwrap();
    let body = reqwest::Client::builder()
        .tls_backend_rustls()
        .build()
        .unwrap()
        .get(format!("https://127.0.0.1:{}/", addr.port()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "ok");
    assert_eq!(*seen.lock().unwrap(), vec!["PeerService".to_owned()]);
}

#[test]
fn the_deferred_verifier_refuses_only_an_empty_leaf_and_names_its_schemes() {
    fixture();
    let verifier = DeferredClientVerifier;
    assert!(!verifier.client_auth_mandatory());
    assert!(verifier.root_hint_subjects().is_empty());
    assert!(!verifier.supported_verify_schemes().is_empty());
    let now = UnixTime::now();
    let empty = CertificateDer::from(Vec::<u8>::new());
    assert!(verifier.verify_client_cert(&empty, &[], now).is_err());
    let real = CertificateDer::from(fixture().client_der.clone());
    assert!(verifier.verify_client_cert(&real, &[], now).is_ok());
}

#[test]
fn tls_config_refuses_missing_and_mismatched_material() {
    let f = fixture();
    assert!(tls_config(Path::new("/nonexistent/cert.pem"), &f.server_key).is_err());
    assert!(tls_config(&f.server_pem, Path::new("/nonexistent/key.pem")).is_err());
    // A key that does not belong to the certificate.
    assert!(tls_config(&f.server_pem, &f.dir.join("leaf.key")).is_err());
}

// ---- enterprise_certificate.rs: the live OCSP check ----

#[derive(Clone)]
enum Responder {
    /// Signs with the fixture CA from this index file.
    Signed(&'static str),
    Raw(u16, Vec<u8>),
}

async fn responder(mode: Responder) -> SocketAddr {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    serve(Router::new().fallback(any(move |request: Request| {
        let mode = mode.clone();
        async move {
            let body = axum::body::to_bytes(request.into_body(), 1 << 20)
                .await
                .unwrap();
            match mode {
                Responder::Raw(status, bytes) => reply(status, bytes),
                Responder::Signed(index) => {
                    let f = fixture();
                    let n = NEXT.fetch_add(1, Ordering::SeqCst);
                    let (req, resp) = (
                        f.dir.join(format!("r{n}.req")),
                        f.dir.join(format!("r{n}.resp")),
                    );
                    std::fs::write(&req, &body).unwrap();
                    let dir = f.dir.clone();
                    let (req_arg, resp_arg) =
                        (req.display().to_string(), resp.display().to_string());
                    tokio::task::spawn_blocking(move || {
                        openssl(
                            &dir,
                            &[
                                "ocsp", "-index", index, "-rsigner", "ca.pem", "-rkey", "ca.key",
                                "-CA", "ca.pem", "-reqin", &req_arg, "-nmin", "2", "-respout",
                                &resp_arg,
                            ],
                        )
                    })
                    .await
                    .unwrap();
                    reply(200, std::fs::read(&resp).unwrap())
                }
            }
        }
    })))
    .await
}

fn status_at(addr: SocketAddr) -> EnterpriseStatus {
    EnterpriseStatus {
        status_url: format!("https://127.0.0.1:{}/ocsp", addr.port()),
        issuer_der: fixture().ca_der.clone(),
        root_der: fixture().ca_der.clone(),
        private_cidrs: vec!["127.0.0.0/8".to_owned()],
    }
}

async fn sample(addr: SocketAddr) -> Result<VerifiedIssuerStatus, EnterpriseRefusal> {
    check_sample_issuer_status(vec![fixture().leaf_der.clone()], status_at(addr)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_good_answer_is_good_and_grants_the_certificate() {
    let addr = responder(Responder::Signed("index.txt")).await;
    assert!(matches!(sample(addr).await, Ok(VerifiedIssuerStatus::Good)));
    let chain = VerifiedPeer {
        chain: Arc::from(vec![fixture().leaf_der.clone()]),
    };
    let status = status_at(addr);
    let peer = EnterprisePeer {
        chain: &chain,
        status: &status,
    };
    assert!(resolve_enterprise_certificate(&peer).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_revoked_answer_is_revoked_and_never_grants() {
    let addr = responder(Responder::Signed("index-revoked.txt")).await;
    assert!(matches!(
        sample(addr).await,
        Ok(VerifiedIssuerStatus::Revoked)
    ));
    let chain = VerifiedPeer {
        chain: Arc::from(vec![fixture().leaf_der.clone()]),
    };
    let status = status_at(addr);
    let peer = EnterprisePeer {
        chain: &chain,
        status: &status,
    };
    assert!(matches!(
        resolve_enterprise_certificate(&peer).await,
        Err(EnterpriseRefusal::Invalid)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_responder_that_does_not_answer_ok_is_unavailable() {
    let addr = responder(Responder::Raw(500, Vec::new())).await;
    assert!(matches!(
        sample(addr).await,
        Err(EnterpriseRefusal::Unavailable)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_answer_is_invalid() {
    let addr = responder(Responder::Raw(200, vec![0u8; 70_000])).await;
    assert!(matches!(
        sample(addr).await,
        Err(EnterpriseRefusal::Invalid)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_is_not_an_ocsp_response_is_invalid() {
    let addr = responder(Responder::Raw(200, b"not ocsp".to_vec())).await;
    assert!(matches!(
        sample(addr).await,
        Err(EnterpriseRefusal::Invalid)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_answer_to_another_request_fails_the_nonce_check() {
    let f = fixture();
    // A real answer, signed for a request that carried its own nonce.
    openssl(
        &f.dir,
        &[
            "ocsp",
            "-issuer",
            "ca.pem",
            "-cert",
            "leaf.pem",
            "-reqout",
            "other.req",
        ],
    );
    openssl(
        &f.dir,
        &[
            "ocsp",
            "-index",
            "index.txt",
            "-rsigner",
            "ca.pem",
            "-rkey",
            "ca.key",
            "-CA",
            "ca.pem",
            "-reqin",
            "other.req",
            "-nmin",
            "2",
            "-respout",
            "other.resp",
        ],
    );
    let stale = std::fs::read(f.dir.join("other.resp")).unwrap();
    let addr = responder(Responder::Raw(200, stale)).await;
    assert!(matches!(
        sample(addr).await,
        Err(EnterpriseRefusal::Invalid)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreachable_responder_is_unavailable() {
    let status = EnterpriseStatus {
        status_url: "https://127.0.0.1:1/ocsp".to_owned(),
        issuer_der: fixture().ca_der.clone(),
        root_der: fixture().ca_der.clone(),
        private_cidrs: vec!["127.0.0.0/8".to_owned()],
    };
    assert!(matches!(
        check_sample_issuer_status(vec![fixture().leaf_der.clone()], status).await,
        Err(EnterpriseRefusal::Unavailable)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unusable_status_description_is_refused_before_any_request() {
    let f = fixture();
    let base = EnterpriseStatus {
        status_url: "https://127.0.0.1:1/ocsp".to_owned(),
        issuer_der: f.ca_der.clone(),
        root_der: f.ca_der.clone(),
        private_cidrs: vec!["127.0.0.0/8".to_owned()],
    };
    let with = |edit: &dyn Fn(&mut EnterpriseStatus)| {
        let mut status = base.clone();
        edit(&mut status);
        status
    };
    let cases = [
        (
            "not a url",
            with(&|s| s.status_url = "no scheme".to_owned()),
        ),
        (
            "http",
            with(&|s| s.status_url = "http://127.0.0.1:1/".to_owned()),
        ),
        (
            "userinfo",
            with(&|s| s.status_url = "https://u:p@127.0.0.1:1/".to_owned()),
        ),
        (
            "fragment",
            with(&|s| s.status_url = "https://127.0.0.1:1/#x".to_owned()),
        ),
        (
            "bad cidr",
            with(&|s| s.private_cidrs = vec!["nonsense".to_owned()]),
        ),
        (
            "private literal outside the cidrs",
            with(&|s| s.private_cidrs = vec![]),
        ),
        ("garbage issuer", with(&|s| s.issuer_der = vec![1, 2, 3])),
        ("empty issuer", with(&|s| s.issuer_der = vec![])),
    ];
    for (name, status) in cases {
        assert!(
            matches!(
                check_sample_issuer_status(vec![f.leaf_der.clone()], status).await,
                Err(EnterpriseRefusal::Invalid)
            ),
            "{name}"
        );
    }
    assert!(matches!(
        check_sample_issuer_status(vec![], base.clone()).await,
        Err(EnterpriseRefusal::Invalid)
    ));
    // The leaf must decode, and consume every byte it is given.
    let mut padded = f.leaf_der.clone();
    padded.push(0);
    for leaf in [vec![9u8; 4], padded] {
        assert!(matches!(
            check_sample_issuer_status(vec![leaf], base.clone()).await,
            Err(EnterpriseRefusal::Invalid)
        ));
    }
}

// ---- mod.rs: certificate admission through the live status check ----

mod admission {
    use super::*;
    use probation::config::{FirewallToken, ManagementConfig};
    use probation::managed::{Managed, Refusal};
    use probation::policy::Ecosystem;
    use probation_policy::api::{
        CertificateAdmission, LimitSource, MemberCertificateId, OrgId, PlaceLayer, RegistryId,
    };
    use probation_policy::{Layer, LayerKind, PlaceRef};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct Grant {
        enterprise: Option<EnterpriseStatus>,
        cidrs: Vec<String>,
        target_url: Option<String>,
        trusted: bool,
        platform_first: bool,
    }

    fn grant() -> Grant {
        Grant {
            enterprise: None,
            cidrs: vec![],
            target_url: None,
            trusted: false,
            platform_first: true,
        }
    }

    async fn admit(grant: Grant) -> Result<probation::managed::Principal, Refusal> {
        let server = MockServer::start().await;
        let platform = PlaceRef {
            kind: LayerKind::Platform,
            id: 1,
        };
        let place = PlaceRef {
            kind: LayerKind::Org,
            id: 10,
        };
        let mut layers = vec![
            PlaceLayer {
                place: platform,
                layer: Layer::empty(LayerKind::Platform),
                revision: 1,
            },
            PlaceLayer {
                place,
                layer: Layer::empty(LayerKind::Org),
                revision: 1,
            },
        ];
        if !grant.platform_first {
            layers.reverse();
        }
        let body = serde_json::to_value(CertificateAdmission::Granted {
            registry: RegistryId(4),
            target_url: grant.target_url,
            read_authorization: Some("Bearer shared".to_owned()),
            trusted: grant.trusted,
            registry_private_cidrs: grant.cidrs,
            deletion_scopes: vec![],
            enterprise_status: grant.enterprise.map(Box::new),
            org: OrgId(10),
            member: MemberCertificateId("member".into()),
            place,
            layers,
            rate_limit: None,
            token_origin: None,
            rate_limit_source: LimitSource::Default,
        })
        .unwrap();
        Mock::given(method("POST"))
            .and(path("/api/v1/sync/certificate"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let config = ManagementConfig {
            url: server.uri().parse().unwrap(),
            token: FirewallToken::new("cov-managed-https".into()),
            token_file: "/test/token".into(),
            key_cache_ttl_seconds: 300.try_into().unwrap(),
            key_cache_max_entries: 64.try_into().unwrap(),
            lookup_budget_per_second: 100.try_into().unwrap(),
            client_lookup_allowance_per_second: 100.try_into().unwrap(),
            request_timeout_seconds: 10.try_into().unwrap(),
            sync_margin_seconds: 1.try_into().unwrap(),
            trusted_proxies: vec![],
        };
        let managed = Managed::new(
            &config,
            Duration::from_secs(60),
            Arc::new(probation::clock::SystemClock),
            dir.path(),
        );
        let peer = VerifiedPeer {
            chain: Arc::from(vec![fixture().leaf_der.clone()]),
        };
        managed
            .admit_certificate(
                &peer,
                RegistryId(4),
                Ecosystem::Npm,
                "127.0.0.1".parse().unwrap(),
                &axum::http::HeaderMap::new(),
                true,
            )
            .await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_good_live_status_admits_and_carries_the_granted_registry_fields() {
        let addr = responder(Responder::Signed("index.txt")).await;
        let principal = admit(Grant {
            enterprise: Some(status_at(addr)),
            cidrs: vec!["127.0.0.0/8".to_owned()],
            target_url: Some("https://127.0.0.1:9/registry/".to_owned()),
            trusted: true,
            ..grant()
        })
        .await
        .expect("admitted");
        assert!(principal.registry_trusted);
        assert_eq!(
            principal.registry_origin.as_ref().map(Url::as_str),
            Some("https://127.0.0.1:9/registry/")
        );
        assert_eq!(
            principal.registry_read_authorization.as_deref(),
            Some("Bearer shared")
        );
        assert_eq!(principal.registry_private_cidrs.len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revoked_live_status_is_unauthenticated() {
        let addr = responder(Responder::Signed("index-revoked.txt")).await;
        let refused = admit(Grant {
            enterprise: Some(status_at(addr)),
            ..grant()
        })
        .await;
        assert!(matches!(refused, Err(Refusal::Unauthenticated)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unparsable_registry_cidr_is_unauthenticated() {
        let refused = admit(Grant {
            cidrs: vec!["not-a-cidr".to_owned()],
            ..grant()
        })
        .await;
        assert!(matches!(refused, Err(Refusal::Unauthenticated)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_target_url_the_origin_rules_refuse_is_unauthenticated() {
        for bad in [
            "http://registry.example/",
            "https://u:p@registry.example/",
            "no scheme",
        ] {
            let refused = admit(Grant {
                target_url: Some(bad.to_owned()),
                ..grant()
            })
            .await;
            assert!(matches!(refused, Err(Refusal::Unauthenticated)), "{bad}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_layer_chain_that_does_not_start_at_the_platform_is_unauthenticated() {
        let refused = admit(Grant {
            platform_first: false,
            ..grant()
        })
        .await;
        assert!(matches!(refused, Err(Refusal::Unauthenticated)));
    }
}

// ---- reqwest_transport.rs: a selected registry over HTTPS ----

#[derive(Default)]
struct Seen(Mutex<Vec<(String, Option<String>)>>);

async fn registry(seen: Arc<Seen>) -> (SocketAddr, Url, Vec<ipnet::IpNet>) {
    let addr = serve(Router::new().fallback(any(move |request: Request| {
        let seen = Arc::clone(&seen);
        async move {
            let path = request.uri().path().to_owned();
            let auth = request
                .headers()
                .get(header::AUTHORIZATION)
                .map(|v| v.to_str().unwrap().to_owned());
            seen.0.lock().unwrap().push((path.clone(), auth));
            match path.as_str() {
                "/ok" => Response::builder()
                    .header(header::ETAG, "\"v1\"")
                    .header("docker-content-digest", "sha256:abc")
                    .body(Body::from("payload"))
                    .unwrap(),
                "/echo" => {
                    let headers = request.headers().clone();
                    let get =
                        |name: &str| headers.get(name).map(|v| v.to_str().unwrap().to_owned());
                    let body = axum::body::to_bytes(request.into_body(), 1 << 20)
                        .await
                        .unwrap();
                    let json = serde_json::json!({
                        "otp": get("otp"),
                        "api_key": get("x-nuget-apikey"),
                        "content_type": get("content-type"),
                        "encoding": get("content-encoding"),
                        "range": get("content-range"),
                        "body": String::from_utf8_lossy(&body),
                    });
                    Response::builder()
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(json.to_string()))
                        .unwrap()
                }
                "/missing" => reply(404, ""),
                "/boom" => reply(500, ""),
                "/redirect" => Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, "/ok")
                    .body(Body::empty())
                    .unwrap(),
                "/elsewhere" => Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, "https://other.invalid/ok")
                    .body(Body::empty())
                    .unwrap(),
                "/badlocation" => Response::builder()
                    .status(StatusCode::FOUND)
                    .header(header::LOCATION, HeaderValue::from_static("http://[bad"))
                    .body(Body::empty())
                    .unwrap(),
                _ => reply(418, ""),
            }
        }
    })))
    .await;
    let origin = Url::parse(&format!("https://127.0.0.1:{}/", addr.port())).unwrap();
    (addr, origin, vec!["127.0.0.0/8".parse().unwrap()])
}

fn transport() -> ReqwestTransport {
    fixture();
    ReqwestTransport::for_origins(OriginSet::production())
}

async fn body_file(content: &[u8]) -> tokio::fs::File {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = fixture()
        .dir
        .join(format!("body-{}", NEXT.fetch_add(1, Ordering::SeqCst)));
    std::fs::write(&path, content).unwrap();
    tokio::fs::File::open(&path).await.unwrap()
}

fn metadata(origin: &Url, cidrs: &[ipnet::IpNet], path: &str) -> MetadataRequest {
    MetadataRequest {
        url: origin.join(path).unwrap(),
        origin: Some(origin.clone()),
        private_cidrs: cidrs.to_vec(),
        read_authorization: None,
        accept: "*/*",
        validators: None,
        max_bytes: 1 << 20,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_selected_registry_receives_an_action_with_its_headers_and_streamed_body() {
    let (_, origin, cidrs) = registry(Arc::default()).await;
    let response = transport()
        .send_action(ActionRequest {
            url: origin.join("echo").unwrap(),
            origin: origin.clone(),
            private_cidrs: cidrs,
            method: Method::PUT,
            authorization: Some("Bearer action".to_owned()),
            content_type: Some("application/gzip".to_owned()),
            otp: Some("123456".to_owned()),
            api_key: Some("nuget-key".to_owned()),
            body: body_file(b"uploaded bytes").await,
            body_len: 14,
            max_bytes: 1 << 20,
        })
        .await
        .expect("action answered");
    assert_eq!(response.status, 200);
    assert_eq!(response.content_type.as_deref(), Some("application/json"));
    let echoed: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(echoed["otp"], "123456");
    assert_eq!(echoed["api_key"], "nuget-key");
    assert_eq!(echoed["content_type"], "application/gzip");
    assert_eq!(echoed["body"], "uploaded bytes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_action_that_the_registry_redirects_is_a_refused_redirect() {
    let (_, origin, cidrs) = registry(Arc::default()).await;
    let refused = transport()
        .send_action(ActionRequest {
            url: origin.join("elsewhere").unwrap(),
            origin: origin.clone(),
            private_cidrs: cidrs,
            method: Method::POST,
            authorization: None,
            content_type: None,
            otp: None,
            api_key: None,
            body: body_file(b"x").await,
            body_len: 1,
            max_bytes: 1 << 20,
        })
        .await
        .err();
    assert!(
        matches!(refused, Some(UpstreamError::RejectedRedirect { .. })),
        "{refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oci_request_with_a_body_streams_it_and_returns_the_listed_headers() {
    let (_, origin, cidrs) = registry(Arc::default()).await;
    let response = transport()
        .fetch_oci(OciRequest {
            url: origin.join("echo").unwrap(),
            origin: Some(origin.clone()),
            private_cidrs: cidrs.clone(),
            method: Method::PATCH,
            authorization: Some("Bearer oci".to_owned()),
            accept: Some("application/vnd.oci.image.manifest.v1+json".to_owned()),
            content_type: Some("application/octet-stream".to_owned()),
            content_range: Some("0-3".to_owned()),
            body: Some((body_file(b"blob").await, 4)),
            max_bytes: 1 << 20,
        })
        .await
        .expect("oci answered");
    assert_eq!(response.status, 200);
    assert_eq!(response.header("content-type"), Some("application/json"));
    let echoed: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(echoed["body"], "blob");
    assert_eq!(echoed["range"], "0-3");
    let digest = transport()
        .fetch_oci(OciRequest {
            url: origin.join("ok").unwrap(),
            origin: Some(origin),
            private_cidrs: cidrs,
            method: Method::GET,
            authorization: None,
            accept: None,
            content_type: None,
            content_range: None,
            body: None,
            max_bytes: 1 << 20,
        })
        .await
        .unwrap();
    assert_eq!(digest.header("docker-content-digest"), Some("sha256:abc"));
}

fn named(origin: &Url, cidrs: &[ipnet::IpNet], path: &str, method: Method) -> NamedReadRequest {
    NamedReadRequest {
        url: origin.join(path).unwrap(),
        origin: origin.clone(),
        private_cidrs: cidrs.to_vec(),
        method,
        authorization: Some("Bearer named".to_owned()),
        content_encoding: Some("identity"),
        body: bytes::Bytes::from_static(b"{}"),
        max_bytes: 1 << 20,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_named_read_returns_the_body_and_maps_other_statuses() {
    let seen = Arc::new(Seen::default());
    let (_, origin, cidrs) = registry(Arc::clone(&seen)).await;
    let transport = transport();
    let body = transport
        .fetch_named_read(named(&origin, &cidrs, "echo", Method::POST))
        .await
        .expect("named read");
    let echoed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(echoed["encoding"], "identity");
    assert_eq!(echoed["content_type"], "application/json");
    assert_eq!(echoed["body"], "{}");
    assert_eq!(
        transport
            .fetch_named_read(named(&origin, &cidrs, "missing", Method::GET))
            .await
            .unwrap_err(),
        UpstreamError::Status(404)
    );
    assert!(matches!(
        transport
            .fetch_named_read(named(&origin, &cidrs, "elsewhere", Method::GET))
            .await,
        Err(UpstreamError::RejectedRedirect { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_packument_read_sends_the_token_and_maps_statuses() {
    let seen = Arc::new(Seen::default());
    let (_, origin, cidrs) = registry(Arc::clone(&seen)).await;
    let transport = transport();
    let fresh = transport
        .fetch_token_packument(metadata(&origin, &cidrs, "ok"), "Bearer token")
        .await
        .unwrap();
    assert!(matches!(fresh, MetadataResponse::Fresh { ref body, .. } if &body[..] == b"payload"));
    assert_eq!(
        seen.0.lock().unwrap().last().unwrap(),
        &("/ok".to_owned(), Some("Bearer token".to_owned()))
    );
    assert!(matches!(
        transport
            .fetch_token_packument(metadata(&origin, &cidrs, "missing"), "Bearer t")
            .await,
        Ok(MetadataResponse::Missing)
    ));
    assert_eq!(
        transport
            .fetch_token_packument(metadata(&origin, &cidrs, "boom"), "Bearer t")
            .await
            .err(),
        Some(UpstreamError::Status(500))
    );
    assert!(matches!(
        transport
            .fetch_token_packument(metadata(&origin, &cidrs, "elsewhere"), "Bearer t")
            .await,
        Err(UpstreamError::RejectedRedirect { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_probe_reads_the_validators_of_a_selected_registry_file() {
    let (_, origin, cidrs) = registry(Arc::default()).await;
    let transport = transport();
    let mut request = metadata(&origin, &cidrs, "ok");
    request.read_authorization = Some("Bearer probe".to_owned());
    let validators = transport
        .probe_file(request)
        .await
        .unwrap()
        .expect("present");
    assert_eq!(validators.etag.as_deref(), Some("\"v1\""));
    assert_eq!(
        transport
            .probe_file(metadata(&origin, &cidrs, "missing"))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        transport
            .probe_file(metadata(&origin, &cidrs, "boom"))
            .await
            .unwrap_err(),
        UpstreamError::Status(500)
    );
    assert!(matches!(
        transport
            .probe_file(metadata(&origin, &cidrs, "elsewhere"))
            .await,
        Err(UpstreamError::RejectedRedirect { .. })
    ));
}

fn artifact(origin: &Url, cidrs: &[ipnet::IpNet], path: &str) -> ArtifactRequest {
    ArtifactRequest {
        url: origin.join(path).unwrap(),
        origin: Some(origin.clone()),
        private_cidrs: cidrs.to_vec(),
        read_authorization: None,
        max_bytes: 1 << 20,
        archive_origin: None,
        allow_archive_redirect: false,
    }
}

async fn drain(body: probation::upstream::ArtifactBody) -> Vec<u8> {
    let mut stream = body.stream;
    let mut all = Vec::new();
    while let Some(chunk) = stream.next().await {
        all.extend_from_slice(&chunk.unwrap());
    }
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credentialed_artifact_follows_a_same_origin_redirect_without_the_credential() {
    let seen = Arc::new(Seen::default());
    let (_, origin, cidrs) = registry(Arc::clone(&seen)).await;
    let mut request = artifact(&origin, &cidrs, "redirect");
    request.read_authorization = Some("Bearer artifact".to_owned());
    let body = transport().open_artifact(request).await.expect("followed");
    assert_eq!(body.declared_length, Some(7));
    assert_eq!(drain(body).await, b"payload");
    assert_eq!(
        *seen.0.lock().unwrap(),
        vec![
            ("/redirect".to_owned(), Some("Bearer artifact".to_owned())),
            ("/ok".to_owned(), None),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credentialed_artifact_refuses_an_unparsable_or_foreign_redirect() {
    let (_, origin, cidrs) = registry(Arc::default()).await;
    let transport = transport();
    for (path, expected) in [("badlocation", "status"), ("elsewhere", "redirect")] {
        let mut request = artifact(&origin, &cidrs, path);
        request.read_authorization = Some("Bearer artifact".to_owned());
        let refused = transport
            .open_artifact(request)
            .await
            .err()
            .expect("refused");
        match expected {
            "status" => assert_eq!(refused, UpstreamError::Status(302)),
            _ => assert!(
                matches!(refused, UpstreamError::RejectedRedirect { .. }),
                "{refused:?}"
            ),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_selected_archive_origin_is_accepted_for_an_archive_transfer() {
    let (_, origin, cidrs) = registry(Arc::default()).await;
    let mut request = artifact(&origin, &cidrs, "ok");
    request.archive_origin = Some(Url::parse("https://127.0.0.1:9/archive/").unwrap());
    request.allow_archive_redirect = true;
    let body = transport().open_artifact(request).await.expect("served");
    assert_eq!(drain(body).await, b"payload");
}

// ---- reqwest_transport.rs: refusals that happen before or without an answer ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_selected_registry_that_cannot_be_reached_is_a_transport_error_on_every_path() {
    let origin = Url::parse("https://127.0.0.1:1/").unwrap();
    let cidrs: Vec<ipnet::IpNet> = vec!["127.0.0.0/8".parse().unwrap()];
    let transport = transport();
    let is_transport =
        |error: Option<UpstreamError>| matches!(error, Some(UpstreamError::Transport(_)));
    assert!(is_transport(
        transport
            .send_action(ActionRequest {
                url: origin.join("x").unwrap(),
                origin: origin.clone(),
                private_cidrs: cidrs.clone(),
                method: Method::POST,
                authorization: None,
                content_type: None,
                otp: None,
                api_key: None,
                body: body_file(b"x").await,
                body_len: 1,
                max_bytes: 10,
            })
            .await
            .err()
    ));
    assert!(is_transport(
        transport
            .fetch_oci(OciRequest {
                url: origin.join("x").unwrap(),
                origin: Some(origin.clone()),
                private_cidrs: cidrs.clone(),
                method: Method::GET,
                authorization: None,
                accept: None,
                content_type: None,
                content_range: None,
                body: None,
                max_bytes: 10,
            })
            .await
            .err()
    ));
    assert!(is_transport(
        transport
            .fetch_named_read(named(&origin, &cidrs, "x", Method::GET))
            .await
            .err()
    ));
    assert!(is_transport(
        transport
            .fetch_token_packument(metadata(&origin, &cidrs, "x"), "Bearer t")
            .await
            .err()
    ));
    assert!(is_transport(
        transport
            .probe_file(metadata(&origin, &cidrs, "x"))
            .await
            .err()
    ));
    assert!(is_transport(
        transport
            .fetch_metadata(metadata(&origin, &cidrs, "x"))
            .await
            .err()
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_that_is_not_a_header_value_is_refused_before_any_request() {
    let origin = Url::parse("https://127.0.0.1:1/").unwrap();
    let cidrs: Vec<ipnet::IpNet> = vec!["127.0.0.0/8".parse().unwrap()];
    let transport = transport();
    let bad = "Bearer a\nb".to_owned();
    let refused = UpstreamError::Status(400);
    let action = || async {
        ActionRequest {
            url: origin.join("x").unwrap(),
            origin: origin.clone(),
            private_cidrs: cidrs.clone(),
            method: Method::POST,
            authorization: None,
            content_type: None,
            otp: None,
            api_key: None,
            body: body_file(b"x").await,
            body_len: 1,
            max_bytes: 10,
        }
    };
    let mut with_auth = action().await;
    with_auth.authorization = Some(bad.clone());
    assert_eq!(
        transport.send_action(with_auth).await.err(),
        Some(refused.clone())
    );
    let mut with_type = action().await;
    with_type.content_type = Some(bad.clone());
    assert_eq!(
        transport.send_action(with_type).await.err(),
        Some(refused.clone())
    );
    let mut with_otp = action().await;
    with_otp.otp = Some(bad.clone());
    assert_eq!(
        transport.send_action(with_otp).await.err(),
        Some(refused.clone())
    );
    let mut with_key = action().await;
    with_key.api_key = Some(bad.clone());
    assert_eq!(
        transport.send_action(with_key).await.err(),
        Some(refused.clone())
    );

    let oci = |edit: &dyn Fn(&mut OciRequest)| {
        let mut request = OciRequest {
            url: origin.join("x").unwrap(),
            origin: Some(origin.clone()),
            private_cidrs: cidrs.clone(),
            method: Method::GET,
            authorization: None,
            accept: None,
            content_type: None,
            content_range: None,
            body: None,
            max_bytes: 10,
        };
        edit(&mut request);
        request
    };
    for request in [
        oci(&|r| r.accept = Some(bad.clone())),
        oci(&|r| r.authorization = Some(bad.clone())),
        oci(&|r| r.content_type = Some(bad.clone())),
        oci(&|r| r.content_range = Some(bad.clone())),
    ] {
        assert_eq!(
            transport.fetch_oci(request).await.err(),
            Some(refused.clone())
        );
    }

    let mut named_request = named(&origin, &cidrs, "x", Method::GET);
    named_request.authorization = Some(bad.clone());
    assert_eq!(
        transport.fetch_named_read(named_request).await.err(),
        Some(refused.clone())
    );
    assert_eq!(
        transport
            .fetch_token_packument(metadata(&origin, &cidrs, "x"), &bad)
            .await
            .err(),
        Some(refused.clone())
    );
    let mut credentialed = metadata(&origin, &cidrs, "x");
    credentialed.read_authorization = Some(bad.clone());
    assert_eq!(
        transport.probe_file(credentialed).await.err(),
        Some(refused.clone())
    );
    let mut credentialed = metadata(&origin, &cidrs, "x");
    credentialed.read_authorization = Some(bad.clone());
    assert_eq!(
        transport.fetch_metadata(credentialed).await.err(),
        Some(refused.clone())
    );
    let mut artifact = artifact(&origin, &cidrs, "x");
    artifact.read_authorization = Some(bad);
    assert_eq!(transport.open_artifact(artifact).await.err(), Some(refused));
}
