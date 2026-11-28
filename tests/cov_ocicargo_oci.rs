//! Coverage of the OCI path: how a registry's failures, odd answers and refusals map to client
//! statuses, the referrers paging bounds, the credential and token flows of a shared service, and
//! the write route's refusals. Faults are injected by a transport that wraps the in-process
//! `FakeOci` registry and overrides the answers a rule names.
mod common;

use std::num::{NonZeroU32, NonZeroU64};
use std::sync::{Arc, Mutex};

use axum::http::Method;
use common::oci::{self, CDN, FakeOci, REGISTRY, image, sha256};
use common::sync::{FakeSyncServer, PLATFORM, key, org};
use common::{TestClock, TestServer, config_with_open_blocklist, fake_origins, sample_config};
use probation::config::{FirewallToken, ServicePolicyConfig};
use probation::upstream::{
    ArtifactBody, ArtifactRequest, MetadataRequest, MetadataResponse, OciRequest, OciResponse,
    OriginSet, Transport, UpstreamError,
};
use probation_policy::{
    Block, Ecosystem, Layer, LayerKind, OsvSetting, PlaceRef, Switches, api::*,
};
use url::Url;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const NOW: &str = "2026-04-06T12:00:00Z";
const PREFIX: &str = "/artifactory/api/docker/images";
const KEY: &str = "prb_01234567890123456789012345678901";
const CALLER: &str = "Bearer callers-token";

enum Outcome {
    Status(u16, Vec<(&'static str, String)>, &'static str),
    Fail(UpstreamError),
}

struct Rule {
    method: Option<Method>,
    needle: &'static str,
    remaining: usize,
    outcome: Outcome,
}

/// The fake registry with answers the test overrides: the first rule whose method and path fragment
/// match an exchange (and that still has uses left) answers it instead.
struct Tweak {
    inner: Arc<FakeOci>,
    rules: Mutex<Vec<Rule>>,
}

impl Tweak {
    fn new(inner: &Arc<FakeOci>) -> Arc<Tweak> {
        Arc::new(Tweak {
            inner: Arc::clone(inner),
            rules: Mutex::default(),
        })
    }

    fn always(&self, method: Option<Method>, needle: &'static str, outcome: Outcome) {
        self.times(usize::MAX, method, needle, outcome);
    }

    fn times(
        &self,
        remaining: usize,
        method: Option<Method>,
        needle: &'static str,
        outcome: Outcome,
    ) {
        self.rules.lock().unwrap().push(Rule {
            method,
            needle,
            remaining,
            outcome,
        });
    }

    fn clear(&self) {
        self.rules.lock().unwrap().clear();
    }
}

#[async_trait::async_trait]
impl Transport for Tweak {
    async fn fetch_metadata(
        &self,
        req: MetadataRequest,
    ) -> Result<MetadataResponse, UpstreamError> {
        self.inner.fetch_metadata(req).await
    }

    async fn fetch_oci(&self, req: OciRequest) -> Result<OciResponse, UpstreamError> {
        let overridden = {
            let mut rules = self.rules.lock().unwrap();
            rules
                .iter_mut()
                .find(|rule| {
                    rule.remaining > 0
                        && rule.method.as_ref().is_none_or(|m| *m == req.method)
                        && match rule.needle.strip_prefix('=') {
                            Some(exact) => req.url.path() == exact,
                            None => req.url.path().contains(rule.needle),
                        }
                })
                .map(|rule| {
                    rule.remaining -= 1;
                    match &rule.outcome {
                        Outcome::Status(status, headers, body) => Ok(OciResponse {
                            status: *status,
                            headers: headers.clone(),
                            body: (*body).into(),
                        }),
                        Outcome::Fail(error) => Err(error.clone()),
                    }
                })
        };
        match overridden {
            Some(answer) => answer,
            None => self.inner.fetch_oci(req).await,
        }
    }

    async fn open_artifact(&self, req: ArtifactRequest) -> Result<ArtifactBody, UpstreamError> {
        self.inner.open_artifact(req).await
    }
}

fn origins() -> OriginSet {
    fake_origins().with_oci(Url::parse(REGISTRY).unwrap(), Url::parse(CDN).unwrap())
}

fn layer(tag: &str) -> Vec<u8> {
    format!("layer bytes of {tag}").into_bytes().repeat(40)
}

fn client() -> reqwest::Client {
    common::downstream_client()
}

// ------------------------------------------------------------------ standalone

struct Standalone {
    server: TestServer,
    oci: Arc<FakeOci>,
    tweak: Arc<Tweak>,
    clock: Arc<TestClock>,
    _dir: tempfile::TempDir,
}

async fn standalone(expires_at: &str) -> Standalone {
    let dir = tempfile::tempdir().unwrap();
    let blocklist_file = dir.path().join("blocklist.json");
    std::fs::write(
        &blocklist_file,
        common::snapshot(1, "2020-01-01T00:00:00Z", expires_at, ""),
    )
    .unwrap();
    let mut config = sample_config();
    config.blocklist_file = blocklist_file;
    config.cooldown_seconds = 0;
    let oci = FakeOci::new();
    let tweak = Tweak::new(&oci);
    let clock = TestClock::at_rfc3339(NOW);
    let server = TestServer::start_with_upstream(
        config,
        clock.shared(),
        Arc::clone(&tweak) as Arc<dyn Transport>,
        origins(),
    )
    .await;
    Standalone {
        server,
        oci,
        tweak,
        clock,
        _dir: dir,
    }
}

const FAR: &str = "2099-01-01T00:00:00Z";

#[tokio::test]
async fn a_registrys_failures_on_a_manifest_read_map_to_their_client_statuses() {
    let h = standalone(FAR).await;
    let app = image("a", &[&layer("one")]);
    for tag in ["t1", "t2", "t3", "t4", "t5"] {
        h.oci.put_image("pub/app", Some(tag), &app);
    }
    let fail = |outcome| h.tweak.always(Some(Method::GET), "/manifests/", outcome);
    let cases: [(Outcome, u16); 4] = [
        (Outcome::Status(403, vec![], ""), 502),
        (Outcome::Status(429, vec![], ""), 503),
        (Outcome::Fail(UpstreamError::Timeout), 504),
        (Outcome::Fail(UpstreamError::Transport("reset".into())), 502),
    ];
    for (n, (outcome, expected)) in cases.into_iter().enumerate() {
        h.tweak.clear();
        fail(outcome);
        assert_eq!(
            h.server
                .status(&format!("/v2/pub/app/manifests/t{}", n + 1))
                .await,
            expected,
            "case {n}"
        );
    }
    h.tweak.clear();
    assert_eq!(h.server.status("/v2/pub/app/manifests/t5").await, 200);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_head_the_registry_cannot_answer_is_answered_from_the_bytes_or_refused() {
    let h = standalone(FAR).await;
    let app = image("a", &[&layer("one")]);
    h.oci.put_image("pub/app", Some("v1"), &app);
    h.oci.put_image("pub/app", Some("v2"), &app);
    for (status, expected) in [(404u16, 404u16), (410, 404), (500, 502)] {
        h.tweak.clear();
        h.tweak.always(
            Some(Method::HEAD),
            "/manifests/",
            Outcome::Status(status, vec![], ""),
        );
        assert_eq!(
            h.server
                .head("/v2/pub/app/manifests/v1")
                .await
                .status()
                .as_u16(),
            expected,
            "HEAD {status}"
        );
    }
    // A registry that does not implement HEAD: the bytes decide, and the digest is the bytes'.
    for status in [405u16, 501] {
        h.tweak.clear();
        h.tweak.always(
            Some(Method::HEAD),
            "/manifests/",
            Outcome::Status(status, vec![], ""),
        );
        let head = h.server.head("/v2/pub/app/manifests/v1").await;
        assert_eq!(head.status().as_u16(), 200, "HEAD {status}");
        assert_eq!(head.headers()["docker-content-digest"], app.digest.as_str());
    }
    // A HEAD that names another digest than the one asked for is not believed.
    h.tweak.clear();
    h.tweak.always(
        Some(Method::HEAD),
        "/manifests/",
        Outcome::Status(
            200,
            vec![
                (
                    "docker-content-digest",
                    format!("sha256:{}", "e".repeat(64)),
                ),
                ("content-length", app.manifest.len().to_string()),
                ("content-type", oci::OCI_MANIFEST.to_owned()),
            ],
            "",
        ),
    );
    let by_digest = h
        .server
        .head(&format!("/v2/pub/app/manifests/{}", app.digest))
        .await;
    assert_eq!(by_digest.status().as_u16(), 200);
    assert_eq!(
        by_digest.headers()["docker-content-digest"],
        app.digest.as_str()
    );
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_registrys_own_ping_and_token_failures_stop_a_token_read_with_their_status() {
    let h = standalone(FAR).await;
    h.oci.require_token();
    h.oci
        .put_image("pub/app", Some("v1"), &image("a", &[&layer("one")]));
    h.tweak.always(
        Some(Method::GET),
        "/token",
        Outcome::Status(500, vec![], ""),
    );
    assert_eq!(h.server.status("/v2/pub/app/manifests/v1").await, 502);
    h.tweak.clear();
    h.tweak.always(
        Some(Method::GET),
        "/token",
        Outcome::Fail(UpstreamError::Timeout),
    );
    assert_eq!(h.server.status("/v2/pub/app/manifests/v1").await, 504);
    h.tweak.clear();
    assert_eq!(h.server.status("/v2/pub/app/manifests/v1").await, 200);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_401_to_a_token_the_firewall_just_used_is_retried_once_with_a_new_token() {
    let h = standalone(FAR).await;
    h.oci.require_token();
    let app = image("a", &[&layer("one")]);
    h.oci.put_image("pub/app", Some("v1"), &app);
    assert_eq!(h.server.status("/v2/pub/app/manifests/v1").await, 200);
    h.oci.put_image("pub/app", Some("v2"), &app);
    h.tweak.times(
        1,
        Some(Method::GET),
        "/manifests/v2",
        Outcome::Status(401, vec![], ""),
    );
    assert_eq!(h.server.status("/v2/pub/app/manifests/v2").await, 200);
    assert!(h.oci.count("/token") >= 2, "a second token was asked for");
    h.server.shutdown().await;
}

#[tokio::test]
async fn an_expired_policy_snapshot_refuses_a_tag_list() {
    let h = standalone("2026-04-07T00:00:00Z").await;
    h.oci.put_tags("pub/app", &["v1"], None);
    assert_eq!(h.server.status("/v2/pub/app/tags/list").await, 200);
    h.clock.advance_seconds(2 * 86_400);
    let refused = h.server.get("/v2/pub/app/tags/list").await;
    assert_eq!(refused.status().as_u16(), 503);
    h.server.shutdown().await;
}

fn referrers_page(n: u8) -> String {
    let entry = serde_json::json!({"mediaType": oci::OCI_MANIFEST, "digest": format!("sha256:{}", format!("{n:02x}").repeat(32)), "size": 5, "artifactType": "application/vnd.example.sig"});
    serde_json::json!({"schemaVersion": 2, "mediaType": oci::OCI_INDEX, "manifests": [entry]})
        .to_string()
}

#[tokio::test]
async fn a_referrers_list_is_bounded_and_keeps_the_filters_the_registry_applied() {
    let h = standalone(FAR).await;
    let subject = format!("sha256:{}", "a".repeat(64));
    let route = format!("/v2/pub/app/referrers/{subject}");
    let next = |query: &str| format!("<{REGISTRY}{route}?{query}>; rel=\"next\"");
    // A registry that has no first page, or fails it: that is the answer.
    h.tweak.always(
        Some(Method::GET),
        "/referrers/",
        Outcome::Status(404, vec![], ""),
    );
    assert_eq!(h.server.status(&route).await, 404);
    h.tweak.clear();
    h.tweak.always(
        Some(Method::GET),
        "/referrers/",
        Outcome::Status(500, vec![], ""),
    );
    assert_eq!(h.server.status(&route).await, 502);
    h.tweak.clear();
    // The first page's filters header is passed on; a second page the registry no longer has ends the list.
    h.oci.put_referrer_page(
        "pub/app",
        &subject,
        "",
        &referrers_page(1),
        Some(&next("last=p2")),
    );
    h.tweak.times(
        1,
        Some(Method::GET),
        "/referrers/",
        Outcome::Status(
            200,
            vec![
                ("oci-filters-applied", "artifactType".to_owned()),
                ("content-type", oci::OCI_INDEX.to_owned()),
                ("link", next("last=p2")),
            ],
            r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#,
        ),
    );
    let answer = h.server.get(&route).await;
    assert_eq!(answer.status().as_u16(), 200);
    assert_eq!(answer.headers()["oci-filters-applied"], "artifactType");
    // (page two is answered by the registry for the second call: the fake has none under `p2`, so 404)
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&answer.bytes().await.unwrap()).unwrap()["manifests"],
        serde_json::json!([])
    );
    // A next link with more query pairs than a page cursor ever has is not followed.
    h.tweak.clear();
    h.oci.put_referrer_page(
        "pub/app",
        &subject,
        "",
        &referrers_page(1),
        Some(&next("a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9")),
    );
    assert_eq!(h.server.status(&route).await, 502);
    // A list longer than the page bound is refused, never cut short.
    let mut last = String::new();
    for n in 0..70u8 {
        let link = next(&format!("last=p{}", n + 1));
        h.oci
            .put_referrer_page("pub/app", &subject, &last, &referrers_page(n), Some(&link));
        last = format!("p{}", n + 1);
    }
    assert_eq!(h.server.status(&route).await, 502);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_catalog_the_registry_will_not_give_is_a_502() {
    let h = standalone(FAR).await;
    h.tweak.always(
        Some(Method::GET),
        "_catalog",
        Outcome::Status(500, vec![], ""),
    );
    assert_eq!(h.server.status("/v2/_catalog").await, 502);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_foreign_layer_with_too_many_download_urls_is_refused() {
    let h = standalone(FAR).await;
    let bytes = b"a windows base layer";
    let digest = sha256(bytes);
    let urls: Vec<String> = (0..17)
        .map(|n| format!("https://mcr.microsoft.com/v2/windows/servercore/blobs/layer{n}"))
        .collect();
    let manifest = serde_json::json!({"schemaVersion": 2, "mediaType": oci::OCI_MANIFEST,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{}", "1".repeat(64)), "size": 1},
        "layers": [{"mediaType": "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip", "digest": digest, "size": bytes.len(), "urls": urls}]});
    h.oci.put_manifest(
        "win/base",
        "ltsc",
        manifest.to_string().as_bytes(),
        oci::OCI_MANIFEST,
    );
    let refused = h.server.get("/v2/win/base/manifests/ltsc").await;
    assert_eq!(refused.status().as_u16(), 403);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_standalone_firewall_has_no_write_and_no_token_route() {
    let h = standalone(FAR).await;
    let post = client()
        .post(h.server.url("/v2/pub/app/manifests/latest"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(post.status().as_u16(), 405);
    assert_eq!(h.server.status("/v2/token").await, 404);
    let write = client()
        .post(h.server.url("/registry/oci/7/v2/pub/app/blobs/uploads/"))
        .header("authorization", CALLER)
        .send()
        .await
        .unwrap();
    assert_eq!(
        write.status().as_u16(),
        405,
        "writes are the shared service's"
    );
    assert!(h.oci.seen().is_empty(), "{:?}", h.oci.seen());
    h.server.shutdown().await;
}

// ------------------------------------------------------------------ shared service

fn snapshot(count: u64) -> ServicePolicySnapshot {
    let places = [
        PlaceRef {
            kind: LayerKind::Platform,
            id: 1,
        },
        PlaceRef {
            kind: LayerKind::Org,
            id: 10,
        },
    ];
    ServicePolicySnapshot {
        version: 1,
        key_id: KeyId(7),
        org: OrgId(10),
        account: places[1],
        revision: 1,
        place_chain: places
            .iter()
            .map(|place| ChainLink {
                place: *place,
                layer_revision: 1,
            })
            .collect(),
        layers: places
            .iter()
            .map(|place| PlaceLayer {
                place: *place,
                layer: Layer {
                    freeze_seconds: Some(0),
                    osv: Some(OsvSetting::Off),
                    ..Layer::empty(place.kind)
                },
                revision: 1,
            })
            .collect(),
        rate_limit: None,
        rate_limit_source: LimitSource::Default,
        registries: (0..count)
            .map(|n| RegistryDescriptor {
                registry: RegistryId(7 + n),
                ecosystem: probation_policy::Ecosystem::Oci,
                target_url: Some(if n == 0 {
                    format!("{REGISTRY}{PREFIX}/")
                } else {
                    format!("https://reg{n}.invalid/repo/")
                }),
                trusted: false,
                registry_private_cidrs: vec![],
                deletion_scopes: vec![],
                osv_scope: None,
                archive_origin: None,
                resource_path_prefix: None,
                token_origin: None,
            })
            .collect(),
    }
}

struct Service {
    server: TestServer,
    oci: Arc<FakeOci>,
    tweak: Arc<Tweak>,
    _policy: MockServer,
}

async fn service(count: u64, tune: impl FnOnce(&mut probation::config::Config)) -> Service {
    let policy = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/policy/snapshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot(count)))
        .mount(&policy)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_with_open_blocklist(dir.path());
    config.max_references_per_project = NonZeroU32::new(40).unwrap();
    config.service_policy = Some(ServicePolicyConfig {
        server_url: policy.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new(KEY.into()),
        sync_interval_seconds: NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    });
    tune(&mut config);
    let oci = FakeOci::new();
    oci.set_prefix(PREFIX);
    let tweak = Tweak::new(&oci);
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339(NOW).shared(),
        Arc::clone(&tweak) as Arc<dyn Transport>,
        origins(),
    )
    .await;
    Service {
        server,
        oci,
        tweak,
        _policy: policy,
    }
}

#[tokio::test]
async fn a_credentialed_read_of_a_registry_that_asks_for_no_token_goes_through_with_it() {
    let f = service(1, |_| {}).await;
    f.oci
        .put_image("team/app", Some("v1"), &image("a", &[&layer("one")]));
    let read = f
        .server
        .get_with_headers(
            "/v2/team/app/manifests/v1",
            &[("authorization", "Basic dXNlcjpwdw==")],
        )
        .await;
    assert_eq!(read.status().as_u16(), 200);
    assert_eq!(
        f.oci.seen_matching("/manifests/")[0]
            .authorization
            .as_deref(),
        Some("Basic dXNlcjpwdw=="),
        "the registry gets the credential as it is"
    );
    f.server.shutdown().await;
}

#[tokio::test]
async fn a_registry_whose_ping_or_token_service_fails_fails_a_credentialed_blob_read_with_its_status()
 {
    let f = service(1, |_| {}).await;
    f.oci.require_token();
    // One image per case: a blob read before is a blob stored, and a stored blob asks nobody.
    let mut blobs = Vec::new();
    for n in 0..5 {
        let app = image(&format!("a{n}"), &[&layer(&format!("layer {n}"))]);
        f.oci.put_image(&format!("app{n}"), Some("v1"), &app);
        blobs.push(format!("/v2/app{n}/blobs/{}", app.layer_digests[0]));
    }
    let status = |n: usize| {
        let url = f.server.url(&blobs[n]);
        async move {
            client()
                .get(url)
                .header("authorization", "Basic dXNlcjpwdw==")
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    // The ping times out, then answers an odd status: the caller's credential could not be exchanged.
    f.tweak.always(
        Some(Method::GET),
        PREFIX_PING,
        Outcome::Fail(UpstreamError::Timeout),
    );
    assert_eq!(status(0).await, 504);
    f.tweak.clear();
    f.tweak.always(
        Some(Method::GET),
        PREFIX_PING,
        Outcome::Status(500, vec![], ""),
    );
    assert_eq!(status(1).await, 502);
    f.tweak.clear();
    // The token service fails for the credential.
    f.tweak.always(
        Some(Method::GET),
        "/token",
        Outcome::Fail(UpstreamError::Timeout),
    );
    assert_eq!(status(2).await, 504);
    f.tweak.clear();
    f.tweak.always(
        Some(Method::GET),
        "/token",
        Outcome::Status(500, vec![], ""),
    );
    assert_eq!(status(3).await, 502);
    f.tweak.clear();
    // A registry that takes Basic as it is gets it as it is.
    f.tweak.always(
        Some(Method::GET),
        PREFIX_PING,
        Outcome::Status(200, vec![], "{}"),
    );
    assert_eq!(status(4).await, 200);
    f.server.shutdown().await;
}

/// The path of the registry's ping under the test prefix.
const PREFIX_PING: &str = "=/artifactory/api/docker/images/v2/";

#[tokio::test]
async fn a_registry_that_denies_a_read_is_the_callers_403_and_a_busy_one_a_503() {
    let f = service(1, |_| {}).await;
    f.oci
        .put_image("team/app", Some("v1"), &image("a", &[&layer("one")]));
    f.tweak.always(
        Some(Method::GET),
        "/manifests/",
        Outcome::Status(403, vec![], ""),
    );
    assert_eq!(f.server.status("/v2/team/app/manifests/v1").await, 403);
    f.tweak.clear();
    f.tweak.always(
        Some(Method::GET),
        "/manifests/",
        Outcome::Status(429, vec![], ""),
    );
    assert_eq!(f.server.status("/v2/team/app/manifests/v1").await, 503);
    f.server.shutdown().await;
}

#[tokio::test]
async fn a_blob_the_registry_no_longer_has_is_not_served_again() {
    let f = service(1, |_| {}).await;
    let app = image("a", &[&layer("one")]);
    f.oci.put_image("team/app", Some("v1"), &app);
    assert_eq!(f.server.status("/v2/team/app/manifests/v1").await, 200);
    let blob = format!("/v2/team/app/blobs/{}", app.layer_digests[0]);
    assert_eq!(f.server.status(&blob).await, 200);
    // The membership check is a HEAD of the blob: the registry withdrew it, or fails.
    f.tweak.always(
        Some(Method::HEAD),
        "/blobs/",
        Outcome::Status(404, vec![], ""),
    );
    assert_eq!(f.server.status(&blob).await, 404);
    f.tweak.clear();
    f.tweak.always(
        Some(Method::HEAD),
        "/blobs/",
        Outcome::Status(500, vec![], ""),
    );
    assert_eq!(f.server.status(&blob).await, 502);
    f.server.shutdown().await;
}

#[tokio::test]
async fn many_registries_do_not_grow_the_realm_table_past_its_bound() {
    let f = service(70, |_| {}).await;
    f.oci.require_token();
    f.oci
        .put_image("team/app", Some("v1"), &image("a", &[&layer("one")]));
    f.oci.set_prefix("/repo");
    for n in 1..70u64 {
        let status = f
            .server
            .status(&format!("/registry/oci/{}/v2/team/app/manifests/v1", 7 + n))
            .await;
        assert_eq!(status, 200, "registry {n}");
    }
    f.server.shutdown().await;
}

#[tokio::test]
async fn the_write_route_refuses_what_it_cannot_forward_and_maps_the_registrys_answers() {
    let f = service(1, |config| {
        config.max_artifact_bytes = NonZeroU64::new(100).unwrap();
    })
    .await;
    let base = |m: Method, path: &str| {
        client()
            .request(m, f.server.url(path))
            .header("authorization", CALLER)
    };
    // A verb the route does not forward: a manifest cannot be POSTed, and a tag list cannot be written.
    assert_eq!(
        base(Method::POST, "/v2/team/app/manifests/v1")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        405
    );
    assert_eq!(
        base(Method::POST, "/v2/team/app/tags/list")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    // A query too long to be an upload cursor.
    let long = format!("/v2/team/app/blobs/uploads/?x={}", "a".repeat(5000));
    assert_eq!(
        base(Method::POST, &long)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        404
    );
    // The registry's failures: a timeout, a transport failure, a status no write answers with.
    f.tweak.times(
        1,
        Some(Method::POST),
        "/blobs/uploads/",
        Outcome::Fail(UpstreamError::Timeout),
    );
    assert_eq!(
        base(Method::POST, "/v2/team/app/blobs/uploads/")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        504
    );
    f.tweak.times(
        1,
        Some(Method::POST),
        "/blobs/uploads/",
        Outcome::Fail(UpstreamError::Transport("reset".into())),
    );
    assert_eq!(
        base(Method::POST, "/v2/team/app/blobs/uploads/")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        502
    );
    f.tweak.times(
        1,
        Some(Method::POST),
        "/blobs/uploads/",
        Outcome::Status(500, vec![], ""),
    );
    assert_eq!(
        base(Method::POST, "/v2/team/app/blobs/uploads/")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        502
    );
    // A JSON error body is relayed as JSON; a 401 carries the challenge for the push scope.
    f.tweak.times(
        1,
        Some(Method::POST),
        "/blobs/uploads/",
        Outcome::Status(
            400,
            vec![("content-type", "application/json".to_owned())],
            r#"{"errors":[]}"#,
        ),
    );
    let bad = base(Method::POST, "/v2/team/app/blobs/uploads/")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 400);
    assert_eq!(bad.headers()["content-type"], "application/json");
    f.tweak.times(
        1,
        Some(Method::POST),
        "/blobs/uploads/",
        Outcome::Status(401, vec![], "{}"),
    );
    let unauthorised = base(Method::POST, "/v2/team/app/blobs/uploads/")
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorised.status().as_u16(), 401);
    assert!(
        unauthorised.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("repository:team/app:pull,push")
    );
    // A Content-Range of the upload is forwarded; a layer longer than the cap, with no declared length, is a 413.
    let patched = base(Method::PATCH, "/v2/team/app/blobs/uploads/uuid-1")
        .header("content-range", "0-9")
        .header("content-type", "application/octet-stream")
        .body(vec![1u8; 10])
        .send()
        .await
        .unwrap();
    assert_eq!(patched.status().as_u16(), 202);
    let chunks = futures_util::stream::iter(
        (0..10).map(|_| Ok::<_, std::io::Error>(bytes::Bytes::from(vec![0u8; 100]))),
    );
    let streamed = base(
        Method::PUT,
        "/v2/team/app/blobs/uploads/uuid-1?digest=sha256:aa",
    )
    .body(reqwest::Body::wrap_stream(chunks))
    .send()
    .await
    .unwrap();
    assert_eq!(streamed.status().as_u16(), 413);
    let writes_before = f.oci.writes().len();
    // A Location on the registry's host but outside the v2 tree is not passed on.
    f.oci
        .upload_location(&format!("{REGISTRY}{PREFIX}/elsewhere/x"));
    assert_eq!(
        base(Method::POST, "/v2/team/app/blobs/uploads/")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        502
    );
    assert_eq!(f.oci.writes().len(), writes_before + 1);
    let _ = sha256(b"");
    f.server.shutdown().await;
}

#[tokio::test]
async fn a_registry_segment_that_is_no_id_is_a_404_before_anything_is_built_from_it() {
    let f = service(1, |_| {}).await;
    let named = f
        .server
        .get_with_headers(
            "/registry/oci/abc/v2/team/app/manifests/v1",
            &[("authorization", CALLER)],
        )
        .await;
    assert_eq!(named.status().as_u16(), 404);
    f.server.shutdown().await;
}

#[tokio::test]
async fn the_manifest_memo_stays_bounded_and_still_answers_every_digest() {
    let f = service(1, |config| {
        config.max_references_per_project = NonZeroU32::new(5000).unwrap();
    })
    .await;
    let mut digests = Vec::new();
    for n in 0..260 {
        let app = image(&format!("m{n}"), &[&layer(&format!("memo {n}"))]);
        f.oci.put_image("team/app", None, &app);
        digests.push((app.digest.clone(), app.manifest.clone()));
    }
    for (digest, manifest) in &digests {
        let read = f
            .server
            .get(&format!("/v2/team/app/manifests/{digest}"))
            .await;
        assert_eq!(read.status().as_u16(), 200, "{digest}");
        assert_eq!(read.bytes().await.unwrap().to_vec(), *manifest);
    }
    // The first digest was dropped from the memo to make room, and is read again from the registry.
    let before = f.oci.count("/manifests/");
    let again = f
        .server
        .get(&format!("/v2/team/app/manifests/{}", digests[0].0))
        .await;
    assert_eq!(again.status().as_u16(), 200);
    assert!(f.oci.count("/manifests/") > before);
    f.server.shutdown().await;
}

#[tokio::test]
async fn a_manifest_with_more_children_than_a_registry_may_name_is_refused() {
    let h = standalone(FAR).await;
    let digest = format!("sha256:{}", "a".repeat(64));
    let layers: Vec<serde_json::Value> = (0..20_001)
        .map(|_| serde_json::json!({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": digest, "size": 1}))
        .collect();
    let manifest = serde_json::json!({"schemaVersion": 2, "mediaType": oci::OCI_MANIFEST,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{}", "1".repeat(64)), "size": 1},
        "layers": layers});
    h.oci.put_manifest(
        "pub/huge",
        "v1",
        manifest.to_string().as_bytes(),
        oci::OCI_MANIFEST,
    );
    assert_eq!(h.server.status("/v2/pub/huge/manifests/v1").await, 502);
    h.server.shutdown().await;
}

/// A managed firewall refuses a manifest that names a digest its key's policy blocks, and says so once.
#[tokio::test]
async fn a_managed_manifest_naming_a_blocked_layer_digest_is_refused_and_recorded() {
    let app = image("a", &[&layer("one")]);
    let sync = FakeSyncServer::start().await;
    sync.layer(
        PLATFORM,
        Layer {
            freeze_seconds: Some(0),
            osv: Some(OsvSetting::Off),
            allow: Switches::ALL,
            ..Layer::empty(LayerKind::Platform)
        },
    );
    sync.layer(
        org(10),
        Layer {
            blocks: vec![Block::Version {
                ecosystem: Ecosystem::Oci,
                name: "pub/app".to_owned(),
                version: app.layer_digests[0].clone(),
                reason: None,
            }],
            ..Layer::empty(LayerKind::Org)
        },
    );
    sync.known_key(&key(2), &[PLATFORM, org(10)]);
    let oci = FakeOci::new();
    oci.put_image("pub/app", Some("v1"), &app);
    let dir = tempfile::tempdir().unwrap();
    let config = sync.managed(config_with_open_blocklist(dir.path()));
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339(NOW).shared(),
        Arc::clone(&oci) as Arc<dyn Transport>,
        origins(),
    )
    .await;
    let refused = server
        .get_with_headers(
            "/v2/pub/app/manifests/v1",
            &[("authorization", &format!("Bearer {}", key(2)))],
        )
        .await;
    assert_eq!(refused.status().as_u16(), 403);
    let batch = server.app().managed().unwrap().activity().take_batch();
    let events: Vec<_> = batch
        .events
        .iter()
        .map(|q| &q.event)
        .filter(|e| e.ecosystem == Some(Ecosystem::Oci))
        .map(|e| (e.package.clone(), e.version.clone()))
        .collect();
    assert_eq!(
        events,
        vec![(
            Some("pub/app".to_owned()),
            Some(app.layer_digests[0].clone())
        )]
    );
    server.shutdown().await;
}

/// A thousand callers and credentials each take a place and a token: every table that holds them stays bounded, and the reads
/// are all served.
#[tokio::test]
async fn the_place_and_token_tables_stay_bounded_under_a_thousand_callers() {
    let f = service(70, |config| {
        config.max_references_per_project = NonZeroU32::new(100).unwrap();
        config.service_policy.as_mut().unwrap().trusted_proxies =
            vec![probation::config::Cidr::parse("127.0.0.0/8").unwrap()];
    })
    .await;
    f.oci.require_token();
    f.oci.set_prefix("/repo");
    for repo in 0..5 {
        f.oci.put_image(
            &format!("team/app{repo}"),
            Some("v1"),
            &image("a", &[&layer("one")]),
        );
    }
    for n in 1..1_040u64 {
        let read = client()
            .get(f.server.url(&format!(
                "/registry/oci/{}/v2/team/app{}/manifests/v1",
                7 + 1 + n % 69,
                n % 5
            )))
            .header("authorization", format!("Bearer tok-caller-{n}"))
            .header("x-forwarded-for", format!("10.{}.{}.1", n / 250, n % 250))
            .send()
            .await
            .unwrap();
        let status = read.status().as_u16();
        assert_eq!(status, 200, "read {n}: {}", read.text().await.unwrap());
    }
    // Anonymous callers each have a token of the firewall's own per registry and repository: 345 of them.
    for n in 0..345u64 {
        let read = client()
            .get(f.server.url(&format!(
                "/registry/oci/{}/v2/team/app{}/manifests/v1",
                7 + 1 + n % 69,
                n % 5
            )))
            .header("x-forwarded-for", format!("172.16.{}.{}", n / 250, n % 250))
            .send()
            .await
            .unwrap();
        assert_eq!(read.status().as_u16(), 200, "anonymous read {n}");
    }
    let sizes = probation::oci::serve::table_sizes(&f.server.app());
    assert!(
        sizes.iter().all(|size| *size <= 1_024),
        "no table outgrows its bound: {sizes:?}"
    );
    f.server.shutdown().await;
}
