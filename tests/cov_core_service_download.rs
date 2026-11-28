//! Coverage group `core`: a credential-bearing artifact read in shared-service mode is held in a
//! request-owned temporary file; every way that transfer can be refused is answered with its own
//! error code, and nothing reaches the shared content store.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use common::{
    FakeAnswer, FakeRegistry, TestClock, TestServer, config_with_open_blocklist, fake_origins,
    npm_artifact_upstream_path, npm_tarball_url, npm_upstream_path,
};
use probation::config::{FirewallToken, ServicePolicyConfig};
use probation::upstream::{
    ArtifactBody, ArtifactRequest, MetadataRequest, MetadataResponse, Transport, UpstreamError,
};
use probation_policy::{Layer, LayerKind, OsvSetting, PlaceRef, api::*};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const WIDGET: &str = "scripted-widget";
const FILENAME: &str = "scripted-widget-1.0.0.tgz";

#[derive(Clone)]
struct Script {
    declared_length: Option<u64>,
    chunks: Vec<Vec<u8>>,
}

struct Scripted {
    registry: Arc<FakeRegistry>,
    script: Mutex<Script>,
}

#[async_trait]
impl Transport for Scripted {
    /// The credential names the answer, so one registry plays every upstream failure.
    async fn fetch_token_packument(
        &self,
        request: MetadataRequest,
        authorization: &str,
    ) -> Result<MetadataResponse, UpstreamError> {
        let fresh = |body: String| {
            Ok(MetadataResponse::Fresh {
                body: body.into(),
                validators: Default::default(),
            })
        };
        match authorization {
            "Bearer login" => Err(UpstreamError::Status(401)),
            "Bearer deny" => Err(UpstreamError::Status(403)),
            "Bearer slow" => Err(UpstreamError::Timeout),
            "Bearer boom" => Err(UpstreamError::Status(500)),
            "Bearer missing" => Ok(MetadataResponse::Missing),
            "Bearer unchanged" => Ok(MetadataResponse::NotModified {
                validators: Default::default(),
            }),
            "Bearer garbage" => fresh("not json".to_owned()),
            "Bearer renamed" => {
                fresh(json!({"name": "another-package", "versions": {}}).to_string())
            }
            _ => self.registry.fetch_metadata(request).await,
        }
    }

    async fn fetch_metadata(
        &self,
        request: MetadataRequest,
    ) -> Result<MetadataResponse, UpstreamError> {
        self.registry.fetch_metadata(request).await
    }

    async fn open_artifact(&self, _req: ArtifactRequest) -> Result<ArtifactBody, UpstreamError> {
        let script = self.script.lock().unwrap().clone();
        let chunks: Vec<Result<Bytes, UpstreamError>> = script
            .chunks
            .into_iter()
            .map(|chunk| Ok(Bytes::from(chunk)))
            .collect();
        Ok(ArtifactBody {
            declared_length: script.declared_length,
            stream: Box::pin(futures_util::stream::iter(chunks)),
        })
    }
}

fn snapshot() -> ServicePolicySnapshot {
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
        registries: [
            (3, probation_policy::Ecosystem::Npm),
            (4, probation_policy::Ecosystem::RubyGems),
        ]
        .into_iter()
        .map(|(id, ecosystem)| RegistryDescriptor {
            registry: RegistryId(id),
            ecosystem,
            target_url: None,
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

struct Harness {
    server: TestServer,
    transport: Arc<Scripted>,
    artifact: String,
    _policy: MockServer,
}

async fn harness(max_artifact_bytes: u64, request_cap: Option<u64>, script: Script) -> Harness {
    let policy = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/policy/snapshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot()))
        .mount(&policy)
        .await;
    let registry = FakeRegistry::new();
    let document = json!({
        "name": WIDGET,
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {
            "name": WIDGET, "version": "1.0.0",
            "dist": {"tarball": npm_tarball_url(WIDGET, FILENAME)},
        }},
        "time": {"1.0.0": "2026-01-01T00:00:00Z"},
    });
    registry.answer(
        &npm_upstream_path(WIDGET),
        FakeAnswer::Body(document.to_string()),
    );
    registry.answer(
        &npm_artifact_upstream_path(WIDGET, FILENAME),
        FakeAnswer::Missing,
    );
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_with_open_blocklist(dir.path());
    config.max_artifact_bytes = std::num::NonZeroU64::new(max_artifact_bytes).unwrap();
    config.credential_temp_max_request_bytes = request_cap;
    config.service_policy = Some(ServicePolicyConfig {
        server_url: policy.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: std::num::NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    });
    let transport = Arc::new(Scripted {
        registry,
        script: Mutex::new(script),
    });
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339("2026-04-06T12:00:00Z").shared(),
        Arc::clone(&transport) as Arc<dyn Transport>,
        fake_origins(),
    )
    .await;
    let document: Value = serde_json::from_str(
        &server
            .get(&format!("/registry/npm/3/{WIDGET}"))
            .await
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    let artifact = common::artifact_path(&document, "1.0.0");
    Harness {
        server,
        transport,
        artifact,
        _policy: policy,
    }
}

impl Harness {
    /// The status and the stable error code of one credential-bearing read of the artifact.
    async fn read(&self) -> (u16, String) {
        let response = self
            .server
            .get_with_headers(&self.artifact, &[("authorization", "Bearer secret")])
            .await;
        (response.status().as_u16(), response.text().await.unwrap())
    }

    fn set(&self, script: Script) {
        *self.transport.script.lock().unwrap() = script;
    }
}

fn whole(bytes: &[u8]) -> Script {
    Script {
        declared_length: Some(bytes.len() as u64),
        chunks: vec![bytes.to_vec()],
    }
}

#[tokio::test]
async fn a_declared_length_over_the_cap_is_refused_as_invalid_upstream_behaviour() {
    let h = harness(
        100,
        None,
        Script {
            declared_length: Some(1_000),
            chunks: vec![vec![7; 1_000]],
        },
    )
    .await;
    let (status, body) = h.read().await;
    assert_eq!(status, 502, "{body}");
    assert!(body.contains("UPSTREAM_INVALID"), "{body}");
}

#[tokio::test]
async fn an_undeclared_body_that_grows_past_the_cap_is_refused() {
    let h = harness(
        100,
        None,
        Script {
            declared_length: None,
            chunks: vec![vec![1; 60], vec![2; 60]],
        },
    )
    .await;
    let (status, body) = h.read().await;
    assert_eq!(status, 502, "{body}");
    assert!(body.contains("UPSTREAM_INVALID"), "{body}");
}

#[tokio::test]
async fn a_body_that_disagrees_with_its_declared_length_is_an_integrity_failure() {
    let h = harness(
        1 << 20,
        None,
        Script {
            declared_length: Some(10),
            chunks: vec![vec![3; 12]],
        },
    )
    .await;
    let (status, body) = h.read().await;
    assert_eq!(status, 502, "{body}");
    assert!(body.contains("INTEGRITY_MISMATCH"), "{body}");
}

/// The first read pins the reference's digests; a second read that is handed different bytes under
/// the same reference conflicts with the pin and is refused, and a read of the pinned bytes is served.
#[tokio::test]
async fn different_bytes_under_a_pinned_reference_are_refused() {
    let first = b"the first and only genuine bytes".to_vec();
    let h = harness(1 << 20, None, whole(&first)).await;
    let (status, body) = h.read().await;
    assert_eq!((status, body.as_bytes()), (200, first.as_slice()));

    h.set(whole(b"a different artifact under the same name"));
    let (status, body) = h.read().await;
    assert_eq!(status, 502, "{body}");
    assert!(body.contains("INTEGRITY_MISMATCH"), "{body}");

    h.set(whole(&first));
    let (status, body) = h.read().await;
    assert_eq!((status, body.as_bytes()), (200, first.as_slice()));
}

/// An operator's per-request bound on credential-bearing bodies turns a longer body away with 413,
/// and nothing of it stays on disk.
#[tokio::test]
async fn a_body_over_the_per_request_temporary_file_bound_is_413() {
    let h = harness(1 << 20, Some(10), whole(&[9; 64])).await;
    let (status, body) = h.read().await;
    assert_eq!(status, 413, "{body}");
    assert!(body.contains("PAYLOAD_TOO_LARGE"), "{body}");
    let reads = h.server.app().config.data_dir.join("credential-reads");
    let leftovers: Vec<_> = walk(&reads);
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

fn walk(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().is_some_and(|name| name != "lock") {
                found.push(path);
            }
        }
    }
    found
}

/// Shared-service readiness is the policy snapshot: without one the probe answers 503 while liveness
/// stays 200, and once a snapshot is in force the same probe answers 200.
#[tokio::test]
async fn service_readiness_follows_the_policy_snapshot() {
    let policy = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/policy/snapshot"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&policy)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_with_open_blocklist(dir.path());
    config.service_policy = Some(ServicePolicyConfig {
        server_url: policy.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: std::num::NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    });
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339("2026-04-06T12:00:00Z").shared(),
        FakeRegistry::new() as Arc<dyn Transport>,
        fake_origins(),
    )
    .await;

    assert_eq!(server.status("/health/ready").await, 503);
    assert_eq!(server.status("/health/live").await, 200);
    server.shutdown().await;

    // The same endpoint with a policy server that answers.
    let h = harness(1 << 20, None, whole(b"x")).await;
    assert_eq!(h.server.status("/health/ready").await, 200);
}

/// One credential-bearing packument read per upstream answer: each failure keeps its own status and
/// code, an answer that is not the requested package's document is invalid upstream behaviour, and a
/// good one is rewritten to this service's own tarball URLs.
#[tokio::test]
async fn a_token_packument_read_answers_each_upstream_outcome_with_its_own_code() {
    let h = harness(1 << 20, None, whole(b"x")).await;
    let packument = |token: &'static str| {
        let url = format!("/registry/npm/3/{WIDGET}");
        let server = &h.server;
        async move {
            let response = server
                .get_with_headers(&url, &[("authorization", token)])
                .await;
            (response.status().as_u16(), response.text().await.unwrap())
        }
    };
    for (token, status, code) in [
        ("Bearer login", 401, "UPSTREAM_AUTHENTICATION_REQUIRED"),
        ("Bearer deny", 403, "UPSTREAM_DENIED"),
        ("Bearer slow", 504, "UPSTREAM_TIMEOUT"),
        ("Bearer boom", 502, "UPSTREAM_FAILURE"),
        ("Bearer missing", 404, "NOT_FOUND"),
        ("Bearer unchanged", 502, "UPSTREAM_INVALID"),
        ("Bearer garbage", 502, "UPSTREAM_INVALID"),
        ("Bearer renamed", 502, "UPSTREAM_INVALID"),
    ] {
        let (got, body) = packument(token).await;
        assert_eq!(got, status, "{token}: {body}");
        assert!(body.contains(code), "{token}: {body}");
    }
    let (status, body) = packument("Bearer fine").await;
    assert_eq!(status, 200, "{body}");
    let document: Value = serde_json::from_str(&body).unwrap();
    assert!(
        document["versions"]["1.0.0"]["dist"]["tarball"]
            .as_str()
            .unwrap()
            .contains("/registry/npm/3/scripted-widget/-/"),
        "{body}"
    );
}

/// A token packument read takes `write=true` as its only query.
#[tokio::test]
async fn a_token_packument_read_refuses_any_other_query() {
    let h = harness(1 << 20, None, whole(b"x")).await;
    let url = format!("/registry/npm/3/{WIDGET}");
    let response = h
        .server
        .get_with_headers(
            &format!("{url}?write=false"),
            &[("authorization", "Bearer fine")],
        )
        .await;
    assert_eq!(response.status().as_u16(), 404);
}

/// What the shared-service front door answers before any registry work: a method no proxy takes, an
/// ecosystem it does not know, a verb a family does not support, a query where none is allowed, and
/// every shape of unpublish request that cannot name a revision or a reference.
#[tokio::test]
async fn the_service_front_door_refuses_what_no_family_can_serve() {
    let h = harness(1 << 20, None, whole(b"x")).await;
    let addr = h.server.local_addr();
    let status = |method: &'static str, target: String| {
        let server = &h.server;
        async move {
            let raw =
                format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            common::raw_status(&server.raw_send(&raw).await)
        }
    };
    let reference = "ab".repeat(32);
    let long = "f".repeat(256);
    for (method, target, expected) in [
        ("TRACE", "/registry/npm/3/left-pad".to_owned(), 405),
        ("GET", "/registry/zig/3/left-pad".to_owned(), 404),
        ("PATCH", "/registry/npm/3/left-pad".to_owned(), 405),
        ("GET", "/registry/rubygems/4/info/rails?x=1".to_owned(), 404),
        ("PUT", "/registry/rubygems/4/info/rails".to_owned(), 405),
        ("DELETE", "/registry/npm/3/left-pad?x=1".to_owned(), 404),
        ("DELETE", "/registry/npm/3/left-pad/-rev/".to_owned(), 404),
        (
            "DELETE",
            "/registry/npm/3/left-pad/-rev/a%2Fb".to_owned(),
            404,
        ),
        (
            "DELETE",
            format!("/registry/npm/3/artifacts/{reference}/-rev/1-a"),
            404,
        ),
        (
            "DELETE",
            format!("/registry/npm/3/artifacts/{reference}//-rev/1-a"),
            404,
        ),
        (
            "DELETE",
            format!("/registry/npm/3/artifacts/{reference}/{long}/-rev/1-a"),
            404,
        ),
        (
            "DELETE",
            "/registry/npm/3/artifacts/not-hex/f.tgz/-rev/1-a".to_owned(),
            404,
        ),
    ] {
        assert_eq!(
            status(method, target.clone()).await,
            expected,
            "{method} {target}"
        );
    }
}

/// A request is admitted by the host it names: in origin form by its `Host` header, in absolute form
/// (a client talking through a proxy setting) by the authority of its target. A host that is neither
/// this service's public name nor one of the machine's own on the listener's port is refused.
#[tokio::test]
async fn the_service_admits_requests_by_the_host_they_name() {
    let h = harness(1 << 20, None, whole(b"x")).await;
    let addr = h.server.local_addr();
    let target = format!("/registry/npm/3/{WIDGET}");
    let send = |request_target: String, host: String| {
        let server = &h.server;
        async move {
            let raw = format!(
                "GET {request_target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            );
            common::raw_status(&server.raw_send(&raw).await)
        }
    };

    assert_eq!(send(target.clone(), addr.to_string()).await, 200);
    assert_eq!(
        send(format!("http://{addr}{target}"), addr.to_string()).await,
        200,
        "absolute form, authority of this listener"
    );
    assert_ne!(
        send(target.clone(), "rebinding.example".to_owned()).await,
        200,
        "a name the service does not answer to"
    );
    assert_ne!(
        send(
            format!("http://rebinding.example{target}"),
            addr.to_string()
        )
        .await,
        200,
        "absolute form naming another authority"
    );
}
