//! Coverage group `conanmaven`: what `conan upload` through the shared service answers when the registry fails, answers 401, or the
//! body has no declared length and runs over the cap. (The happy path and the bounds are in tests/conan_service_write.rs.)
mod common;

use common::{TestClock, TestServer, config_with_open_blocklist, fake_origins};
use probation::config::{FirewallToken, ServicePolicyConfig};
use probation::upstream::{
    ActionRequest, ActionResponse, ArtifactBody, ArtifactRequest, MetadataRequest,
    MetadataResponse, Transport, UpstreamError,
};
use probation_policy::{Layer, LayerKind, OsvSetting, PlaceRef, api::*};
use std::{num::NonZeroU64, sync::Arc};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

/// A registry whose answer to an upload is chosen by the credential the caller sends.
struct Registry;

#[async_trait::async_trait]
impl Transport for Registry {
    async fn fetch_metadata(&self, _: MetadataRequest) -> Result<MetadataResponse, UpstreamError> {
        Err(UpstreamError::Status(404))
    }
    async fn open_artifact(&self, _: ArtifactRequest) -> Result<ArtifactBody, UpstreamError> {
        Err(UpstreamError::Status(404))
    }
    async fn send_action(&self, request: ActionRequest) -> Result<ActionResponse, UpstreamError> {
        let answer = |status: u16| {
            Ok(ActionResponse {
                status,
                content_type: None,
                body: b"registry says".as_slice().into(),
            })
        };
        match request.authorization.as_deref() {
            Some("Bearer expired") => answer(401),
            Some("Bearer timeout") => Err(UpstreamError::Timeout),
            Some("Bearer broken") => Err(UpstreamError::Status(500)),
            _ => answer(201),
        }
    }
}

fn snapshot_at(target: Option<&str>) -> ServicePolicySnapshot {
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
        registries: vec![RegistryDescriptor {
            registry: RegistryId(7),
            ecosystem: probation_policy::Ecosystem::Conan,
            target_url: target.map(Into::into),
            trusted: false,
            registry_private_cidrs: vec![],
            deletion_scopes: vec![],
            osv_scope: None,
            archive_origin: None,
            resource_path_prefix: None,
            token_origin: None,
        }],
    }
}

async fn start() -> (TestServer, MockServer) {
    let policy = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/policy/snapshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot_at(Some(TARGET))))
        .mount(&policy)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_with_open_blocklist(dir.path());
    config.max_artifact_bytes = NonZeroU64::new(100).unwrap();
    config.service_policy = Some(ServicePolicyConfig {
        server_url: policy.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    });
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339("2026-04-06T12:00:00Z").shared(),
        Arc::new(Registry),
        fake_origins(),
    )
    .await;
    (server, policy)
}

const TARGET: &str = "https://art.invalid/artifactory/api/conan/local/";
const REV: &str = "aaaa0000000000000000000000000001";

fn recipe_file(file: &str) -> String {
    format!("/conan/v2/conans/zlib/1.3.1/_/_/revisions/{REV}/files/{file}")
}

#[tokio::test]
async fn a_registry_that_fails_or_refuses_the_token_is_answered_as_such() {
    let (server, _policy) = start().await;
    let client = reqwest::Client::new();
    let put = |credential: &'static str| {
        let request = client
            .put(server.url(&recipe_file("conanfile.py")))
            .header("authorization", credential)
            .body("x");
        async move { request.send().await.unwrap() }
    };
    assert_eq!(put("Bearer timeout").await.status(), 504);
    assert_eq!(put("Bearer broken").await.status(), 502);
    // The registry's own 401 reaches the client with the challenge it needs to log in again.
    let expired = put("Bearer expired").await;
    assert_eq!(expired.status(), 401);
    assert!(
        expired.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Bearer"),
    );
    assert_eq!(expired.text().await.unwrap(), "registry says");
    server.shutdown().await;
}

/// A body with no declared length is counted as it arrives: past twice the artifact cap it is refused, whatever it said.
#[tokio::test]
async fn an_undeclared_body_over_the_cap_is_refused() {
    let (server, _policy) = start().await;
    let chunks: Vec<Result<Vec<u8>, std::io::Error>> =
        (0..5).map(|_| Ok(vec![b'x'; 100])).collect();
    let response = reqwest::Client::new()
        .put(server.url(&recipe_file("conan_export.tgz")))
        .header("authorization", "Bearer tok")
        .body(reqwest::Body::wrap_stream(futures_util::stream::iter(
            chunks,
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 413);
    // A body of the same shape within the cap is forwarded.
    let chunks: Vec<Result<Vec<u8>, std::io::Error>> = vec![Ok(vec![b'x'; 50])];
    let response = reqwest::Client::new()
        .put(server.url(&recipe_file("conan_export.tgz")))
        .header("authorization", "Bearer tok")
        .body(reqwest::Body::wrap_stream(futures_util::stream::iter(
            chunks,
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    server.shutdown().await;
}
