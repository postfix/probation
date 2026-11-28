//! Coverage of the PyPI selected-registry routes (redirects, index, upload failures) and of the
//! managed refusal record for a project whose every file is still held.
mod common;

use std::num::NonZeroU64;
use std::sync::Arc;

use common::sync::{FakeSyncServer, PLATFORM, key, org};
use common::{
    FakeAnswer, FakeRegistry, TestClock, TestServer, config_with_open_blocklist, fake_origins,
    pypi_upstream_path,
};
use probation::config::{FirewallToken, ServicePolicyConfig};
use probation::upstream::{
    ActionRequest, ActionResponse, ArtifactBody, ArtifactRequest, MetadataRequest,
    MetadataResponse, Transport, UpstreamError,
};
use probation_policy::{Layer, LayerKind, OsvSetting, PlaceRef, Switches, api::*};
use serde_json::json;
use tokio::io::AsyncReadExt;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

/// The registry: answers a project document and an upload whose outcome the credential picks.
struct Registry;

#[async_trait::async_trait]
impl Transport for Registry {
    async fn fetch_metadata(&self, _: MetadataRequest) -> Result<MetadataResponse, UpstreamError> {
        Ok(MetadataResponse::Missing)
    }
    async fn open_artifact(&self, _: ArtifactRequest) -> Result<ArtifactBody, UpstreamError> {
        Err(UpstreamError::Status(404))
    }
    async fn send_action(
        &self,
        mut request: ActionRequest,
    ) -> Result<ActionResponse, UpstreamError> {
        let mut sink = Vec::new();
        request.body.read_to_end(&mut sink).await.unwrap();
        match request.authorization.as_deref() {
            Some("Bearer timeout") => Err(UpstreamError::Timeout),
            Some("Bearer broken") => Err(UpstreamError::Transport("reset".into())),
            Some("Bearer nonsense") => Ok(ActionResponse {
                status: 99,
                content_type: None,
                body: Default::default(),
            }),
            _ => Ok(ActionResponse {
                status: 201,
                content_type: Some("text/plain".into()),
                body: b"stored".as_slice().into(),
            }),
        }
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
        registries: vec![RegistryDescriptor {
            registry: RegistryId(4),
            ecosystem: probation_policy::Ecosystem::PyPi,
            target_url: Some("https://pypi.invalid/legacy/".into()),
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

fn plain_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn service() -> (TestServer, MockServer) {
    let policy = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/policy/snapshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot()))
        .mount(&policy)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_with_open_blocklist(dir.path());
    config.max_artifact_bytes = NonZeroU64::new(100).unwrap();
    config.max_metadata_bytes = NonZeroU64::new(100).unwrap();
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

#[tokio::test]
async fn a_selected_registrys_project_spelled_non_canonically_is_redirected_locally() {
    let (server, _policy) = service().await;
    let client = plain_client();
    for uri in [
        "/registry/pypi/4/simple/Alpha_Pkg/",
        "/registry/pypi/4/simple/Alpha_Pkg",
        "/registry/pypi/4/simple/alpha-pkg",
    ] {
        let response = client.get(server.url(uri)).send().await.unwrap();
        assert_eq!(response.status(), 301, "{uri}");
        assert_eq!(
            response.headers()["location"],
            "/registry/pypi/4/simple/alpha-pkg/",
            "{uri}"
        );
    }
    server.shutdown().await;
}

#[tokio::test]
async fn a_selected_registrys_root_index_is_negotiated_and_empty() {
    let (server, _policy) = service().await;
    let client = plain_client();
    let json = client
        .get(server.url("/registry/pypi/4/simple/"))
        .header("accept", "application/vnd.pypi.simple.v1+json")
        .send()
        .await
        .unwrap();
    assert_eq!(json.status(), 200);
    assert_eq!(
        json.headers()["content-type"],
        "application/vnd.pypi.simple.v1+json"
    );
    let document: serde_json::Value = serde_json::from_slice(&json.bytes().await.unwrap()).unwrap();
    assert_eq!(
        document["projects"],
        json!([]),
        "a tenant lists no one's projects"
    );
    let html = client
        .get(server.url("/registry/pypi/4/simple/"))
        .send()
        .await
        .unwrap();
    assert_eq!(html.status(), 200);
    assert!(
        html.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let refused = client
        .get(server.url("/registry/pypi/4/simple/"))
        .header("accept", "application/xml")
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 406);
    assert_eq!(
        client
            .get(server.url("/registry/pypi/99/simple/"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    server.shutdown().await;
}

#[tokio::test]
async fn an_upload_relays_the_registrys_answer_and_maps_its_failures() {
    let (server, _policy) = service().await;
    let client = plain_client();
    let send = |authorization: &str| {
        client
            .post(server.url("/registry/pypi/4/"))
            .header("authorization", authorization)
            .header("content-type", "multipart/form-data; boundary=probe")
            .body("--probe\r\ncontent\r\n--probe--\r\n")
            .send()
    };
    let stored = send("Bearer ok").await.unwrap();
    assert_eq!(stored.status(), 201);
    assert_eq!(stored.headers()["content-type"], "text/plain");
    assert_eq!(stored.text().await.unwrap(), "stored");
    assert_eq!(send("Bearer timeout").await.unwrap().status(), 504);
    assert_eq!(send("Bearer broken").await.unwrap().status(), 502);
    assert_eq!(send("Bearer nonsense").await.unwrap().status(), 502);
    server.shutdown().await;
}

/// A managed key whose project has only held files is served an empty listing and one decision.
#[tokio::test]
async fn a_managed_project_with_only_held_files_records_the_earliest_hold_once() {
    let sync = FakeSyncServer::start().await;
    sync.layer(
        PLATFORM,
        Layer {
            freeze_seconds: Some(86_400),
            osv: Some(OsvSetting::Off),
            allow: Switches::ALL,
            ..Layer::empty(LayerKind::Platform)
        },
    );
    sync.layer(org(10), Layer::empty(LayerKind::Org));
    sync.known_key(&key(2), &[PLATFORM, org(10)]);
    let registry = FakeRegistry::new();
    let file = |name: &str, at: &str| {
        json!({
            "filename": name,
            "url": format!("https://files.invalid/packages/ab/cd/{name}"),
            "hashes": {"sha256": "aa".repeat(32)},
            "upload-time": at,
        })
    };
    registry.answer(
        &pypi_upstream_path("alpha"),
        FakeAnswer::Body(
            json!({
                "meta": {"api-version": "1.1"},
                "name": "alpha",
                "versions": [],
                "files": [
                    file("alpha-1.0-py3-none-any.whl", "2026-04-06T09:00:00Z"),
                    file("alpha-1.1-py3-none-any.whl", "2026-04-06T08:00:00Z"),
                ],
            })
            .to_string(),
        ),
    );
    let dir = tempfile::tempdir().unwrap();
    let config = sync.managed(config_with_open_blocklist(dir.path()));
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339("2026-04-06T12:00:00Z").shared(),
        Arc::clone(&registry) as Arc<dyn Transport>,
        fake_origins(),
    )
    .await;
    let served = server
        .get_with_headers(
            "/pypi/simple/alpha/",
            &[
                ("authorization", &format!("Bearer {}", key(2))),
                ("accept", "application/vnd.pypi.simple.v1+json"),
            ],
        )
        .await;
    assert_eq!(served.status(), 200);
    let document: serde_json::Value =
        serde_json::from_slice(&served.bytes().await.unwrap()).unwrap();
    assert_eq!(document["files"], json!([]), "every file is held");
    let batch = server.app().managed().unwrap().activity().take_batch();
    let events: Vec<_> = batch
        .events
        .iter()
        .map(|q| &q.event)
        .filter(|e| e.ecosystem == Some(probation_policy::Ecosystem::PyPi))
        .collect();
    assert_eq!(events.len(), 1, "{events:#?}");
    assert_eq!(events[0].package.as_deref(), Some("alpha"));
    server.shutdown().await;
}
