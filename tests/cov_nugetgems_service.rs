//! Coverage of the RubyGems and NuGet reads and RubyGems writes through the shared service: the
//! upstream 401/403 codes, a NuGet registry named by a directory URL or without a registration, the
//! names list of a selected registry and every outcome of a forwarded `gem push`. Each case asserts the
//! status and body the client sees.

mod common;

use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use common::nuget::{INDEX_ORIGIN, PUBLISH_ORIGIN, SEARCH_ORIGIN, flat_index};
use common::{
    FakeAnswer, FakeRegistry, TestClock, TestServer, config_with_open_blocklist, fake_origins,
};
use probation::config::{FirewallToken, ServicePolicyConfig};
use probation::upstream::{
    ActionRequest, ActionResponse, ArtifactBody, ArtifactRequest, MetadataRequest,
    MetadataResponse, Transport, UpstreamError,
};
use probation_policy::{Layer, LayerKind, OsvSetting, PlaceRef, api::*};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

/// What the forwarded write answers.
#[derive(Clone)]
enum Script {
    Respond(u16, Option<&'static str>),
    Fail(UpstreamError),
}

/// The fake registry for reads, and a scripted answer for writes.
struct Scripted {
    inner: Arc<FakeRegistry>,
    action: Mutex<Script>,
}

#[async_trait::async_trait]
impl Transport for Scripted {
    async fn fetch_metadata(
        &self,
        request: MetadataRequest,
    ) -> Result<MetadataResponse, UpstreamError> {
        self.inner.fetch_metadata(request).await
    }
    async fn open_artifact(&self, request: ArtifactRequest) -> Result<ArtifactBody, UpstreamError> {
        self.inner.open_artifact(request).await
    }
    async fn send_action(&self, _: ActionRequest) -> Result<ActionResponse, UpstreamError> {
        match self.action.lock().unwrap().clone() {
            Script::Respond(status, content_type) => Ok(ActionResponse {
                status,
                content_type: content_type.map(str::to_owned),
                body: b"pushed".as_slice().into(),
            }),
            Script::Fail(error) => Err(error),
        }
    }
}

fn snapshot(nuget_target: &str) -> ServicePolicySnapshot {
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
    let registry = |id: u64, ecosystem, target: &str| RegistryDescriptor {
        registry: RegistryId(id),
        ecosystem,
        target_url: Some(target.to_owned()),
        trusted: false,
        registry_private_cidrs: vec![],
        deletion_scopes: vec![],
        osv_scope: None,
        archive_origin: None,
        resource_path_prefix: None,
        token_origin: None,
    };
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
        registries: vec![
            registry(
                5,
                probation_policy::Ecosystem::RubyGems,
                "https://gems.invalid/",
            ),
            registry(7, probation_policy::Ecosystem::NuGet, nuget_target),
        ],
    }
}

struct Fixture {
    server: TestServer,
    registry: Arc<FakeRegistry>,
    transport: Arc<Scripted>,
    _policy: MockServer,
}

async fn start(nuget_target: &str) -> Fixture {
    let policy = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/policy/snapshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot(nuget_target)))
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
    let registry = FakeRegistry::new();
    let transport = Arc::new(Scripted {
        inner: Arc::clone(&registry),
        action: Mutex::new(Script::Respond(200, None)),
    });
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339("2026-04-06T12:00:00Z").shared(),
        Arc::clone(&transport) as Arc<dyn Transport>,
        fake_origins().with_nuget(
            url::Url::parse(INDEX_ORIGIN).unwrap(),
            url::Url::parse(SEARCH_ORIGIN).unwrap(),
            url::Url::parse(PUBLISH_ORIGIN).unwrap(),
        ),
    )
    .await;
    Fixture {
        server,
        registry,
        transport,
        _policy: policy,
    }
}

async fn status(f: &Fixture, uri: &str, headers: &[(&str, &str)]) -> u16 {
    f.server
        .get_with_headers(uri, headers)
        .await
        .status()
        .as_u16()
}

#[tokio::test]
async fn rubygems_reads_pass_the_upstream_401_and_403_to_the_caller() {
    let f = start("https://reg.invalid/v3/index.json").await;
    for (upstream, expected) in [(401, 401), (403, 403)] {
        for (uri, upstream_path) in [
            ("/rubygems/info/demo", "/info/demo"),
            ("/rubygems/versions", "/versions"),
            ("/rubygems/names", "/names"),
            ("/rubygems/specs.4.8.gz", "/specs.4.8.gz"),
        ] {
            f.registry.answer(
                upstream_path,
                FakeAnswer::Fail(UpstreamError::Status(upstream)),
            );
            assert_eq!(
                status(&f, uri, &[]).await,
                expected,
                "{uri} answered {upstream}"
            );
        }
    }
    // The selected registry's own names list is served unchanged.
    f.registry
        .answer("/names", FakeAnswer::Body("---\nrack\n".to_owned()));
    let names = f.server.get("/registry/rubygems/5/names").await;
    assert_eq!(
        (names.status().as_u16(), names.text().await.unwrap()),
        (200, "---\nrack\n".to_owned())
    );
    f.server.shutdown().await;
}

#[tokio::test]
async fn a_nuget_service_index_failure_maps_to_its_status() {
    let f = start("https://reg.invalid/v3/index.json").await;
    let index = "/v3/index.json";
    // A credential-bearing read neither reads nor fills the shared cache, so each answer is asked afresh.
    let bearer = [("authorization", "Bearer x")];
    for (answer, expected) in [
        (FakeAnswer::Fail(UpstreamError::Status(401)), 401),
        (FakeAnswer::Fail(UpstreamError::Status(403)), 403),
        (FakeAnswer::Fail(UpstreamError::Timeout), 504),
        (FakeAnswer::Fail(UpstreamError::Status(500)), 502),
        (FakeAnswer::Missing, 502),
        (
            FakeAnswer::AlwaysNotModified {
                etag: None,
                last_modified: None,
            },
            502,
        ),
    ] {
        f.registry.answer(index, answer.clone());
        assert_eq!(
            status(
                &f,
                "/registry/nuget/7/v3-flatcontainer/demo.pkg/index.json",
                &bearer
            )
            .await,
            expected,
            "{answer:?}"
        );
    }
    f.server.shutdown().await;
}

#[tokio::test]
async fn a_nuget_registry_named_by_a_directory_url_and_without_registration_is_read_from_its_flat_container()
 {
    for target in [
        "https://reg.invalid/nuget/repo",
        "https://reg.invalid/nuget/repo/",
    ] {
        let f = start(target).await;
        // The service index is the directory's `index.json`; the registry offers a flat container only.
        f.registry.answer(
            "/nuget/repo/index.json",
            FakeAnswer::Body(
                serde_json::json!({"version": "3.0.0", "resources": [
                    {"@id": "https://reg.invalid/nuget/repo/flat/", "@type": "PackageBaseAddress/3.0.0"}
                ]})
                .to_string(),
            ),
        );
        f.registry.answer(
            "/nuget/repo/flat/corp.lib/index.json",
            FakeAnswer::Body(flat_index(&["1.0.0"])),
        );
        let flat = f
            .server
            .get("/registry/nuget/7/v3-flatcontainer/corp.lib/index.json")
            .await;
        assert_eq!(
            (flat.status().as_u16(), flat.text().await.unwrap()),
            (200, r#"{"versions":["1.0.0"]}"#.to_owned()),
            "{target}"
        );
        assert_eq!(
            status(
                &f,
                "/registry/nuget/7/v3/registration/corp.lib/index.json",
                &[]
            )
            .await,
            404,
            "{target}: no registration resource"
        );
        f.server.shutdown().await;
    }
}

#[tokio::test]
async fn a_forwarded_gem_push_maps_every_upstream_outcome() {
    let f = start("https://reg.invalid/v3/index.json").await;
    let client = reqwest::Client::new();
    let push = |body: &'static str| {
        client
            .post(f.server.url("/rubygems/api/v1/gems"))
            .header("authorization", "k")
            .body(body)
            .send()
    };
    for (script, expected_status, expected_type) in [
        (Script::Fail(UpstreamError::Timeout), 504, None),
        (Script::Fail(UpstreamError::Status(500)), 502, None),
        // A status no HTTP response can carry is an invalid upstream answer.
        (Script::Respond(42, None), 502, None),
        (
            Script::Respond(201, Some("application/json")),
            201,
            Some("application/json"),
        ),
    ] {
        *f.transport.action.lock().unwrap() = script;
        let response = push("gem bytes").await.unwrap();
        assert_eq!(response.status().as_u16(), expected_status);
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .filter(|_| expected_type.is_some()),
            expected_type
        );
    }
    // A body that outgrows the cap while streaming (no declared length) is refused with 413.
    let chunk = "a".repeat(60);
    let addr = f.server.local_addr();
    let raw = format!(
        "POST /rubygems/api/v1/gems HTTP/1.1\r\nHost: {addr}\r\nAuthorization: k\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3c\r\n{chunk}\r\n3c\r\n{chunk}\r\n0\r\n\r\n"
    );
    assert_eq!(common::raw_status(&f.server.raw_send(&raw).await), 413);
    f.server.shutdown().await;
}
