//! Coverage of the Cargo sparse registry path: upstream failure mappings, the 304 revalidation,
//! the absent-mark expiry, the selected-registry index layouts, the write API's refusals and the
//! managed refusal record for a listing whose versions are all held.
mod common;

use std::collections::HashMap;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::{Arc, Mutex};

use common::sync::{FakeSyncServer, PLATFORM, key, org};
use common::{
    FakeAnswer, FakeRegistry, TestClock, TestServer, config_with_open_blocklist, fake_origins,
    sample_config,
};
use probation::config::{FirewallToken, ServicePolicyConfig};
use probation::upstream::{
    ActionRequest, ActionResponse, ArtifactBody, ArtifactRequest, MetadataRequest,
    MetadataResponse, OriginKind, OriginSet, Transport, UpstreamError, UpstreamValidators,
};
use probation_policy::{Layer, LayerKind, OsvSetting, PlaceRef, Switches, api::*};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use url::Url;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const NOW: &str = "2026-04-06T12:00:00Z";
const OLD: &str = "2025-01-01T00:00:00Z";
const DL: &str = "https://cargo-files.invalid/crates";

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn line(name: &str, vers: &str, pubtime: &str) -> String {
    format!(
        r#"{{"name":"{name}","vers":"{vers}","deps":[],"cksum":"{}","features":{{}},"yanked":false,"pubtime":"{pubtime}"}}"#,
        sha(vers.as_bytes())
    )
}

// ------------------------------------------------------------------ standalone

fn origins() -> OriginSet {
    fake_origins().with_cargo(
        Url::parse("https://cargo-index.invalid").unwrap(),
        Url::parse("https://cargo-files.invalid").unwrap(),
    )
}

fn index_path(segments: &[&str]) -> String {
    origins()
        .url_for(OriginKind::CargoIndex, segments)
        .unwrap()
        .path()
        .to_owned()
}

struct Standalone {
    server: TestServer,
    registry: Arc<FakeRegistry>,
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
    let registry = FakeRegistry::new();
    let clock = TestClock::at_rfc3339(NOW);
    let server = TestServer::start_with_upstream(
        config,
        clock.shared(),
        Arc::clone(&registry) as Arc<dyn Transport>,
        origins(),
    )
    .await;
    registry.answer(
        &index_path(&["config.json"]),
        FakeAnswer::Body(format!(r#"{{"dl":"{DL}"}}"#)),
    );
    Standalone {
        server,
        registry,
        clock,
        _dir: dir,
    }
}

#[tokio::test]
async fn a_config_json_that_cannot_be_read_is_refused_with_the_status_of_its_failure() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    let config = index_path(&["config.json"]);
    for (answer, expected) in [
        (FakeAnswer::Fail(UpstreamError::Timeout), 504),
        (
            FakeAnswer::Fail(UpstreamError::Transport("reset".into())),
            502,
        ),
        (FakeAnswer::Fail(UpstreamError::Status(404)), 502),
        (FakeAnswer::Missing, 502),
    ] {
        h.registry.answer(&config, answer);
        // The failure is remembered for 15 s; the next one is a fresh fetch.
        h.clock.advance_seconds(61);
        assert_eq!(h.server.status("/cargo/config.json").await, expected);
    }
    h.server.shutdown().await;
}

#[tokio::test]
async fn an_index_fetch_that_fails_is_a_504_for_a_timeout_and_a_502_otherwise() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    let demo = index_path(&["de", "mo", "demo"]);
    h.registry
        .answer(&demo, FakeAnswer::Fail(UpstreamError::Timeout));
    assert_eq!(h.server.status("/cargo/de/mo/demo").await, 504);
    h.registry.answer(
        &demo,
        FakeAnswer::Fail(UpstreamError::Transport("reset".into())),
    );
    assert_eq!(h.server.status("/cargo/de/mo/demo").await, 502);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_remembered_404_is_forgotten_once_its_ttl_has_passed() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    let demo = index_path(&["de", "mo", "demo"]);
    let asked = |h: &Standalone| {
        h.registry
            .calls()
            .iter()
            .filter(|url| url.path() == demo)
            .count()
    };
    assert_eq!(h.server.status("/cargo/de/mo/demo").await, 404);
    assert_eq!(h.server.status("/cargo/de/mo/demo").await, 404);
    assert_eq!(asked(&h), 1, "the second 404 came from the absent mark");
    // The crate is published after the mark's TTL (300 s) has expired.
    h.registry.answer(
        &demo,
        FakeAnswer::Body(format!("{}\n", line("demo", "1.0.0", OLD))),
    );
    h.clock.advance_seconds(301);
    let served = h.server.get("/cargo/de/mo/demo").await;
    assert_eq!(served.status(), 200);
    assert!(served.text().await.unwrap().contains(r#""vers":"1.0.0""#));
    assert_eq!(asked(&h), 2);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_304_for_a_cached_index_serves_the_cached_lines_and_keeps_their_validator() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    let demo = index_path(&["de", "mo", "demo"]);
    let body = format!("{}\n", line("demo", "1.0.0", OLD));
    h.registry.answer(
        &demo,
        FakeAnswer::Validated {
            etag: "\"v1\"".into(),
            body: body.clone(),
        },
    );
    let first = h.server.get("/cargo/de/mo/demo").await;
    assert_eq!(first.text().await.unwrap(), body);
    // Past the 300 s TTL, inside the 24 h max age: a conditional request the registry answers 304.
    h.clock.advance_seconds(301);
    let second = h.server.get("/cargo/de/mo/demo").await;
    assert_eq!(second.status(), 200);
    assert_eq!(second.text().await.unwrap(), body);
    assert_eq!(h.registry.not_modified_answers(), 1);
    assert_eq!(h.registry.conditional_calls(&demo).len(), 1);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_304_that_names_no_validator_keeps_the_validators_the_index_was_cached_with() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    let demo = index_path(&["de", "mo", "demo"]);
    let body = format!("{}\n", line("demo", "1.0.0", OLD));
    h.registry.answer(
        &demo,
        FakeAnswer::Validated {
            etag: "\"v1\"".into(),
            body: body.clone(),
        },
    );
    assert_eq!(
        h.server
            .get("/cargo/de/mo/demo")
            .await
            .text()
            .await
            .unwrap(),
        body
    );
    h.registry.answer(
        &demo,
        FakeAnswer::AlwaysNotModified {
            etag: None,
            last_modified: None,
        },
    );
    h.clock.advance_seconds(301);
    assert_eq!(
        h.server
            .get("/cargo/de/mo/demo")
            .await
            .text()
            .await
            .unwrap(),
        body
    );
    h.clock.advance_seconds(301);
    assert_eq!(
        h.server
            .get("/cargo/de/mo/demo")
            .await
            .text()
            .await
            .unwrap(),
        body
    );
    let sent = h.registry.conditional_calls(&demo);
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[1].etag.as_deref(),
        Some("\"v1\""),
        "the validator survived a 304 that carried none"
    );
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_304_the_firewall_never_asked_for_is_an_invalid_upstream_answer() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    h.registry.answer(
        &index_path(&["de", "mo", "demo"]),
        FakeAnswer::AlwaysNotModified {
            etag: None,
            last_modified: None,
        },
    );
    assert_eq!(h.server.status("/cargo/de/mo/demo").await, 502);
    h.server.shutdown().await;
}

#[tokio::test]
async fn an_expired_policy_snapshot_refuses_the_index_listing() {
    let h = standalone("2026-04-07T00:00:00Z").await;
    h.registry.answer(
        &index_path(&["de", "mo", "demo"]),
        FakeAnswer::Body(format!("{}\n", line("demo", "1.0.0", OLD))),
    );
    assert_eq!(h.server.status("/cargo/de/mo/demo").await, 200);
    h.clock.advance_seconds(2 * 86_400);
    let refused = h.server.get("/cargo/de/mo/demo").await;
    assert_eq!(refused.status(), 503);
    assert_eq!(common::body_error(refused).await, "POLICY_UNAVAILABLE");
    h.server.shutdown().await;
}

// ------------------------------------------------------------------ shared service

#[derive(Default)]
struct Script {
    metadata: Mutex<HashMap<String, Result<String, UpstreamError>>>,
    actions: Mutex<Vec<(String, String, Option<String>)>>,
    action_error: Mutex<Option<UpstreamError>>,
}

impl Script {
    fn put(&self, path: &str, answer: Result<String, UpstreamError>) {
        self.metadata
            .lock()
            .unwrap()
            .insert(path.to_owned(), answer);
    }
}

#[async_trait::async_trait]
impl Transport for Script {
    async fn fetch_metadata(
        &self,
        request: MetadataRequest,
    ) -> Result<MetadataResponse, UpstreamError> {
        match self.metadata.lock().unwrap().get(request.url.path()) {
            Some(Ok(body)) => Ok(MetadataResponse::Fresh {
                body: body.clone().into_bytes().into(),
                validators: UpstreamValidators::default(),
            }),
            Some(Err(error)) => Err(error.clone()),
            None => Ok(MetadataResponse::Missing),
        }
    }
    async fn open_artifact(&self, _: ArtifactRequest) -> Result<ArtifactBody, UpstreamError> {
        Err(UpstreamError::Status(404))
    }
    async fn send_action(
        &self,
        mut request: ActionRequest,
    ) -> Result<ActionResponse, UpstreamError> {
        let mut body = Vec::new();
        request.body.read_to_end(&mut body).await.unwrap();
        if let Some(error) = self.action_error.lock().unwrap().clone() {
            return Err(error);
        }
        self.actions.lock().unwrap().push((
            request.method.to_string(),
            request.url.to_string(),
            request.authorization.clone(),
        ));
        Ok(ActionResponse {
            status: 200,
            content_type: Some("application/json".into()),
            body: b"{\"ok\":true}".as_slice().into(),
        })
    }
}

fn snapshot(target: &str, registries: u64) -> ServicePolicySnapshot {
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
        registries: (0..registries)
            .map(|n| RegistryDescriptor {
                registry: RegistryId(7 + n),
                ecosystem: probation_policy::Ecosystem::Cargo,
                target_url: Some(if n == 0 {
                    target.to_owned()
                } else {
                    format!("https://reg{n}.invalid/")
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

async fn service(
    target: &str,
    registries: u64,
) -> (TestServer, Arc<Script>, Arc<TestClock>, MockServer) {
    let policy = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/policy/snapshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot(target, registries)))
        .mount(&policy)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_with_open_blocklist(dir.path());
    config.max_artifact_bytes = NonZeroU64::new(100).unwrap();
    config.max_references_per_project = NonZeroU32::new(40).unwrap();
    config.service_policy = Some(ServicePolicyConfig {
        server_url: policy.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    });
    let script = Arc::new(Script::default());
    let clock = TestClock::at_rfc3339(NOW);
    let server = TestServer::start_with_upstream(
        config,
        clock.shared(),
        Arc::clone(&script) as Arc<dyn Transport>,
        fake_origins(),
    )
    .await;
    (server, script, clock, policy)
}

#[tokio::test]
async fn every_index_layout_of_a_selected_registry_is_served_filtered() {
    let (server, script, _clock, _policy) = service("https://reg.invalid/", 1).await;
    script.put(
        "/config.json",
        Ok(r#"{"dl":"https://reg.invalid/crates"}"#.to_owned()),
    );
    for (uri, upstream, name) in [
        ("/registry/cargo/7/1/a", "/1/a", "a"),
        ("/registry/cargo/7/2/ab", "/2/ab", "ab"),
        ("/registry/cargo/7/3/a/abc", "/3/a/abc", "abc"),
        ("/registry/cargo/7/ab/cd/abcd", "/ab/cd/abcd", "abcd"),
    ] {
        let kept = line(name, "1.0.0", OLD);
        script.put(upstream, Ok(format!("{kept}\n")));
        let response = server.get(uri).await;
        assert_eq!(response.status(), 200, "{uri}");
        assert!(
            response.headers().get("etag").is_some(),
            "{uri}: the filtered body has a validator"
        );
        assert_eq!(response.text().await.unwrap(), format!("{kept}\n"), "{uri}");
    }
    // A path the sparse layout never builds for the name is a 404 before upstream is asked.
    assert_eq!(server.status("/registry/cargo/7/3/ab/abc").await, 404);
    // A conditional request naming the served validator is a 304.
    let first = server.get("/registry/cargo/7/ab/cd/abcd").await;
    let etag = first.headers()["etag"].to_str().unwrap().to_owned();
    let revalidated = server
        .get_with_headers(
            "/registry/cargo/7/ab/cd/abcd",
            &[("if-none-match", &format!("W/{etag}"))],
        )
        .await;
    assert_eq!(revalidated.status(), 304);
    server.shutdown().await;
}

#[tokio::test]
async fn a_selected_registrys_config_and_index_failures_carry_their_statuses() {
    let (server, script, clock, _policy) = service("https://reg.invalid/", 1).await;
    script.put("/config.json", Err(UpstreamError::Timeout));
    assert_eq!(server.status("/registry/cargo/7/config.json").await, 504);
    script.put(
        "/config.json",
        Err(UpstreamError::Transport("reset".into())),
    );
    clock.advance_seconds(61);
    assert_eq!(server.status("/registry/cargo/7/config.json").await, 502);
    script.put("/config.json", Err(UpstreamError::Status(401)));
    clock.advance_seconds(61);
    let unauthenticated = server.get("/registry/cargo/7/config.json").await;
    assert_eq!(unauthenticated.status(), 401);
    assert!(
        unauthenticated.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Cargo login_url=\"")
    );
    script.put("/config.json", Err(UpstreamError::Status(403)));
    clock.advance_seconds(61);
    assert_eq!(server.status("/registry/cargo/7/config.json").await, 403);

    script.put("/de/mo/demo", Err(UpstreamError::Timeout));
    assert_eq!(server.status("/registry/cargo/7/de/mo/demo").await, 504);
    script.put("/de/mo/demo", Err(UpstreamError::Transport("reset".into())));
    assert_eq!(server.status("/registry/cargo/7/de/mo/demo").await, 502);
    server.shutdown().await;
}

#[tokio::test]
async fn the_config_table_and_the_share_table_are_bounded_and_keep_serving() {
    let (server, script, _clock, _policy) = service("https://reg.invalid/", 70).await;
    script.put(
        "/config.json",
        Ok(r#"{"dl":"https://reg.invalid/crates"}"#.into()),
    );
    // 70 selected registries each keep their own config entry; the 65th evicts the idle ones.
    for n in 0..70u64 {
        assert_eq!(
            server
                .status(&format!("/registry/cargo/{}/config.json", 7 + n))
                .await,
            200,
            "registry {n}"
        );
    }
    // 260 distinct crates fill the shared-read table past its 256 bound.
    for n in 0..260u32 {
        let name = format!("crate{n:04}");
        script.put(
            &format!("/cr/at/{name}"),
            Ok(format!("{}\n", line(&name, "1.0.0", OLD))),
        );
        let uri = format!("/registry/cargo/7/cr/at/{name}");
        assert_eq!(server.status(&uri).await, 200, "{name}");
    }
    server.shutdown().await;
}

#[tokio::test]
async fn the_write_api_maps_its_failures_and_pins_the_public_pair() {
    let (server, script, _clock, _policy) = service("https://index.crates.io/", 1).await;
    let client = reqwest::Client::new();
    let publish = |token: &str| {
        client
            .put(server.url("/registry/cargo/7/api/v1/crates/new"))
            .header("authorization", token)
            .body("crate")
    };
    // A config that names no usable document is the registry's fault.
    script.put("/config.json", Ok("not json".into()));
    assert_eq!(publish("t").send().await.unwrap().status(), 502);
    script.put("/config.json", Err(UpstreamError::Timeout));
    assert_eq!(publish("t").send().await.unwrap().status(), 504);
    script.put(
        "/config.json",
        Err(UpstreamError::Transport("reset".into())),
    );
    assert_eq!(publish("t").send().await.unwrap().status(), 502);

    // index.crates.io's API root is crates.io itself, and nothing else on another host.
    script.put(
        "/config.json",
        Ok(r#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#.into()),
    );
    let sent = publish("cio-token").send().await.unwrap();
    assert_eq!(sent.status(), 200);
    assert_eq!(
        script.actions.lock().unwrap().clone(),
        vec![(
            "PUT".to_owned(),
            "https://crates.io/api/v1/crates/new".to_owned(),
            Some("cio-token".to_owned())
        )]
    );
    script.put(
        "/config.json",
        Ok(r#"{"dl":"https://static.crates.io/crates","api":"https://evil.example"}"#.into()),
    );
    assert_eq!(publish("cio-token").send().await.unwrap().status(), 502);
    script.put(
        "/config.json",
        Ok(r#"{"dl":"https://static.crates.io/crates"}"#.into()),
    );
    assert_eq!(
        publish("cio-token").send().await.unwrap().status(),
        404,
        "a registry with no API root has no write API"
    );

    // The registry's own failure on the write itself.
    script.put(
        "/config.json",
        Ok(r#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#.into()),
    );
    *script.action_error.lock().unwrap() = Some(UpstreamError::Timeout);
    assert_eq!(publish("cio-token").send().await.unwrap().status(), 504);
    *script.action_error.lock().unwrap() = Some(UpstreamError::Transport("reset".into()));
    assert_eq!(publish("cio-token").send().await.unwrap().status(), 502);
    *script.action_error.lock().unwrap() = None;

    // A body that is longer than the cap but declares no length is refused while it is read.
    let chunks = futures_util::stream::iter(
        (0..10).map(|_| Ok::<_, std::io::Error>(bytes::Bytes::from(vec![0u8; 100]))),
    );
    let streamed = client
        .put(server.url("/registry/cargo/7/api/v1/crates/new"))
        .header("authorization", "cio-token")
        .body(reqwest::Body::wrap_stream(chunks))
        .send()
        .await
        .unwrap();
    assert_eq!(streamed.status(), 413);
    server.shutdown().await;
}

// ------------------------------------------------------------------ managed

const ACME: u32 = 10;

/// A managed firewall whose one key keeps nothing of a crate whose every version is still held.
#[tokio::test]
async fn a_managed_listing_with_only_held_versions_records_the_earliest_hold_once() {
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
    sync.layer(org(ACME), Layer::empty(LayerKind::Org));
    sync.known_key(&key(2), &[PLATFORM, org(ACME)]);
    let registry = FakeRegistry::new();
    registry.answer(
        fake_origins()
            .url_for(OriginKind::CargoIndex, &["config.json"])
            .unwrap()
            .path(),
        FakeAnswer::Body(r#"{"dl":"https://static.crates.io/crates"}"#.to_owned()),
    );
    registry.answer(
        fake_origins()
            .url_for(OriginKind::CargoIndex, &["he", "ld", "heldcrate"])
            .unwrap()
            .path(),
        FakeAnswer::Body(format!(
            "{}\n{}\n",
            line("heldcrate", "1.0.0", "2026-04-06T09:00:00Z"),
            line("heldcrate", "1.1.0", "2026-04-06T06:00:00Z")
        )),
    );
    let dir = tempfile::tempdir().unwrap();
    let config = sync.managed(config_with_open_blocklist(dir.path()));
    let clock = TestClock::at_rfc3339(NOW);
    let server = TestServer::start_with_upstream(
        config,
        clock.shared(),
        Arc::clone(&registry) as Arc<dyn Transport>,
        fake_origins(),
    )
    .await;
    let served = server
        .get_with_headers(
            "/cargo/he/ld/heldcrate",
            &[("authorization", &format!("Bearer {}", key(2)))],
        )
        .await;
    assert_eq!(served.status(), 200);
    assert_eq!(served.text().await.unwrap(), "", "every version is held");
    let batch = server.app().managed().unwrap().activity().take_batch();
    let events: Vec<_> = batch
        .events
        .iter()
        .map(|q| &q.event)
        .filter(|e| e.ecosystem == Some(probation_policy::Ecosystem::Cargo))
        .collect();
    assert_eq!(events.len(), 1, "{events:#?}");
    assert_eq!(events[0].package.as_deref(), Some("heldcrate"));
    server.shutdown().await;
}
