use probation::config::Config;
use probation::config::{FirewallToken, ServicePolicyConfig};
use probation::managed::service_policy::ServicePolicy;
use probation_policy::{Layer, LayerKind, PlaceRef, api::*};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header, method, path},
};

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
                layer: Layer::empty(place.kind),
                revision: 1,
            })
            .collect(),
        rate_limit: None,
        rate_limit_source: LimitSource::Default,
        registries: vec![RegistryDescriptor {
            registry: RegistryId(3),
            ecosystem: probation_policy::Ecosystem::Npm,
            target_url: None,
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

#[tokio::test]
#[cfg(unix)]
async fn refusal_remains_closed_when_storage_fails_during_the_request() {
    let server = MockServer::start().await;
    let config = ServicePolicyConfig {
        server_url: server.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: std::num::NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    };
    let dir = tempfile::tempdir().unwrap();
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot()))
        .mount(&server)
        .await;
    let policy = ServicePolicy::load(&config, dir.path());
    policy.sync_once().await.unwrap();
    policy.sync_once().await.unwrap();
    assert!(!dir.path().join("service-policy.refused").exists());
    server.reset().await;
    let data_dir = dir.path().to_owned();
    Mock::given(method("GET"))
        .respond_with(move |_: &wiremock::Request| {
            std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            ResponseTemplate::new(401)
        })
        .mount(&server)
        .await;
    let result = policy.sync_once().await;
    let cannot_create = std::fs::write(dir.path().join("write-probe"), "probe").is_err();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        cannot_create,
        "test must actually deny writes for the current UID"
    );
    assert!(result.is_err());
    assert!(policy.snapshot().is_none());
    drop(policy);
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let restarted = ServicePolicy::load(&config, dir.path());
    assert!(
        restarted.snapshot().is_none(),
        "storage failure while receiving refusal must not resurrect a remembered grant after restart"
    );
    assert!(restarted.sync_once().await.is_err());
    assert!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .is_none(),
        "503 must never clear an existing refusal"
    );
}

#[tokio::test]
async fn service_policy_fetches_and_remembers_only_its_configured_binding() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/policy/snapshot"))
        .and(header(
            "authorization",
            "Bearer prb_01234567890123456789012345678901",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot()))
        .mount(&server)
        .await;
    let config = ServicePolicyConfig {
        server_url: server.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: std::num::NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    };
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config, dir.path());
    assert!(policy.snapshot().is_none());
    assert!(
        policy.sync_once().await.is_ok(),
        "a valid service policy must activate"
    );
    assert_eq!(policy.snapshot().unwrap().org, OrgId(10));
    assert_eq!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .unwrap()
            .key_id,
        KeyId(7)
    );
    let mut rotated = config.clone();
    rotated.service_key = FirewallToken::new("prb_11111111111111111111111111111111".into());
    assert!(
        ServicePolicy::load(&rotated, dir.path())
            .snapshot()
            .is_none()
    );
}

#[tokio::test]
async fn explicit_refusal_survives_restart_and_previous_file_recovery() {
    let server = MockServer::start().await;
    let config = ServicePolicyConfig {
        server_url: server.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: std::num::NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    };
    let dir = tempfile::tempdir().unwrap();
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot()))
        .mount(&server)
        .await;
    let policy = ServicePolicy::load(&config, dir.path());
    policy.sync_once().await.unwrap();
    policy.sync_once().await.unwrap();
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    assert!(policy.sync_once().await.is_err());
    assert!(
        policy.snapshot().is_some(),
        "transient outage retains matching remembered policy"
    );
    assert!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .is_some(),
        "a completed transient check preserves remembered policy across restart"
    );
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    assert!(policy.sync_once().await.is_err());
    assert!(
        policy.snapshot().is_none(),
        "explicit refusal must close admission"
    );
    assert!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .is_none()
    );
    std::fs::write(dir.path().join("service-policy.json"), "damaged primary").unwrap();
    assert!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .is_none(),
        "previous grants cannot resurrect refused authority"
    );
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot()))
        .mount(&server)
        .await;
    policy.sync_once().await.unwrap();
    assert!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .is_some(),
        "successful matching policy recovers durable refusal"
    );
    std::fs::create_dir(dir.path().join("service-policy.refused")).unwrap();
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    assert!(
        policy.sync_once().await.is_err(),
        "refusal tombstone cannot overwrite a directory"
    );
    assert!(
        policy.snapshot().is_none(),
        "persistence failure must keep in-memory admission closed"
    );
    assert!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .is_none()
    );
}

#[tokio::test]
async fn malformed_snapshots_cannot_replace_remembered_authority() {
    let server = MockServer::start().await;
    let config = ServicePolicyConfig {
        server_url: server.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: std::num::NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    };
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config, dir.path());
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot()))
        .mount(&server)
        .await;
    policy.sync_once().await.unwrap();
    let generation = policy.publication_gate.generation();
    let mut invalid = Vec::new();
    let mut reply = snapshot();
    reply.version = 2;
    invalid.push(reply);
    let mut reply = snapshot();
    reply.account.id = 99;
    invalid.push(reply);
    let mut reply = snapshot();
    reply.place_chain[1].layer_revision = 99;
    invalid.push(reply);
    let mut reply = snapshot();
    reply.registries.push(reply.registries[0].clone());
    invalid.push(reply);
    let mut reply = snapshot();
    reply.registries[0].target_url = Some("http://127.0.0.1/private".into());
    invalid.push(reply);
    for reply in invalid {
        server.reset().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(reply))
            .mount(&server)
            .await;
        assert!(policy.sync_once().await.is_err());
        assert_eq!(policy.publication_gate.generation(), generation);
        assert_eq!(policy.snapshot().unwrap().org, OrgId(10));
    }
    let mut rotated = config.clone();
    rotated.server_url = "https://other.example.test".parse().unwrap();
    assert!(
        ServicePolicy::load(&rotated, dir.path())
            .snapshot()
            .is_none()
    );
}

#[tokio::test]
async fn rotation_cannot_resurrect_a_refused_key_from_previous_snapshot() {
    let server = MockServer::start().await;
    let config = ServicePolicyConfig {
        server_url: server.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: std::num::NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    };
    let dir = tempfile::tempdir().unwrap();
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot()))
        .mount(&server)
        .await;
    let first = ServicePolicy::load(&config, dir.path());
    first.sync_once().await.unwrap();
    first.sync_once().await.unwrap();
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    assert!(first.sync_once().await.is_err());
    let mut rotated = config.clone();
    rotated.service_key = FirewallToken::new("prb_11111111111111111111111111111111".into());
    let second = ServicePolicy::load(&rotated, dir.path());
    assert!(second.snapshot().is_none());
    let mut reply = snapshot();
    reply.key_id = KeyId(8);
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(reply))
        .mount(&server)
        .await;
    second.sync_once().await.unwrap();
    assert!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .is_none(),
        "successful key rotation must not resurrect refused previous authority"
    );
    std::fs::write(dir.path().join("service-policy.json"), "damaged primary").unwrap();
    assert!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .is_none(),
        "damaged replacement cannot reveal a refused previous key"
    );
}

#[test]
fn explicit_service_policy_config_accepts_private_key_and_refuses_unsafe_binding() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("service.key");
    std::fs::write(&key, "prb_01234567890123456789012345678901").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let text = format!(
        "{}\n[service_policy]\nserver_url = \"https://policy.example.test\"\nservice_key_file = {:?}\n",
        include_str!("../config.sample.toml"),
        key
    );
    assert!(
        Config::from_toml_str(&text).is_ok(),
        "private service-policy config must load"
    );
    assert!(
        Config::from_toml_str(
            &text.replace("https://policy.example.test", "http://policy.example.test")
        )
        .is_err()
    );
    assert!(Config::from_toml_str(&format!("{text}sync_interval_seconds = 0\n")).is_err());
    let proxied = Config::from_toml_str(&format!("{text}trusted_proxies = [\"192.0.2.0/24\"]\n"))
        .expect("a listed proxy range loads");
    assert_eq!(proxied.service_policy.unwrap().trusted_proxies.len(), 1);
    assert!(
        Config::from_toml_str(&format!("{text}trusted_proxies = [\"nonsense\"]\n")).is_err(),
        "a proxy that is no address range is refused"
    );
    assert!(Config::from_toml_str(&text.replace("127.0.0.1:8080", "0.0.0.0:8080")).is_err());
    // Windows has no mode bits: the key file's ACL is the operator's to restrict.
    #[cfg(unix)]
    {
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            Config::from_toml_str(&text).is_err(),
            "a shared-readable service key must refuse startup"
        );
    }
}

// ---- Slice 28: LS-F8 monotonic revision floor, LS-F1 refusal route ----

fn config_for(server: &MockServer) -> ServicePolicyConfig {
    ServicePolicyConfig {
        server_url: server.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: std::num::NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    }
}

async fn serve(server: &MockServer, snapshot: &ServicePolicySnapshot) {
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot))
        .mount(server)
        .await;
}

fn at_revision(revision: u64) -> ServicePolicySnapshot {
    let mut value = snapshot();
    value.revision = revision;
    value
}

async fn with_floor(
    revision: u64,
) -> (
    MockServer,
    ServicePolicyConfig,
    tempfile::TempDir,
    ServicePolicy,
) {
    let server = MockServer::start().await;
    let config = config_for(&server);
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config, dir.path());
    serve(&server, &at_revision(revision)).await;
    policy.sync_once().await.unwrap();
    (server, config, dir, policy)
}

#[tokio::test]
async fn activation_rejects_older_revision_same_binding() {
    let (server, config, dir, policy) = with_floor(5).await;
    serve(&server, &at_revision(4)).await;
    assert!(
        policy.sync_once().await.is_err(),
        "an older revision is a structural rejection"
    );
    assert_eq!(policy.snapshot().unwrap().revision, 5, "last good retained");
    assert!(
        !dir.path().join("service-policy.refused").exists(),
        "no refusal change"
    );
    assert_eq!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .unwrap()
            .revision,
        5,
        "the floor survives restart"
    );
}

#[tokio::test]
async fn activation_equal_revision_identical_digest_is_accepted() {
    let (server, _config, _dir, policy) = with_floor(5).await;
    serve(&server, &at_revision(5)).await;
    policy.sync_once().await.unwrap();
}

#[tokio::test]
async fn activation_equal_revision_different_policy_digest_is_rejected() {
    let (server, _config, _dir, policy) = with_floor(5).await;
    let mut other = at_revision(5);
    other.layers[1].revision = 2;
    other.place_chain[1].layer_revision = 2;
    serve(&server, &other).await;
    assert!(policy.sync_once().await.is_err());
    assert_eq!(policy.snapshot().unwrap().layers[1].revision, 1);
}

#[tokio::test]
async fn activation_equal_revision_registry_edit_is_accepted() {
    let (server, _config, _dir, policy) = with_floor(5).await;
    let mut edited = at_revision(5);
    edited.registries[0].trusted = true;
    serve(&server, &edited).await;
    policy.sync_once().await.unwrap();
    assert!(
        policy.snapshot().unwrap().registries[0].trusted,
        "registry edits are latest-wins"
    );
}

#[tokio::test]
async fn activation_equal_revision_rate_change_is_accepted() {
    let (server, _config, _dir, policy) = with_floor(5).await;
    let mut edited = at_revision(5);
    edited.rate_limit = std::num::NonZeroU32::new(30);
    serve(&server, &edited).await;
    policy.sync_once().await.unwrap();
    assert_eq!(
        policy.snapshot().unwrap().rate_limit,
        std::num::NonZeroU32::new(30)
    );
}

#[tokio::test]
async fn activation_after_key_rotation_starts_without_floor() {
    let (server, config, dir, _policy) = with_floor(5).await;
    let mut rotated = config.clone();
    rotated.service_key = FirewallToken::new("prb_11111111111111111111111111111111".into());
    let policy = ServicePolicy::load(&rotated, dir.path());
    serve(&server, &at_revision(1)).await;
    policy.sync_once().await.unwrap();
    assert_eq!(policy.snapshot().unwrap().revision, 1);
}

#[tokio::test]
async fn activation_floor_reset_by_operator_command() {
    let (server, config, dir, policy) = with_floor(5).await;
    drop(policy);
    ServicePolicy::reset_revision_floor(&config, dir.path()).unwrap();
    let policy = ServicePolicy::load(&config, dir.path());
    serve(&server, &at_revision(2)).await;
    policy.sync_once().await.unwrap();
    assert_eq!(
        policy.snapshot().unwrap().revision,
        2,
        "the next valid snapshot sets the new floor"
    );
    serve(&server, &at_revision(1)).await;
    assert!(policy.sync_once().await.is_err());
}

#[tokio::test]
async fn floor_reset_never_clears_a_refusal() {
    let (server, config, dir, policy) = with_floor(5).await;
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    assert!(policy.sync_once().await.is_err());
    drop(policy);
    ServicePolicy::reset_revision_floor(&config, dir.path()).unwrap();
    assert!(dir.path().join("service-policy.refused").exists());
    assert!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .is_none()
    );
}

#[tokio::test]
async fn snapshot_404_is_not_an_authority_refusal() {
    let (server, config, dir, policy) = with_floor(5).await;
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    assert!(policy.sync_once().await.is_err());
    assert!(
        policy.snapshot().is_some(),
        "only 401/403 on the snapshot route refuse"
    );
    assert!(!dir.path().join("service-policy.refused").exists());
    assert!(
        ServicePolicy::load(&config, dir.path())
            .snapshot()
            .is_some()
    );
}

#[test]
#[cfg(unix)]
fn reset_revision_floor_command_leaves_the_marker_and_requires_service_policy() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("service.key");
    std::fs::write(&key, "prb_01234567890123456789012345678901").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let base = include_str!("../config.sample.toml")
        .lines()
        .filter(|line| !line.trim_start().starts_with("data_dir"))
        .collect::<Vec<_>>()
        .join("\n");
    let text = format!(
        "data_dir = {:?}\n{base}\n[service_policy]\nserver_url = \"https://policy.example.test\"\nservice_key_file = {:?}\n",
        data, key
    );
    let config = dir.path().join("probation.toml");
    std::fs::write(&config, &text).unwrap();
    let run = |path: &std::path::Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_probation"))
            .args(["reset-revision-floor", "--config"])
            .arg(path)
            .output()
            .unwrap()
    };
    let output = run(&config);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(data.join("revision-floor-reset").exists());
    let plain = dir.path().join("plain.toml");
    std::fs::write(&plain, include_str!("../config.sample.toml")).unwrap();
    assert!(
        !run(&plain).status.success(),
        "no service_policy section: nothing to reset"
    );
}

// ---- LS-F8 digest properties, legacy envelope, running-enforcer marker, audit line ----

/// The snapshot as JSON text with every object's keys in reverse order and whitespace between
/// every token: the same parsed values, a different byte sequence.
fn scrambled(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.reverse();
            let members: Vec<String> = keys
                .into_iter()
                .map(|key| format!("\n  \"{key}\" :\t{}", scrambled(&map[key])))
                .collect();
            format!("{{{} }}", members.join(" ,"))
        }
        serde_json::Value::Array(items) => {
            let items: Vec<String> = items.iter().map(scrambled).collect();
            format!("[ {} ]", items.join(" , "))
        }
        other => other.to_string(),
    }
}

fn with_exceptions(names: &[&str]) -> ServicePolicySnapshot {
    let mut value = at_revision(5);
    value.layers[1].layer.exceptions = names
        .iter()
        .map(|name| exception((*name).to_owned()))
        .collect();
    value
}

#[test]
fn digest_independent_of_json_key_order_and_whitespace() {
    let original = with_exceptions(&["alpha", "beta"]);
    let text = scrambled(&serde_json::to_value(&original).unwrap());
    assert_ne!(text, serde_json::to_string(&original).unwrap());
    let reparsed: ServicePolicySnapshot = serde_json::from_str(&text).unwrap();
    assert_eq!(reparsed, original);
    assert_eq!(reparsed.policy_digest(), original.policy_digest());
}

#[test]
fn digest_changes_when_rule_order_changes() {
    assert_ne!(
        with_exceptions(&["alpha", "beta"]).policy_digest(),
        with_exceptions(&["beta", "alpha"]).policy_digest(),
        "rule order is policy"
    );
}

#[test]
fn digest_distinguishes_unicode_normalisation_forms() {
    let composed = with_exceptions(&["caf\u{e9}"]);
    let decomposed = with_exceptions(&["cafe\u{301}"]);
    assert_ne!(composed.policy_digest(), decomposed.policy_digest());
    assert_eq!(
        composed.policy_digest(),
        with_exceptions(&["caf\u{e9}"]).policy_digest()
    );
}

#[tokio::test]
async fn activation_envelope_without_active_revision_loads() {
    let (server, config, dir, policy) = with_floor(5).await;
    drop(policy);
    // An envelope written before the floor field existed carries no `floor` member.
    let file = dir.path().join("service-policy.json");
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert!(envelope.as_object_mut().unwrap().remove("floor").is_some());
    std::fs::write(&file, serde_json::to_vec(&envelope).unwrap()).unwrap();
    let policy = ServicePolicy::load(&config, dir.path());
    assert_eq!(policy.snapshot().unwrap().revision, 5, "it loads");
    serve(&server, &at_revision(3)).await;
    policy.sync_once().await.unwrap();
    assert_eq!(
        policy.snapshot().unwrap().revision,
        3,
        "no floor: the first valid snapshot activates"
    );
    serve(&server, &at_revision(2)).await;
    assert!(policy.sync_once().await.is_err(), "and sets the floor");
}

#[tokio::test]
async fn reset_revision_floor_marker_consumed_by_running_enforcer() {
    let (server, config, dir, policy) = with_floor(5).await;
    // The enforcer keeps running: its in-memory floor is not reloaded from disk.
    ServicePolicy::reset_revision_floor(&config, dir.path()).unwrap();
    assert!(dir.path().join("revision-floor-reset").exists());
    serve(&server, &at_revision(2)).await;
    policy.sync_once().await.unwrap();
    assert_eq!(policy.snapshot().unwrap().revision, 2);
    assert!(
        !dir.path().join("revision-floor-reset").exists(),
        "the marker is consumed"
    );
    serve(&server, &at_revision(1)).await;
    assert!(
        policy.sync_once().await.is_err(),
        "the next valid snapshot set the new floor"
    );
}

/// What `tracing` writes in this test binary. The subscriber is global: a scoped one would be
/// bypassed once another test's event cached its callsite as disabled.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Captured {
        self.clone()
    }
}

impl Captured {
    fn install() -> Captured {
        static CAPTURED: std::sync::OnceLock<Captured> = std::sync::OnceLock::new();
        CAPTURED
            .get_or_init(|| {
                let captured = Captured::default();
                let _ = tracing::subscriber::set_global_default(
                    tracing_subscriber::fmt()
                        .with_writer(captured.clone())
                        .with_max_level(tracing::Level::WARN)
                        .finish(),
                );
                captured
            })
            .clone()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

#[tokio::test]
async fn floor_failure_alert_names_the_reset_command() {
    let captured = Captured::install();
    let (server, _config, _dir, policy) = with_floor(5).await;
    serve(&server, &at_revision(4)).await;
    assert!(policy.sync_once().await.is_err());
    let text = captured.text();
    assert!(text.contains("revision floor"), "{text}");
    assert!(
        text.contains("probation reset-revision-floor --config"),
        "{text}"
    );
}

#[tokio::test]
#[cfg(unix)]
async fn reset_revision_floor_command_writes_an_audit_line() {
    let (_server, mut config, dir, policy) = with_floor(5).await;
    drop(policy);
    // The command's configuration names https://policy.example.test; re-bind the saved
    // envelope to it so the command finds the floor of revision 5.
    config.server_url = "https://policy.example.test".parse().unwrap();
    let file = dir.path().join("service-policy.json");
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    envelope["binding"]["server"] = config.server_url.to_string().into();
    std::fs::write(&file, serde_json::to_vec(&envelope).unwrap()).unwrap();
    let key = dir.path().join("service.key");
    std::fs::write(&key, "prb_01234567890123456789012345678901").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let toml = format!(
        "data_dir = {:?}\n{}\n[service_policy]\nserver_url = \"https://policy.example.test\"\nservice_key_file = {:?}\n",
        dir.path(),
        include_str!("../config.sample.toml")
            .lines()
            .filter(|line| !line.trim_start().starts_with("data_dir"))
            .collect::<Vec<_>>()
            .join("\n"),
        key
    );
    let path = dir.path().join("probation.toml");
    std::fs::write(&path, toml).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_probation"))
        .args(["reset-revision-floor", "--config"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let audit = stdout
        .lines()
        .find(|line| line.contains("revision floor reset by the operator command"))
        .unwrap_or_else(|| panic!("no audit line in:\n{stdout}"));
    assert!(audit.contains("\"previous_floor\":5"), "{audit}");
    assert!(audit.contains("\"account\":\""), "{audit}");
    assert!(audit.contains("\"timestamp\""), "{audit}");
}

// ---- LS-F7 bounds on the policy snapshot ----

/// Each case builds a snapshot just over one bound; at the limit it must activate.
async fn bound_case(over: bool, edit: impl Fn(&mut ServicePolicySnapshot, bool)) -> bool {
    let server = MockServer::start().await;
    let config = config_for(&server);
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config, dir.path());
    let mut value = snapshot();
    edit(&mut value, over);
    serve(&server, &value).await;
    let accepted = policy.sync_once().await.is_ok();
    assert!(
        !dir.path().join("service-policy.refused").exists(),
        "a bound violation is structural, never a refusal"
    );
    accepted
}

fn descriptors(count: u64) -> Vec<RegistryDescriptor> {
    (1..=count)
        .map(|id| RegistryDescriptor {
            registry: RegistryId(id),
            ecosystem: probation_policy::Ecosystem::Npm,
            target_url: None,
            trusted: false,
            registry_private_cidrs: vec![],
            deletion_scopes: vec![],
            osv_scope: None,
            archive_origin: None,
            resource_path_prefix: None,
            token_origin: None,
        })
        .collect()
}

fn exception(name: String) -> probation_policy::Exception {
    probation_policy::Exception {
        ecosystem: probation_policy::Ecosystem::Npm,
        name,
        version: None,
        lifts: probation_policy::Lifts::default(),
    }
}

#[tokio::test]
async fn activation_rejects_snapshot_over_each_bound() {
    // registries: at most 256
    let registries = |value: &mut ServicePolicySnapshot, over: bool| {
        value.registries = descriptors(if over { 257 } else { 256 })
    };
    assert!(bound_case(false, registries).await, "256 registries");
    assert!(!bound_case(true, registries).await, "257 registries");
    // CIDR strings: at most 64 per descriptor
    let cidrs = |value: &mut ServicePolicySnapshot, over: bool| {
        value.registries[0].target_url = Some("https://10.0.0.7/".into());
        value.registries[0].registry_private_cidrs = (0..if over { 65 } else { 64 })
            .map(|n| format!("10.{n}.0.0/16"))
            .collect();
    };
    assert!(bound_case(false, cidrs).await, "64 cidrs");
    assert!(!bound_case(true, cidrs).await, "65 cidrs");
    // rules per layer: at most 10,000
    let rules = |value: &mut ServicePolicySnapshot, over: bool| {
        value.layers[1].layer.exceptions = (0..if over { 10_001 } else { 10_000 })
            .map(|n| exception(format!("p{n}")))
            .collect();
    };
    assert!(bound_case(false, rules).await, "10000 rules in a layer");
    assert!(!bound_case(true, rules).await, "10001 rules in a layer");
    // any string field: at most 2048 bytes
    let strings = |value: &mut ServicePolicySnapshot, over: bool| {
        value.layers[1].layer.exceptions =
            vec![exception("a".repeat(if over { 2049 } else { 2048 }))];
    };
    assert!(bound_case(false, strings).await, "2048-byte string");
    assert!(!bound_case(true, strings).await, "2049-byte string");
}

// ---- LS-F3 an unknown ecosystem tag degrades only what it names ----

async fn sync_raw(
    raw: serde_json::Value,
) -> (
    Result<(), probation::managed::service_policy::ServicePolicyError>,
    ServicePolicy,
    tempfile::TempDir,
) {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config_for(&server), dir.path());
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(raw))
        .mount(&server)
        .await;
    let result = policy.sync_once().await;
    (result, policy, dir)
}

fn mixed_snapshot() -> serde_json::Value {
    let mut raw = serde_json::to_value(snapshot()).unwrap();
    raw["layers"][1]["layer"]["blocks"] = serde_json::json!([
        {"Package": {"ecosystem": "Npm", "name": "left-pad"}},
        {"Package": {"ecosystem": "Maven2", "name": "org.example:lib"}}
    ]);
    raw["registries"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "registry": 4, "ecosystem": "Maven2", "target_url": null, "trusted": false,
            "registry_private_cidrs": [], "deletion_scopes": []
        }));
    raw
}

#[tokio::test]
async fn activation_unknown_ecosystem_degrades_only_that_registry() {
    let (result, policy, _dir) = sync_raw(mixed_snapshot()).await;
    result.expect("an unknown tag is not structural");
    let active = policy.snapshot().unwrap();
    assert_eq!(active.registries.len(), 1, "the known registry stays");
    assert_eq!(
        policy.unavailable_registries(),
        vec![RegistryId(4)],
        "readiness lists the unknown registry degraded"
    );
    assert!(
        policy
            .principal(RegistryId(4), probation_policy::Ecosystem::Npm)
            .is_none(),
        "requests to it refuse"
    );
    assert!(
        policy
            .principal(RegistryId(3), probation_policy::Ecosystem::Npm)
            .is_some()
    );
}

#[tokio::test]
async fn activation_mixed_version_snapshot_keeps_known_denies() {
    let (result, policy, _dir) = sync_raw(mixed_snapshot()).await;
    result.unwrap();
    let active = policy.snapshot().unwrap();
    assert_eq!(
        active.layers[1].layer.blocks.len(),
        1,
        "the npm block is active, the Maven2 rule is skipped"
    );
    assert_eq!(policy.rules_skipped_unknown_ecosystem(), 1);
}

#[tokio::test]
async fn activation_structural_error_still_rejects_whole_snapshot() {
    let mut raw = mixed_snapshot();
    raw["version"] = serde_json::json!(2);
    let (result, policy, _dir) = sync_raw(raw).await;
    assert!(result.is_err());
    assert!(policy.snapshot().is_none());
}

// ---- LS-F9 / D5: a descriptor naming a denied address is rejected before activation ----

fn targeting(url: &str, cidr: &str) -> ServicePolicySnapshot {
    let mut value = snapshot();
    value.registries[0].target_url = Some(url.into());
    value.registries[0].registry_private_cidrs = vec![cidr.into()];
    value
}

#[tokio::test]
async fn descriptor_naming_loopback_or_link_local_is_rejected_before_activation() {
    // The registry's own private CIDR list cannot unlock a denied address.
    for (url, cidr) in [
        ("https://127.0.0.1/", "127.0.0.0/8"),
        ("https://[::1]/", "::1/128"),
        ("https://169.254.169.254/", "169.254.0.0/16"),
        ("https://[::ffff:127.0.0.1]/", "127.0.0.0/8"),
    ] {
        let (result, policy, _dir) =
            sync_raw(serde_json::to_value(targeting(url, cidr)).unwrap()).await;
        assert!(result.is_err(), "{url}");
        assert!(policy.snapshot().is_none(), "{url}");
    }
    let (result, _policy, _dir) =
        sync_raw(serde_json::to_value(targeting("https://10.0.0.5/", "10.0.0.0/8")).unwrap()).await;
    result.expect("an ordinary private registry named by its own CIDR stays allowed");
}

#[tokio::test]
async fn descriptor_naming_the_enforcers_own_listener_is_rejected() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config_for(&server), dir.path())
        .with_listener("203.0.113.5:8080".parse().unwrap());
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(targeting("https://203.0.113.5:8080/", "203.0.113.0/24")),
        )
        .mount(&server)
        .await;
    assert!(policy.sync_once().await.is_err());
    assert!(policy.snapshot().is_none());
}

// ---- LS-F15 config inputs ----

#[cfg(unix)]
fn service_config(url: &str, key_bytes: &[u8]) -> Result<Config, probation::config::ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("service.key");
    std::fs::write(&key, key_bytes).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    Config::from_toml_str(&format!(
        "{}\n[service_policy]\nserver_url = {url:?}\nservice_key_file = {:?}\n",
        include_str!("../config.sample.toml"),
        key
    ))
}

#[test]
#[cfg(unix)]
fn config_server_url_rejects_path_query_userinfo_fragment_and_http() {
    for ok in [
        "https://policy.example.test",
        "https://policy.example.test/",
        "https://policy.example.test:8443",
    ] {
        assert!(
            service_config(ok, b"prb_01234567890123456789012345678901").is_ok(),
            "{ok}"
        );
    }
    for bad in [
        "http://policy.example.test",
        "https://policy.example.test/api",
        "https://policy.example.test/?q=1",
        "https://user:pw@policy.example.test",
        "https://policy.example.test/#frag",
    ] {
        let error = service_config(bad, b"prb_01234567890123456789012345678901")
            .expect_err(bad)
            .to_string();
        assert!(
            !error.contains("pw@") && !error.contains("user:pw"),
            "the message never echoes a URL with credentials: {error}"
        );
    }
}

#[test]
#[cfg(unix)]
fn config_service_key_rejects_control_non_ascii_and_overlong() {
    let url = "https://policy.example.test";
    for bad in [
        &b"prb_0123456789012345678901234567890\x01"[..],
        "prb_0123456789012345678901234567890\u{e9}".as_bytes(),
        b"prb_0123456789012345678901234567 890",
        &[b"prb_".as_slice(), &[b'a'; 600]].concat(),
    ] {
        let error = service_config(url, bad).expect_err("rejected").to_string();
        assert!(
            !error.contains("prb_0123"),
            "the message never echoes the key: {error}"
        );
    }
}

#[test]
#[cfg(unix)]
fn config_service_key_trims_single_trailing_newline() {
    let url = "https://policy.example.test";
    assert!(service_config(url, b"prb_01234567890123456789012345678901\n").is_ok());
    assert!(service_config(url, b"prb_01234567890123456789012345678901\r\n").is_ok());
    assert!(
        service_config(url, b"prb_01234567890123456789012345678901\n\n").is_err(),
        "exactly one is trimmed"
    );
    assert!(
        service_config(url, b"prb_01234567890123456789012345678901 ").is_err(),
        "trailing space is not trimmed"
    );
    assert!(service_config(url, b" prb_01234567890123456789012345678901").is_err());
}

// ---- LS-F9 / LS-F16 optional config keys (written after the code: red not observed) ----

#[test]
fn config_control_plane_and_credential_temp_keys() {
    let sample = include_str!("../config.sample.toml");
    let with = |extra: &str| Config::from_toml_str(&format!("{extra}\n{sample}"));
    let ok = with("control_plane_cidrs = [\"10.96.0.0/12\"]\ncredential_temp_max_request_bytes = 4294967296\ncredential_temp_max_total_bytes = 1073741824").unwrap();
    assert_eq!(ok.control_plane_cidrs.len(), 1);
    assert_eq!(ok.credential_temp_max_request_bytes, Some(4294967296));
    assert!(with("control_plane_cidrs = [\"not-a-cidr\"]").is_err());
    assert!(
        with("credential_temp_max_total_bytes = 0").is_err(),
        "positive when set"
    );
    let default = Config::from_toml_str(sample).unwrap();
    assert!(
        default.credential_temp_max_request_bytes.is_none()
            && default.credential_temp_max_total_bytes.is_none(),
        "no cap by default"
    );
}

#[tokio::test]
async fn descriptor_hostname_resolving_to_a_denied_address_is_rejected_at_activation() {
    // `localhost` resolves to loopback; the registry's own private CIDRs cannot unlock it
    // (LS-F9: hostnames are checked as resolved, at activation and again at connect).
    let mut snapshot = targeting("https://localhost:9443/", "127.0.0.0/8");
    snapshot.registries[0]
        .registry_private_cidrs
        .push("::1/128".into());
    let (result, policy, _dir) = sync_raw(serde_json::to_value(snapshot).unwrap()).await;
    assert!(result.is_err());
    assert!(policy.snapshot().is_none());
}

// ---- R28-7: the degraded state survives a restart ----

#[tokio::test]
async fn unknown_ecosystem_degraded_state_survives_restart() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = config_for(&server);
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(mixed_snapshot()))
        .mount(&server)
        .await;
    ServicePolicy::load(&config, dir.path())
        .sync_once()
        .await
        .unwrap();
    let restarted = ServicePolicy::load(&config, dir.path());
    assert!(restarted.snapshot().is_some());
    assert_eq!(
        restarted.unavailable_registries(),
        vec![RegistryId(4)],
        "readiness still lists the unknown registry"
    );
    assert_eq!(restarted.rules_skipped_unknown_ecosystem(), 1);
}

// ---- S28-8: the denylist needs the configured port ----

#[test]
#[cfg(unix)]
fn listen_port_zero_is_refused_under_service_policy() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("service.key");
    std::fs::write(&key, "prb_01234567890123456789012345678901").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let text = |listen: &str| {
        format!(
            "{}\n[service_policy]\nserver_url = \"https://policy.example.test\"\nservice_key_file = {:?}\n",
            include_str!("../config.sample.toml").replace("127.0.0.1:8080", listen),
            key
        )
    };
    let refused = Config::from_toml_str(&text("127.0.0.1:0"))
        .expect_err("port 0 cannot name the own listener")
        .to_string();
    assert!(refused.contains("listen"), "{refused}");
    assert!(Config::from_toml_str(&text("127.0.0.1:8080")).is_ok());
    // Without [service_policy] a random port stays allowed (tests and local use).
    assert!(
        Config::from_toml_str(
            &include_str!("../config.sample.toml").replace("127.0.0.1:8080", "127.0.0.1:0")
        )
        .is_ok()
    );
}

// ---- row 18: the optional archive origin of a Cargo descriptor ----

fn archived(
    origin: &str,
    ecosystem: probation_policy::Ecosystem,
    target: Option<&str>,
) -> ServicePolicySnapshot {
    let mut value = snapshot();
    value.registries[0].ecosystem = ecosystem;
    value.registries[0].target_url = target.map(str::to_owned);
    value.registries[0].archive_origin = Some(origin.into());
    value
}

#[tokio::test]
async fn archive_origin_is_checked_like_a_target_and_only_a_cargo_registry_with_a_target_may_carry_one()
 {
    use probation_policy::Ecosystem::{Cargo, Conan, Go, Maven, Npm, NuGet, Oci};
    let target = Some("https://registry.example.test/api/cargo/repo/index/");
    for (origin, ecosystem, target, why) in [
        (
            "http://files.example.test/crates",
            Cargo,
            target,
            "not https",
        ),
        (
            "https://user:pw@files.example.test/crates",
            Cargo,
            target,
            "userinfo",
        ),
        (
            "https://files.example.test/crates?x=1",
            Cargo,
            target,
            "query",
        ),
        (
            "https://files.example.test/crates#f",
            Cargo,
            target,
            "fragment",
        ),
        ("https://127.0.0.1/crates", Cargo, target, "loopback"),
        (
            "https://169.254.169.254/crates",
            Cargo,
            target,
            "metadata address",
        ),
        (
            "https://[::ffff:127.0.0.1]/crates",
            Cargo,
            target,
            "mapped loopback",
        ),
        (
            "https://files.example.test/crates",
            Npm,
            target,
            "not a Cargo registry",
        ),
        (
            "https://files.example.test/go",
            Go,
            None,
            "a Go registry needs a target of its own",
        ),
        (
            "https://127.0.0.1/go",
            Go,
            Some("https://goproxy.example.test/repo/"),
            "loopback",
        ),
        (
            "https://files.example.test/nuget",
            NuGet,
            None,
            "a NuGet registry needs a target of its own",
        ),
        (
            "https://files.example.test/maven",
            Maven,
            None,
            "a Maven registry needs a target of its own",
        ),
        (
            "https://169.254.169.254/maven",
            Maven,
            Some("https://nexus.example.test/repository/releases/"),
            "metadata address",
        ),
        (
            "https://files.example.test/conan",
            Conan,
            None,
            "a Conan registry needs a target of its own",
        ),
        (
            "https://169.254.169.254/conan",
            Conan,
            Some("https://art.example.test/artifactory/api/conan/c/"),
            "metadata address",
        ),
        (
            "https://files.example.test/oci",
            Oci,
            None,
            "an OCI registry needs a target of its own",
        ),
        (
            "https://169.254.169.254/oci",
            Oci,
            Some("https://registry.example.test/"),
            "metadata address",
        ),
        (
            "https://169.254.169.254/nuget",
            NuGet,
            Some("https://pkgs.example.test/nuget/v3/index.json"),
            "metadata address",
        ),
        (
            "https://files.example.test/crates",
            Cargo,
            None,
            "no target",
        ),
        ("not a url", Cargo, target, "not a URL"),
    ] {
        let (result, policy, _dir) =
            sync_raw(serde_json::to_value(archived(origin, ecosystem, target)).unwrap()).await;
        assert!(
            result.is_err() && policy.snapshot().is_none(),
            "{origin} ({why}) must be rejected before activation"
        );
    }
    let (result, _policy, _dir) = sync_raw(
        serde_json::to_value(archived(
            "https://files.example.test/api/cargo/repo/crates",
            Cargo,
            target,
        ))
        .unwrap(),
    )
    .await;
    result.expect("an ordinary archive origin is accepted");
    // A Go registry with a target may declare where its zips are redirected to (row 19).
    let (result, _policy, _dir) = sync_raw(
        serde_json::to_value(archived(
            "https://zips.example.test/bucket",
            Go,
            Some("https://goproxy.example.test/repo/"),
        ))
        .unwrap(),
    )
    .await;
    result.expect("a Go registry's archive origin is accepted");
    // A NuGet registry with a target may declare where its packages are redirected to (row 20).
    let (result, _policy, _dir) = sync_raw(
        serde_json::to_value(archived(
            "https://blobs.example.test/store",
            NuGet,
            Some("https://pkgs.example.test/nuget/v3/index.json"),
        ))
        .unwrap(),
    )
    .await;
    result.expect("a NuGet registry's archive origin is accepted");
    // A Maven registry with a target may declare where its artifacts are redirected to (row 21).
    let (result, _policy, _dir) = sync_raw(
        serde_json::to_value(archived(
            "https://blobs.example.test/store",
            Maven,
            Some("https://nexus.example.test/repository/releases/"),
        ))
        .unwrap(),
    )
    .await;
    result.expect("a Maven registry's archive origin is accepted");
    // A Conan registry with a target may declare where its archives are redirected to (row 23).
    let (result, _policy, _dir) = sync_raw(
        serde_json::to_value(archived(
            "https://blobs.example.test/store",
            Conan,
            Some("https://art.example.test/artifactory/api/conan/c/"),
        ))
        .unwrap(),
    )
    .await;
    result.expect("a Conan registry's archive origin is accepted");
    // An OCI registry with a target may declare where its blobs are redirected to (row 24).
    let (result, _policy, _dir) = sync_raw(
        serde_json::to_value(archived(
            "https://blobs.example.test/store",
            Oci,
            Some("https://registry.example.test/"),
        ))
        .unwrap(),
    )
    .await;
    result.expect("an OCI registry's archive origin is accepted");
}

/// Row 20 (security review F3): a resource path prefix is whole path segments, and only a NuGet registry with a target may carry one.
#[tokio::test]
async fn a_resource_path_prefix_is_checked_and_only_a_nuget_registry_with_a_target_may_carry_one() {
    use probation_policy::Ecosystem::{Cargo, NuGet};
    let target = Some("https://pkgs.example.test/nuget/v3/index.json");
    let with = |prefix: &str, ecosystem, target: Option<&str>| {
        let mut value = snapshot();
        value.registries[0].ecosystem = ecosystem;
        value.registries[0].target_url = target.map(str::to_owned);
        value.registries[0].resource_path_prefix = Some(prefix.into());
        value
    };
    for (prefix, ecosystem, target, why) in [
        ("org-a", NuGet, target, "no leading slash"),
        ("/", NuGet, target, "empty"),
        ("/org-a/", NuGet, target, "trailing slash"),
        ("/org-a//x", NuGet, target, "empty segment"),
        ("/org-a/../x", NuGet, target, "dot segment"),
        ("/org-a/./x", NuGet, target, "dot segment"),
        ("/org%2Fa", NuGet, target, "encoded"),
        ("/org-a?x=1", NuGet, target, "query"),
        ("/org a", NuGet, target, "space"),
        (
            "/org-a",
            Cargo,
            Some("https://registry.example.test/index/"),
            "not a NuGet registry",
        ),
        ("/org-a", NuGet, None, "no target"),
    ] {
        let (result, _policy, _dir) =
            sync_raw(serde_json::to_value(with(prefix, ecosystem, target)).unwrap()).await;
        assert!(result.is_err(), "{why}: {prefix}");
    }
    let (result, _policy, _dir) =
        sync_raw(serde_json::to_value(with("/org-a/_packaging", NuGet, target)).unwrap()).await;
    result.expect("an ordinary prefix is accepted");
}

/// Row 24 (code review F5): a token origin is an https origin of an OCI registry with a target, and nothing else; it is checked like a target.
#[tokio::test]
async fn a_token_origin_is_an_https_origin_and_only_an_oci_registry_with_a_target_may_carry_one() {
    use probation_policy::Ecosystem::{Conan, Oci};
    let target = Some("https://registry.example.test/");
    let tokened = |origin: &str, ecosystem: probation_policy::Ecosystem, target: Option<&str>| {
        let mut value = snapshot();
        value.registries[0].ecosystem = ecosystem;
        value.registries[0].target_url = target.map(str::to_owned);
        value.registries[0].token_origin = Some(origin.into());
        value
    };
    for (origin, ecosystem, target, why) in [
        ("http://gitlab.example.test", Oci, target, "not https"),
        (
            "https://user:pw@gitlab.example.test",
            Oci,
            target,
            "userinfo",
        ),
        (
            "https://gitlab.example.test/jwt/auth",
            Oci,
            target,
            "a path",
        ),
        ("https://gitlab.example.test/?x=1", Oci, target, "query"),
        ("https://gitlab.example.test/#f", Oci, target, "fragment"),
        ("https://127.0.0.1", Oci, target, "loopback"),
        ("https://169.254.169.254", Oci, target, "metadata address"),
        (
            "https://gitlab.example.test",
            Oci,
            None,
            "an OCI registry needs a target of its own",
        ),
        (
            "https://gitlab.example.test",
            Conan,
            Some("https://art.example.test/c/"),
            "not an OCI registry",
        ),
        ("not a url", Oci, target, "not a URL"),
    ] {
        let (result, policy, _dir) =
            sync_raw(serde_json::to_value(tokened(origin, ecosystem, target)).unwrap()).await;
        assert!(
            result.is_err() && policy.snapshot().is_none(),
            "{origin} ({why}) must be rejected before activation"
        );
    }
    let (result, _policy, _dir) = sync_raw(
        serde_json::to_value(tokened("https://gitlab.example.test", Oci, target)).unwrap(),
    )
    .await;
    result.expect("an OCI registry's token origin is accepted");
}
