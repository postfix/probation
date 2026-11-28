//! Coverage for the shared service's remembered policy (`managed::service_policy`):
//! oversized saved files, a server URL with a path prefix, an unreachable or
//! oversized answer, and what the operator's floor reset leaves alone.

use std::num::NonZeroU64;

use probation::config::{FirewallToken, ServicePolicyConfig};
use probation::managed::service_policy::ServicePolicy;
use probation_policy::{Ecosystem, Layer, LayerKind, PlaceRef, api::*};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// 8 MiB, the largest snapshot this enforcer reads or keeps.
const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;

/// Warn-level events run their field expressions only when a subscriber listens.
fn listen() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
}

fn snapshot(revision: u64) -> ServicePolicySnapshot {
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
        revision,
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
            ecosystem: Ecosystem::Npm,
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

fn config_at(url: &str) -> ServicePolicyConfig {
    ServicePolicyConfig {
        server_url: url.parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    }
}

async fn serving(snapshot: &ServicePolicySnapshot) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/policy/snapshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn an_oversized_current_file_falls_back_to_the_previous_one_with_its_floor() {
    let server = serving(&snapshot(5)).await;
    let config = config_at(&server.uri());
    let dir = tempfile::tempdir().unwrap();
    ServicePolicy::load(&config, dir.path())
        .sync_once()
        .await
        .expect("revision 5 activates");
    // The activated envelope becomes the previous file; the current one is over the bound.
    std::fs::rename(
        dir.path().join("service-policy.json"),
        dir.path().join("service-policy.prev.json"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("service-policy.json"),
        vec![b' '; MAX_SNAPSHOT_BYTES + 1],
    )
    .unwrap();
    let restarted = ServicePolicy::load(&config, dir.path());
    assert_eq!(
        restarted
            .snapshot()
            .expect("from the previous file")
            .revision,
        5
    );
    // The previous file's floor still holds: an older revision is not activated.
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot(4)))
        .mount(&server)
        .await;
    assert!(restarted.sync_once().await.is_err());
    assert_eq!(restarted.snapshot().unwrap().revision, 5);
    // And the floor is read past the oversized file when only the floor is wanted.
    ServicePolicy::reset_revision_floor(&config, dir.path()).expect("reset");
    restarted
        .sync_once()
        .await
        .expect("no floor now: revision 4 activates");
    assert_eq!(restarted.snapshot().unwrap().revision, 4);
}

#[tokio::test]
async fn an_oversized_only_file_leaves_no_policy() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("service-policy.json"),
        vec![b' '; MAX_SNAPSHOT_BYTES + 1],
    )
    .unwrap();
    let policy = ServicePolicy::load(&config_at("http://127.0.0.1:1"), dir.path());
    assert!(policy.snapshot().is_none());
}

#[tokio::test]
async fn a_server_url_with_a_path_prefix_keeps_the_prefix() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/prefix/api/v1/policy/snapshot"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot(1)))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config_at(&format!("{}/prefix", server.uri())), dir.path());
    policy.sync_once().await.expect("fetched under the prefix");
    assert_eq!(policy.snapshot().unwrap().revision, 1);
}

#[tokio::test]
async fn an_unreachable_server_is_a_transient_failure_not_a_refusal() {
    listen();
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config_at("http://127.0.0.1:1"), dir.path());
    assert!(policy.sync_once().await.is_err());
    assert!(policy.snapshot().is_none());
    assert!(!dir.path().join("service-policy.refused").exists());
    assert!(
        !dir.path().join("service-policy.checking").exists(),
        "a completed transient failure forgets its intent"
    );
}

#[tokio::test]
async fn an_answer_past_the_size_bound_is_not_activated() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b' '; MAX_SNAPSHOT_BYTES + 1]))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config_at(&server.uri()), dir.path());
    assert!(policy.sync_once().await.is_err());
    assert!(policy.snapshot().is_none());
    assert!(!dir.path().join("service-policy.json").exists());
}

#[tokio::test]
async fn an_unknown_ecosystem_rule_is_counted_and_reported_while_the_rest_activates() {
    listen();
    let mut raw = serde_json::to_value(snapshot(1)).unwrap();
    raw["layers"][1]["layer"]["blocks"] = serde_json::json!([
        {"Package": {"ecosystem": "Npm", "name": "left-pad"}},
        {"Package": {"ecosystem": "Sparkle", "name": "x"}}
    ]);
    raw["registries"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "registry": 4, "ecosystem": "Sparkle", "target_url": null, "trusted": false,
            "registry_private_cidrs": [], "deletion_scopes": []
        }));
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(raw))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config_at(&server.uri()), dir.path());
    policy
        .sync_once()
        .await
        .expect("an unknown tag is not structural");
    assert_eq!(policy.rules_skipped_unknown_ecosystem(), 1);
    assert_eq!(policy.unavailable_registries(), vec![RegistryId(4)]);
}

#[tokio::test]
async fn a_snapshot_without_layers_or_rule_lists_is_judged_by_its_shape() {
    for (name, edit) in [
        ("no registries", "registries"),
        ("no layers", "layers"),
        ("no exceptions", "exceptions"),
    ] {
        let mut raw = serde_json::to_value(snapshot(1)).unwrap();
        match edit {
            "exceptions" => {
                raw["layers"][1]["layer"]
                    .as_object_mut()
                    .unwrap()
                    .remove("exceptions");
            }
            key => {
                raw.as_object_mut().unwrap().remove(key);
            }
        }
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(raw))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let policy = ServicePolicy::load(&config_at(&server.uri()), dir.path());
        let outcome = policy.sync_once().await;
        // Whatever the shape decides, a failed activation never leaves a half policy behind.
        assert_eq!(outcome.is_ok(), policy.snapshot().is_some(), "{name}");
    }
}

#[tokio::test]
async fn a_trusted_descriptor_gives_a_trusted_principal() {
    let mut value = snapshot(1);
    value.registries[0].trusted = true;
    let server = serving(&value).await;
    let dir = tempfile::tempdir().unwrap();
    let policy = ServicePolicy::load(&config_at(&server.uri()), dir.path());
    policy.sync_once().await.unwrap();
    let principal = policy
        .principal(RegistryId(3), Ecosystem::Npm)
        .expect("the registry is in the snapshot");
    assert!(principal.registry_trusted);
    assert!(policy.principal(RegistryId(3), Ecosystem::PyPi).is_none());
}

#[tokio::test]
async fn a_floor_reset_leaves_unreadable_and_foreign_envelopes_alone() {
    let server = serving(&snapshot(1)).await;
    let dir = tempfile::tempdir().unwrap();
    let current = dir.path().join("service-policy.json");
    let previous = dir.path().join("service-policy.prev.json");
    // An envelope bound to this server and key, kept as the previous file, and an unreadable current one.
    let config = config_at(&server.uri());
    ServicePolicy::load(&config, dir.path())
        .sync_once()
        .await
        .unwrap();
    std::fs::rename(&current, &previous).unwrap();
    std::fs::write(&current, b"not json").unwrap();
    let before = std::fs::read(&previous).unwrap();
    // Another service key: the envelope is not its own.
    let mut other = config.clone();
    other.service_key = FirewallToken::new("prb_11111111111111111111111111111111".into());
    ServicePolicy::reset_revision_floor(&other, dir.path()).expect("the reset leaves its marker");
    assert_eq!(std::fs::read(&current).unwrap(), b"not json");
    assert_eq!(std::fs::read(&previous).unwrap(), before);
    assert!(dir.path().join("revision-floor-reset").exists());
}
