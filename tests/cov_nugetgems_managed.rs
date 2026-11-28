//! Coverage of the decision record a managed firewall leaves when a RubyGems or NuGet listing has
//! nothing left but versions held by the cooldown: one record naming the package, no version, and the
//! listing itself is empty.

mod common;

use std::sync::Arc;

use common::nuget::{self, flat_index, leaf, registration};
use common::sync::{FakeSyncServer, PLATFORM, key, org};
use common::{
    FakeAnswer, FakeRegistry, TestClock, TestServer, config_with_open_blocklist, fake_origins,
};
use probation::upstream::{OriginKind, Transport};
use probation_policy::{Ecosystem, Layer, LayerKind, OsvSetting, Switches};

const NOW: &str = "2026-04-06T12:00:00Z";
/// Twelve hours before `NOW`: inside the one-day cooldown.
const YOUNG_RUBYGEMS: &str = "2026-04-06T00:00:00Z";
const YOUNG_NUGET: &str = "2026-04-06T00:00:00.000+00:00";
const ACME: u32 = 10;

async fn start() -> (
    TestServer,
    Arc<FakeRegistry>,
    FakeSyncServer,
    tempfile::TempDir,
) {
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
    let dir = tempfile::tempdir().unwrap();
    let config = sync.managed(config_with_open_blocklist(dir.path()));
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339(NOW).shared(),
        Arc::clone(&registry) as Arc<dyn Transport>,
        fake_origins(),
    )
    .await;
    (server, registry, sync, dir)
}

fn recorded(server: &TestServer, ecosystem: Ecosystem) -> Vec<(Option<String>, Option<String>)> {
    server
        .app()
        .managed()
        .unwrap()
        .activity()
        .take_batch()
        .events
        .iter()
        .map(|queued| &queued.event)
        .filter(|event| event.ecosystem == Some(ecosystem))
        .map(|event| (event.package.clone(), event.version.clone()))
        .collect()
}

#[tokio::test]
async fn a_rubygems_listing_of_only_held_versions_is_empty_and_leaves_one_record() {
    let (server, registry, _sync, _dir) = start().await;
    let at = fake_origins()
        .url_for(OriginKind::RubygemsMetadata, &["info", "heldgem"])
        .unwrap()
        .path()
        .to_owned();
    registry.answer(
        &at,
        FakeAnswer::Body(format!(
            "---\n1.0.0 |checksum:{},created_at:{YOUNG_RUBYGEMS}\n",
            "ab".repeat(32)
        )),
    );
    let response = server
        .get_with_headers(
            "/rubygems/info/heldgem",
            &[("authorization", &format!("Bearer {}", key(2)))],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.text().await.unwrap(), "---\n");
    assert_eq!(
        recorded(&server, Ecosystem::RubyGems),
        [(Some("heldgem".to_owned()), None)]
    );
    server.shutdown().await;
}

#[tokio::test]
async fn a_nuget_listing_of_only_held_versions_is_empty_and_leaves_one_record() {
    let (server, registry, _sync, _dir) = start().await;
    registry.answer(
        "/v3/index.json",
        FakeAnswer::Body(
            serde_json::json!({"version": "3.0.0", "resources": [
                {"@id": "https://api.nuget.org/v3-flatcontainer/", "@type": "PackageBaseAddress/3.0.0"},
                {"@id": "https://api.nuget.org/v3/registration5-gz-semver2/", "@type": "RegistrationsBaseUrl/Versioned"},
            ]})
            .to_string(),
        ),
    );
    registry.answer(
        "/v3-flatcontainer/held.pkg/index.json",
        FakeAnswer::Body(flat_index(&["1.0.0"])),
    );
    let (index, _) = registration(
        "held.pkg",
        &[vec![leaf("held.pkg", "1.0.0", Some(YOUNG_NUGET), true)]],
        &[],
    );
    registry.answer(
        "/v3/registration5-gz-semver2/held.pkg/index.json",
        FakeAnswer::Body(index),
    );
    let _ = nuget::INDEX_ORIGIN;
    let response = server
        .get_with_headers(
            "/nuget/v3-flatcontainer/held.pkg/index.json",
            &[("authorization", &format!("Bearer {}", key(2)))],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.text().await.unwrap(), r#"{"versions":[]}"#);
    assert_eq!(
        recorded(&server, Ecosystem::NuGet),
        [(Some("held.pkg".to_owned()), None)]
    );
    server.shutdown().await;
}
