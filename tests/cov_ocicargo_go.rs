//! Coverage of the Go module proxy path: upstream failure mappings, policy expiry, a list whose
//! versions cannot all be dated, an unusable `@latest`, and the managed refusal records of a list
//! and of a revision query.
mod common;

use std::sync::Arc;

use common::go::{info, mod_text};
use common::sync::{FakeSyncServer, PLATFORM, key, org};
use common::{
    FakeAnswer, FakeRegistry, TestClock, TestServer, config_with_open_blocklist, fake_origins,
    sample_config,
};
use probation::go_modules::escape;
use probation::upstream::{OriginKind, OriginSet, Transport, UpstreamError};
use probation_policy::{Block, Ecosystem, Layer, LayerKind, OsvSetting, Switches};
use url::Url;

const NOW: &str = "2026-04-06T12:00:00Z";
const OLD: &str = "2025-01-01T00:00:00Z";
const MODULE: &str = "example.com/demo";

fn origins() -> OriginSet {
    fake_origins().with_go(
        Url::parse("https://goproxy.invalid").unwrap(),
        Url::parse("https://sumdb.invalid").unwrap(),
    )
}

fn up(tail: &str) -> String {
    let mut segments: Vec<&str> = MODULE.split('/').collect();
    segments.extend(tail.split('/'));
    origins()
        .url_for(OriginKind::GoProxy, &segments)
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
    Standalone {
        server,
        registry,
        clock,
        _dir: dir,
    }
}

fn serve_version(h: &Standalone, version: &str, time: Option<&str>) {
    let ev = escape::escape(version).unwrap();
    h.registry.answer(
        &up(&format!("@v/{ev}.info")),
        FakeAnswer::Body(info(version, time)),
    );
    h.registry.answer(
        &up(&format!("@v/{ev}.mod")),
        FakeAnswer::Body(mod_text(MODULE)),
    );
}

#[tokio::test]
async fn upstream_failures_of_the_proxy_are_a_504_for_a_timeout_and_a_502_otherwise() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    h.registry.answer(
        &up("@v/v1.0.0.info"),
        FakeAnswer::Fail(UpstreamError::Timeout),
    );
    assert_eq!(
        h.server
            .status(&format!("/go/{MODULE}/@v/v1.0.0.info"))
            .await,
        504
    );
    h.registry.answer(
        &up("@v/v1.0.0.info"),
        FakeAnswer::Fail(UpstreamError::Transport("reset".into())),
    );
    assert_eq!(
        h.server
            .status(&format!("/go/{MODULE}/@v/v1.0.0.info"))
            .await,
        502
    );
    // A 304 to a request that was never conditional is not an answer.
    h.registry.answer(
        &up("@v/list"),
        FakeAnswer::AlwaysNotModified {
            etag: None,
            last_modified: None,
        },
    );
    assert_eq!(h.server.status(&format!("/go/{MODULE}/@v/list")).await, 502);
    h.server.shutdown().await;
}

#[tokio::test]
async fn an_expired_policy_snapshot_refuses_every_go_read_it_gates() {
    let h = standalone("2026-04-07T00:00:00Z").await;
    serve_version(&h, "v1.0.0", Some(OLD));
    h.registry
        .answer(&up("@v/list"), FakeAnswer::Body("v1.0.0\n".into()));
    assert_eq!(h.server.status(&format!("/go/{MODULE}/@v/list")).await, 200);
    h.clock.advance_seconds(2 * 86_400);
    for tail in ["@v/list", "@v/v1.0.0.info", "@v/main.info", "@latest"] {
        let refused = h.server.get(&format!("/go/{MODULE}/{tail}")).await;
        assert_eq!(refused.status(), 503, "{tail}");
        assert_eq!(common::body_error(refused).await, "POLICY_UNAVAILABLE");
    }
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_revision_that_is_not_a_revision_is_a_404_before_upstream_is_asked() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    for rev in ["-flag", "a..b", "a$b"] {
        assert_eq!(
            h.server
                .get(&format!("/go/{MODULE}/@v/{rev}.info"))
                .await
                .status(),
            404,
            "{rev}"
        );
    }
    assert!(h.registry.calls().is_empty());
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_list_withholds_the_versions_it_cannot_date_and_serves_the_rest() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    h.registry.answer(
        &up("@v/list"),
        FakeAnswer::Body("v1.0.0\nv1.1.0\nv1.2.0\nv1.3.0\n".into()),
    );
    serve_version(&h, "v1.0.0", Some(OLD));
    // v1.1.0 vanished from the proxy, v1.2.0's `.info` fails, v1.3.0 has no date at all.
    h.registry
        .answer(&up("@v/v1.1.0.info"), FakeAnswer::Missing);
    h.registry.answer(
        &up("@v/v1.2.0.info"),
        FakeAnswer::Fail(UpstreamError::Timeout),
    );
    serve_version(&h, "v1.3.0", None);
    let listed = h.server.get(&format!("/go/{MODULE}/@v/list")).await;
    assert_eq!(listed.status(), 200);
    let body = listed.text().await.unwrap();
    assert!(body.lines().any(|line| line == "v1.0.0"), "{body}");
    assert!(
        !body.contains("v1.1.0") && !body.contains("v1.2.0"),
        "undatable versions are withheld: {body}"
    );
    // The undated version is dated by its first sighting (now), which is not a day old under no cooldown.
    assert!(body.lines().any(|line| line == "v1.3.0"), "{body}");
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_latest_the_proxy_answers_with_a_bad_document_is_an_invalid_upstream() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    h.registry.answer(
        &up("@latest"),
        FakeAnswer::Body("<html>captive portal</html>".into()),
    );
    assert_eq!(h.server.status(&format!("/go/{MODULE}/@latest")).await, 502);
    h.server.shutdown().await;
}

#[tokio::test]
async fn more_modules_than_the_table_holds_are_all_still_served() {
    let h = standalone("2099-01-01T00:00:00Z").await;
    for n in 0..140 {
        let module = format!("example.com/m{n}");
        let mut segments: Vec<&str> = module.split('/').collect();
        segments.extend(["@v", "v1.0.0.info"]);
        let upstream = origins()
            .url_for(OriginKind::GoProxy, &segments)
            .unwrap()
            .path()
            .to_owned();
        h.registry
            .answer(&upstream, FakeAnswer::Body(info("v1.0.0", Some(OLD))));
        let served = h.server.get(&format!("/go/{module}/@v/v1.0.0.info")).await;
        assert_eq!(served.status(), 200, "{module}");
        assert_eq!(served.text().await.unwrap(), info("v1.0.0", Some(OLD)));
    }
    h.server.shutdown().await;
}

// ------------------------------------------------------------------ managed

async fn managed(blocks: Vec<Block>) -> (TestServer, Arc<FakeRegistry>, FakeSyncServer) {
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
    sync.layer(
        org(10),
        Layer {
            blocks,
            ..Layer::empty(LayerKind::Org)
        },
    );
    sync.known_key(&key(2), &[PLATFORM, org(10)]);
    let registry = FakeRegistry::new();
    let dir = tempfile::tempdir().unwrap();
    let config = sync.managed(config_with_open_blocklist(dir.path()));
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339(NOW).shared(),
        Arc::clone(&registry) as Arc<dyn Transport>,
        origins(),
    )
    .await;
    (server, registry, sync)
}

fn events_of(server: &TestServer) -> Vec<(Option<String>, Option<String>)> {
    server
        .app()
        .managed()
        .unwrap()
        .activity()
        .take_batch()
        .events
        .iter()
        .map(|q| &q.event)
        .filter(|e| e.ecosystem == Some(Ecosystem::Go))
        .map(|e| (e.package.clone(), e.version.clone()))
        .collect()
}

#[tokio::test]
async fn a_managed_list_whose_every_version_is_blocked_records_one_decision() {
    let (server, registry, _sync) = managed(vec![Block::Version {
        ecosystem: Ecosystem::Go,
        name: MODULE.to_owned(),
        version: "1.0.0".to_owned(),
        reason: None,
    }])
    .await;
    registry.answer(&up("@v/list"), FakeAnswer::Body("v1.0.0\n".into()));
    let listed = server
        .get_with_headers(
            &format!("/go/{MODULE}/@v/list"),
            &[("authorization", &format!("Bearer {}", key(2)))],
        )
        .await;
    assert_eq!(listed.status(), 200);
    assert_eq!(listed.text().await.unwrap(), "", "nothing is left to list");
    assert_eq!(events_of(&server), vec![(Some(MODULE.to_owned()), None)]);
    server.shutdown().await;
}

#[tokio::test]
async fn a_managed_revision_that_resolves_to_a_held_version_is_refused_and_recorded() {
    let (server, registry, _sync) = managed(vec![]).await;
    let young = "v0.0.0-20260406090000-123456abcdef";
    registry.answer(
        &up("@v/dev.info"),
        FakeAnswer::Body(info(young, Some("2026-04-06T09:00:00Z"))),
    );
    let refused = server
        .get_with_headers(
            &format!("/go/{MODULE}/@v/dev.info"),
            &[("authorization", &format!("Bearer {}", key(2)))],
        )
        .await;
    assert_eq!(refused.status(), 403);
    assert_eq!(
        events_of(&server),
        vec![(
            Some(MODULE.to_owned()),
            Some("0.0.0-20260406090000-123456abcdef".to_owned())
        )]
    );
    server.shutdown().await;
}
