//! Coverage of RubyGems delivery (`rubygems::serve`) in standalone mode: how an absent gem is
//! remembered, a revalidation answered `304`, and every upstream failure and expired policy a
//! compact-index, list, quick-gemspec or tuple-index read can meet. Each case asserts the status the
//! client sees and what upstream was (or was not) asked.

mod common;

use std::sync::Arc;

use common::{FakeAnswer, FakeRegistry, TestClock, TestServer, fake_origins, sample_config};
use probation::upstream::{OriginKind, OriginSet, Transport, UpstreamError};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use url::Url;

const NOW: &str = "2026-04-06T12:00:00Z";
const OLD: &str = "2025-01-01T00:00:00Z";

fn origins() -> OriginSet {
    fake_origins().with_rubygems(Url::parse("https://rubygems.invalid").unwrap())
}

fn path(segments: &[&str]) -> String {
    origins()
        .url_for(OriginKind::RubygemsMetadata, segments)
        .unwrap()
        .path()
        .to_owned()
}

struct Harness {
    server: TestServer,
    registry: Arc<FakeRegistry>,
    clock: Arc<TestClock>,
    _dir: TempDir,
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let blocklist_file = dir.path().join("blocklist.json");
    std::fs::write(
        &blocklist_file,
        common::snapshot(1, "2020-01-01T00:00:00Z", "2099-01-01T00:00:00Z", ""),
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
    Harness {
        server,
        registry,
        clock,
        _dir: dir,
    }
}

fn info_of_one(bytes: &[u8]) -> String {
    format!(
        "---\n1.0.0 dep:>= 1|checksum:{},created_at:{OLD}\n",
        hex::encode(Sha256::digest(bytes))
    )
}

async fn status(h: &Harness, uri: &str) -> u16 {
    h.server.get(uri).await.status().as_u16()
}

fn asked(h: &Harness, uri_path: &str) -> usize {
    h.registry
        .calls()
        .iter()
        .filter(|url| url.path() == uri_path)
        .count()
}

#[tokio::test]
async fn an_absent_gem_is_remembered_for_the_ttl_and_asked_again_after_it() {
    let h = harness().await;
    let ghost = path(&["info", "ghost"]);
    assert_eq!(status(&h, "/rubygems/info/ghost").await, 404);
    assert_eq!(status(&h, "/rubygems/info/ghost").await, 404);
    assert_eq!(
        asked(&h, &ghost),
        1,
        "the second answer is the remembered absence"
    );
    // Past the metadata TTL (300 s) the absence is forgotten and upstream is asked again; the gem now exists.
    h.clock.advance_seconds(301);
    h.registry
        .answer(&ghost, FakeAnswer::Body(info_of_one(b"g")));
    assert_eq!(status(&h, "/rubygems/info/ghost").await, 200);
    assert_eq!(asked(&h, &ghost), 2);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_stale_gem_is_revalidated_and_a_304_with_nothing_stored_is_refused() {
    let h = harness().await;
    let body = info_of_one(b"g");
    let demo = path(&["info", "demo"]);
    h.registry.answer(
        &demo,
        FakeAnswer::Validated {
            etag: "\"e1\"".to_owned(),
            body: body.clone(),
        },
    );
    let first = h.server.get("/rubygems/info/demo").await;
    assert_eq!(first.text().await.unwrap(), body);
    h.clock.advance_seconds(301);
    let again = h.server.get("/rubygems/info/demo").await;
    assert_eq!(again.status().as_u16(), 200);
    assert_eq!(
        again.text().await.unwrap(),
        body,
        "served from the stored document"
    );
    assert_eq!(h.registry.not_modified_answers(), 1);
    assert_eq!(
        h.registry.conditional_calls(&demo).len(),
        1,
        "the second read was conditional"
    );
    // A 304 that carries no validator keeps the stored one: the stored document is served again.
    let plain = path(&["info", "plain"]);
    h.registry.answer(&plain, FakeAnswer::Body(body.clone()));
    assert_eq!(status(&h, "/rubygems/info/plain").await, 200);
    h.clock.advance_seconds(301);
    h.registry.answer(
        &plain,
        FakeAnswer::AlwaysNotModified {
            etag: None,
            last_modified: None,
        },
    );
    let kept = h.server.get("/rubygems/info/plain").await;
    assert_eq!(kept.status().as_u16(), 200);
    assert_eq!(kept.text().await.unwrap(), body);
    // A registry that answers 304 to a request that carried no validator has nothing to revalidate.
    h.registry.answer(
        &path(&["info", "hostile"]),
        FakeAnswer::AlwaysNotModified {
            etag: None,
            last_modified: None,
        },
    );
    assert_eq!(status(&h, "/rubygems/info/hostile").await, 502);
    h.server.shutdown().await;
}

#[tokio::test]
async fn upstream_failures_of_a_compact_index_map_to_their_status() {
    let h = harness().await;
    h.registry.answer(
        &path(&["info", "slow"]),
        FakeAnswer::Fail(UpstreamError::Timeout),
    );
    h.registry.answer(
        &path(&["info", "broken"]),
        FakeAnswer::Fail(UpstreamError::Status(500)),
    );
    assert_eq!(status(&h, "/rubygems/info/slow").await, 504);
    assert_eq!(status(&h, "/rubygems/info/broken").await, 502);
    // A gem file name resolves through the index: an upstream failure is the failure, not a 404.
    assert_eq!(status(&h, "/rubygems/gems/broken-1.0.0.gem").await, 502);
    h.server.shutdown().await;
}

#[tokio::test]
async fn every_metadata_route_is_unavailable_once_the_policy_snapshot_has_expired() {
    let h = harness().await;
    h.registry.answer(
        &path(&["info", "demo"]),
        FakeAnswer::Body(info_of_one(b"g")),
    );
    assert_eq!(status(&h, "/rubygems/info/demo").await, 200);
    h.clock.set_rfc3339("2100-01-01T00:00:00Z");
    for uri in [
        "/rubygems/info/demo",
        "/rubygems/quick/Marshal.4.8/demo-1.0.0.gemspec.rz",
        "/rubygems/specs.4.8.gz",
    ] {
        assert_eq!(status(&h, uri).await, 503, "{uri}");
    }
    h.server.shutdown().await;
}

#[tokio::test]
async fn the_versions_and_names_lists_map_every_upstream_outcome() {
    let h = harness().await;
    for (list, ok) in [
        ("versions", "created_at: 2020-01-01\n---\nrack 1.0.0 abc\n"),
        ("names", "---\nrack\n"),
    ] {
        let at = path(&[list]);
        let uri = format!("/rubygems/{list}");
        for (answer, expected) in [
            (FakeAnswer::Fail(UpstreamError::Status(404)), 404),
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
            (FakeAnswer::Bytes(vec![0xff, 0xfe]), 502),
            (FakeAnswer::Body(ok.to_owned()), 200),
        ] {
            h.registry.answer(&at, answer.clone());
            assert_eq!(status(&h, &uri).await, expected, "{list}: {answer:?}");
        }
    }
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_quick_gemspec_fetch_failure_maps_to_its_status() {
    let h = harness().await;
    h.registry.answer(
        &path(&["info", "demo"]),
        FakeAnswer::Body(info_of_one(b"g")),
    );
    let quick = path(&["quick", "Marshal.4.8", "demo-1.0.0.gemspec.rz"]);
    let uri = "/rubygems/quick/Marshal.4.8/demo-1.0.0.gemspec.rz";
    for (answer, expected) in [
        (FakeAnswer::Missing, 404),
        (FakeAnswer::Fail(UpstreamError::Status(404)), 404),
        (
            FakeAnswer::AlwaysNotModified {
                etag: None,
                last_modified: None,
            },
            502,
        ),
        (FakeAnswer::Fail(UpstreamError::Timeout), 504),
        (FakeAnswer::Fail(UpstreamError::Status(500)), 502),
        // Not zlib at all: refused by the validating pass, never passed through.
        (FakeAnswer::Bytes(b"not zlib".to_vec()), 502),
    ] {
        h.registry.answer(&quick, answer.clone());
        assert_eq!(status(&h, uri).await, expected, "{answer:?}");
    }
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_tuple_index_fetch_failure_maps_to_its_status() {
    let h = harness().await;
    let specs = "specs.4.8.gz";
    for (answer, expected) in [
        (FakeAnswer::Fail(UpstreamError::Status(404)), 404),
        (FakeAnswer::Fail(UpstreamError::Timeout), 504),
        (FakeAnswer::Fail(UpstreamError::Status(500)), 502),
        (FakeAnswer::Missing, 502),
        // Upstream bytes that are not gzip are refused, and the refusal is not cached.
        (FakeAnswer::Bytes(b"not gzip".to_vec()), 502),
    ] {
        h.registry.answer(&path(&[specs]), answer.clone());
        assert_eq!(
            status(&h, &format!("/rubygems/{specs}")).await,
            expected,
            "{answer:?}"
        );
    }
    h.server.shutdown().await;
}
