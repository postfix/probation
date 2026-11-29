//! Coverage of NuGet delivery (`nuget::serve`) in standalone mode: stored-project defaults, upstream
//! failures, a remembered absence, an expired policy, malformed registrations and the registration page
//! and leaf routes. Each case asserts the status and body the client sees and what upstream was asked.

mod common;

use std::sync::Arc;

use common::nuget::{
    self, FLAT, INDEX_ORIGIN, PUBLISH_ORIGIN, REG, SEARCH_ORIGIN, flat_index, leaf, registration,
};
use common::{FakeAnswer, FakeRegistry, TestClock, TestServer, fake_origins, sample_config};
use probation::nuget::serve::Entry;
use probation::upstream::{OriginSet, Transport, UpstreamError};
use serde_json::{Value, json};
use tempfile::TempDir;
use url::Url;

const NOW: &str = "2026-04-06T12:00:00Z";
const DAY: u64 = 86_400;
const OLD: &str = "2025-01-01T00:00:00.000+00:00";
const YOUNG: &str = "2026-04-05T12:00:00.000+00:00";

struct Harness {
    server: TestServer,
    registry: Arc<FakeRegistry>,
    clock: Arc<TestClock>,
    _dir: TempDir,
}

async fn harness(cooldown: u64) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let blocklist_file = dir.path().join("blocklist.json");
    std::fs::write(
        &blocklist_file,
        common::snapshot(1, "2020-01-01T00:00:00Z", "2099-01-01T00:00:00Z", ""),
    )
    .unwrap();
    let mut config = sample_config();
    config.blocklist_file = blocklist_file;
    config.cooldown_seconds = cooldown;
    let registry = FakeRegistry::new();
    registry.answer(
        "/v3/index.json",
        FakeAnswer::Body(nuget::service_index(&[])),
    );
    let clock = TestClock::at_rfc3339(NOW);
    let origins: OriginSet = fake_origins().with_nuget(
        Url::parse(INDEX_ORIGIN).unwrap(),
        Url::parse(SEARCH_ORIGIN).unwrap(),
        Url::parse(PUBLISH_ORIGIN).unwrap(),
    );
    let server = TestServer::start_with_upstream(
        config,
        clock.shared(),
        Arc::clone(&registry) as Arc<dyn Transport>,
        origins,
    )
    .await;
    Harness {
        server,
        registry,
        clock,
        _dir: dir,
    }
}

async fn text_of(h: &Harness, path: &str) -> (u16, String) {
    let response = h.server.get(path).await;
    (response.status().as_u16(), response.text().await.unwrap())
}

fn asked(h: &Harness, needle: &str) -> usize {
    h.registry
        .calls()
        .iter()
        .filter(|url| url.path().contains(needle))
        .count()
}

/// The package `id` with `versions` as `(version, published)` pages: one inline page per entry of `pages`, the
/// pages in `linked` served as separate documents.
fn serve_pages(h: &Harness, id: &str, pages: &[Vec<(&str, &str)>], linked: &[usize]) {
    let names: Vec<&str> = pages.iter().flatten().map(|(v, _)| *v).collect();
    h.registry.answer(
        &format!("{FLAT}{id}/index.json"),
        FakeAnswer::Body(flat_index(&names)),
    );
    let leaves: Vec<Vec<Value>> = pages
        .iter()
        .map(|page| {
            page.iter()
                .map(|(v, published)| leaf(id, v, Some(published), true))
                .collect()
        })
        .collect();
    let (index, separate) = registration(id, &leaves, linked);
    h.registry
        .answer(&format!("{REG}{id}/index.json"), FakeAnswer::Body(index));
    for (path, document) in separate {
        h.registry.answer(&path, FakeAnswer::Body(document));
    }
}

#[test]
fn a_stored_version_without_flags_is_listed_and_in_the_flat_container() {
    let entry: Entry = serde_json::from_str(r#"{"v":"1.0.0"}"#).unwrap();
    assert_eq!(
        entry,
        Entry {
            version: "1.0.0".to_owned(),
            published: None,
            listed: true,
            in_flat: true,
            seen: None,
        }
    );
}

#[tokio::test]
async fn upstream_failures_of_the_flat_container_map_to_their_status() {
    let h = harness(0).await;
    let flat = format!("{FLAT}demo.pkg/index.json");
    for (answer, expected) in [
        (FakeAnswer::Fail(UpstreamError::Timeout), 504),
        (FakeAnswer::Fail(UpstreamError::Status(500)), 502),
        (
            FakeAnswer::AlwaysNotModified {
                etag: None,
                last_modified: None,
            },
            502,
        ),
        (FakeAnswer::Body(r#"{"versions":"x"}"#.to_owned()), 502),
        (FakeAnswer::Body(flat_index(&["1.0.0"])), 200),
    ] {
        h.registry.answer(&flat, answer.clone());
        let (status, body) = text_of(&h, "/nuget/v3-flatcontainer/demo.pkg/index.json").await;
        assert_eq!(status, expected, "{answer:?}: {body}");
    }
    h.server.shutdown().await;
}

#[tokio::test]
async fn an_unknown_package_is_remembered_for_the_ttl_and_asked_again_after_it() {
    let h = harness(0).await;
    let uri = "/nuget/v3-flatcontainer/ghost.pkg/index.json";
    assert_eq!(text_of(&h, uri).await.0, 404);
    assert_eq!(text_of(&h, uri).await.0, 404);
    assert_eq!(
        asked(&h, "v3-flatcontainer/ghost.pkg/index.json"),
        1,
        "the absence is remembered"
    );
    h.clock.advance_seconds(301);
    h.registry.answer(
        &format!("{FLAT}ghost.pkg/index.json"),
        FakeAnswer::Body(flat_index(&["1.0.0"])),
    );
    assert_eq!(
        text_of(&h, uri).await,
        (200, r#"{"versions":["1.0.0"]}"#.to_owned())
    );
    assert_eq!(asked(&h, "v3-flatcontainer/ghost.pkg/index.json"), 2);
    h.server.shutdown().await;
}

#[tokio::test]
async fn every_nuget_route_is_unavailable_once_the_policy_snapshot_has_expired() {
    let h = harness(7 * DAY).await;
    serve_pages(&h, "demo.pkg", &[vec![("1.0.0", OLD)]], &[]);
    h.registry.answer(
        &format!("{FLAT}demo.pkg/1.0.0/demo.pkg.1.0.0.nupkg"),
        FakeAnswer::Bytes(nuget::nupkg("demo.pkg", "1.0.0")),
    );
    assert_eq!(
        text_of(&h, "/nuget/v3-flatcontainer/demo.pkg/index.json")
            .await
            .0,
        200
    );
    h.clock.set_rfc3339("2100-01-01T00:00:00Z");
    for uri in [
        "/nuget/v3-flatcontainer/demo.pkg/index.json",
        "/nuget/v3/registration/demo.pkg/index.json",
        "/nuget/v3/registration/demo.pkg/1.0.0.json",
        "/nuget/v3/registration/demo.pkg/page/1.0.0/1.0.0.json",
        "/nuget/v3-flatcontainer/demo.pkg/1.0.0/demo.pkg.1.0.0.nupkg",
        "/nuget/v3/query?q=demo",
        "/nuget/v3/autocomplete?q=demo",
    ] {
        assert_eq!(text_of(&h, uri).await.0, 503, "{uri}");
    }
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_registration_page_the_index_neither_inlines_nor_bounds_is_a_502() {
    let h = harness(0).await;
    h.registry.answer(
        &format!("{FLAT}demo.pkg/index.json"),
        FakeAnswer::Body(flat_index(&["1.0.0"])),
    );
    h.registry.answer(
        &format!("{REG}demo.pkg/index.json"),
        FakeAnswer::Body(
            json!({"count": 1, "items": [{"@id": format!("{INDEX_ORIGIN}{REG}demo.pkg/page/x.json")}]})
                .to_string(),
        ),
    );
    assert_eq!(
        text_of(&h, "/nuget/v3-flatcontainer/demo.pkg/index.json")
            .await
            .0,
        502
    );
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_version_the_registration_lists_twice_is_judged_by_its_later_date() {
    let h = harness(7 * DAY).await;
    // The same version on two pages, an old date and then a young one: the later date is the version's.
    serve_pages(
        &h,
        "demo.pkg",
        &[
            vec![("1.0.0", OLD)],
            vec![("1.0.0", YOUNG)],
            vec![("2.0.0", OLD)],
        ],
        &[],
    );
    assert_eq!(
        text_of(&h, "/nuget/v3-flatcontainer/demo.pkg/index.json").await,
        (200, r#"{"versions":["2.0.0"]}"#.to_owned()),
        "1.0.0 is held back by its young listing"
    );
    h.server.shutdown().await;
}

#[tokio::test]
async fn registration_pages_are_served_inline_or_fetched_when_linked_and_a_foreign_leaf_is_refused()
{
    let h = harness(0).await;
    serve_pages(
        &h,
        "demo.pkg",
        &[vec![("1.0.0", OLD)], vec![("2.0.0", OLD)]],
        &[1],
    );
    let (status, inline) =
        text_of(&h, "/nuget/v3/registration/demo.pkg/page/1.0.0/1.0.0.json").await;
    assert_eq!(status, 200, "{inline}");
    let inline: Value = serde_json::from_str(&inline).unwrap();
    assert_eq!(inline["count"], 1);
    assert_eq!(inline["items"][0]["catalogEntry"]["version"], "1.0.0");
    let (status, linked) =
        text_of(&h, "/nuget/v3/registration/demo.pkg/page/2.0.0/2.0.0.json").await;
    assert_eq!(status, 200, "{linked}");
    let linked: Value = serde_json::from_str(&linked).unwrap();
    assert_eq!(linked["items"][0]["catalogEntry"]["version"], "2.0.0");
    // A page the registration does not have.
    assert_eq!(
        text_of(&h, "/nuget/v3/registration/demo.pkg/page/3.0.0/3.0.0.json")
            .await
            .0,
        404
    );
    // The leaf document of 1.0.0 that names another version is refused, never rewritten.
    h.registry.answer(
        &format!("{REG}demo.pkg/1.0.0.json"),
        FakeAnswer::Body(leaf("demo.pkg", "9.9.9", Some(OLD), true).to_string()),
    );
    assert_eq!(
        text_of(&h, "/nuget/v3/registration/demo.pkg/1.0.0.json")
            .await
            .0,
        502
    );
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_signature_certificate_is_not_found_when_the_registrys_index_is_gone() {
    let h = harness(0).await;
    let fingerprint = "ab".repeat(32);
    // The service index advertises a signature index the registry no longer serves.
    assert_eq!(
        text_of(
            &h,
            &format!("/nuget/v3/repository-signatures/certificates/{fingerprint}.crt")
        )
        .await
        .0,
        404
    );
    assert_eq!(
        text_of(&h, "/nuget/v3/repository-signatures/5.0.0/index.json")
            .await
            .0,
        404
    );
    h.server.shutdown().await;
}

/// One request refreshes a registration while the others wait on its gate and then use the
/// documents it shared. A request that arrives once that refresh has released the gate finds
/// no refresh to wait for, so the documents must already be shared by then, or it fetches the
/// registration a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_after_the_registration_gate_opens_finds_the_documents_it_guarded() {
    let h = harness(0).await;
    let id = "gate.pkg";
    serve_pages(&h, id, &[vec![("1.0.0", OLD)]], &[]);
    let app = h.server.app();
    let root = Url::parse("http://localhost/nuget/").unwrap();

    let held = probation::pause::arm("after registration refresh", id);
    let first = {
        let (app, root) = (Arc::clone(&app), root.clone());
        tokio::spawn(async move {
            probation::nuget::serve::serve_registration_index(&app, None, id, 0, &root)
                .await
                .map(drop)
        })
    };
    held.reached().await;

    probation::nuget::serve::serve_registration_index(&app, None, id, 0, &root)
        .await
        .expect("the second request is served");
    held.release();
    first
        .await
        .unwrap()
        .expect("the refreshing request is served");

    let registration = format!("{REG}{id}/index.json");
    let calls = h
        .registry
        .calls()
        .iter()
        .filter(|url| url.path() == registration)
        .count();
    assert_eq!(
        calls, 1,
        "{calls} registration fetches: the refresh released its gate before it shared the \
         documents, so a request in between found neither and fetched them again"
    );
}

/// While one request holds the registration gate and has not shared the documents yet, a second
/// request must find the gate busy and wait. A refresh that released the gate before sharing would
/// let the second one take it, fetch the registration again and finish on its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_arrives_while_the_registration_is_unshared_waits_on_the_gate() {
    let h = harness(0).await;
    let id = "busy.pkg";
    serve_pages(&h, id, &[vec![("1.0.0", OLD)]], &[]);
    let app = h.server.app();
    let root = Url::parse("http://localhost/nuget/").unwrap();

    let held = probation::pause::arm("before registration share", id);
    let busy = probation::pause::arm("registration gate busy", id);
    let spawn = || {
        let (app, root) = (Arc::clone(&app), root.clone());
        tokio::spawn(async move {
            probation::nuget::serve::serve_registration_index(&app, None, id, 0, &root)
                .await
                .map(drop)
        })
    };
    let first = spawn();
    held.reached().await;
    let mut second = spawn();

    // Exactly one of the two happens, with no timer: the second request either reports the busy
    // gate or, having taken a free gate, finishes by itself.
    let finished = tokio::select! {
        () = busy.reached() => None,
        done = &mut second => Some(done),
    };
    busy.release();
    held.release();
    first
        .await
        .unwrap()
        .expect("the refreshing request is served");
    let second = match finished {
        Some(done) => done,
        None => second.await,
    };
    second.unwrap().expect("the second request is served");

    let registration = format!("{REG}{id}/index.json");
    let calls = h
        .registry
        .calls()
        .iter()
        .filter(|url| url.path() == registration)
        .count();
    assert_eq!(
        calls, 1,
        "{calls} registration fetches: the refresh released its gate before it shared the \
         documents, so a request in between found neither and fetched them again"
    );
}
