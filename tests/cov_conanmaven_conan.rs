//! Coverage group `conanmaven`, Conan side, standalone firewall: what the family answers when the remote times out, answers with
//! unusable documents or dates a revision in unusual ways, the bounds on a project's rows and on remembered uploads, and the write
//! endpoint's refusals of a registry that fails or is bounded.
mod common;

use std::sync::Arc;

use common::conan::{
    self, PUBLISH, REMOTE, at, base, files_doc, latest_doc, package_search_doc, revisions_doc,
    serve_recipe,
};
use common::{FakeAnswer, FakeRegistry, TestClock, TestServer, fake_origins, sample_config};
use probation::config::Config;
use probation::upstream::{Transport, UpstreamError};
use tempfile::TempDir;
use url::Url;

const NOW: &str = "2026-04-06T12:00:00Z";
const DAY: u64 = 86_400;
const OLD: &str = "2025-01-01T00:00:00Z";
const YOUNG: &str = "2026-04-05T12:00:00Z";
const R1: &str = "aaaa0000000000000000000000000001";
const R2: &str = "bbbb0000000000000000000000000002";
const PKG: &str = "b647c43bfefae3f830561ca202b6cfd935b56205";

struct Harness {
    server: TestServer,
    registry: Arc<FakeRegistry>,
    clock: Arc<TestClock>,
    _dir: TempDir,
}

async fn harness_with(cooldown: u64, tune: impl FnOnce(&mut Config)) -> Harness {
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
    tune(&mut config);
    let registry = FakeRegistry::new();
    let clock = TestClock::at_rfc3339(NOW);
    let server = TestServer::start_with_upstream(
        config,
        clock.shared(),
        Arc::clone(&registry) as Arc<dyn Transport>,
        fake_origins().with_conan(Url::parse(REMOTE).unwrap(), Url::parse(PUBLISH).unwrap()),
    )
    .await;
    Harness {
        server,
        registry,
        clock,
        _dir: dir,
    }
}

async fn harness(cooldown: u64) -> Harness {
    harness_with(cooldown, |_| {}).await
}

async fn text_of(h: &Harness, path: &str) -> (u16, String) {
    let response = h.server.get(path).await;
    (response.status().as_u16(), response.text().await.unwrap())
}

fn revisions_path(name: &str, version: &str) -> String {
    format!("/conan/{}/revisions", base(name, version))
}

fn file_path(name: &str, version: &str, rev: &str, file: &str) -> String {
    format!(
        "/conan/{}/revisions/{rev}/files/{file}",
        base(name, version)
    )
}

#[tokio::test]
async fn a_remote_that_times_out_or_fails_is_a_504_or_a_502() {
    let h = harness(0).await;
    let path = at(&format!("{}/revisions", base("slow", "1.0")));
    h.registry
        .answer(&path, FakeAnswer::Fail(UpstreamError::Timeout));
    assert_eq!(text_of(&h, &revisions_path("slow", "1.0")).await.0, 504);
    h.registry
        .answer(&path, FakeAnswer::Fail(UpstreamError::Status(500)));
    assert_eq!(text_of(&h, &revisions_path("slow", "1.0")).await.0, 502);
    // A 304 to a request that carried no validator is no document a client can be given.
    h.registry.answer(
        &path,
        FakeAnswer::AlwaysNotModified {
            etag: None,
            last_modified: None,
        },
    );
    assert_eq!(text_of(&h, &revisions_path("slow", "1.0")).await.0, 502);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_file_that_the_remote_cannot_confirm_is_a_502_and_a_missing_one_a_404() {
    let h = harness(0).await;
    serve_recipe(&h.registry, "lib", "1.0", &[(R1, OLD)]);
    let dir = format!("{}/revisions/{R1}/files", base("lib", "1.0"));
    h.registry.answer(
        &at(&format!("{dir}/conan_sources.tgz")),
        FakeAnswer::Fail(UpstreamError::Status(503)),
    );
    h.registry
        .answer(&at(&format!("{dir}/conan_export.tgz")), FakeAnswer::Missing);
    let (status, _) = text_of(&h, &file_path("lib", "1.0", R1, "conan_sources.tgz")).await;
    assert_eq!(status, 502);
    let (status, _) = text_of(&h, &file_path("lib", "1.0", R1, "conan_export.tgz")).await;
    assert_eq!(status, 404);
    h.server.shutdown().await;
}

#[tokio::test]
async fn an_unusable_file_list_is_a_502_and_an_absent_one_a_404() {
    let h = harness(0).await;
    serve_recipe(&h.registry, "lib", "1.0", &[(R1, OLD)]);
    let files = at(&format!("{}/revisions/{R1}/files", base("lib", "1.0")));
    let path = format!("/conan/{}/revisions/{R1}/files", base("lib", "1.0"));
    for (what, body) in [
        ("not json", "nope"),
        ("an array", "[]"),
        ("no files member", r#"{"other":{}}"#),
        ("files that is no object", r#"{"files":[1]}"#),
    ] {
        h.registry.answer(&files, FakeAnswer::Body(body.to_owned()));
        assert_eq!(text_of(&h, &path).await.0, 502, "{what}");
    }
    h.registry.answer(&files, FakeAnswer::Missing);
    assert_eq!(text_of(&h, &path).await.0, 404);
    // A file name that is no layout name is dropped from a list and the others stay.
    h.registry.answer(
        &files,
        FakeAnswer::Body(files_doc(&["conanfile.py", "../escape", "a b"])),
    );
    let (status, body) = text_of(&h, &path).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("conanfile.py") && !body.contains("escape"),
        "{body}"
    );
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_list_with_no_revision_is_a_404_and_the_directory_of_a_revision_is_no_document() {
    let h = harness(0).await;
    h.registry.answer(
        &at(&format!("{}/revisions", base("none", "1.0"))),
        FakeAnswer::Body(revisions_doc(("reference", "none/1.0@_/_"), &[])),
    );
    assert_eq!(text_of(&h, &revisions_path("none", "1.0")).await.0, 404);
    let directory = format!("/conan/{}/revisions/{R1}", base("none", "1.0"));
    assert_eq!(text_of(&h, &directory).await.0, 404);
    h.server.shutdown().await;
}

/// A revision the remote gives no time is dated by when it was first seen: held for the cooldown from then.
#[tokio::test]
async fn an_undated_revision_waits_its_cooldown_from_first_sight() {
    let h = harness(DAY).await;
    h.registry.answer(
        &at(&format!("{}/revisions", base("nodate", "1.0"))),
        FakeAnswer::Body(revisions_doc(
            ("reference", "nodate/1.0@_/_"),
            &[(R1, None)],
        )),
    );
    conan::serve_recipe_files(&h.registry, "nodate", "1.0", R1);
    let file = file_path("nodate", "1.0", R1, "conan_export.tgz");
    assert_eq!(text_of(&h, &file).await.0, 403);
    h.clock.advance_seconds(DAY as i64 + 60);
    assert_eq!(text_of(&h, &file).await.0, 200);
    h.server.shutdown().await;
}

/// A file added to an old revision later waits its own cooldown (its `Last-Modified`), never the revision's.
#[tokio::test]
async fn a_file_newer_than_its_revision_waits_its_own_cooldown() {
    let h = harness(2 * DAY).await;
    serve_recipe(&h.registry, "lib", "1.0", &[(R1, OLD)]);
    let dir = format!("{}/revisions/{R1}/files", base("lib", "1.0"));
    h.registry.answer(
        &at(&format!("{dir}/conan_sources.tgz")),
        FakeAnswer::Dated {
            body: conan::tgz("late"),
            last_modified: common::maven::http_date(YOUNG),
        },
    );
    let late = file_path("lib", "1.0", R1, "conan_sources.tgz");
    assert_eq!(text_of(&h, &late).await.0, 403);
    let ok = file_path("lib", "1.0", R1, "conan_export.tgz");
    assert_eq!(text_of(&h, &ok).await.0, 200);
    // The next request of the file still finds the row the first one made.
    assert_eq!(text_of(&h, &ok).await.0, 200);
    h.server.shutdown().await;
}

/// Revisions without a time and revisions with one are ordered for `latest`: the newest dated one is the answer.
#[tokio::test]
async fn latest_prefers_a_dated_revision_to_an_undated_one() {
    let h = harness(0).await;
    h.registry.answer(
        &at(&format!("{}/revisions", base("mix", "1.0"))),
        FakeAnswer::Body(revisions_doc(
            ("reference", "mix/1.0@_/_"),
            &[(R2, None), (R1, Some(OLD))],
        )),
    );
    let (status, body) = text_of(&h, &format!("/conan/{}/latest", base("mix", "1.0"))).await;
    assert_eq!(status, 200, "{body}");
    let doc: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["revision"], R1, "{body}");
    h.server.shutdown().await;
}

/// A project is bounded to five times `max_references_per_project` rows: a longer list is judged for the first rows only, and one more
/// revision's file is a 503.
#[tokio::test]
async fn a_project_at_its_row_bound_takes_no_more_rows() {
    let h = harness_with(0, |config| {
        config.max_references_per_project = std::num::NonZeroU32::new(1).unwrap();
    })
    .await;
    let revisions: Vec<(String, &str)> = (0..8).map(|n| (format!("{n:032x}"), OLD)).collect();
    let pairs: Vec<(&str, &str)> = revisions.iter().map(|(r, t)| (r.as_str(), *t)).collect();
    serve_recipe(&h.registry, "wide", "1.0", &pairs);
    let (status, body) = text_of(&h, &revisions_path("wide", "1.0")).await;
    assert_eq!(status, 200, "{body}");
    let listed = serde_json::from_str::<serde_json::Value>(&body).unwrap()["revisions"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(listed, 5, "{body}");
    // Rows exist for the revisions that fit; the others have none and the bound refuses to make them.
    let mut statuses = Vec::new();
    for (rev, _) in &revisions {
        statuses.push(
            text_of(&h, &file_path("wide", "1.0", rev, "conanmanifest.txt"))
                .await
                .0,
        );
    }
    assert_eq!(
        statuses.iter().filter(|status| **status == 200).count(),
        5,
        "{statuses:?}"
    );
    assert_eq!(
        statuses.iter().filter(|status| **status == 503).count(),
        3,
        "{statuses:?}"
    );
    // A new file of a revision that has its row is a new row too, and is refused.
    let (status, _) = text_of(
        &h,
        &file_path("wide", "1.0", &revisions[0].0, "conan_export.tgz"),
    )
    .await;
    assert_eq!(status, 503);
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_package_search_that_is_no_object_is_refused_and_a_missing_one_is_a_404() {
    let h = harness(0).await;
    serve_recipe(&h.registry, "lib", "1.0", &[(R1, OLD)]);
    let search = at(&format!("{}/revisions/{R1}/search", base("lib", "1.0")));
    let revision_search = format!("/conan/{}/revisions/{R1}/search", base("lib", "1.0"));
    h.registry
        .answer(&search, FakeAnswer::Body("[1,2]".to_owned()));
    assert_eq!(text_of(&h, &revision_search).await.0, 502);
    h.registry.answer(&search, FakeAnswer::Missing);
    assert_eq!(text_of(&h, &revision_search).await.0, 404);
    h.registry
        .answer(&search, FakeAnswer::Body(package_search_doc(&[PKG])));
    // (No package of this recipe is served: the document is read and then judged package by package.)
    let (status, _) = text_of(&h, &revision_search).await;
    assert!(status == 200 || status == 404, "{status}");
    h.server.shutdown().await;
}

#[tokio::test]
async fn the_remote_without_a_login_endpoint_is_a_404_for_it() {
    let h = harness(0).await;
    let (status, _) = text_of(&h, "/conan/v2/users/authenticate").await;
    assert_eq!(status, 404);
    h.registry.answer(
        &at("v2/users/check_credentials"),
        FakeAnswer::Body("ok".to_owned()),
    );
    let (status, body) = text_of(&h, "/conan/v2/users/check_credentials").await;
    assert_eq!((status, body.as_str()), (200, "ok"));
    h.registry.answer(
        &at("v2/users/authenticate"),
        FakeAnswer::Fail(UpstreamError::Timeout),
    );
    assert_eq!(text_of(&h, "/conan/v2/users/authenticate").await.0, 504);
    let _ = latest_doc;
    h.server.shutdown().await;
}

/// Remembered uploads are bounded in all (the oldest go first, expired ones before the rest) and the three indexes stay equal.
#[tokio::test]
async fn remembered_uploads_are_bounded_in_all() {
    let h = harness(0).await;
    let app = h.server.app();
    let unit = |n: u64| {
        let path = format!("v2/conans/lib/1.0/_/_/revisions/{n:032x}/files/conanfile.py");
        match probation::conan::coords::parse(&path, None) {
            Some(probation::conan::coords::Parsed::RecipeFile(recipe, _)) => {
                probation::conan::serve::UnitRef::Recipe(recipe)
            }
            other => panic!("{other:?}"),
        }
    };
    // 65,536 uploads of distinct credentials fill the table; the next one drops the oldest tenth first.
    for n in 0..65_536u64 {
        probation::conan::serve::note_upload(&app, &format!("Bearer c{n}"), 7, &unit(n));
    }
    assert_eq!(
        probation::conan::serve::own_sizes(&app),
        (65_536, 65_536, 65_536)
    );
    probation::conan::serve::note_upload(&app, "Bearer fresh", 7, &unit(70_000));
    let (held, counted, ordered) = probation::conan::serve::own_sizes(&app);
    assert_eq!(held, 65_536 - 6_553 + 1);
    assert_eq!((counted, ordered), (held, held));
    // A full table of expired uploads loses all of them (and only them) before anything else is touched.
    for n in 0..(65_536 - held as u64) {
        probation::conan::serve::note_upload(&app, &format!("Bearer d{n}"), 8, &unit(80_000 + n));
    }
    assert_eq!(
        probation::conan::serve::own_sizes(&app),
        (65_536, 65_536, 65_536)
    );
    h.clock.advance_seconds(8 * DAY as i64);
    probation::conan::serve::note_upload(&app, "Bearer last", 8, &unit(99_999));
    assert_eq!(probation::conan::serve::own_sizes(&app), (1, 1, 1));
    drop(app);
    h.server.shutdown().await;
}

/// No valid document carries more than 500,000 entries: one with more is refused whole, whichever kind it is.
#[tokio::test]
async fn a_document_with_more_than_half_a_million_entries_is_refused() {
    let h = harness(0).await;
    serve_recipe(&h.registry, "lib", "1.0", &[(R1, OLD)]);
    let many = |open: &str, entry: &dyn Fn(usize) -> String, close: &str| {
        let items: Vec<String> = (0..=500_000).map(entry).collect();
        format!("{open}{}{close}", items.join(","))
    };
    let files = at(&format!("{}/revisions/{R1}/files", base("lib", "1.0")));
    h.registry.answer(
        &files,
        FakeAnswer::Body(many("{\"files\":{", &|n| format!("\"f{n}\":{{}}"), "}}")),
    );
    let (status, _) = text_of(
        &h,
        &format!("/conan/{}/revisions/{R1}/files", base("lib", "1.0")),
    )
    .await;
    assert_eq!(status, 502, "a file list");
    h.registry.answer(
        &at(&format!("{}/revisions/{R1}/search", base("lib", "1.0"))),
        FakeAnswer::Body(many("{", &|n| format!("\"{n:040x}\":{{}}"), "}")),
    );
    let (status, _) = text_of(
        &h,
        &format!("/conan/{}/revisions/{R1}/search", base("lib", "1.0")),
    )
    .await;
    assert_eq!(status, 502, "a package search");
    h.registry.answer(
        &at("v2/conans/search"),
        FakeAnswer::Body(many(
            "{\"results\":[",
            &|n| format!("\"p{n}/1.0@_/_\""),
            "]}",
        )),
    );
    let (status, _) = text_of(&h, "/conan/v2/conans/search?q=*").await;
    assert_eq!(status, 502, "a search result");
    h.server.shutdown().await;
}

/// A search remembers each verdict it judged (for a moment, for the searches that follow).
#[tokio::test]
async fn a_search_remembers_the_verdicts_it_judged() {
    let h = harness(0).await;
    for name in ["a", "b", "c"] {
        serve_recipe(&h.registry, name, "1.0", &[(R1, OLD)]);
    }
    h.registry.answer(
        &at("v2/conans/search"),
        FakeAnswer::Body(common::conan::search_doc(&[
            "a/1.0@_/_",
            "b/1.0@_/_",
            "c/1.0@_/_",
        ])),
    );
    let before = probation::conan::serve::verdict_count(&h.server.app());
    let (status, body) = text_of(&h, "/conan/v2/conans/search?q=*").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        probation::conan::serve::verdict_count(&h.server.app()) - before,
        3
    );
    h.server.shutdown().await;
}
