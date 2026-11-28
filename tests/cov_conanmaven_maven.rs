//! Coverage group `conanmaven`, Maven side, standalone firewall: what the family answers when the repository fails, answers with
//! documents of the wrong kind, or names snapshot builds and archetypes in unusual ways.
mod common;

use std::sync::Arc;

use common::maven::{self, PUBLISH, REPO, at, http_date, metadata, serve_version};
use common::{FakeAnswer, FakeRegistry, TestClock, TestServer, fake_origins, sample_config};
use probation::upstream::{Transport, UpstreamError};
use tempfile::TempDir;
use url::Url;

const NOW: &str = "2026-04-06T12:00:00Z";
const DAY: u64 = 86_400;
const OLD: &str = "2025-01-01T00:00:00Z";
const YOUNG: &str = "2026-04-05T12:00:00Z";

struct Harness {
    server: TestServer,
    registry: Arc<FakeRegistry>,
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
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339(NOW).shared(),
        Arc::clone(&registry) as Arc<dyn Transport>,
        fake_origins().with_maven(Url::parse(REPO).unwrap(), Url::parse(PUBLISH).unwrap()),
    )
    .await;
    Harness {
        server,
        registry,
        _dir: dir,
    }
}

async fn text_of(h: &Harness, path: &str) -> (u16, String) {
    let response = h.server.get(path).await;
    (response.status().as_u16(), response.text().await.unwrap())
}

fn pom_at(
    h: &Harness,
    dir: &str,
    file: &str,
    group: &str,
    artifact: &str,
    version: &str,
    date: &str,
) {
    h.registry.answer(
        &at(&format!("{dir}/{file}.pom")),
        FakeAnswer::Dated {
            body: maven::pom(group, artifact, version).into_bytes(),
            last_modified: http_date(date),
        },
    );
}

#[tokio::test]
async fn a_repository_that_times_out_or_fails_is_a_504_or_a_502() {
    let h = harness(0).await;
    let doc = at("org/demo/lib/maven-metadata.xml");
    h.registry
        .answer(&doc, FakeAnswer::Fail(UpstreamError::Timeout));
    assert_eq!(
        text_of(&h, "/maven/org/demo/lib/maven-metadata.xml")
            .await
            .0,
        504
    );
    h.registry
        .answer(&doc, FakeAnswer::Fail(UpstreamError::Status(500)));
    assert_eq!(
        text_of(&h, "/maven/org/demo/lib/maven-metadata.xml")
            .await
            .0,
        502
    );
    h.registry.answer(
        &doc,
        FakeAnswer::AlwaysNotModified {
            etag: None,
            last_modified: None,
        },
    );
    assert_eq!(
        text_of(&h, "/maven/org/demo/lib/maven-metadata.xml")
            .await
            .0,
        502
    );
    h.server.shutdown().await;
}

#[tokio::test]
async fn a_pom_the_repository_cannot_date_is_a_502_and_a_missing_one_a_404() {
    let h = harness(DAY).await;
    h.registry.answer(
        &at("org/demo/broken/1.0/broken-1.0.pom"),
        FakeAnswer::Fail(UpstreamError::Status(503)),
    );
    assert_eq!(
        text_of(&h, "/maven/org/demo/broken/1.0/broken-1.0.jar")
            .await
            .0,
        502
    );
    assert_eq!(
        text_of(&h, "/maven/org/demo/absent/1.0/absent-1.0.jar")
            .await
            .0,
        404
    );
    h.server.shutdown().await;
}

/// A metadata document is a different kind at each level of the layout; one of the wrong kind for its path is never passed on.
#[tokio::test]
async fn a_metadata_document_of_the_wrong_kind_for_its_path_is_a_502() {
    let h = harness(0).await;
    let snapshot = |inner: &str| {
        format!(
            "<metadata><groupId>org.demo</groupId><artifactId>snap</artifactId><version>1.0-SNAPSHOT</version><versioning>{inner}</versioning></metadata>"
        )
    };
    let answers = [
        (
            "org/demo/snap/1.0-SNAPSHOT/maven-metadata.xml",
            "a root that is no metadata".to_owned(),
            "<html/>".to_owned(),
        ),
        (
            "org/demo/snap/1.0-SNAPSHOT/maven-metadata.xml",
            "a snapshot-level document that lists versions".to_owned(),
            snapshot("<versions><version>1</version></versions>"),
        ),
        (
            "org/demo/lib/maven-metadata.xml",
            "an artifact-level document with snapshot builds".to_owned(),
            snapshot("<snapshot><timestamp>20250101.120000</timestamp><buildNumber>1</buildNumber></snapshot>"),
        ),
        (
            "orgx/maven-metadata.xml",
            "a group-level document that lists versions".to_owned(),
            "<metadata><versioning><versions><version>1</version></versions></versioning></metadata>"
                .to_owned(),
        ),
    ];
    for (path, what, body) in answers {
        h.registry.answer(&at(path), FakeAnswer::Body(body));
        assert_eq!(
            text_of(&h, &format!("/maven/{path}")).await.0,
            502,
            "{what}"
        );
    }
    // A group-level document that names no plugin and no version is passed on as it is.
    let plain = "<metadata><groupId>org.other</groupId></metadata>";
    h.registry.answer(
        &at("orgy/maven-metadata.xml"),
        FakeAnswer::Body(plain.to_owned()),
    );
    assert_eq!(
        text_of(&h, "/maven/orgy/maven-metadata.xml").await,
        (200, plain.to_owned())
    );
    h.server.shutdown().await;
}

/// A snapshot document that names only a pointer, one that names the unversioned snapshot as a build and one that names junk.
#[tokio::test]
async fn snapshot_entries_that_are_no_build_are_judged_as_the_pointer_and_cut_as_junk() {
    let h = harness(7 * DAY).await;
    let dir = "org/demo/snap/1.0-SNAPSHOT";
    pom_at(
        &h,
        dir,
        "snap-1.0-20250101.120000-1",
        "org.demo",
        "snap",
        "1.0-SNAPSHOT",
        OLD,
    );
    let pointer_only = "<metadata modelVersion=\"1.1.0\"><groupId>org.demo</groupId><artifactId>snap</artifactId><version>1.0-SNAPSHOT</version><versioning><snapshot><timestamp>20250101.120000</timestamp><buildNumber>1</buildNumber></snapshot><lastUpdated>20250101120000</lastUpdated></versioning></metadata>";
    h.registry.answer(
        &at(&format!("{dir}/maven-metadata.xml")),
        FakeAnswer::Body(pointer_only.to_owned()),
    );
    let (status, body) = text_of(&h, &format!("/maven/{dir}/maven-metadata.xml")).await;
    assert_eq!(
        (status, body.as_str()),
        (200, pointer_only),
        "an old pointer stands as it is"
    );

    let builds = ["20250101.120000-1"];
    let with_junk = maven::snapshot_metadata("org.demo", "snap", "1.0-SNAPSHOT", &builds).replace(
        "<snapshotVersions>\n",
        "<snapshotVersions>\n        <snapshotVersion>\n          <extension>jar</extension>\n          <value>1.0-SNAPSHOT</value>\n        </snapshotVersion>\n        <snapshotVersion>\n          <extension>jar</extension>\n          <value>junk</value>\n        </snapshotVersion>\n        <snapshotVersion>\n          <extension>jar</extension>\n          <value></value>\n        </snapshotVersion>\n",
    );
    h.registry.answer(
        &at(&format!("{dir}/maven-metadata.xml")),
        FakeAnswer::Body(with_junk),
    );
    // (A metadata document is kept for a moment: a different directory shows the second answer.)
    let other = "org/demo/snap2/1.0-SNAPSHOT";
    pom_at(
        &h,
        other,
        "snap2-1.0-20250101.120000-1",
        "org.demo",
        "snap2",
        "1.0-SNAPSHOT",
        OLD,
    );
    h.registry.answer(
        &at(&format!("{other}/maven-metadata.xml")),
        FakeAnswer::Body(
            maven::snapshot_metadata("org.demo", "snap2", "1.0-SNAPSHOT", &builds).replace(
                "<snapshotVersions>\n",
                "<snapshotVersions>\n        <snapshotVersion>\n          <extension>jar</extension>\n          <value>1.0-SNAPSHOT</value>\n        </snapshotVersion>\n        <snapshotVersion>\n          <extension>jar</extension>\n          <value>junk</value>\n        </snapshotVersion>\n        <snapshotVersion>\n          <extension>jar</extension>\n          <value></value>\n        </snapshotVersion>\n",
            ),
        ),
    );
    let (status, body) = text_of(&h, &format!("/maven/{other}/maven-metadata.xml")).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<value>1.0-SNAPSHOT</value>")
            && body.contains("<value>1.0-20250101.120000-1</value>")
            && !body.contains("junk")
            && body.contains("<value></value>"),
        "the literal snapshot name and an empty value are kept, junk is cut: {body}"
    );
    h.server.shutdown().await;
}

const CATALOG_ENTRY: &str = "    <archetype>\n      <groupId>org.demo</groupId>\n      <artifactId>arch</artifactId>\n      <version>1.0</version>\n    </archetype>\n";

fn catalog(entries: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<archetype-catalog>\n  <archetypes>\n{entries}  </archetypes>\n</archetype-catalog>\n"
    )
}

#[tokio::test]
async fn an_archetype_catalog_is_read_strictly_and_its_sidecars_follow_the_filtered_document() {
    for (what, body, status) in [
        ("not xml", Some("<archetype-catalog>"), 502),
        ("the wrong root", Some("<metadata/>"), 502),
        ("no catalog", None, 404),
    ] {
        let h = harness(0).await;
        let answer = body.map_or(FakeAnswer::Missing, |body| {
            FakeAnswer::Body(body.to_owned())
        });
        h.registry.answer(&at("archetype-catalog.xml"), answer);
        assert_eq!(
            text_of(&h, "/maven/archetype-catalog.xml").await.0,
            status,
            "{what}"
        );
        h.server.shutdown().await;
    }
    let h = harness(0).await;
    let path = at("archetype-catalog.xml");
    // An entry that names no coordinates is dropped; a catalog that needed no change keeps its signature and checksum.
    let clean = catalog(CATALOG_ENTRY);
    h.registry.answer(&path, FakeAnswer::Body(clean.clone()));
    h.registry.answer(
        &at("archetype-catalog.xml.asc"),
        FakeAnswer::Body("signature".to_owned()),
    );
    h.registry.answer(
        &at("archetype-catalog.xml.asc.sha1"),
        FakeAnswer::Body("signature-sum".to_owned()),
    );
    assert_eq!(
        text_of(&h, "/maven/archetype-catalog.xml").await,
        (200, clean.clone())
    );
    assert_eq!(
        text_of(&h, "/maven/archetype-catalog.xml.asc").await,
        (200, "signature".to_owned())
    );
    assert_eq!(
        text_of(&h, "/maven/archetype-catalog.xml.asc.sha1").await,
        (200, "signature-sum".to_owned())
    );
    let sum = maven_sha1(clean.as_bytes());
    assert_eq!(
        text_of(&h, "/maven/archetype-catalog.xml.sha1").await,
        (200, sum)
    );
    h.server.shutdown().await;

    // A catalog that was changed has no valid signature any more: it is not served.
    let h = harness(0).await;
    let nameless = "    <archetype>\n      <version>1.0</version>\n    </archetype>\n";
    h.registry.answer(
        &at("archetype-catalog.xml"),
        FakeAnswer::Body(catalog(&format!("{CATALOG_ENTRY}{nameless}"))),
    );
    h.registry.answer(
        &at("archetype-catalog.xml.asc"),
        FakeAnswer::Body("signature".to_owned()),
    );
    let (status, body) = text_of(&h, "/maven/archetype-catalog.xml").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body,
        catalog(CATALOG_ENTRY),
        "the nameless entry is dropped"
    );
    assert_eq!(text_of(&h, "/maven/archetype-catalog.xml.asc").await.0, 404);
    let (status, sum) = text_of(&h, "/maven/archetype-catalog.xml.sha1").await;
    assert_eq!(
        (status, sum),
        (200, maven_sha1(catalog(CATALOG_ENTRY).as_bytes()))
    );
    h.server.shutdown().await;
}

fn maven_sha1(body: &[u8]) -> String {
    maven::sha1_hex(body)
}

/// A pom for a version the repository dates `YOUNG` holds the version's jar while the cooldown runs.
#[tokio::test]
async fn a_young_version_is_held_and_an_old_one_served() {
    let h = harness(7 * DAY).await;
    serve_version(&h.registry, "org.demo", "lib", "1.0", Some(OLD));
    serve_version(&h.registry, "org.demo", "lib", "2.0", Some(YOUNG));
    h.registry.answer(
        &at("org/demo/lib/maven-metadata.xml"),
        FakeAnswer::Body(metadata("org.demo", "lib", "2.0", "2.0", &["1.0", "2.0"])),
    );
    assert_eq!(
        text_of(&h, "/maven/org/demo/lib/1.0/lib-1.0.jar").await.0,
        200
    );
    assert_eq!(
        text_of(&h, "/maven/org/demo/lib/2.0/lib-2.0.jar").await.0,
        403
    );
    let (_, listing) = text_of(&h, "/maven/org/demo/lib/maven-metadata.xml").await;
    assert!(listing.contains("<release>1.0</release>"), "{listing}");
    h.server.shutdown().await;
}

/// A catalog is a valid document and still no metadata: at a metadata path it is refused.
#[tokio::test]
async fn an_archetype_catalog_served_as_metadata_is_a_502() {
    let h = harness(0).await;
    h.registry.answer(
        &at("org/demo/lib/maven-metadata.xml"),
        FakeAnswer::Body(catalog(CATALOG_ENTRY)),
    );
    assert_eq!(
        text_of(&h, "/maven/org/demo/lib/maven-metadata.xml")
            .await
            .0,
        502
    );
    h.server.shutdown().await;
}

/// A jar with no POM is dated by when it was first seen: held for the cooldown from then on.
#[tokio::test]
async fn a_bare_jar_waits_its_cooldown_from_first_sight() {
    let h = harness(DAY).await;
    h.registry.answer(
        &at("org/demo/bare/1.0/bare-1.0.jar"),
        FakeAnswer::Bytes(maven::jar("bare", "1.0")),
    );
    assert_eq!(
        text_of(&h, "/maven/org/demo/bare/1.0/bare-1.0.jar").await.0,
        403
    );
    // The second request finds the row the first made.
    assert_eq!(
        text_of(&h, "/maven/org/demo/bare/1.0/bare-1.0.jar").await.0,
        403
    );
    h.server.shutdown().await;
}

/// A listed version whose POM cannot be read is left out of the listing; its neighbours are listed.
#[tokio::test]
async fn a_version_whose_pom_fails_is_withheld_and_the_others_are_listed() {
    let h = harness(DAY).await;
    serve_version(&h.registry, "org.demo", "lib", "1.0", Some(OLD));
    h.registry.answer(
        &at("org/demo/lib/2.0/lib-2.0.pom"),
        FakeAnswer::Fail(UpstreamError::Status(503)),
    );
    h.registry.answer(
        &at("org/demo/lib/maven-metadata.xml"),
        FakeAnswer::Body(metadata("org.demo", "lib", "2.0", "2.0", &["1.0", "2.0"])),
    );
    let (status, body) = text_of(&h, "/maven/org/demo/lib/maven-metadata.xml").await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<version>1.0</version>") && !body.contains("<version>2.0</version>"),
        "{body}"
    );
    h.server.shutdown().await;
}
