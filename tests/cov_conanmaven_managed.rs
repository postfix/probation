//! Coverage group `conanmaven`: the certificate-managed firewall (a key per request, a fake management server) reading the
//! Conan and Maven families. What a policy blocks outright, a hold, and a key's own login/search answers: each is answered with
//! its reason and recorded as a refusal for the key.
mod common;

use common::conan::{self, at as conan_at, base, search_doc, serve_recipe};
use common::maven::{self, at as maven_at, serve_version};
use common::sync::{FakeSyncServer, PLATFORM, key, org};
use common::{
    FakeAnswer, FakeRegistry, Gate, TestClock, TestServer, config_with_open_blocklist, fake_origins,
};
use probation::upstream::Transport;
use probation_policy::{Block, Ecosystem, Layer, LayerKind, OsvSetting};
use std::sync::Arc;
use url::Url;

const OLD: &str = "2025-01-01T00:00:00Z";
const YOUNG: &str = "2026-04-05T12:00:00Z";
const R1: &str = "aaaa0000000000000000000000000001";
const R2: &str = "bbbb0000000000000000000000000002";

struct M {
    server: TestServer,
    registry: Arc<FakeRegistry>,
    key: String,
    /// One key per organisation: the first is `key`.
    keys: Vec<String>,
    _dir: tempfile::TempDir,
    sync: FakeSyncServer,
    _osv: Option<wiremock::MockServer>,
}

async fn managed(freeze: u64, blocks: Vec<Block>) -> M {
    managed_orgs(freeze, blocks, 1).await
}

/// `orgs` organisations (ids 10, 11, ...), each with one key and an empty layer of its own under the platform's.
async fn managed_orgs(freeze: u64, blocks: Vec<Block>, orgs: u32) -> M {
    managed_full(freeze, blocks, orgs, &[]).await
}

/// A managed firewall whose policy enforces OSV, with an OSV that flags each `(name, version)` of `flagged` (none: OSV off).
async fn managed_full(freeze: u64, blocks: Vec<Block>, orgs: u32, flagged: &[(&str, &str)]) -> M {
    let osv = if flagged.is_empty() {
        None
    } else {
        Some(common::osv_flagging(flagged).await)
    };
    let sync = FakeSyncServer::start().await;
    sync.layer(
        PLATFORM,
        Layer {
            freeze_seconds: Some(freeze),
            osv: Some(if osv.is_some() {
                OsvSetting::On
            } else {
                OsvSetting::Off
            }),
            blocks,
            ..Layer::empty(LayerKind::Platform)
        },
    );
    let mut keys = Vec::new();
    for n in 0..orgs {
        sync.layer(org(10 + n), Layer::empty(LayerKind::Org));
        let key = key(1 + n);
        sync.known_key(&key, &[PLATFORM, org(10 + n)]);
        keys.push(key);
    }
    let key = keys[0].clone();
    let registry = FakeRegistry::new();
    let dir = tempfile::tempdir().unwrap();
    let config = sync.managed(config_with_open_blocklist(dir.path()));
    let origins = fake_origins()
        .with_conan(
            Url::parse(conan::REMOTE).unwrap(),
            Url::parse(conan::PUBLISH).unwrap(),
        )
        .with_maven(
            Url::parse(maven::REPO).unwrap(),
            Url::parse(maven::PUBLISH).unwrap(),
        );
    let clock = TestClock::at_rfc3339("2026-04-06T12:00:00Z").shared();
    let transport = Arc::clone(&registry) as Arc<dyn Transport>;
    let (server, osv) = match osv {
        Some((url, mock)) => (
            TestServer::start_with_upstream_and_osv(
                config,
                clock,
                transport,
                origins,
                reqwest::Client::new(),
                url,
            )
            .await,
            Some(mock),
        ),
        None => (
            TestServer::start_with_upstream(config, clock, transport, origins).await,
            None,
        ),
    };
    M {
        server,
        registry,
        key,
        keys,
        _dir: dir,
        sync,
        _osv: osv,
    }
}

impl M {
    async fn get(&self, path: &str) -> (u16, String) {
        self.get_as(path, &format!("Bearer {}", self.key)).await
    }

    async fn get_as(&self, path: &str, authorization: &str) -> (u16, String) {
        let response = reqwest::Client::new()
            .get(self.server.url(path))
            .header("authorization", authorization)
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }
}

fn package_block(ecosystem: Ecosystem, name: &str) -> Block {
    Block::Package {
        ecosystem,
        name: name.to_owned(),
        reason: Some("malware".into()),
    }
}

fn version_block(ecosystem: Ecosystem, name: &str, version: &str) -> Block {
    Block::Version {
        ecosystem,
        name: name.to_owned(),
        version: version.to_owned(),
        reason: Some("malware".into()),
    }
}

#[tokio::test]
async fn a_blocked_conan_package_is_refused_before_the_remote_is_asked() {
    let m = managed(0, vec![package_block(Ecosystem::Conan, "evil")]).await;
    serve_recipe(&m.registry, "evil", "1.0", &[(R1, OLD)]);
    for path in [
        format!(
            "/conan/v2/conans/{}/revisions",
            base("evil", "1.0").trim_start_matches("v2/conans/")
        ),
        format!(
            "/conan/v2/conans/{}/latest",
            base("evil", "1.0").trim_start_matches("v2/conans/")
        ),
    ] {
        let (status, body) = m.get(&path).await;
        assert_eq!(status, 403, "{path}: {body}");
    }
    assert!(
        m.registry.calls().is_empty(),
        "nothing was asked of the remote: {:?}",
        m.registry.calls()
    );
    // A package the policy does not name is served by the same key.
    serve_recipe(&m.registry, "fine", "1.0", &[(R1, OLD)]);
    let (status, body) = m.get("/conan/v2/conans/fine/1.0/_/_/revisions").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(R1), "{body}");
    m.server.shutdown().await;
}

#[tokio::test]
async fn a_blocked_conan_version_file_is_refused_with_its_reason() {
    let m = managed(0, vec![version_block(Ecosystem::Conan, "lib", "1.0")]).await;
    serve_recipe(&m.registry, "lib", "1.0", &[(R1, OLD)]);
    let (status, body) = m
        .get(&format!(
            "/conan/v2/conans/lib/1.0/_/_/revisions/{R1}/files/conan_export.tgz"
        ))
        .await;
    assert_eq!(status, 403, "{body}");
    let (status, _) = m.get("/conan/v2/conans/lib/1.0/_/_/revisions").await;
    assert_eq!(
        status, 403,
        "a version a policy blocks has no listing either"
    );
    m.server.shutdown().await;
}

#[tokio::test]
async fn a_held_conan_revision_file_is_refused_until_its_cooldown_ends() {
    let m = managed(7 * 86_400, vec![]).await;
    serve_recipe(&m.registry, "lib", "2.0", &[(R2, YOUNG), (R1, OLD)]);
    let held = format!("/conan/v2/conans/lib/2.0/_/_/revisions/{R2}/files/conan_export.tgz");
    let (status, body) = m.get(&held).await;
    assert_eq!(status, 403, "{body}");
    let ok = format!("/conan/v2/conans/lib/2.0/_/_/revisions/{R1}/files/conan_export.tgz");
    let (status, _) = m.get(&ok).await;
    assert_eq!(status, 200);
    // Only the old revision is listed.
    let (status, listing) = m.get("/conan/v2/conans/lib/2.0/_/_/revisions").await;
    assert_eq!(status, 200);
    assert!(listing.contains(R1) && !listing.contains(R2), "{listing}");
    m.server.shutdown().await;
}

#[tokio::test]
async fn a_conan_list_with_nothing_allowed_answers_why() {
    let m = managed(7 * 86_400, vec![]).await;
    serve_recipe(&m.registry, "lib", "3.0", &[(R2, YOUNG)]);
    let (status, body) = m.get("/conan/v2/conans/lib/3.0/_/_/revisions").await;
    assert_eq!(status, 403, "{body}");
    let (status, body) = m.get("/conan/v2/conans/lib/3.0/_/_/latest").await;
    assert_eq!(status, 403, "{body}");
    m.server.shutdown().await;
}

/// A certificate-managed firewall answers a login with the key that was presented, and a credential check with an empty 200.
#[tokio::test]
async fn a_managed_conan_login_returns_the_presented_key() {
    let m = managed(0, vec![]).await;
    let bearer = format!("Bearer {}", m.key);
    let (status, body) = m.get_as("/conan/v2/users/authenticate", &bearer).await;
    assert_eq!((status, body.as_str()), (200, m.key.as_str()));
    let (status, body) = m.get_as("/conan/v2/users/check_credentials", &bearer).await;
    assert_eq!((status, body.as_str()), (200, ""));
    // The password of a Basic credential is the key too.
    let basic = format!("Basic {}", common::sync::base64(format!("me:{}", m.key)));
    let (status, body) = m.get_as("/conan/v2/users/authenticate", &basic).await;
    assert_eq!((status, body.as_str()), (200, m.key.as_str()));
    assert!(m.registry.calls().is_empty(), "the remote is never asked");
    m.server.shutdown().await;
}

/// A search is answered under the policy it was decided by; with a key whose policy is unchanged it stands.
#[tokio::test]
async fn a_managed_conan_search_lists_what_the_key_may_install() {
    let m = managed(7 * 86_400, vec![package_block(Ecosystem::Conan, "evil")]).await;
    serve_recipe(&m.registry, "old", "1.0", &[(R1, OLD)]);
    serve_recipe(&m.registry, "young", "1.0", &[(R2, YOUNG)]);
    serve_recipe(&m.registry, "evil", "1.0", &[(R1, OLD)]);
    m.registry.answer(
        &conan_at("v2/conans/search"),
        FakeAnswer::Body(search_doc(&[
            "old/1.0@_/_",
            "young/1.0@_/_",
            "evil/1.0@_/_",
        ])),
    );
    let (status, body) = m.get("/conan/v2/conans/search?q=*").await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("old/1.0") && !body.contains("young/1.0") && !body.contains("evil/1.0"),
        "{body}"
    );
    m.server.shutdown().await;
}

#[tokio::test]
async fn a_blocked_maven_artifact_is_refused_for_every_file_and_listing() {
    let m = managed(0, vec![package_block(Ecosystem::Maven, "org.evil:bad")]).await;
    serve_version(&m.registry, "org.evil", "bad", "1.0", Some(OLD));
    m.registry.answer(
        &maven_at("org/evil/bad/maven-metadata.xml"),
        FakeAnswer::Body(maven::metadata("org.evil", "bad", "1.0", "1.0", &["1.0"])),
    );
    let (status, body) = m.get("/maven/org/evil/bad/1.0/bad-1.0.jar").await;
    assert_eq!(status, 403, "{body}");
    let (status, body) = m.get("/maven/org/evil/bad/maven-metadata.xml").await;
    assert_eq!(status, 403, "{body}");
    serve_version(&m.registry, "org.fine", "ok", "1.0", Some(OLD));
    let (status, _) = m.get("/maven/org/fine/ok/1.0/ok-1.0.jar").await;
    assert_eq!(status, 200);
    m.server.shutdown().await;
}

#[tokio::test]
async fn a_blocked_maven_version_is_dropped_from_metadata_and_refused_as_a_file() {
    let m = managed(
        0,
        vec![
            version_block(Ecosystem::Maven, "org.demo:lib", "2.0"),
            version_block(Ecosystem::Maven, "org.demo:lib2", "2.0"),
        ],
    )
    .await;
    serve_version(&m.registry, "org.demo", "lib", "1.0", Some(OLD));
    serve_version(&m.registry, "org.demo", "lib", "2.0", Some(OLD));
    m.registry.answer(
        &maven_at("org/demo/lib/maven-metadata.xml"),
        FakeAnswer::Body(maven::metadata(
            "org.demo",
            "lib",
            "2.0",
            "2.0",
            &["1.0", "2.0"],
        )),
    );
    let (status, body) = m.get("/maven/org/demo/lib/maven-metadata.xml").await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("<version>1.0</version>") && !body.contains("<version>2.0</version>"),
        "{body}"
    );
    let (status, _) = m.get("/maven/org/demo/lib/2.0/lib-2.0.jar").await;
    assert_eq!(status, 403);
    // Every version blocked: the document stays well formed and names none.
    m.registry.answer(
        &maven_at("org/demo/lib2/maven-metadata.xml"),
        FakeAnswer::Body(maven::metadata("org.demo", "lib2", "2.0", "2.0", &["2.0"])),
    );
    let (status, body) = m.get("/maven/org/demo/lib2/maven-metadata.xml").await;
    assert_eq!(status, 200, "{body}");
    assert!(
        !body.contains("<version>"),
        "no version is left to list: {body}"
    );
    m.server.shutdown().await;
}

#[tokio::test]
async fn a_held_maven_file_is_refused_for_a_managed_key() {
    let m = managed(7 * 86_400, vec![]).await;
    serve_version(&m.registry, "org.demo", "held", "1.0", Some(YOUNG));
    let (status, body) = m.get("/maven/org/demo/held/1.0/held-1.0.jar").await;
    assert_eq!(status, 403, "{body}");
    m.server.shutdown().await;
}

fn judged_reference() -> String {
    search_doc(&["slow/1.0@_/_"])
}

/// A search holds one of its registry's four search places and one of its owner's two; a caller that would take more than its half, or
/// the fifth place of the registry, is told to retry and holds nothing afterwards.
#[tokio::test]
async fn searches_are_bounded_per_owner_and_per_registry() {
    let m = managed_orgs(0, vec![], 3).await;
    serve_recipe(&m.registry, "slow", "1.0", &[(R1, OLD)]);
    let gate = Gate::new();
    m.registry.answer(
        &conan_at(&format!("{}/revisions", base("slow", "1.0"))),
        FakeAnswer::GatedMetadata {
            body: conan::revisions_doc(("reference", "slow/1.0@_/_"), &[(R1, Some(OLD))]),
            gate: Arc::clone(&gate),
        },
    );
    m.registry.answer(
        &conan_at("v2/conans/search"),
        FakeAnswer::Body(judged_reference()),
    );
    let searches = || {
        m.registry
            .calls()
            .iter()
            .filter(|url| url.path().ends_with("/v2/conans/search"))
            .count()
    };
    let url = m.server.url("/conan/v2/conans/search?q=*");
    let from = |key: &str| {
        let (url, key) = (url.clone(), key.to_owned());
        async move {
            reqwest::Client::new()
                .get(url)
                .bearer_auth(key)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    let held: Vec<_> = [0, 0, 1, 1]
        .into_iter()
        .map(|n| tokio::spawn(from(&m.keys[n])))
        .collect();
    common::wait_until(
        "four searches judging",
        std::time::Duration::from_secs(10),
        || searches() == 4,
    )
    .await;
    assert_eq!(from(&m.keys[0]).await, 503, "an owner holds two at most");
    assert_eq!(
        from(&m.keys[2]).await,
        503,
        "the registry holds four at most"
    );
    for _ in 0..8 {
        gate.release();
    }
    for held in held {
        assert_eq!(held.await.unwrap(), 200);
    }
    // Nothing is held any more: the third owner is served.
    assert_eq!(from(&m.keys[2]).await, 200);
    m.server.shutdown().await;
}

/// A search is judged for a long time: it stands only if the key's policy is still the one it was decided under. A change is applied
/// by deciding it again, so what the new policy blocks is not listed.
#[tokio::test]
async fn a_policy_published_while_a_managed_search_judges_is_applied_to_its_answer() {
    let m = managed(0, vec![]).await;
    serve_recipe(&m.registry, "slow", "1.0", &[(R1, OLD)]);
    serve_recipe(&m.registry, "evil", "1.0", &[(R1, OLD)]);
    let gate = Gate::new();
    m.registry.answer(
        &conan_at(&format!("{}/revisions", base("slow", "1.0"))),
        FakeAnswer::GatedMetadata {
            body: conan::revisions_doc(("reference", "slow/1.0@_/_"), &[(R1, Some(OLD))]),
            gate: Arc::clone(&gate),
        },
    );
    m.registry.answer(
        &conan_at("v2/conans/search"),
        FakeAnswer::Body(search_doc(&["slow/1.0@_/_", "evil/1.0@_/_"])),
    );
    let (url, key) = (m.server.url("/conan/v2/conans/search?q=*"), m.key.clone());
    let search = tokio::spawn(async move {
        let response = reqwest::Client::new()
            .get(url)
            .bearer_auth(key)
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    });
    gate.wait_until_reached().await;
    m.sync.edit_layer(
        PLATFORM,
        Layer {
            freeze_seconds: Some(0),
            osv: Some(OsvSetting::Off),
            blocks: vec![package_block(Ecosystem::Conan, "evil")],
            ..Layer::empty(LayerKind::Platform)
        },
    );
    let app = m.server.app();
    let managed = app.managed().unwrap();
    let request = probation_policy::api::ChangesRequest {
        since: managed.sync().cursor(),
        report: managed.report(probation_policy::api::Upstreams {
            npm: probation_policy::api::Reachability::Ok,
            pypi: probation_policy::api::Reachability::Ok,
            osv: probation_policy::api::Reachability::Ok,
            rubygems: None,
            cargo: None,
            go: None,
            nuget: None,
            maven: None,
            conan: None,
            oci: None,
        }),
        activity: vec![],
        activity_dropped: vec![],
    };
    managed.sync().fetch_changes(&request).await.unwrap();
    managed.after_answer().await;
    drop(app);
    for _ in 0..4 {
        gate.release();
    }
    let (status, body) = search.await.unwrap();
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("slow/1.0") && !body.contains("evil/1.0"),
        "{body}"
    );
    m.server.shutdown().await;
}

/// A revision list whose every revision OSV flags has nothing to offer: the answer says why, and the refusal is recorded for the key.
#[tokio::test]
async fn an_osv_flagged_conan_version_has_no_revision_to_list() {
    let m = managed_full(0, vec![], 1, &[("lib", "1.0")]).await;
    serve_recipe(&m.registry, "lib", "1.0", &[(R1, OLD)]);
    serve_recipe(&m.registry, "fine", "1.0", &[(R1, OLD)]);
    for path in [
        "/conan/v2/conans/lib/1.0/_/_/revisions",
        "/conan/v2/conans/lib/1.0/_/_/latest",
    ] {
        let (status, body) = m.get(path).await;
        assert_eq!(status, 403, "{path}: {body}");
    }
    let (status, body) = m.get("/conan/v2/conans/fine/1.0/_/_/revisions").await;
    assert_eq!(status, 200, "{body}");
    m.server.shutdown().await;
}

#[tokio::test]
async fn an_osv_flagged_maven_snapshot_build_has_nothing_to_offer() {
    let m = managed_full(0, vec![], 1, &[("org.demo:snap", "1.0-SNAPSHOT")]).await;
    let builds = ["20250101.120000-1"];
    m.registry.answer(
        &maven_at("org/demo/snap/1.0-SNAPSHOT/maven-metadata.xml"),
        FakeAnswer::Body(maven::snapshot_metadata(
            "org.demo",
            "snap",
            "1.0-SNAPSHOT",
            &builds,
        )),
    );
    m.registry.answer(
        &maven_at("org/demo/snap/1.0-SNAPSHOT/snap-1.0-20250101.120000-1.pom"),
        FakeAnswer::Dated {
            body: maven::pom("org.demo", "snap", "1.0-SNAPSHOT").into_bytes(),
            last_modified: maven::http_date(OLD),
        },
    );
    let (status, body) = m
        .get("/maven/org/demo/snap/1.0-SNAPSHOT/maven-metadata.xml")
        .await;
    assert_eq!(status, 403, "{body}");
    m.server.shutdown().await;
}
