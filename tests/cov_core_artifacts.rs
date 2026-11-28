//! Coverage group `core`: the artifact download's refusals that a well-behaved registry
//! never provokes (an oversize or mis-declared body, bytes that change under a pin).
//! Metadata comes from the shared `FakeRegistry`; the artifact body from a scripted transport.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use common::{
    FakeAnswer, FakeRegistry, TestClock, TestServer, config_with_open_blocklist, fake_origins,
    npm_artifact_upstream_path, npm_tarball_url, npm_upstream_path,
};
use probation::upstream::{
    ArtifactBody, ArtifactRequest, MetadataRequest, MetadataResponse, Transport, UpstreamError,
};
use serde_json::json;

const WIDGET: &str = "scripted-widget";
const FILENAME: &str = "scripted-widget-1.0.0.tgz";
const NOW: &str = "2026-04-06T12:00:00Z";

/// What the next artifact request is answered with.
#[derive(Clone)]
struct Script {
    declared_length: Option<u64>,
    chunks: Vec<Vec<u8>>,
}

struct Scripted {
    registry: Arc<FakeRegistry>,
    script: Mutex<Script>,
}

#[async_trait]
impl Transport for Scripted {
    async fn fetch_metadata(
        &self,
        req: MetadataRequest,
    ) -> Result<MetadataResponse, UpstreamError> {
        self.registry.fetch_metadata(req).await
    }

    async fn open_artifact(&self, _req: ArtifactRequest) -> Result<ArtifactBody, UpstreamError> {
        let script = self.script.lock().unwrap().clone();
        let chunks: Vec<Result<Bytes, UpstreamError>> = script
            .chunks
            .into_iter()
            .map(|chunk| Ok(Bytes::from(chunk)))
            .collect();
        Ok(ArtifactBody {
            declared_length: script.declared_length,
            stream: Box::pin(futures_util::stream::iter(chunks)),
        })
    }
}

struct Harness {
    server: TestServer,
    transport: Arc<Scripted>,
    clock: Arc<TestClock>,
}

/// A widget advertising no digest, so only the declared length, the cap and the pins judge its bytes.
async fn harness(max_artifact_bytes: u64, script: Script) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_with_open_blocklist(dir.path());
    config.max_artifact_bytes = std::num::NonZeroU64::new(max_artifact_bytes).unwrap();
    let registry = FakeRegistry::new();
    let document = json!({
        "name": WIDGET,
        "dist-tags": {"latest": "1.0.0"},
        "versions": {"1.0.0": {
            "name": WIDGET, "version": "1.0.0",
            "dist": {"tarball": npm_tarball_url(WIDGET, FILENAME)},
        }},
        "time": {"1.0.0": "2026-04-01T00:00:00Z"},
    });
    registry.answer(
        &npm_upstream_path(WIDGET),
        FakeAnswer::Body(document.to_string()),
    );
    registry.answer(
        &npm_artifact_upstream_path(WIDGET, FILENAME),
        FakeAnswer::Missing,
    );
    let transport = Arc::new(Scripted {
        registry,
        script: Mutex::new(script),
    });
    let clock = TestClock::at_rfc3339(NOW);
    let server = TestServer::start_with_upstream(
        config,
        clock.shared(),
        Arc::clone(&transport) as Arc<dyn Transport>,
        fake_origins(),
    )
    .await;
    Harness {
        server,
        transport,
        clock,
    }
}

impl Harness {
    async fn artifact_path(&self) -> String {
        let document = self.server.json(&format!("/npm/{WIDGET}")).await;
        common::artifact_path(&document, "1.0.0")
    }

    fn set(&self, script: Script) {
        *self.transport.script.lock().unwrap() = script;
    }
}

fn whole(bytes: &[u8]) -> Script {
    Script {
        declared_length: Some(bytes.len() as u64),
        chunks: vec![bytes.to_vec()],
    }
}

/// An upstream that admits a body longer than the largest artifact the firewall will take is refused
/// before a byte is read, as invalid upstream behaviour (502), and nothing is cached.
#[tokio::test]
async fn a_declared_length_over_the_cap_is_refused_before_reading() {
    let h = harness(
        100,
        Script {
            declared_length: Some(1_000),
            chunks: vec![vec![7; 1_000]],
        },
    )
    .await;
    let path = h.artifact_path().await;

    assert_eq!(h.server.status(&path).await, 502);
    assert_eq!(
        h.server.status(&path).await,
        502,
        "and not remembered as a hit"
    );
}

/// A body that does not declare its length is still counted: the stream that crosses the cap is refused.
#[tokio::test]
async fn an_undeclared_body_that_grows_past_the_cap_is_refused() {
    let h = harness(
        100,
        Script {
            declared_length: None,
            chunks: vec![vec![1; 60], vec![2; 60]],
        },
    )
    .await;
    let path = h.artifact_path().await;

    assert_eq!(h.server.status(&path).await, 502);
}

/// Upstream says 10 bytes and sends 12: the transfer is an integrity failure (502), not a short success.
#[tokio::test]
async fn a_body_that_disagrees_with_its_declared_length_is_an_integrity_failure() {
    let h = harness(
        1 << 20,
        Script {
            declared_length: Some(10),
            chunks: vec![vec![3; 12]],
        },
    )
    .await;
    let path = h.artifact_path().await;

    assert_eq!(h.server.status(&path).await, 502);
}

/// The first download pins the reference's digests. When the cached bytes are lost and upstream then
/// serves different bytes under the same reference, the second download conflicts with the pin and is
/// refused; the original bytes are served again once upstream returns to them.
#[tokio::test]
async fn different_bytes_under_a_pinned_reference_are_refused() {
    let first = b"the first and only genuine bytes".to_vec();
    let h = harness(1 << 20, whole(&first)).await;
    let path = h.artifact_path().await;
    let response = h.server.get(&path).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().as_ref(), first.as_slice());

    let objects = h
        .server
        .app()
        .config
        .data_dir
        .join("content")
        .join("objects");
    std::fs::remove_dir_all(&objects).unwrap();
    h.set(whole(b"a different artifact under the same name"));
    assert_eq!(
        h.server.status(&path).await,
        502,
        "the pinned digests no longer match what upstream now sends"
    );

    h.set(whole(&first));
    let again = h.server.get(&path).await;
    assert_eq!(again.status(), 200);
    assert_eq!(again.bytes().await.unwrap().as_ref(), first.as_slice());
}

/// A cached file whose size no longer matches its mapping is not trusted: the mapping is dropped, the
/// stale file removed and the bytes fetched and verified again.
#[tokio::test]
async fn a_cached_file_of_the_wrong_size_is_refetched() {
    let genuine = b"genuine artifact bytes".to_vec();
    let h = harness(1 << 20, whole(&genuine)).await;
    let path = h.artifact_path().await;
    assert_eq!(h.server.status(&path).await, 200);

    let objects = h
        .server
        .app()
        .config
        .data_dir
        .join("content")
        .join("objects");
    let mut cached = Vec::new();
    for fan in std::fs::read_dir(&objects).unwrap().flatten() {
        cached.extend(
            std::fs::read_dir(fan.path())
                .unwrap()
                .flatten()
                .map(|e| e.path()),
        );
    }
    assert_eq!(cached.len(), 1, "one verified file is cached");
    std::fs::write(&cached[0], b"short").unwrap();

    let again = h.server.get(&path).await;
    assert_eq!(again.status(), 200);
    assert_eq!(again.bytes().await.unwrap().as_ref(), genuine.as_slice());
    assert_eq!(
        std::fs::read(&cached[0]).unwrap(),
        genuine,
        "the cache holds the verified bytes again"
    );
}

/// A reference that upstream's current metadata no longer lists is not served from what an earlier
/// listing created.
#[tokio::test]
async fn a_reference_the_current_snapshot_no_longer_advertises_is_refused() {
    let h = harness(1 << 20, whole(b"bytes")).await;
    let path = h.artifact_path().await;
    assert_eq!(h.server.status(&path).await, 200);

    let withdrawn = json!({
        "name": WIDGET,
        "dist-tags": {},
        "versions": {},
        "time": {},
    });
    h.transport.registry.answer(
        &npm_upstream_path(WIDGET),
        FakeAnswer::Body(withdrawn.to_string()),
    );
    h.clock.advance_seconds(3_600);

    assert_eq!(h.server.status(&path).await, 404);
}

/// The decision a request would get before any byte is fetched: the reference must be the registry's,
/// the ecosystem's and the filename's own, and a policy must be in force.
#[tokio::test]
async fn preflight_names_the_reference_it_checks_and_needs_a_policy_in_force() {
    use probation::artifacts::preflight;
    use probation::http::error::ApiError;
    use probation::policy::Ecosystem;
    use probation::store::rows::ReferenceId;

    let h = harness(1 << 20, whole(b"bytes")).await;
    let path = h.artifact_path().await;
    let id = ReferenceId::parse_hex(path.split('/').nth(3).expect("a reference id")).unwrap();
    let app = h.server.app();

    let row = preflight(&app, None, Ecosystem::Npm, 0, id, FILENAME)
        .await
        .expect("the reference as advertised is allowed");
    assert_eq!(row.reference.filename, FILENAME);
    for (ecosystem, registry, filename) in [
        (Ecosystem::Npm, 0, "another-1.0.0.tgz"),
        (Ecosystem::Npm, 9, FILENAME),
        (Ecosystem::PyPi, 0, FILENAME),
    ] {
        let refused = preflight(&app, None, ecosystem, registry, id, filename).await;
        assert!(
            matches!(refused, Err(ApiError::NotFound)),
            "{ecosystem:?} {registry} {filename}: {refused:?}"
        );
    }

    // The blocklist in force is valid until 2099; a policy that has expired judges nothing.
    h.clock.advance_seconds(100 * 365 * 86_400);
    let expired = preflight(&app, None, Ecosystem::Npm, 0, id, FILENAME).await;
    assert!(
        matches!(expired, Err(ApiError::PolicyUnavailable)),
        "{expired:?}"
    );
}

/// The store refuses what it cannot represent, and says which row it could not write: digests for a
/// reference that does not exist, and a size past what an INTEGER column holds, for pins and for content.
#[tokio::test]
async fn the_store_refuses_pins_and_content_it_cannot_represent() {
    use probation::artifacts::content::ContentKey;
    use probation::store::StoreError;
    use probation::store::rows::ReferenceId;

    let h = harness(1 << 20, whole(b"bytes")).await;
    let path = h.artifact_path().await;
    let known = ReferenceId::parse_hex(path.split('/').nth(3).unwrap()).unwrap();
    let store = h.server.app().store().clone();

    let ghost = ReferenceId::parse_hex(&"cd".repeat(32)).unwrap();
    let missing = store
        .pin_computed_digests(ghost, [1; 32], [2; 64], 5)
        .await
        .unwrap_err();
    assert!(
        matches!(&missing, StoreError::Corrupt(why) if why.contains("no artifact reference")),
        "{missing:?}"
    );
    let oversize = store
        .pin_computed_digests(known, [1; 32], [2; 64], u64::MAX)
        .await
        .unwrap_err();
    assert!(
        matches!(&oversize, StoreError::Corrupt(why) if why.contains("cannot be stored")),
        "{oversize:?}"
    );
    let published = store
        .publish_content(
            ContentKey::from_sha256([3; 32]),
            [2; 64],
            u64::MAX,
            known,
            1,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&published, StoreError::Corrupt(why) if why.contains("cannot be stored")),
        "{published:?}"
    );
    let row = store.get_reference(known).await.unwrap().unwrap();
    assert_eq!(row.pinned_sha256, None, "a refused pin leaves no trace");
    assert_eq!(row.content_key, None);
}

/// A second firewall on a data directory another one holds is refused by name, not left to corrupt it.
#[tokio::test]
async fn a_second_start_on_a_held_data_directory_is_refused() {
    use probation::AppDeps;
    use probation::upstream::OriginSet;

    let h = harness(1 << 20, whole(b"x")).await;
    let mut config = h.server.app().config.clone();
    config.listen = "127.0.0.1:0".parse().unwrap();
    let origins = OriginSet::configured(&config);
    let refused = probation::App::start(AppDeps {
        config,
        clock: h.clock.shared(),
        transport: Arc::clone(&h.transport) as Arc<dyn Transport>,
        origins,
        osv_client: probation::osv::unreachable_client(),
        osv_base_url: Some(probation::osv::unreachable_base_url()),
        osv_server_origin_override: None,
    })
    .await
    .err()
    .expect("the directory is held");
    assert!(
        matches!(refused, probation::StartupError::DataDir(_)),
        "{refused:?}"
    );
    assert!(refused.to_string().contains("lock"), "{refused}");
}
