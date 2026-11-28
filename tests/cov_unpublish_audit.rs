//! Coverage for the npm audit reply filter (`src/http/audit_filter.rs`): the advisory reply is rebuilt from the
//! versions the caller can currently see, never echoed from upstream.

mod common;

use common::{
    FakeAnswer, FakeRegistry, TestClock, TestServer, config_with_open_blocklist, fake_origins,
};
use probation::config::{FirewallToken, ServicePolicyConfig};
use probation::upstream::{
    ArtifactBody, ArtifactRequest, MetadataRequest, MetadataResponse, NamedReadRequest, Transport,
    UpstreamError,
};
use probation_policy::{Block, Layer, LayerKind, OsvSetting, PlaceRef, api::*};
use std::{
    num::NonZeroU64,
    sync::{Arc, Mutex},
};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Serves metadata from the fake registry and answers every audit POST with the body the test set.
struct AuditTransport {
    inner: Arc<FakeRegistry>,
    audit_body: Mutex<Vec<u8>>,
}

#[async_trait::async_trait]
impl Transport for AuditTransport {
    async fn fetch_metadata(
        &self,
        request: MetadataRequest,
    ) -> Result<MetadataResponse, UpstreamError> {
        self.inner.fetch_metadata(request).await
    }
    async fn fetch_named_read(
        &self,
        _request: NamedReadRequest,
    ) -> Result<bytes::Bytes, UpstreamError> {
        Ok(self.audit_body.lock().unwrap().clone().into())
    }
    async fn open_artifact(&self, request: ArtifactRequest) -> Result<ArtifactBody, UpstreamError> {
        self.inner.open_artifact(request).await
    }
}

fn snapshot(freeze_seconds: u64) -> ServicePolicySnapshot {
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
                layer: Layer {
                    freeze_seconds: Some(freeze_seconds),
                    osv: Some(OsvSetting::Off),
                    blocks: if place.kind == LayerKind::Org {
                        vec![Block::Package {
                            ecosystem: probation_policy::Ecosystem::Npm,
                            name: "banned".into(),
                            reason: None,
                        }]
                    } else {
                        vec![]
                    },
                    ..Layer::empty(place.kind)
                },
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

fn packument(name: &str, versions: &[(&str, &str)]) -> String {
    let mut vs = serde_json::Map::new();
    let mut time = serde_json::Map::new();
    for (v, published) in versions {
        vs.insert(
            (*v).into(),
            serde_json::json!({"name":name,"version":v,
                "dist":{"tarball":format!("https://npm.invalid/{name}/-/{name}-{v}.tgz"),
                "shasum":"0000000000000000000000000000000000000000"}}),
        );
        time.insert((*v).into(), (*published).into());
    }
    serde_json::json!({"name":name,"versions":vs,"time":time,
        "dist-tags":{"latest":versions[0].0}})
    .to_string()
}

struct Fixture {
    server: TestServer,
    transport: Arc<AuditTransport>,
    _dir: tempfile::TempDir,
    _policy: MockServer,
}

async fn setup(freeze_seconds: u64) -> Fixture {
    setup_capped(freeze_seconds, None).await
}

async fn setup_capped(freeze_seconds: u64, max_metadata_bytes: Option<u64>) -> Fixture {
    let policy = MockServer::start().await;
    Mock::given(wiremock::matchers::method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(snapshot(freeze_seconds)))
        .mount(&policy)
        .await;
    let registry = FakeRegistry::new();
    registry.answer(
        &common::npm_upstream_path("alpha"),
        FakeAnswer::Body(packument(
            "alpha",
            &[
                ("1.0.0", "2026-01-01T00:00:00Z"),
                ("2.0.0", "2026-01-02T00:00:00Z"),
            ],
        )),
    );
    registry.answer(
        &common::npm_upstream_path("beta"),
        FakeAnswer::Body(packument("beta", &[("1.0.0", "2026-01-01T00:00:00Z")])),
    );
    // The org layer blocks this package outright.
    registry.answer(
        &common::npm_upstream_path("banned"),
        FakeAnswer::Body(packument("banned", &[("1.0.0", "2026-01-01T00:00:00Z")])),
    );
    registry.answer(
        &common::npm_upstream_path("weird"),
        FakeAnswer::Body(
            packument("weird", &[("1.0.0", "2026-01-01T00:00:00Z")])
                .replace("\"1.0.0\":{", "\"not-a-version\":{"),
        ),
    );
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_with_open_blocklist(dir.path());
    if let Some(limit) = max_metadata_bytes {
        config.max_metadata_bytes = NonZeroU64::new(limit).unwrap();
    }
    config.service_policy = Some(ServicePolicyConfig {
        server_url: policy.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    });
    let transport = Arc::new(AuditTransport {
        inner: registry,
        audit_body: Mutex::new(b"{}".to_vec()),
    });
    let server = TestServer::start_with_upstream(
        config,
        TestClock::at_rfc3339("2026-04-06T12:00:00Z").shared(),
        transport.clone(),
        fake_origins(),
    )
    .await;
    Fixture {
        server,
        transport,
        _dir: dir,
        _policy: policy,
    }
}

/// POSTs the upstream reply `upstream` through the firewall and returns the status and body.
async fn audit(fx: &Fixture, quick: bool, upstream: &str) -> (u16, String) {
    *fx.transport.audit_body.lock().unwrap() = upstream.as_bytes().to_vec();
    let path = if quick {
        "/registry/npm/3/-/npm/v1/security/audits/quick"
    } else {
        "/registry/npm/3/-/npm/v1/security/advisories/bulk"
    };
    let response = reqwest::Client::new()
        .post(fx.server.url(path))
        .bearer_auth("owner")
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.text().await.unwrap())
}

fn advisory(range: &str, severity: &str) -> serde_json::Value {
    serde_json::json!({"vulnerable_versions":range,"severity":severity,"title":"upstream text"})
}

#[tokio::test]
async fn bulk_reply_lists_only_visible_affected_versions_with_fixed_text() {
    let fx = setup(0).await;
    let upstream = serde_json::json!({
        "alpha":[advisory("<2.0.0","high"), advisory(">=1.0.0","low")],
        "beta":[advisory(">=9.0.0","critical")],
    });
    let (status, body) = audit(&fx, false, &upstream.to_string()).await;
    assert_eq!(status, 200, "{body}");
    let got: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        got,
        serde_json::json!({"alpha":[
            {"id":1,"title":"Vulnerability in visible version","severity":"high","vulnerable_versions":"1.0.0"},
            {"id":2,"title":"Vulnerability in visible version","severity":"low","vulnerable_versions":"1.0.0 || 2.0.0"},
        ]}),
        "beta has no affected version and upstream's own title is never echoed"
    );
}

#[tokio::test]
async fn quick_reply_is_rebuilt_as_the_advisories_map() {
    let fx = setup(0).await;
    let upstream = serde_json::json!({"advisories":{
        "11": {"module_name":"alpha","vulnerable_versions":"2.0.0","severity":"moderate"},
        "12": {"module_name":"beta","vulnerable_versions":"<1.0.0","severity":"info"},
    }});
    let (status, body) = audit(&fx, true, &upstream.to_string()).await;
    assert_eq!(status, 200, "{body}");
    let got: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        got,
        serde_json::json!({"advisories":{"1":{"id":1,"module_name":"alpha",
            "title":"Vulnerability in visible version","severity":"moderate",
            "vulnerable_versions":"2.0.0"}}})
    );
}

#[tokio::test]
async fn quick_empty_vulnerabilities_reply_is_an_empty_advisory_map() {
    let fx = setup(0).await;
    let (status, body) = audit(&fx, true, r#"{"vulnerabilities":{}}"#).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, r#"{"advisories":{}}"#);
}

#[tokio::test]
async fn bulk_advisory_for_a_policy_blocked_package_is_dropped() {
    let fx = setup(0).await;
    let upstream = serde_json::json!({"banned":[advisory("*","critical")]});
    let (status, body) = audit(&fx, false, &upstream.to_string()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, "{}");
}

#[tokio::test]
async fn malformed_upstream_audit_replies_are_refused_as_invalid() {
    let fx = setup(0).await;
    let big = serde_json::json!(
        (0..1025)
            .map(|n| (format!("p{n}"), serde_json::json!([advisory("*", "low")])))
            .collect::<serde_json::Map<_, _>>()
    );
    let cases: Vec<(bool, String, &str)> = vec![
        (false, "not json".into(), "not json"),
        (false, "[]".into(), "bulk root is not an object"),
        (
            false,
            r#"{"alpha":"x"}"#.into(),
            "bulk items are not an array",
        ),
        (
            false,
            r#"{"Bad Name!":[{"vulnerable_versions":"*","severity":"low"}]}"#.into(),
            "invalid package name",
        ),
        (
            false,
            r#"{"alpha":[{"severity":"low"}]}"#.into(),
            "missing range",
        ),
        (
            false,
            r#"{"alpha":[{"vulnerable_versions":"not a range ((","severity":"low"}]}"#.into(),
            "unparsable range",
        ),
        (
            false,
            r#"{"alpha":[{"vulnerable_versions":"*","severity":"bogus"}]}"#.into(),
            "unknown severity",
        ),
        (
            false,
            r#"{"weird":[{"vulnerable_versions":"*","severity":"low"}]}"#.into(),
            "visible version is not semver",
        ),
        (false, big.to_string(), "more than 1024 distinct packages"),
        (
            true,
            r#"{"vulnerabilities":{"x":1}}"#.into(),
            "non-empty vulnerabilities",
        ),
        (
            true,
            r#"{"advisories":[]}"#.into(),
            "advisories is not an object",
        ),
        (
            true,
            r#"{"advisories":{"1":{"vulnerable_versions":"*","severity":"low"}}}"#.into(),
            "advisory without module_name",
        ),
        (
            true,
            r#"{}"#.into(),
            "neither advisories nor vulnerabilities",
        ),
        (true, "[1]".into(), "quick root is not an object"),
    ];
    for (quick, upstream, why) in cases {
        let (status, body) = audit(&fx, quick, &upstream).await;
        assert_eq!(status, 502, "{why}: {body}");
        assert!(body.contains("UPSTREAM_INVALID"), "{why}: {body}");
    }
}

#[tokio::test]
async fn comparison_budget_refuses_an_oversized_cross_product() {
    // 8193 advisories against alpha's 2 visible versions is 16386 comparisons, past the 8192 cap.
    let fx = setup(0).await;
    let items: Vec<_> = (0..4097).map(|_| advisory("*", "low")).collect();
    let (status, body) = audit(&fx, false, &serde_json::json!({"alpha": items}).to_string()).await;
    assert_eq!(status, 502, "{body}");
}

#[tokio::test]
async fn an_advisory_for_a_package_upstream_does_not_know_surfaces_not_found() {
    let fx = setup(0).await;
    let upstream = serde_json::json!({"unknown-package":[advisory("*", "low")]});
    let (status, body) = audit(&fx, false, &upstream.to_string()).await;
    assert_eq!(status, 404, "{body}");
}

#[tokio::test]
async fn upstream_reply_over_the_metadata_cap_is_refused() {
    let fx = setup_capped(0, Some(1024)).await;
    let items: Vec<_> = (0..40).map(|_| advisory("*", "low")).collect();
    let (status, body) = audit(&fx, false, &serde_json::json!({"beta": items}).to_string()).await;
    assert_eq!(status, 502, "{body}");
    assert!(body.contains("UPSTREAM_INVALID"), "{body}");
}

#[tokio::test]
async fn a_rebuilt_reply_that_outgrows_the_cap_is_refused() {
    // Each upstream item is short, but the rebuilt item carries a fixed title, so ten of them
    // fit under the cap on the way in and not on the way out.
    let fx = setup_capped(0, Some(1000)).await;
    let items: Vec<_> = (0..10).map(|_| advisory("*", "low")).collect();
    let upstream = serde_json::json!({"beta": items}).to_string();
    assert!(
        upstream.len() < 1000,
        "fixture: the reply fits on the way in"
    );
    let (status, body) = audit(&fx, false, &upstream).await;
    assert_eq!(status, 502, "{body}");
    assert!(body.contains("UPSTREAM_INVALID"), "{body}");
}
