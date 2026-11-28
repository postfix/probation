//! Coverage group `registry`: the explicit npm routes under a selected registry of a shared service
//! (`/registry/npm/{id}/...`). Named reads (search, audit, ping, whoami), forwarded actions (login, dist-tags, publish,
//! revisions), the version route, and a policy change between admission and release.
mod common;

use common::{
    FakeAnswer, FakeRegistry, TestClock, TestServer, config_with_open_blocklist, fake_origins,
    npm_upstream_path,
};
use probation::config::{Config, FirewallToken, ServicePolicyConfig};
use probation::upstream::{
    ActionRequest, ActionResponse, ArtifactBody, ArtifactRequest, MetadataRequest,
    MetadataResponse, NamedReadRequest, Transport, UpstreamError,
};
use probation_policy::{Layer, LayerKind, OsvSetting, PlaceRef, api::*};
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::io::AsyncReadExt;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

/// What the fake origin answers for one URL path.
#[derive(Clone)]
enum Answer {
    Bytes(Vec<u8>),
    Status(u16),
    Timeout,
    Broken,
}

/// An action answer: status, content type, body.
type Reply = (u16, Option<String>, String);

#[derive(Clone, Debug, PartialEq)]
struct Named {
    method: String,
    url: String,
    authorization: Option<String>,
    content_encoding: Option<&'static str>,
    body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
struct Sent {
    method: String,
    url: String,
    authorization: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

/// The serving policy snapshot, replaced by a test between admission and release.
struct Live(Arc<Mutex<ServicePolicySnapshot>>);

impl Respond for Live {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(self.0.lock().unwrap().clone())
    }
}

struct Upstream {
    metadata: Arc<FakeRegistry>,
    named: Mutex<HashMap<String, Answer>>,
    named_calls: Mutex<Vec<Named>>,
    actions: Mutex<HashMap<String, Reply>>,
    action_error: Mutex<Option<UpstreamError>>,
    sent: Mutex<Vec<Sent>>,
    /// Armed by a test: every upstream call publishes a changed policy before it answers (the service re-admits a request
    /// once or twice when that happens, so one change would be absorbed).
    swap: AtomicBool,
    clock: Arc<TestClock>,
    revision: AtomicU64,
    live: Arc<Mutex<ServicePolicySnapshot>>,
    app: Mutex<Weak<probation::App>>,
}

impl Upstream {
    async fn maybe_swap(&self) {
        if !self.swap.load(Ordering::SeqCst) {
            return;
        }
        // A day on, every cached document is stale again, so a re-admitted request asks upstream again too.
        self.clock.advance_seconds(86_400);
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut live = self.live.lock().unwrap();
            live.revision = revision;
            live.registries[0].trusted = !live.registries[0].trusted;
        }
        let app = self.app.lock().unwrap().upgrade().unwrap();
        app.service_policy().unwrap().sync_once().await.unwrap();
    }
}

#[async_trait::async_trait]
impl Transport for Upstream {
    async fn fetch_metadata(
        &self,
        request: MetadataRequest,
    ) -> Result<MetadataResponse, UpstreamError> {
        self.maybe_swap().await;
        self.metadata.fetch_metadata(request).await
    }
    async fn fetch_named_read(
        &self,
        request: NamedReadRequest,
    ) -> Result<bytes::Bytes, UpstreamError> {
        self.maybe_swap().await;
        self.named_calls.lock().unwrap().push(Named {
            method: request.method.to_string(),
            url: request.url.to_string(),
            authorization: request.authorization.clone(),
            content_encoding: request.content_encoding,
            body: request.body.to_vec(),
        });
        let answer = self.named.lock().unwrap().get(request.url.path()).cloned();
        match answer {
            Some(Answer::Bytes(bytes)) => Ok(bytes.into()),
            Some(Answer::Status(code)) => Err(UpstreamError::Status(code)),
            Some(Answer::Timeout) => Err(UpstreamError::Timeout),
            Some(Answer::Broken) | None => Err(UpstreamError::Transport("refused".into())),
        }
    }
    async fn send_action(
        &self,
        mut request: ActionRequest,
    ) -> Result<ActionResponse, UpstreamError> {
        self.maybe_swap().await;
        let mut body = Vec::new();
        request.body.read_to_end(&mut body).await.unwrap();
        self.sent.lock().unwrap().push(Sent {
            method: request.method.to_string(),
            url: request.url.to_string(),
            authorization: request.authorization.clone(),
            content_type: request.content_type.clone(),
            body,
        });
        if let Some(error) = self.action_error.lock().unwrap().take() {
            return Err(error);
        }
        let key = format!("{} {}", request.method, request.url.path());
        let (status, content_type, body) = self
            .actions
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .unwrap_or((200, None, "{}".to_owned()));
        Ok(ActionResponse {
            status,
            content_type,
            body: body.into(),
        })
    }
    async fn open_artifact(&self, request: ArtifactRequest) -> Result<ArtifactBody, UpstreamError> {
        self.metadata.open_artifact(request).await
    }
}

fn snapshot() -> ServicePolicySnapshot {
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
                    freeze_seconds: Some(0),
                    osv: Some(OsvSetting::Off),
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

fn packument(name: &str, version: &str, extra: serde_json::Value) -> String {
    let mut version_doc = serde_json::json!({
        "name": name, "version": version,
        "dist": {"tarball": format!("https://npm.invalid/{name}/-/{name}-{version}.tgz"),
                 "shasum": "0000000000000000000000000000000000000000"}
    });
    for (key, value) in extra.as_object().unwrap() {
        version_doc[key] = value.clone();
    }
    serde_json::json!({
        "name": name, "dist-tags": {"latest": version},
        "versions": {version: version_doc},
        "time": {version: "2026-01-01T00:00:00Z"}
    })
    .to_string()
}

struct Env {
    server: TestServer,
    up: Arc<Upstream>,
    _policy: MockServer,
    _dir: tempfile::TempDir,
}

async fn env() -> Env {
    env_with(|_| {}).await
}

async fn env_with(tune: impl FnOnce(&mut Config)) -> Env {
    let live = Arc::new(Mutex::new(snapshot()));
    let policy = MockServer::start().await;
    Mock::given(wiremock::matchers::method("GET"))
        .respond_with(Live(Arc::clone(&live)))
        .mount(&policy)
        .await;
    let metadata = FakeRegistry::new();
    metadata.answer(
        &npm_upstream_path("open-pkg"),
        FakeAnswer::Body(packument(
            "open-pkg",
            "1.0.0",
            serde_json::json!({"description": "an open package", "keywords": ["a", "b"],
                               "maintainers": [{"name": "m"}]}),
        )),
    );
    metadata.answer(
        &npm_upstream_path("bare-pkg"),
        FakeAnswer::Body(packument("bare-pkg", "2.0.0", serde_json::json!({}))),
    );
    metadata.answer(
        &npm_upstream_path("@scope/example"),
        FakeAnswer::Body(packument("@scope/example", "1.0.0", serde_json::json!({}))),
    );
    let clock = TestClock::at_rfc3339("2026-04-06T12:00:00Z");
    let up = Arc::new(Upstream {
        metadata,
        named: Mutex::new(HashMap::new()),
        named_calls: Mutex::new(vec![]),
        actions: Mutex::new(HashMap::new()),
        action_error: Mutex::new(None),
        sent: Mutex::new(vec![]),
        swap: AtomicBool::new(false),
        clock: Arc::clone(&clock),
        revision: AtomicU64::new(1),
        live,
        app: Mutex::new(Weak::new()),
    });
    let dir = tempfile::tempdir().unwrap();
    let mut config = config_with_open_blocklist(dir.path());
    config.service_policy = Some(ServicePolicyConfig {
        server_url: policy.uri().parse().unwrap(),
        service_key_file: "/test/key".into(),
        service_key: FirewallToken::new("prb_01234567890123456789012345678901".into()),
        sync_interval_seconds: NonZeroU64::new(60).unwrap(),
        trusted_proxies: vec![],
    });
    tune(&mut config);
    let server =
        TestServer::start_with_upstream(config, clock.shared(), up.clone(), fake_origins()).await;
    *up.app.lock().unwrap() = Arc::downgrade(&server.app());
    Env {
        server,
        up,
        _policy: policy,
        _dir: dir,
    }
}

impl Env {
    fn answer(&self, path: &str, answer: Answer) {
        self.up
            .named
            .lock()
            .unwrap()
            .insert(path.to_owned(), answer);
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> (u16, String) {
        let mut request = reqwest::Client::new().request(
            method.parse().unwrap(),
            self.server.url(&format!("/registry/npm/3/{path}")),
        );
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = request.body(body).send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    async fn get(&self, path: &str, headers: &[(&str, &str)]) -> (u16, String) {
        self.send("GET", path, headers, vec![]).await
    }

    fn named_calls(&self) -> Vec<Named> {
        self.up.named_calls.lock().unwrap().clone()
    }

    fn sent(&self) -> Vec<Sent> {
        self.up.sent.lock().unwrap().clone()
    }
}

const OWNER: (&str, &str) = ("authorization", "Bearer owner");

fn error_code(body: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    value["error"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn ping_is_forwarded_anonymously_and_answered_as_json() {
    let env = env().await;
    env.answer("/-/ping", Answer::Bytes(b"{}".to_vec()));
    let response = reqwest::get(env.server.url("/registry/npm/3/-/ping"))
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(response.text().await.unwrap(), "{}");
    assert_eq!(
        env.named_calls(),
        [Named {
            method: "GET".into(),
            url: "https://npm.invalid/-/ping".into(),
            authorization: None,
            content_encoding: None,
            body: vec![],
        }]
    );
}

#[tokio::test]
async fn named_reads_map_upstream_failures_to_their_own_codes() {
    let env = env().await;
    for (answer, status, code) in [
        (Answer::Status(401), 401, "UPSTREAM_AUTHENTICATION_REQUIRED"),
        (Answer::Status(403), 403, "UPSTREAM_DENIED"),
        (Answer::Status(404), 404, "NOT_FOUND"),
        (Answer::Timeout, 504, "UPSTREAM_TIMEOUT"),
        (Answer::Status(500), 502, "UPSTREAM_FAILURE"),
        (Answer::Broken, 502, "UPSTREAM_FAILURE"),
    ] {
        env.answer("/-/ping", answer);
        let (got, body) = env.get("-/ping", &[]).await;
        assert_eq!((got, error_code(&body).as_str()), (status, code), "{body}");
    }
}

#[tokio::test]
async fn whoami_forwards_only_the_callers_own_bearer_credential() {
    let env = env().await;
    env.answer(
        "/-/whoami",
        Answer::Bytes(br#"{"username":"owner"}"#.to_vec()),
    );
    let (status, body) = env.get("-/whoami", &[OWNER]).await;
    assert_eq!((status, body.as_str()), (200, r#"{"username":"owner"}"#));
    assert_eq!(
        env.named_calls()[0].authorization.as_deref(),
        Some("Bearer owner")
    );
    for headers in [
        &[][..],
        &[("authorization", "Basic b3duZXI=")],
        &[("authorization", "Bearer ")],
    ] {
        let (status, body) = env.get("-/whoami", headers).await;
        assert_eq!(
            (status, error_code(&body).as_str()),
            (401, "AUTHENTICATION_REQUIRED"),
            "{headers:?}"
        );
    }
    assert_eq!(
        env.named_calls().len(),
        1,
        "a refused credential is never sent"
    );
}

#[tokio::test]
async fn search_keeps_only_visible_versions_and_rebuilds_each_hit() {
    let env = env().await;
    let upstream = serde_json::json!({
        "total": 99,
        "objects": [
            {"package": {"name": "open-pkg", "version": "1.0.0", "description": "ignored"}, "score": 1},
            {"package": {"name": "bare-pkg", "version": "2.0.0"}},
            {"package": {"name": "open-pkg", "version": "9.9.9"}},
            {"package": {"name": "missing-pkg", "version": "1.0.0"}},
            {"package": {"name": "Not A Name", "version": "1.0.0"}},
            {"package": {"version": "1.0.0"}},
            {"package": {"name": "open-pkg"}},
            {"nothing": true}
        ]
    });
    env.answer(
        "/-/v1/search",
        Answer::Bytes(upstream.to_string().into_bytes()),
    );
    let (status, body) = env.get("-/v1/search?text=pkg&size=8", &[]).await;
    assert_eq!(status, 200, "{body}");
    let got: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        got,
        serde_json::json!({
            "total": 2,
            "objects": [
                {"package": {"name": "open-pkg", "version": "1.0.0",
                             "description": "an open package", "keywords": ["a", "b"],
                             "maintainers": [{"name": "m"}]}},
                {"package": {"name": "bare-pkg", "version": "2.0.0",
                             "description": "", "keywords": [], "maintainers": []}}
            ]
        })
    );
    assert_eq!(
        env.named_calls()[0].url,
        "https://npm.invalid/-/v1/search?text=pkg&size=8"
    );
}

#[tokio::test]
async fn search_refuses_a_malformed_or_oversized_upstream_answer() {
    let env = env().await;
    let many = serde_json::json!({"objects": vec![serde_json::json!({}); 251]});
    for upstream in [
        "not json".to_owned(),
        r#"{"objects": "no"}"#.to_owned(),
        r#"{"total": 0}"#.to_owned(),
        many.to_string(),
    ] {
        env.answer("/-/v1/search", Answer::Bytes(upstream.clone().into_bytes()));
        let (status, body) = env.get("-/v1/search", &[]).await;
        assert_eq!(
            (status, error_code(&body).as_str()),
            (502, "UPSTREAM_INVALID"),
            "{upstream:.40}"
        );
    }
}

#[tokio::test]
async fn search_answer_larger_than_the_metadata_cap_is_refused() {
    // The packument itself must fit, the rebuilt hit list must not.
    let env = env_with(|config| config.max_metadata_bytes = NonZeroU64::new(560).unwrap()).await;
    let hit = |name: &str, version: &str| serde_json::json!({"package": {"name": name, "version": version}});
    env.answer(
        "/-/v1/search",
        Answer::Bytes(
            serde_json::json!({"objects": [hit("bare-pkg", "2.0.0")]})
                .to_string()
                .into_bytes(),
        ),
    );
    let (status, body) = env.get("-/v1/search", &[]).await;
    assert_eq!(status, 200, "one hit fits: {body}");
    let objects: Vec<_> = (0..6).map(|_| hit("bare-pkg", "2.0.0")).collect();
    env.answer(
        "/-/v1/search",
        Answer::Bytes(
            serde_json::json!({"objects": objects})
                .to_string()
                .into_bytes(),
        ),
    );
    let (status, body) = env.get("-/v1/search", &[]).await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (502, "UPSTREAM_INVALID"),
        "{body}"
    );
}

#[tokio::test]
async fn audit_requests_are_posted_upstream_and_rebuilt_from_visible_versions() {
    let env = env().await;
    env.answer(
        "/-/npm/v1/security/advisories/bulk",
        Answer::Bytes(
            serde_json::json!({"open-pkg": [{"id": 1, "severity": "high", "title": "x",
                "vulnerable_versions": "<2.0.0"}]})
            .to_string()
            .into_bytes(),
        ),
    );
    env.answer(
        "/-/npm/v1/security/audits/quick",
        Answer::Bytes(br#"{"vulnerabilities":{}}"#.to_vec()),
    );
    let request = br#"{"open-pkg":["1.0.0"]}"#.to_vec();
    let (status, body) = env
        .send(
            "POST",
            "-/npm/v1/security/advisories/bulk",
            &[("content-encoding", "GZip")],
            request.clone(),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let got: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(got["open-pkg"][0]["severity"], "high", "{body}");
    let (status, body) = env
        .send(
            "POST",
            "-/npm/v1/security/audits/quick",
            &[],
            request.clone(),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let calls = env.named_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        (
            calls[0].method.as_str(),
            calls[0].content_encoding,
            &calls[0].body
        ),
        ("POST", Some("gzip"), &request)
    );
    assert_eq!(
        calls[1].url,
        "https://npm.invalid/-/npm/v1/security/audits/quick"
    );
    assert_eq!(
        (calls[1].method.as_str(), calls[1].content_encoding),
        ("POST", None)
    );
}

#[tokio::test]
async fn audit_refuses_an_unknown_content_encoding_and_an_invalid_upstream_answer() {
    let env = env().await;
    let (status, body) = env
        .send(
            "POST",
            "-/npm/v1/security/audits/quick",
            &[("content-encoding", "br")],
            b"{}".to_vec(),
        )
        .await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (400, "INVALID_INPUT"),
        "{body}"
    );
    // The encoding rule belongs to the audit POSTs; a read cannot carry a compressed body.
    let (status, _) = env.get("-/ping", &[("content-encoding", "gzip")]).await;
    assert_eq!(status, 400);
    assert!(env.named_calls().is_empty(), "nothing was sent upstream");
    env.answer(
        "/-/npm/v1/security/advisories/bulk",
        Answer::Bytes(b"[]".to_vec()),
    );
    let (status, body) = env
        .send(
            "POST",
            "-/npm/v1/security/advisories/bulk",
            &[],
            b"{}".to_vec(),
        )
        .await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (502, "UPSTREAM_INVALID"),
        "{body}"
    );
}

#[tokio::test]
async fn an_audit_body_over_the_metadata_cap_is_refused_unsent() {
    let env = env_with(|config| config.max_metadata_bytes = NonZeroU64::new(64).unwrap()).await;
    let (status, body) = env
        .send(
            "POST",
            "-/npm/v1/security/audits/quick",
            &[],
            vec![b' '; 200],
        )
        .await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (400, "INVALID_INPUT"),
        "{body}"
    );
    assert!(body.contains("audit request is too large"), "{body}");
    assert!(env.named_calls().is_empty());
}

#[tokio::test]
async fn the_version_route_serves_a_version_or_a_scoped_package() {
    let env = env().await;
    let (status, body) = env.get("open-pkg/1.0.0", &[]).await;
    assert_eq!(status, 200, "{body}");
    let version: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (version["name"].as_str(), version["version"].as_str()),
        (Some("open-pkg"), Some("1.0.0"))
    );
    // `@scope/example` split across two path segments names a package, not a version.
    let (status, body) = env.get("@scope/example", &[]).await;
    assert_eq!(status, 200, "{body}");
    let full: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(full["name"], "@scope/example");
    assert!(full["versions"]["1.0.0"].is_object(), "{body}");
    let (status, _) = env.get("open-pkg/7.7.7", &[]).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn the_package_route_refuses_a_dash_a_query_and_a_bad_registry_id() {
    let env = env().await;
    let (status, _) = env.get("-", &[]).await;
    assert_eq!(status, 404, "the dash is not a package");
    let (status, _) = env.get("open-pkg?foo=1", &[]).await;
    assert_eq!(status, 404, "a plain read takes no query");
    let (status, body) = env.get("open-pkg", &[]).await;
    assert_eq!(status, 200, "{body}");
    for bad in ["0", "01", "x", "9223372036854775808"] {
        let response = reqwest::get(env.server.url(&format!("/registry/npm/{bad}/open-pkg")))
            .await
            .unwrap();
        assert_eq!(response.status(), 404, "registry id {bad}");
    }
    let response = reqwest::get(env.server.url("/registry/npm/99/open-pkg"))
        .await
        .unwrap();
    assert_eq!(response.status(), 404, "an unknown registry");
}

#[tokio::test]
async fn login_start_is_forwarded_and_its_done_url_points_at_the_selected_registry() {
    let env = env().await;
    env.up.actions.lock().unwrap().insert(
        "POST /-/v1/login".into(),
        (
            200,
            Some("application/json".into()),
            r#"{"loginUrl":"https://npm.invalid/login/1","doneUrl":"https://npm.invalid/-/v1/login/done"}"#
                .into(),
        ),
    );
    let (status, body) = env.send("POST", "-/v1/login", &[], b"{}".to_vec()).await;
    assert_eq!(status, 200, "{body}");
    let got: serde_json::Value = serde_json::from_str(&body).unwrap();
    let done = got["doneUrl"].as_str().unwrap();
    assert!(done.ends_with("/registry/npm/3/-/v1/login/done"), "{done}");
    assert_eq!(got["loginUrl"], "https://npm.invalid/login/1");
    let sent = env.sent();
    assert_eq!(
        (
            sent[0].method.as_str(),
            sent[0].url.as_str(),
            sent[0].authorization.clone()
        ),
        ("POST", "https://npm.invalid/-/v1/login", None)
    );
    // The poll that follows is also anonymous.
    let (status, _) = env.get("-/v1/login/done", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(env.sent()[1].url, "https://npm.invalid/-/v1/login/done");
}

#[tokio::test]
async fn an_action_answer_keeps_its_status_and_content_type_and_a_bad_one_is_refused() {
    let env = env().await;
    env.up.actions.lock().unwrap().insert(
        "POST /-/v1/login".into(),
        (
            200,
            None,
            r#"{"doneUrl":"https://evil.invalid/-/v1/login/done"}"#.into(),
        ),
    );
    let (status, body) = env.send("POST", "-/v1/login", &[], b"{}".to_vec()).await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (502, "UPSTREAM_INVALID"),
        "{body}"
    );
    env.up.actions.lock().unwrap().insert(
        "GET /-/v1/login/done".into(),
        (202, Some("text/plain".into()), "wait".into()),
    );
    let response = reqwest::get(env.server.url("/registry/npm/3/-/v1/login/done"))
        .await
        .unwrap();
    assert_eq!(response.status(), 202);
    assert_eq!(response.headers()["content-type"], "text/plain");
    assert_eq!(response.text().await.unwrap(), "wait");
    env.up
        .actions
        .lock()
        .unwrap()
        .insert("GET /-/v1/login/done".into(), (99, None, "x".into()));
    let (status, body) = env.get("-/v1/login/done", &[]).await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (502, "UPSTREAM_INVALID"),
        "{body}"
    );
}

#[tokio::test]
async fn an_action_that_fails_upstream_is_a_gateway_error() {
    let env = env().await;
    for (error, status, code) in [
        (UpstreamError::Timeout, 504, "UPSTREAM_TIMEOUT"),
        (UpstreamError::Status(500), 502, "UPSTREAM_FAILURE"),
    ] {
        *env.up.action_error.lock().unwrap() = Some(error);
        let (got, body) = env.get("-/v1/login/done", &[]).await;
        assert_eq!((got, error_code(&body).as_str()), (status, code), "{body}");
    }
}

#[tokio::test]
async fn logins_are_limited_to_120_a_minute() {
    let env = env().await;
    for n in 0..120 {
        let (status, _) = env.get("-/v1/login/done", &[]).await;
        assert_eq!(status, 200, "login {n}");
    }
    let (status, body) = env.get("-/v1/login/done", &[]).await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (429, "TOO_MANY_REQUESTS"),
        "{body}"
    );
    assert_eq!(
        env.sent().len(),
        120,
        "the refused one never reached upstream"
    );
}

#[tokio::test]
async fn legacy_login_forwards_only_a_basic_credential() {
    let env = env().await;
    let user = "-/user/org.couchdb.user:bob";
    let (status, _) = env.send("PUT", user, &[], b"{}".to_vec()).await;
    assert_eq!(status, 200, "anonymous legacy login");
    let (status, _) = env
        .send(
            "PUT",
            &format!("{user}/-rev/1-abc"),
            &[("authorization", "Basic Ym9iOnB3")],
            b"{}".to_vec(),
        )
        .await;
    assert_eq!(status, 200);
    let (status, body) = env
        .send(
            "PUT",
            user,
            &[("authorization", "Bearer owner")],
            b"{}".to_vec(),
        )
        .await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (401, "AUTHENTICATION_REQUIRED"),
        "{body}"
    );
    let sent = env.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].authorization, None);
    assert_eq!(sent[1].authorization.as_deref(), Some("Basic Ym9iOnB3"));
    assert_eq!(
        sent[1].url,
        "https://npm.invalid/-/user/org.couchdb.user:bob/-rev/1-abc"
    );
}

#[tokio::test]
async fn named_account_and_package_actions_need_the_right_method_and_a_bearer_token() {
    let env = env().await;
    let allowed = [
        ("GET", "-/package/pkg/dist-tags"),
        ("POST", "-/package/pkg/visibility"),
        ("GET", "-/package/@scope/pkg/collaborators"),
        ("POST", "-/package/pkg/trust"),
        ("PUT", "-/package/pkg/dist-tags/beta"),
        ("DELETE", "-/package/pkg/dist-tags/beta"),
        ("POST", "-/package/pkg/access"),
        ("DELETE", "-/package/pkg/trust/abc"),
        ("PUT", "-/team/org/team/package"),
        ("GET", "-/team/org/team/user"),
        ("DELETE", "-/org/acme/team"),
        ("PUT", "-/org/acme/user"),
        ("DELETE", "-/team/org/team"),
        ("GET", "-/org/acme/package"),
        ("GET", "-/user/bob/package"),
        ("GET", "-/user/org.couchdb.user:bob"),
        ("DELETE", "-/user/token/abc"),
        ("POST", "-/npm/v1/user"),
        ("GET", "-/npm/v1/tokens"),
        ("DELETE", "-/npm/v1/tokens/token/abc"),
        ("GET", "-/_view/starredByUser"),
        ("GET", "-/stage"),
        ("POST", "-/stage/package/pkg"),
        ("DELETE", "-/stage/id1"),
        ("POST", "-/stage/id1/approve"),
        ("GET", "-/stage/id1/tarball"),
    ];
    for (method, path) in allowed {
        let (status, body) = env.send(method, path, &[OWNER], b"{}".to_vec()).await;
        assert_eq!(status, 200, "{method} {path}: {body}");
        let (status, _) = env.send(method, path, &[], b"{}".to_vec()).await;
        assert_eq!(status, 401, "{method} {path} without a token");
        let (status, _) = env
            .send(
                method,
                path,
                &[("authorization", "Basic abc")],
                b"{}".to_vec(),
            )
            .await;
        assert_eq!(status, 401, "{method} {path} with a Basic credential");
    }
    let sent = env.sent();
    assert_eq!(sent.len(), allowed.len());
    assert_eq!(
        sent[2].url,
        "https://npm.invalid/-/package/@scope%2Fpkg/collaborators"
    );
    assert!(
        sent.iter()
            .all(|s| s.authorization.as_deref() == Some("Bearer owner"))
    );
    for (method, path) in [
        ("DELETE", "-/package/pkg/dist-tags"),
        ("GET", "-/package/pkg/access"),
        ("POST", "-/team/org/team"),
        ("PUT", "-/stage"),
        ("GET", "-/unknown/thing"),
        ("GET", "-/user/bob"),
        ("PUT", "-/user/org.couchdb.user:bad name"),
    ] {
        let (status, body) = env.send(method, path, &[OWNER], vec![]).await;
        assert_eq!(
            (status, error_code(&body).as_str()),
            (404, "NOT_FOUND"),
            "{method} {path}"
        );
    }
    assert_eq!(
        env.sent().len(),
        allowed.len(),
        "refused actions are never sent"
    );
}

#[tokio::test]
async fn publish_and_revision_routes_forward_with_the_callers_token() {
    let env = env().await;
    let document = br#"{"name":"pkg","versions":{}}"#.to_vec();
    let headers = [OWNER, ("content-type", "application/json")];
    let (status, body) = env.send("PUT", "pkg", &headers, document.clone()).await;
    assert_eq!(status, 200, "{body}");
    let (status, _) = env
        .send("PUT", "@scope%2fpkg", &headers, document.clone())
        .await;
    assert_eq!(status, 200);
    let sent = env.sent();
    assert_eq!(
        sent[0],
        Sent {
            method: "PUT".into(),
            url: "https://npm.invalid/pkg".into(),
            authorization: Some("Bearer owner".into()),
            content_type: Some("application/json".into()),
            body: document,
        }
    );
    assert_eq!(sent[1].url, "https://npm.invalid/@scope%2Fpkg");
    // Only a PUT publishes, and a publish takes no query or anonymous caller.
    let (status, _) = env.send("PUT", "pkg?x=1", &[OWNER], vec![]).await;
    assert_eq!(status, 404);
    let (status, _) = env.send("PUT", "pkg", &[], vec![]).await;
    assert_eq!(status, 401);
    let (status, _) = env.send("PUT", "-", &[OWNER], vec![]).await;
    assert_eq!(status, 404, "the dash is not a package");
    let (status, _) = env.send("POST", "pkg", &[OWNER], vec![]).await;
    assert_eq!(status, 405);
    assert_eq!(env.sent().len(), 2);
}

#[tokio::test]
async fn revision_routes_refuse_a_bad_method_or_revision_before_forwarding() {
    let env = env().await;
    let long = "r".repeat(101);
    for (method, path) in [
        ("POST", "pkg/-rev/1".to_owned()),
        ("PUT", format!("pkg/-rev/{long}")),
        ("DELETE", format!("pkg/-rev/{long}")),
    ] {
        let (status, _) = env.send(method, &path, &[OWNER], vec![]).await;
        assert!(matches!(status, 404 | 405), "{method} {path:.20}: {status}");
    }
    let (status, body) = env.send("PUT", "pkg/-rev/1", &[OWNER], vec![]).await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (400, "INVALID_INPUT"),
        "a revision write must carry a revision document: {body}"
    );
    assert!(body.contains("invalid revision JSON"), "{body}");
    assert!(env.sent().is_empty());
    let (status, body) = env
        .send(
            "PUT",
            "pkg/-rev/1",
            &[OWNER, ("content-encoding", "gzip")],
            vec![],
        )
        .await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (400, "INVALID_INPUT"),
        "{body}"
    );
}

#[tokio::test]
async fn a_body_over_the_artifact_cap_is_refused_before_it_is_forwarded() {
    let env = env_with(|config| config.max_artifact_bytes = NonZeroU64::new(16).unwrap()).await;
    let (status, _) = env.send("PUT", "pkg", &[OWNER], b"x".repeat(17)).await;
    assert_eq!(status, 413, "declared length over the cap");
    // A streamed body has no declared length; the spool stops it at the cap.
    let stream = futures_util::stream::iter(
        (0..20).map(|_| Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"yyyy"))),
    );
    let response = reqwest::Client::new()
        .put(env.server.url("/registry/npm/3/pkg"))
        .bearer_auth("owner")
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 413, "streamed body over the cap");
    assert!(env.sent().is_empty());
    let (status, _) = env.send("PUT", "pkg", &[OWNER], b"x".repeat(16)).await;
    assert_eq!(status, 200, "a body at the cap is forwarded");
}

#[tokio::test]
async fn a_tarball_unpublish_by_path_is_refused_and_a_reference_unpublish_needs_a_bearer_token() {
    let env = env().await;
    let (status, body) = env
        .send("DELETE", "pkg/-/pkg-1.0.0.tgz/-rev/1", &[OWNER], vec![])
        .await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (405, "METHOD_NOT_ALLOWED"),
        "{body}"
    );
    let reference = "ab".repeat(32);
    let path = format!("artifacts/{reference}/pkg-1.0.0.tgz/-rev/1");
    let (status, body) = env.send("DELETE", &path, &[], vec![]).await;
    assert_eq!(
        (status, error_code(&body).as_str()),
        (401, "AUTHENTICATION_REQUIRED"),
        "{body}"
    );
    let (status, _) = env
        .send(
            "DELETE",
            "artifacts/nothex/pkg-1.0.0.tgz/-rev/1",
            &[OWNER],
            vec![],
        )
        .await;
    assert_eq!(status, 404, "a malformed reference id");
    let (status, _) = env
        .send("DELETE", &path, &[("authorization", "Basic abc")], vec![])
        .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn a_policy_change_during_a_read_voids_it_instead_of_serving_it() {
    let env = env().await;
    let (status, body) = env.get("open-pkg", &[]).await;
    assert_eq!(status, 200, "{body}");
    env.answer("/-/ping", Answer::Bytes(b"{}".to_vec()));
    env.answer("/-/whoami", Answer::Bytes(b"{}".to_vec()));
    // Each read is cold or uncached, so each reaches upstream, where the change lands first.
    for path in ["-/ping", "bare-pkg", "bare-pkg/2.0.0", "-/v1/login/done"] {
        env.up.swap.store(true, Ordering::SeqCst);
        let (status, body) = env.get(path, &[]).await;
        assert_eq!(
            (status, error_code(&body).as_str()),
            (503, "POLICY_UNAVAILABLE"),
            "{path}: {body}"
        );
        env.up.swap.store(false, Ordering::SeqCst);
    }
    // With the policy steady again the same reads are served.
    let (status, body) = env.get("-/ping", &[]).await;
    assert_eq!(status, 200, "{body}");
}

#[tokio::test]
async fn a_revision_delete_is_forwarded_and_a_malformed_revision_is_refused() {
    let env = env().await;
    let (status, body) = env.send("DELETE", "pkg/-rev/1-abc", &[OWNER], vec![]).await;
    assert_eq!(status, 200, "{body}");
    let sent = env.sent();
    assert_eq!(
        (sent[0].method.as_str(), sent[0].url.as_str()),
        ("DELETE", "https://npm.invalid/pkg/-rev/1-abc")
    );
    for revision in ["a%20b", "a%24b"] {
        let (status, body) = env
            .send("DELETE", &format!("pkg/-rev/{revision}"), &[OWNER], vec![])
            .await;
        assert_eq!(
            (status, error_code(&body).as_str()),
            (404, "NOT_FOUND"),
            "{revision}"
        );
    }
    assert_eq!(
        env.sent().len(),
        1,
        "a malformed revision is never forwarded"
    );
}
