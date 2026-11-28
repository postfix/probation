//! Coverage for `Managed::authenticate` against a fake management server: what each
//! kind of failed call means for the client, the lookup cache, a reset's floor and the
//! refetch of a layer a sync marked stale.

use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, header};
use probation::config::{FirewallToken, ManagementConfig};
use probation::managed::{Managed, Refusal};
use probation_policy::api::*;
use probation_policy::{Layer, LayerKind, PlaceRef};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "Bearer prb_01234567890123456789012345678901";

fn peer() -> IpAddr {
    "127.0.0.1".parse().unwrap()
}

fn bearer() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, HeaderValue::from_static(KEY));
    headers
}

fn places() -> (PlaceRef, PlaceRef) {
    (
        PlaceRef {
            kind: LayerKind::Platform,
            id: 1,
        },
        PlaceRef {
            kind: LayerKind::Org,
            id: 10,
        },
    )
}

fn known(rate_limit: Option<u32>, revision: u64) -> serde_json::Value {
    let (platform, org) = places();
    serde_json::to_value(KeyLookup::Known {
        key_id: KeyId(5),
        org: Some(OrgId(10)),
        account: org,
        place_chain: [platform, org]
            .map(|place| ChainLink {
                place,
                layer_revision: 1,
            })
            .to_vec(),
        rate_limit: rate_limit.map(|limit| limit.try_into().unwrap()),
        rate_limit_source: LimitSource::Default,
        revision,
    })
    .unwrap()
}

fn layers_at(revision: u64) -> serde_json::Value {
    let (platform, org) = places();
    serde_json::to_value(LayersResponse {
        layers: [platform, org]
            .map(|place| PlaceLayer {
                place,
                layer: Layer::empty(place.kind),
                revision: 1,
            })
            .to_vec(),
        revision,
    })
    .unwrap()
}

fn upstreams() -> Upstreams {
    use Reachability::Ok;
    Upstreams {
        npm: Ok,
        pypi: Ok,
        osv: Ok,
        rubygems: None,
        cargo: None,
        go: None,
        nuget: None,
        maven: None,
        conan: None,
        oci: None,
    }
}

async fn mount(server: &MockServer, route: &str, answer: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path(format!("/api/v1/sync/{route}")))
        .respond_with(answer)
        .mount(server)
        .await;
}

/// A management server answering `lookup` and `layers` as given.
async fn server_answering(
    lookup: ResponseTemplate,
    layers: ResponseTemplate,
) -> (Managed, MockServer, tempfile::TempDir) {
    let server = MockServer::start().await;
    mount(&server, "lookup", lookup).await;
    mount(&server, "layers", layers).await;
    let dir = tempfile::tempdir().unwrap();
    let config = ManagementConfig {
        url: server.uri().parse().unwrap(),
        token: FirewallToken::new("cov-managed-authenticate".into()),
        token_file: "/test/token".into(),
        key_cache_ttl_seconds: 300.try_into().unwrap(),
        key_cache_max_entries: 64.try_into().unwrap(),
        lookup_budget_per_second: 100.try_into().unwrap(),
        client_lookup_allowance_per_second: 100.try_into().unwrap(),
        request_timeout_seconds: 5.try_into().unwrap(),
        sync_margin_seconds: 1.try_into().unwrap(),
        trusted_proxies: vec![],
    };
    let managed = Managed::new(
        &config,
        Duration::from_secs(60),
        Arc::new(probation::clock::SystemClock),
        dir.path(),
    );
    (managed, server, dir)
}

async fn calls_to(server: &MockServer, route: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path().ends_with(route))
        .count()
}

/// One `changes` answer, applied through the public sync.
async fn sync_answer(managed: &Managed, server: &MockServer, answer: ChangesResponse) {
    server.reset().await;
    mount(
        server,
        "changes",
        ResponseTemplate::new(200).set_body_json(answer),
    )
    .await;
    let request = ChangesRequest {
        since: 0,
        report: managed.report(upstreams()),
        activity: vec![],
        activity_dropped: vec![],
    };
    managed
        .sync()
        .fetch_changes(&request)
        .await
        .expect("applied");
}

fn changes(revision: u64) -> ChangesResponse {
    ChangesResponse {
        revision,
        changed_keys: vec![],
        changed_layers: vec![],
        changed_places: vec![],
        changed_limits: vec![],
        network_lock: None,
        settings: None,
        reset: false,
        retired: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_known_key_is_looked_up_once_and_then_served_from_the_cache() {
    let (managed, server, _dir) = server_answering(
        ResponseTemplate::new(200).set_body_json(known(Some(60), 1)),
        ResponseTemplate::new(200).set_body_json(layers_at(1)),
    )
    .await;
    let principal = managed
        .authenticate(&bearer(), peer())
        .await
        .expect("admitted");
    assert_eq!(principal.key_id, KeyId(5));
    assert_eq!(principal.chain.len(), 2);
    assert_eq!(principal.rate_limit.map(NonZeroU32::get), Some(60));
    managed
        .authenticate(&bearer(), peer())
        .await
        .expect("cached");
    managed
        .reauthenticate(&bearer(), peer())
        .await
        .expect("again");
    assert_eq!(calls_to(&server, "/lookup").await, 1);
    // The sync's answer prunes the rate buckets and refetches nothing: no layer is stale.
    managed.after_answer().await;
    assert!(managed.ready());
    assert_eq!(calls_to(&server, "/layers").await, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_call_to_the_server_maps_to_the_refusal_the_client_sees() {
    let ok = || ResponseTemplate::new(200).set_body_json(layers_at(1));
    // 429: told to retry. 5xx: cannot be checked, so refused. Garbage: refused and reported.
    let (managed, _server, _dir) = server_answering(ResponseTemplate::new(429), ok()).await;
    assert_eq!(
        managed.authenticate(&bearer(), peer()).await.err(),
        Some(Refusal::Busy)
    );
    let (managed, _server, _dir) = server_answering(ResponseTemplate::new(503), ok()).await;
    assert_eq!(
        managed.authenticate(&bearer(), peer()).await.err(),
        Some(Refusal::Unauthenticated)
    );
    let (managed, _server, _dir) = server_answering(
        ResponseTemplate::new(200).set_body_string("{\"new\":1}"),
        ok(),
    )
    .await;
    assert_eq!(
        managed.authenticate(&bearer(), peer()).await.err(),
        Some(Refusal::Unauthenticated)
    );
    let report = managed.report(upstreams());
    let reported = report.last_apply_error.expect("reported");
    assert!(reported.contains("could not be read"), "{reported}");
    assert_eq!(report.failed_revision, Some(0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_token_retires_the_firewall_for_every_later_key() {
    let (managed, server, _dir) = server_answering(
        ResponseTemplate::new(401),
        ResponseTemplate::new(200).set_body_json(layers_at(1)),
    )
    .await;
    assert_eq!(
        managed.authenticate(&bearer(), peer()).await.err(),
        Some(Refusal::Unauthenticated)
    );
    let before = server.received_requests().await.unwrap().len();
    assert_eq!(
        managed.authenticate(&bearer(), peer()).await.err(),
        Some(Refusal::Unauthenticated)
    );
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        before,
        "a retired firewall does not ask again"
    );
    assert!(!managed.healthy());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unavailable_layers_call_leaves_a_valid_key_unchecked_not_refused() {
    let lookup = || ResponseTemplate::new(200).set_body_json(known(None, 1));
    let (managed, _server, _dir) = server_answering(lookup(), ResponseTemplate::new(429)).await;
    assert_eq!(
        managed.authenticate(&bearer(), peer()).await.err(),
        Some(Refusal::Busy)
    );
    let (managed, _server, _dir) = server_answering(lookup(), ResponseTemplate::new(503)).await;
    assert_eq!(
        managed.authenticate(&bearer(), peer()).await.err(),
        Some(Refusal::Unauthenticated)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_layer_a_sync_marked_stale_is_refetched_when_the_next_sync_answers() {
    let (managed, server, _dir) = server_answering(
        ResponseTemplate::new(200).set_body_json(known(None, 1)),
        ResponseTemplate::new(200).set_body_json(layers_at(1)),
    )
    .await;
    managed
        .authenticate(&bearer(), peer())
        .await
        .expect("admitted");
    // A `layer` row for the org at revision 9; the server's next layers answer is read after it.
    let (_, org) = places();
    let mut answer = changes(9);
    answer.changed_layers = vec![org];
    sync_answer(&managed, &server, answer).await;
    mount(
        &server,
        "layers",
        ResponseTemplate::new(200).set_body_json(layers_at(20)),
    )
    .await;
    managed.after_answer().await;
    assert_eq!(
        calls_to(&server, "/layers").await,
        1,
        "the stale layer was fetched again, and only it"
    );
}

/// After a reset, an answer read before it is dropped and asked once more; when the
/// second answer is still older the key is told to retry, never refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_older_than_the_reset_floor_leave_a_valid_key_busy() {
    let reset = || {
        let mut answer = changes(5);
        answer.reset = true;
        answer
    };
    // The lookup itself is older than the floor.
    let (managed, server, _dir) = server_answering(
        ResponseTemplate::new(200).set_body_json(known(None, 1)),
        ResponseTemplate::new(200).set_body_json(layers_at(5)),
    )
    .await;
    sync_answer(&managed, &server, reset()).await;
    mount(
        &server,
        "lookup",
        ResponseTemplate::new(200).set_body_json(known(None, 1)),
    )
    .await;
    assert_eq!(
        managed.authenticate(&bearer(), peer()).await.err(),
        Some(Refusal::Busy)
    );
    assert_eq!(calls_to(&server, "/lookup").await, 2, "asked once more");
    assert_eq!(calls_to(&server, "/layers").await, 0);
    // The lookup is current but its layers answer is older than the floor.
    let (managed, server, _dir) = server_answering(
        ResponseTemplate::new(200).set_body_json(known(None, 5)),
        ResponseTemplate::new(200).set_body_json(layers_at(1)),
    )
    .await;
    sync_answer(&managed, &server, reset()).await;
    mount(
        &server,
        "lookup",
        ResponseTemplate::new(200).set_body_json(known(None, 5)),
    )
    .await;
    mount(
        &server,
        "layers",
        ResponseTemplate::new(200).set_body_json(layers_at(1)),
    )
    .await;
    assert_eq!(
        managed.authenticate(&bearer(), peer()).await.err(),
        Some(Refusal::Busy)
    );
    assert_eq!(calls_to(&server, "/layers").await, 2, "asked once more");
}
