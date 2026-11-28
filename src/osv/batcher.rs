//! Coalesces concurrent OSV lookups into `POST /v1/querybatch` calls, mirroring
//! `delivery/siem.rs::run`'s batching shape, with two differences that shape are
//! carries: the outbound call is timeout-wrapped (C12c), and a successful response is
//! trusted only after its `results` length is checked against `queries` (C12b) —
//! either kind of failure answers every waiter in the flush `false` over its
//! `oneshot`, the same fail-open path for every failure kind, so `OsvClient::check`
//! needs only one failure branch.

use std::sync::Arc;
use std::time::Duration;

use probation_policy::osv_key::osv_key;
use probation_policy::osv_wire::{OsvOutcome, parse_central};
use reqwest::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::Url;

use super::{OSV_BATCH_INTERVAL, OSV_BATCH_RECORDS, OsvCache, OsvRequest};
use crate::managed::report::{Call, UpstreamHealth};
use crate::policy::Ecosystem;

/// OSV's ecosystem spelling, which is not `Ecosystem::as_tag`'s: OSV's schema is
/// case-sensitive and spells PyPI's ecosystem `PyPI`, while `as_tag` spells the
/// blocklist file and log lines' `pypi`.
///
/// `None` means the family is not OSV-covered (the mapping table in 03 "Central OSV
/// lookup"); every delivered family maps today. The exhaustive match makes a family
/// added without a mapping arm a compile error.
pub fn osv_ecosystem(ecosystem: Ecosystem) -> Option<&'static str> {
    match ecosystem {
        Ecosystem::Npm => Some("npm"),
        Ecosystem::PyPi => Some("PyPI"),
        Ecosystem::RubyGems => Some("RubyGems"),
        Ecosystem::Cargo => Some("crates.io"),
        Ecosystem::Go => Some("Go"),
        Ecosystem::NuGet => Some("NuGet"),
        Ecosystem::Maven => Some("Maven"),
        Ecosystem::Conan => Some("ConanCenter"),
        // OSV has no generic image ecosystem: the family is not OSV-covered (03 "Central OSV lookup").
        Ecosystem::Oci => None,
    }
}

/// Where a batcher sends its calls, and whether they carry a credential.
#[derive(Clone)]
pub(crate) struct Target {
    url: Url,
    central: Option<Central>,
}

/// A managed endpoint's server: the credential goes only to this origin.
#[derive(Clone)]
struct Central {
    origin: url::Origin,
    credential: Arc<str>,
}

impl Target {
    pub(crate) fn direct(url: Url) -> Target {
        Target { url, central: None }
    }

    /// `<server>/osv/v1/querybatch`, built by path segment, never by concatenation.
    pub(crate) fn central(target: super::CentralTarget) -> Target {
        let origin = target.base.origin();
        let mut url = target.base;
        if let Ok(mut segments) = url.path_segments_mut() {
            segments.pop_if_empty().extend(["v1", "querybatch"]);
        }
        Target {
            url,
            central: Some(Central {
                origin,
                credential: target.credential.into(),
            }),
        }
    }
}

impl From<Url> for Target {
    fn from(url: Url) -> Target {
        Target::direct(url)
    }
}

#[derive(Serialize)]
struct QueryBatchRequest {
    queries: Vec<Query>,
}

#[derive(Serialize)]
struct Query {
    package: Package,
    version: String,
}

#[derive(Serialize)]
struct Package {
    name: String,
    ecosystem: &'static str,
}

#[derive(Deserialize)]
struct QueryBatchResponse {
    #[serde(default)]
    results: Vec<QueryResult>,
}

#[derive(Deserialize)]
struct QueryResult {
    #[serde(default)]
    vulns: Vec<Vuln>,
}

#[derive(Deserialize)]
struct Vuln {
    id: String,
}

/// Runs until `rx` closes or `shutdown` fires.
///
/// `request_timeout` bounds each flush's outbound call (C12c) — reused from
/// `osv_request_timeout_ms` (D4), so there is exactly one knob rather than two that
/// could drift out of sync with C14's per-waiter reply bound. Every answer a flush
/// produces is written into `cache`.
pub(super) async fn run(
    client: Client,
    target: impl Into<Target>,
    mut rx: mpsc::Receiver<OsvRequest>,
    request_timeout: Duration,
    cache: Arc<OsvCache>,
    shutdown: CancellationToken,
    upstreams: Arc<UpstreamHealth>,
) {
    let target: Target = target.into();
    let mut batch: Vec<OsvRequest> = Vec::new();
    // Meaningful only while `batch` is non-empty, set when the first request of a
    // batch arrives, so the interval is counted from the oldest request rather than
    // the newest — the same reasoning as `delivery/siem.rs`.
    let mut deadline = Instant::now();
    // Flushes run as tasks of their own, so a project bigger than one batch has all
    // of its batches in flight together instead of each waiting behind the last.
    // ponytail: no cap on concurrent flushes; add a semaphore if OSV rate-limits us.
    let mut in_flight = JoinSet::new();
    let ship = |batch: &mut Vec<OsvRequest>, in_flight: &mut JoinSet<()>| {
        in_flight.spawn(flush(
            client.clone(),
            target.clone(),
            std::mem::take(batch),
            request_timeout,
            Arc::clone(&cache),
            Arc::clone(&upstreams),
        ));
    };

    loop {
        tokio::select! {
            received = rx.recv() => match received {
                Some(request) => {
                    if batch.is_empty() {
                        deadline = Instant::now() + OSV_BATCH_INTERVAL;
                    }
                    batch.push(request);
                    if batch.len() >= OSV_BATCH_RECORDS {
                        ship(&mut batch, &mut in_flight);
                    }
                }
                None => break,
            },
            () = tokio::time::sleep_until(deadline), if !batch.is_empty() => {
                ship(&mut batch, &mut in_flight);
            }
            Some(_) = in_flight.join_next(), if !in_flight.is_empty() => {}
            () = shutdown.cancelled() => {
                // Drains whatever is already queued, and nothing more — the same
                // reasoning as the delivery sinks: the caller only cancels this
                // token once nothing new will be sent.
                while let Ok(request) = rx.try_recv() {
                    batch.push(request);
                    if batch.len() >= OSV_BATCH_RECORDS {
                        ship(&mut batch, &mut in_flight);
                    }
                }
                break;
            }
        }
    }
    // Every waiter is answered before the batcher reports itself finished, whether a
    // closed channel or shutdown ended the loop.
    if !batch.is_empty() {
        ship(&mut batch, &mut in_flight);
    }
    while in_flight.join_next().await.is_some() {}
}

/// Ships one batch, answering every waiter exactly once.
///
/// **Every failure kind takes the same path.** A timeout (C12c), a non-2xx, a
/// transport error, and a `results`/`queries` length mismatch (C12b) are
/// indistinguishable to a waiter: each answers `false` to every request in this
/// flush. `OsvClient::check` therefore never has to special-case which failure it
/// was — fail-open is fail-open (C14).
async fn flush(
    client: Client,
    target: Target,
    requests: Vec<OsvRequest>,
    request_timeout: Duration,
    cache: Arc<OsvCache>,
    upstreams: Arc<UpstreamHealth>,
) {
    let mut keys = Vec::with_capacity(requests.len());
    let mut waiters = Vec::with_capacity(requests.len());
    for (key, reply) in requests {
        keys.push(key);
        waiters.push(reply);
    }

    let body = QueryBatchRequest {
        queries: keys
            .iter()
            .map(|(ecosystem, name, version)| Query {
                package: Package {
                    name: name.clone(),
                    ecosystem: osv_ecosystem(*ecosystem).unwrap_or("unmapped"),
                },
                version: version.clone(),
            })
            .collect(),
    };

    if let Some(central) = &target.central {
        flush_central(
            &client,
            &target,
            central,
            keys,
            waiters,
            request_timeout,
            &cache,
            &upstreams,
        )
        .await;
        return;
    }
    let url = &target.url;
    let outcome = tokio::time::timeout(request_timeout, send(&client, url, &body)).await;
    // C69: a connect error, a timeout or a 5xx means OSV was not reached.
    let reached = match &outcome {
        Ok(Ok(_) | Err(SendError::Decode(_))) => true,
        Ok(Err(SendError::Transport(err))) => err.status().is_some_and(|s| !s.is_server_error()),
        // Central-mode errors never reach this direct-mode path.
        Ok(Err(SendError::Status(_) | SendError::Oversize | SendError::Credential)) | Err(_) => {
            false
        }
    };
    upstreams.record(Call::Osv, reached);

    let matches: Option<Vec<bool>> = match outcome {
        Ok(Ok(response)) if response.results.len() == keys.len() => Some(
            response
                .results
                .iter()
                .map(|result| result.vulns.iter().any(|vuln| vuln.id.starts_with("MAL-")))
                .collect(),
        ),
        Ok(Ok(response)) => {
            tracing::warn!(
                queries = keys.len(),
                results = response.results.len(),
                "OSV answered a different number of results than queries; failing the batch open"
            );
            None
        }
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "a batch of OSV lookups could not be sent");
            None
        }
        Err(_) => {
            tracing::warn!(?request_timeout, "an OSV lookup batch timed out");
            None
        }
    };

    for (index, (key, waiter)) in keys.into_iter().zip(waiters).enumerate() {
        let matched = matches.as_ref().is_some_and(|matches| matches[index]);
        // Only a real answer is cached, before the reply and whether or not anyone
        // receives it: a waiter that stopped listening must not cost the next caller
        // another round trip, or lose a match. A failed batch has no answer, so it
        // caches nothing (it could otherwise overwrite a live match).
        if matches.is_some() {
            cache.put(key, matched);
        }
        let _ = waiter.send(matched);
    }
}

/// A managed endpoint's flush (C1030): the answer must carry the Probation envelope, only
/// a non-degraded `upstream_ok` answer counts as OSV reached, and a failed or degraded
/// result answers from the stale window instead of failing a retained match open (C1031).
#[allow(clippy::too_many_arguments)]
async fn flush_central(
    client: &Client,
    target: &Target,
    central: &Central,
    keys: Vec<(Ecosystem, String, String)>,
    waiters: Vec<tokio::sync::oneshot::Sender<bool>>,
    request_timeout: Duration,
    cache: &Arc<OsvCache>,
    upstreams: &Arc<UpstreamHealth>,
) {
    let n = keys.len();
    // LS-F6: the key function the server validates with. A key it refuses is never sent
    // and is degraded (counted), never silently a no-match.
    let sendable: Vec<usize> = (0..n)
        .filter(|i| {
            let (ecosystem, name, version) = &keys[*i];
            osv_ecosystem(*ecosystem).is_some() && osv_key(*ecosystem, name, version).is_ok()
        })
        .collect();
    let body = QueryBatchRequest {
        queries: sendable
            .iter()
            .map(|i| {
                let (ecosystem, name, version) = &keys[*i];
                Query {
                    package: Package {
                        name: name.clone(),
                        ecosystem: osv_ecosystem(*ecosystem).unwrap_or(""),
                    },
                    version: version.clone(),
                }
            })
            .collect(),
    };
    let m = sendable.len();
    if m < n {
        // A key the shared function refuses is never sent; it is counted so it is visible.
        upstreams.add_osv_keys_refused((n - m) as u64);
        tracing::warn!(
            refused = n - m,
            "OSV keys refused by the key function were not asked about"
        );
    }
    let sent = if m == 0 {
        // Nothing to ask: no call, and nothing is recorded about the server.
        Ok(Ok(Vec::new()))
    } else {
        tokio::time::timeout(
            request_timeout,
            send_central(client, target, central, &body, m * 8192 + 4096),
        )
        .await
    };
    let answer = match sent {
        Ok(Ok(_)) if m == 0 => Some(probation_policy::osv_wire::CentralAnswer {
            upstream_ok: true,
            outcomes: Vec::new(),
        }),
        Ok(Ok(bytes)) => match parse_central(&bytes, m) {
            Ok(answer) => Some(answer),
            Err(err) => {
                tracing::warn!(
                    ?err,
                    "the OSV server's answer was not usable; failing the batch open"
                );
                None
            }
        },
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "a batch of OSV lookups could not be sent to the server");
            None
        }
        Err(_) => {
            tracing::warn!(?request_timeout, "an OSV lookup batch timed out");
            None
        }
    };
    let reached = answer.as_ref().is_some_and(|answer| answer.upstream_ok);
    if m > 0 {
        upstreams.record(Call::Osv, reached);
        if !reached {
            upstreams.add_osv_server_unreached(1);
        }
    }
    let mut outcomes = vec![OsvOutcome::Degraded; n];
    if let Some(answer) = answer {
        for (i, outcome) in sendable.iter().zip(answer.outcomes) {
            outcomes[*i] = outcome;
        }
    }
    let degraded = outcomes
        .iter()
        .filter(|o| **o == OsvOutcome::Degraded)
        .count();
    upstreams.record_osv_results(n as u64, degraded as u64);

    let mut replies = Vec::with_capacity(n);
    for (key, outcome) in keys.into_iter().zip(outcomes) {
        // Stored before the reply and whether or not anyone receives it. Only a match or
        // an `upstream_ok` no-match is stored; a degraded result stores nothing and keeps
        // whatever the cache already holds.
        replies.push(match outcome {
            OsvOutcome::Matched => {
                cache.put(key, true);
                true
            }
            OsvOutcome::NoMatch => {
                cache.put(key, false);
                false
            }
            OsvOutcome::Degraded => cache.stale_match(&key),
        });
    }
    // A new match is on disk before anyone is told about it.
    let persisting = Arc::clone(cache);
    let _ = tokio::task::spawn_blocking(move || persisting.persist()).await;
    for (waiter, matched) in waiters.into_iter().zip(replies) {
        let _ = waiter.send(matched);
    }
}

async fn send_central(
    client: &Client,
    target: &Target,
    central: &Central,
    body: &QueryBatchRequest,
    read_cap: usize,
) -> Result<Vec<u8>, SendError> {
    let body = serde_json::to_vec(body).expect("a struct of strings always serializes");
    let mut request = client
        .post(target.url.clone())
        .header(CONTENT_TYPE, "application/json")
        .body(body);
    // Decided against the configured origin, not the URL a redirect might have named.
    if target.url.origin() == central.origin {
        let mut value = HeaderValue::from_str(&format!("Bearer {}", central.credential))
            .map_err(|_| SendError::Credential)?;
        value.set_sensitive(true);
        request = request.header(AUTHORIZATION, value);
    }
    let mut response = request.send().await.map_err(SendError::Transport)?;
    if !response.status().is_success() {
        return Err(SendError::Status(response.status().as_u16()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(SendError::Transport)? {
        if bytes.len() + chunk.len() > read_cap {
            return Err(SendError::Oversize);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn send(
    client: &Client,
    url: &Url,
    body: &QueryBatchRequest,
) -> Result<QueryBatchResponse, SendError> {
    // Written out by hand rather than `RequestBuilder::json`: this crate's `reqwest`
    // dependency does not enable the `json` cargo feature (it is not otherwise
    // needed), so the body is serialized explicitly and the response is parsed from
    // its raw bytes instead.
    let body = serde_json::to_vec(body).expect("a struct of strings always serializes");
    let response = client
        .post(url.clone())
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(SendError::Transport)?;
    // A non-2xx is a failure like any other; `error_for_status` turns it into an
    // `Err` variant `send`'s single failure branch already covers, so a collector
    // that answers `500` is treated exactly like one that never answers at all.
    let response = response.error_for_status().map_err(SendError::Transport)?;
    let bytes = response.bytes().await.map_err(SendError::Transport)?;
    serde_json::from_slice(&bytes).map_err(SendError::Decode)
}

/// Every way `send` can fail to produce a usable [`QueryBatchResponse`], folded into
/// `flush`'s single failure branch alongside a length mismatch and a timeout.
#[derive(Debug)]
enum SendError {
    Transport(reqwest::Error),
    Decode(serde_json::Error),
    /// Central mode: any non-2xx, including a redirect that was not followed.
    Status(u16),
    Oversize,
    Credential,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Transport(err) => write!(f, "{err}"),
            SendError::Decode(err) => write!(f, "the response could not be decoded: {err}"),
            SendError::Status(status) => write!(f, "the server answered {status}"),
            SendError::Oversize => write!(f, "the answer was larger than its bound"),
            SendError::Credential => write!(f, "the credential cannot be sent as a header"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    fn request(name: &str) -> (OsvRequest, oneshot::Receiver<bool>) {
        let (tx, rx) = oneshot::channel();
        (
            ((Ecosystem::Npm, name.to_owned(), "1.0.0".to_owned()), tx),
            rx,
        )
    }

    /// A `wiremock` server that counts the requests it receives, so a test can
    /// assert exactly one flush happened.
    async fn counting_server(
        response: wiremock::ResponseTemplate,
    ) -> (
        Url,
        wiremock::MockServer,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer};

        let server = MockServer::builder().start().await;
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&count);
        Mock::given(method("POST"))
            .and(path("/v1/querybatch"))
            .respond_with(move |_: &wiremock::Request| {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                response.clone()
            })
            .mount(&server)
            .await;
        let url = Url::parse(&format!("{}/v1/querybatch", server.uri())).unwrap();
        (url, server, count)
    }

    /// The server refuses a body over 1 MiB (`OsvLimits::body_cap`, LS-F7). A legal client batch
    /// is `OSV_BATCH_RECORDS` keys, each at most 1024 bytes of name and of version, so it can
    /// never reach that cap.
    #[test]
    fn a_maximum_size_client_batch_fits_the_server_body_cap() {
        const SERVER_BODY_CAP: usize = 1 << 20;
        let queries: Vec<Query> = (0..OSV_BATCH_RECORDS)
            .map(|i| Query {
                package: Package {
                    name: format!("{i:04}{}", "n".repeat(1020)),
                    ecosystem: "PyPI",
                },
                version: "1".repeat(1024),
            })
            .collect();
        let body = serde_json::to_vec(&QueryBatchRequest { queries }).unwrap();
        assert!(
            body.len() < SERVER_BODY_CAP / 2 + SERVER_BODY_CAP / 8,
            "{} bytes",
            body.len()
        );
    }

    #[tokio::test]
    async fn batcher_flushes_on_record_count_cap() {
        let body = serde_json::json!({
            "results": (0..OSV_BATCH_RECORDS).map(|_| serde_json::json!({"vulns": []})).collect::<Vec<_>>(),
        });
        let (url, server, count) =
            counting_server(wiremock::ResponseTemplate::new(200).set_body_json(body)).await;

        let (tx, rx) = mpsc::channel(OSV_BATCH_RECORDS + 8);
        let shutdown = CancellationToken::new();
        let handle = tokio::spawn(run(
            Client::builder().no_proxy().build().expect("a client"),
            url,
            rx,
            Duration::from_secs(5),
            Arc::new(OsvCache::new(Duration::from_secs(60))),
            shutdown.clone(),
            Arc::default(),
        ));

        let mut waiters = Vec::new();
        for i in 0..OSV_BATCH_RECORDS {
            let (request, reply) = request(&format!("pkg-{i}"));
            tx.send(request).await.unwrap();
            waiters.push(reply);
        }

        for waiter in waiters {
            assert!(!waiter.await.unwrap());
        }
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "exactly the count-cap's worth triggers exactly one flush, immediately"
        );

        drop(tx);
        shutdown.cancel();
        let _ = handle.await;
        drop(server);
    }

    /// `tokio::time::advance` needs the `test-util` feature, which this crate does
    /// not enable, so this waits out `OSV_BATCH_INTERVAL` for real rather than
    /// fast-forwarding a paused clock.
    #[tokio::test]
    async fn batcher_flushes_on_interval() {
        let body = serde_json::json!({"results": [{"vulns": []}]});
        let (url, server, count) =
            counting_server(wiremock::ResponseTemplate::new(200).set_body_json(body)).await;

        let (tx, rx) = mpsc::channel(8);
        let shutdown = CancellationToken::new();
        let handle = tokio::spawn(run(
            Client::builder().no_proxy().build().expect("a client"),
            url,
            rx,
            Duration::from_secs(5),
            Arc::new(OsvCache::new(Duration::from_secs(60))),
            shutdown.clone(),
            Arc::default(),
        ));

        let (req, reply) = request("left-pad");
        tx.send(req).await.unwrap();
        assert_eq!(
            count.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a single request under the count cap does not flush immediately"
        );

        tokio::time::sleep(OSV_BATCH_INTERVAL + Duration::from_millis(200)).await;
        assert!(!reply.await.unwrap());
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);

        drop(tx);
        shutdown.cancel();
        let _ = handle.await;
        drop(server);
    }

    #[tokio::test]
    async fn batcher_never_blocks_past_timeout_on_a_hung_connection() {
        // A collector that would match, but answers far too late.
        let body = serde_json::json!({"results": [{"vulns": [{"id": "MAL-2026-0001"}]}]});
        let (url, _server, _count) = counting_server(
            wiremock::ResponseTemplate::new(200)
                .set_body_json(body)
                .set_delay(Duration::from_secs(60)),
        )
        .await;

        let (tx, rx) = mpsc::channel(8);
        let shutdown = CancellationToken::new();
        let request_timeout = Duration::from_millis(100);
        let handle = tokio::spawn(run(
            Client::builder().no_proxy().build().expect("a client"),
            url,
            rx,
            request_timeout,
            Arc::new(OsvCache::new(Duration::from_secs(60))),
            shutdown.clone(),
            Arc::default(),
        ));

        let (req, reply) = request("left-pad");
        let started = Instant::now();
        tx.send(req).await.unwrap();
        // The interval flush fires, then the outbound call times out: the reply
        // lands within the two plus slack, never hanging on the connection.
        let matched = reply.await.unwrap();
        let elapsed = started.elapsed();
        assert!(!matched, "a hung connection fails the batch open");
        assert!(
            elapsed < OSV_BATCH_INTERVAL + request_timeout + Duration::from_millis(500),
            "the flush must not block past its own timeout bound; took {elapsed:?}"
        );

        drop(tx);
        shutdown.cancel();
        let _ = handle.await;
    }

    /// Shutdown drains everything already queued, in count-capped flushes, and
    /// answers every waiter.
    #[tokio::test]
    async fn batcher_drains_a_full_queue_in_capped_flushes_on_shutdown() {
        let (url, server, count) = super::super::tests::osv_server(200, true, Duration::ZERO).await;
        let queued = OSV_BATCH_RECORDS + 10;
        let (tx, rx) = mpsc::channel(queued);
        let mut replies = Vec::new();
        for i in 0..queued {
            let (req, reply) = request(&format!("pkg-{i}"));
            tx.send(req).await.unwrap();
            replies.push(reply);
        }
        let shutdown = CancellationToken::new();
        shutdown.cancel();
        run(
            Client::builder().no_proxy().build().expect("a client"),
            url,
            rx,
            Duration::from_secs(5),
            Arc::new(OsvCache::new(Duration::from_secs(60))),
            shutdown,
            Arc::default(),
        )
        .await;

        for reply in replies {
            assert!(reply.await.unwrap(), "every queued lookup was answered");
        }
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
        drop(server);
    }

    #[tokio::test]
    async fn batcher_fails_open_the_whole_batch_on_length_mismatch() {
        // Two queries go in; the collector answers with only one result.
        let body = serde_json::json!({"results": [{"vulns": []}]});
        let (url, server, _count) =
            counting_server(wiremock::ResponseTemplate::new(200).set_body_json(body)).await;

        let (tx, rx) = mpsc::channel(8);
        let shutdown = CancellationToken::new();
        let handle = tokio::spawn(run(
            Client::builder().no_proxy().build().expect("a client"),
            url,
            rx,
            Duration::from_secs(5),
            Arc::new(OsvCache::new(Duration::from_secs(60))),
            shutdown.clone(),
            Arc::default(),
        ));

        let (req_a, reply_a) = request("pkg-a");
        let (req_b, reply_b) = request("pkg-b");
        tx.send(req_a).await.unwrap();
        tx.send(req_b).await.unwrap();

        drop(tx);
        shutdown.cancel();
        let _ = handle.await;
        drop(server);

        assert!(
            !reply_a.await.unwrap(),
            "every waiter fails open on a mismatch"
        );
        assert!(!reply_b.await.unwrap());
    }

    /// Closing the channel ends the batcher as shutdown does, and answers what is
    /// already batched the same way.
    #[tokio::test]
    async fn batcher_answers_its_open_batch_when_the_channel_closes() {
        let body = serde_json::json!({"results": [{"vulns": []}, {"vulns": []}]});
        let (url, server, count) =
            counting_server(wiremock::ResponseTemplate::new(200).set_body_json(body)).await;

        let (tx, rx) = mpsc::channel(8);
        let (req_a, reply_a) = request("pkg-a");
        let (req_b, reply_b) = request("pkg-b");
        tx.send(req_a).await.unwrap();
        tx.send(req_b).await.unwrap();
        drop(tx);

        run(
            Client::builder().no_proxy().build().expect("a client"),
            url,
            rx,
            Duration::from_secs(5),
            Arc::new(OsvCache::new(Duration::from_secs(60))),
            CancellationToken::new(),
            Arc::default(),
        )
        .await;

        assert_eq!(reply_a.await, Ok(false), "a batched lookup is answered");
        assert_eq!(reply_b.await, Ok(false));
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
        drop(server);
    }

    #[tokio::test]
    async fn batcher_drains_after_shutdown_signal() {
        let body = serde_json::json!({"results": [{"vulns": []}]});
        let (url, server, count) =
            counting_server(wiremock::ResponseTemplate::new(200).set_body_json(body)).await;

        let (tx, rx) = mpsc::channel(8);
        let shutdown = CancellationToken::new();
        let handle = tokio::spawn(run(
            Client::builder().no_proxy().build().expect("a client"),
            url,
            rx,
            Duration::from_secs(5),
            Arc::new(OsvCache::new(Duration::from_secs(60))),
            shutdown.clone(),
            Arc::default(),
        ));

        let (req, reply) = request("left-pad");
        tx.send(req).await.unwrap();
        // Queued but under the count cap and well inside the interval: nothing has
        // flushed yet.
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);

        shutdown.cancel();
        assert!(
            !reply.await.unwrap(),
            "the queued request is drained and actually answered by the collector on \
             shutdown, rather than left unanswered or dropped"
        );
        let _ = handle.await;
        drop(tx);
        drop(server);
    }
    /// What an operator reads in the log for each way a lookup batch can fail.
    #[test]
    fn every_send_failure_says_why() {
        let decode = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        for (failure, text) in [
            (
                SendError::Decode(decode),
                "the response could not be decoded: EOF while parsing",
            ),
            (SendError::Status(503), "the server answered 503"),
            (SendError::Oversize, "the answer was larger than its bound"),
            (
                SendError::Credential,
                "the credential cannot be sent as a header",
            ),
        ] {
            assert!(
                failure.to_string().starts_with(text),
                "{failure:?}: {failure}"
            );
        }
    }
}
