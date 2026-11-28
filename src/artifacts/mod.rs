//! Verified artifact delivery: SPEC §9's `serve(reference)`, in its order.
//!
//! ```text
//! reject expired policy or a locally known package/digest block
//! ensure current project metadata, refreshing if its TTL expired
//! require reference still belongs to that project snapshot
//! evaluate current policy using advertised and previously computed digests
//! if verified content is cached: open and pin the immutable file
//! else: download, hash, verify, pin, publish
//! revalidate project membership if metadata expired while downloading
//! perform the final policy check immediately before response creation
//! stream the already verified local file to the client
//! ```
//!
//! Three orderings in here are the point of the whole module.
//!
//! **PERF-01.** The blocklist snapshot is loaded and a locally conclusive denial is
//! answered *first*, before anything that could touch the network. A known-malware
//! block does not wait for upstream, which is what
//! `artifacts_verification::local_block_denies_with_upstream_unreachable` asserts by
//! making every upstream call fail.
//!
//! **Membership.** A reference is servable only while a sufficiently fresh upstream
//! snapshot still advertises it. Upstream removal is a different signal from this
//! firewall's blocklist — a version can be unpublished for being malicious without any
//! blocklist ever naming it — and cached bytes do not make a withdrawn release
//! available.
//!
//! **The revocation boundary.** The snapshot is loaded again immediately before the
//! response is created, and that second load is the ordering point SPEC §9 names: a
//! request loading it after a publication must see the publication. The result of
//! that check is the only way to obtain an [`stream::Authorized`], and an
//! [`stream::ArtifactResponse`] with a body cannot be built without one — so a path
//! that skipped it does not compile rather than failing a review.

pub mod content;
pub mod download;
pub mod reference;
pub mod stream;

use std::sync::Arc;

use axum::http::Method;

use crate::App;
use crate::artifacts::content::{ContentError, PinnedFile};
use crate::artifacts::stream::{ArtifactResponse, Authorized, RangeRequest};
use crate::http::error::{ApiError, storage_error};
use crate::http::logging;
use crate::managed::Principal;
use crate::policy::{Candidate, CompiledPolicy, Decision, DenyReason, Digest, Ecosystem};
use crate::store::rows::{ReferenceId, ReferenceRow};
use crate::{npm, osv, pypi};

pub use download::{DownloadError, VerifiedContent};
pub use reference::{ArtifactReference, InvalidReferenceId};

/// `GET|HEAD /{ecosystem}/artifacts/{reference_id}/{filename}`.
///
/// `ecosystem` is the root the request arrived under, which the route decided rather
/// than the client.
///
/// `principal` names the policy in managed mode. Each request decides under its own:
/// waiters sharing one transfer share only its verified bytes (C104).
pub async fn serve_artifact(
    app: &Arc<App>,
    principal: Option<&Principal>,
    ecosystem: Ecosystem,
    id: ReferenceId,
    filename: &str,
    method: &Method,
    range_header: Option<&str>,
) -> Result<ArtifactResponse, ApiError> {
    serve_artifact_in(
        app,
        principal,
        ecosystem,
        0,
        id,
        filename,
        method,
        range_header,
    )
    .await
}

/// The decision a request would get before any byte is fetched (the first half of [`serve_artifact_in`]): the policy is valid, the reference is
/// this registry's and ecosystem's and this filename, and the current policy allows it. A refusal is the same error `serve_artifact_in` gives
/// (and is recorded the same way); the row is returned so a caller can see whether its bytes are already verified on disk.
pub async fn preflight(
    app: &Arc<App>,
    principal: Option<&Principal>,
    ecosystem: Ecosystem,
    registry_id: u64,
    id: ReferenceId,
    filename: &str,
) -> Result<ReferenceRow, ApiError> {
    let policy = app
        .policy_for(principal)
        .ok_or(ApiError::PolicyUnavailable)?;
    let now = app.clock.now_utc_micros();
    if !policy
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.is_valid_at(now))
    {
        return Err(ApiError::PolicyUnavailable);
    }
    let row = load_reference(app, id).await?;
    if row.registry_id != registry_id
        || row.reference.ecosystem != ecosystem
        || row.reference.filename != filename
    {
        return Err(ApiError::NotFound);
    }
    let pinned = row.pinned_digests();
    match evaluate(app, &policy, now, &row, &pinned).await {
        Decision::Allow => Ok(row),
        other => Err(refused(app, principal, &policy, now, &row, &pinned, other)),
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn serve_artifact_in(
    app: &Arc<App>,
    principal: Option<&Principal>,
    ecosystem: Ecosystem,
    registry_id: u64,
    id: ReferenceId,
    filename: &str,
    method: &Method,
    range_header: Option<&str>,
) -> Result<ArtifactResponse, ApiError> {
    // The ordering point, read before anything else about this request. PERF-01: a
    // locally conclusive answer is reached without a single upstream call.
    let policy = app
        .policy_for(principal)
        .ok_or(ApiError::PolicyUnavailable)?;
    let now = app.clock.now_utc_micros();
    if !policy
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.is_valid_at(now))
    {
        return Err(ApiError::PolicyUnavailable);
    }

    let row = load_reference(app, id).await?;
    // What this request is *about* is now known, and it is the row that says so. The
    // decision line takes its ecosystem from here rather than from the path, so a
    // request refused below is still logged under the ecosystem whose policy owns it.
    logging::record_ecosystem(row.reference.ecosystem);
    // The ecosystem is part of what the reference *is*, exactly as the filename is. A
    // reference id is a deterministic hash over public metadata and explicitly not an
    // authorization token (SPEC §9), so anyone can carry a valid npm id to the PyPI
    // root; serving it there would log the wrong ecosystem for a decision the other
    // ecosystem's policy made. Refusing here is one comparison, and it runs before
    // anything else this request could be measured by.
    if row.registry_id != registry_id || row.reference.ecosystem != ecosystem {
        return Err(ApiError::NotFound);
    }
    // The filename is part of what the reference *is*; a URL that names another one
    // is not this reference (SPEC §9: "The server looks up the record; it never
    // constructs an upstream URL from an arbitrary client URL parameter").
    if row.reference.filename != filename {
        return Err(ApiError::NotFound);
    }

    let pinned = row.pinned_digests();
    match evaluate(app, &policy, now, &row, &pinned).await {
        Decision::Allow => {}
        other => return Err(refused(app, principal, &policy, now, &row, &pinned, other)),
    }

    // Only now, with every locally conclusive answer already given (PERF-01), does
    // this request touch upstream metadata.
    // A NuGet registry's `target_url` names its service index; every file lives anywhere on its host.
    let nuget_root = principal
        .and_then(|p| p.registry_origin.as_ref())
        .filter(|_| row.reference.ecosystem == Ecosystem::NuGet)
        .and_then(|target| crate::nuget::serve::selected_root(app, target));
    let origin = if row.reference.ecosystem == Ecosystem::NuGet {
        nuget_root.as_ref()
    } else {
        principal.and_then(|p| p.registry_origin.as_ref())
    };
    let private_cidrs = principal.map_or(&[][..], |p| p.registry_private_cidrs.as_slice());
    let read_authorization = principal.and_then(|p| p.registry_read_authorization.as_deref());
    ensure_membership(
        app,
        &row,
        principal,
        origin,
        private_cidrs,
        read_authorization,
    )
    .await?;

    // A Cargo archive that lives outside the registry's index path is fetched from the origin its descriptor
    // declares, and only from there; the registry's credential goes along only when that is the registry's own origin.
    let archive = principal
        .and_then(|p| p.registry_archive_origin.as_ref())
        .filter(|archive| {
            row.reference.ecosystem == Ecosystem::Cargo
                && url_under(archive, &row.reference.upstream_url)
        });
    // A Go registry's declared archive origin, from the same principal the request was admitted under.
    let go_archive = principal
        .and_then(|p| p.registry_archive_origin.as_ref())
        .filter(|_| {
            matches!(
                row.reference.ecosystem,
                Ecosystem::Go
                    | Ecosystem::NuGet
                    | Ecosystem::Maven
                    | Ecosystem::Conan
                    | Ecosystem::Oci
            )
        });
    let (download_origin, download_authorization) = match archive {
        Some(archive) => (
            Some(archive),
            read_authorization
                .filter(|_| origin.is_some_and(|own| own.origin() == archive.origin())),
        ),
        None => (origin, read_authorization),
    };
    let (file, pinned, downloaded) = open_or_download(
        app,
        &row,
        pinned,
        download_origin,
        private_cidrs,
        download_authorization,
        go_archive,
    )
    .await?;
    // SPEC §11 asks the decision line to carry a cache status. For an artifact that is
    // exactly this: were the bytes already verified on disk, or did this request pay
    // for the transfer?
    logging::record_cache(if downloaded {
        logging::CacheStatus::Miss
    } else {
        logging::CacheStatus::Hit
    });
    let total_length = file.size();

    // SPEC §9: "revalidate project membership if metadata expired while downloading".
    // A transfer can take fifteen minutes, so a snapshot that was fresh when it
    // started need not be when it ends. This re-checks after any transfer rather than
    // working out whether the TTL lapsed mid-flight: it is one comparison stricter,
    // and a great deal simpler to be sure of.
    if downloaded {
        ensure_membership(
            app,
            &row,
            principal,
            origin,
            private_cidrs,
            read_authorization,
        )
        .await?;
    }

    // The final check. SPEC §9: "A request is authorized by its final successful
    // policy check immediately before response creation."
    let policy = app
        .policy_for(principal)
        .ok_or(ApiError::PolicyUnavailable)?;
    let now = app.clock.now_utc_micros();
    // C1029: read the OSV generation BEFORE evaluating, so a verdict change landing
    // during or after the evaluation is seen by the gate at release.
    let osv_generation = app.osv.generation();
    let osv_seen = osv_generation.load(std::sync::atomic::Ordering::Acquire);
    let decision = evaluate(app, &policy, now, &row, &pinned).await;
    let revision = policy.snapshot.as_ref().map(|snapshot| snapshot.revision);
    let Some(auth) = Authorized::from_decision(decision, revision) else {
        // No witness, no body — and not because a caller remembered to check.
        return Err(refused(
            app, principal, &policy, now, &row, &pinned, decision,
        ));
    };
    record_would_block(app, principal, &policy, now, &row, &pinned).await;
    let auth = auth.under_authority(
        principal
            .and_then(|principal| principal.authority.clone())
            .map(|authority| authority.with_osv(osv_generation, osv_seen)),
    );

    if method == Method::HEAD {
        // SPEC §9: HEAD runs every check, including a cold verification, and returns
        // no body.
        return Ok(ArtifactResponse::head_only(auth, total_length));
    }

    Ok(match stream::parse_range(range_header, total_length) {
        RangeRequest::Whole => ArtifactResponse::with_body(auth, file, None, total_length),
        RangeRequest::One(range) => {
            ArtifactResponse::with_body(auth, file, Some(range), total_length)
        }
        RangeRequest::Unsatisfiable => ArtifactResponse::range_not_satisfiable(auth, total_length),
    })
}

/// SPEC §9: "Every artifact request must confirm that the reference is still
/// advertised by a sufficiently fresh upstream project snapshot […] A removed
/// reference is unavailable even if its bytes remain cached."
///
/// The reference id is a deterministic hash of public metadata and SPEC §9 is
/// explicit that it is "not an authorization token", so this is what stops a URL
/// anyone could compute from outliving the release it names.
///
/// Every artifact request reaches this, warm ones included, so the set it asks for is
/// parsed once per project snapshot and kept with it rather than recomputed per call
/// (SPEC §12's warm-artifact target).
async fn ensure_membership(
    app: &App,
    row: &ReferenceRow,
    principal: Option<&Principal>,
    origin: Option<&url::Url>,
    private_cidrs: &[ipnet::IpNet],
    read_authorization: Option<&str>,
) -> Result<(), ApiError> {
    let advertised = match row.reference.ecosystem {
        Ecosystem::Npm => {
            npm::ensure_fresh_project_at(
                app,
                &row.reference.name,
                row.registry_id,
                origin,
                private_cidrs,
                read_authorization,
            )
            .await?
        }
        Ecosystem::PyPi => {
            pypi::ensure_fresh_project_in(app, &row.reference.name, row.registry_id, principal)
                .await?
        }
        Ecosystem::RubyGems => {
            crate::rubygems::serve::ensure_fresh_project_in(
                app,
                &row.reference.name,
                &row.reference.filename,
                row.registry_id,
                principal,
            )
            .await?
        }
        Ecosystem::Cargo => {
            crate::cargo_registry::serve::ensure_fresh_project_in(
                app,
                &row.reference,
                row.registry_id,
                principal,
            )
            .await?
        }
        Ecosystem::Go => {
            crate::go_modules::serve::ensure_fresh_project_in(
                app,
                &row.reference,
                row.registry_id,
                principal,
            )
            .await?
        }
        Ecosystem::NuGet => {
            crate::nuget::serve::ensure_fresh_project_in(
                app,
                &row.reference,
                row.registry_id,
                principal,
            )
            .await?
        }
        Ecosystem::Maven => {
            crate::maven::serve::ensure_fresh_project_in(
                app,
                &row.reference,
                row.registry_id,
                principal,
            )
            .await?
        }
        Ecosystem::Conan => {
            crate::conan::serve::ensure_fresh_project_in(
                app,
                &row.reference,
                row.registry_id,
                principal,
            )
            .await?
        }
        Ecosystem::Oci => {
            crate::oci::serve::ensure_fresh_project_in(
                app,
                &row.reference,
                row.registry_id,
                principal,
            )
            .await?
        }
    };

    if advertised.contains(&row.id) {
        return Ok(());
    }

    tracing::info!(
        reference = %row.id.to_hex(),
        ecosystem = row.reference.ecosystem.as_tag(),
        package = %row.reference.name,
        version = %row.reference.version,
        "refusing a reference the current upstream snapshot no longer advertises"
    );
    // The bytes may still be cached and perfectly valid. They are not available.
    Err(ApiError::NotFound)
}

/// One `now`, one policy, and both kinds of digest knowledge: what upstream
/// advertised and what we computed ourselves (SPEC §9). Routes through
/// `osv::evaluate` (D2) rather than calling `policy::evaluate` directly, so OSV is
/// resolved for a candidate this checkpoint would otherwise allow.
async fn evaluate(
    app: &App,
    policy: &CompiledPolicy,
    now: i64,
    row: &ReferenceRow,
    pinned: &[Digest],
) -> Decision {
    let mut candidate = candidate(row, pinned);
    // An OCI blob has one policy identity, its sha256: the one the firewall computed while the bytes streamed in, whatever spelling the
    // client asked with (a block by digest names it), and a digest blocked under any repository is blocked in every one.
    let sha256_text;
    if row.reference.ecosystem == Ecosystem::Oci {
        if row.reference.version.starts_with("sha512:")
            && let Some(computed) = pinned
                .iter()
                .find(|digest| digest.algorithm == crate::policy::HashAlgorithm::Sha256)
        {
            sha256_text = format!("sha256:{}", hex::encode(&computed.bytes));
            candidate.version = &sha256_text;
        }
        if let Some(blocked) = crate::oci::serve::blocked_anywhere(policy, now, candidate.version) {
            return blocked;
        }
    }
    osv::evaluate_scoped(
        &app.osv,
        policy,
        now,
        &candidate,
        app.osv_scope(row.registry_id),
    )
    .await
}

fn candidate<'a>(row: &'a ReferenceRow, pinned: &'a [Digest]) -> Candidate<'a> {
    Candidate {
        ecosystem: row.reference.ecosystem,
        name: &row.reference.name,
        version: &row.reference.version,
        publication: row.publication_time(),
        advertised_digests: &row.reference.expected,
        pinned_digests: pinned,
    }
}

/// The error for a refused artifact. In managed mode the refusal is also an activity
/// row for the key's owner, naming the rule and the layer behind it (C23, C92).
fn refused(
    app: &App,
    principal: Option<&Principal>,
    policy: &CompiledPolicy,
    now: i64,
    row: &ReferenceRow,
    pinned: &[Digest],
    decision: Decision,
) -> ApiError {
    if let (Some(principal), Some(managed)) = (principal, app.managed()) {
        managed.record_refused(
            principal,
            policy,
            now,
            &candidate(row, pinned),
            decision,
            true,
        );
    }
    decision_error(decision, now)
}

/// A served artifact whose OSV setting is log-only and which OSV flags is recorded as
/// "would have blocked" (C81). The OSV answer is read from the cache `osv::evaluate`
/// just filled; after a failed lookup nothing is cached, so nothing is recorded and
/// OSV is not queried again (diagnostic only, no verdict change).
async fn record_would_block(
    app: &App,
    principal: Option<&Principal>,
    policy: &CompiledPolicy,
    now: i64,
    row: &ReferenceRow,
    pinned: &[Digest],
) {
    let (Some(principal), Some(managed)) = (principal, app.managed()) else {
        return;
    };
    let candidate = candidate(row, pinned);
    let rules = policy
        .policy
        .rules_for(candidate.ecosystem, candidate.name, candidate.version);
    if rules.osv != probation_policy::OsvSetting::LogOnly
        || app
            .osv
            .cached_or_stale(candidate.ecosystem, candidate.name, candidate.version)
            != Some(true)
    {
        return;
    }
    let verdict = crate::policy::decide(policy, &candidate, now, true);
    managed.record_decision(
        principal,
        candidate.ecosystem,
        candidate.name,
        Some(candidate.version),
        &verdict,
    );
}

/// The reference record, from memory where possible. SPEC §9: the record is
/// persisted before its URL is advertised, so a reference this instance has never
/// committed is a `404` rather than something to go and find out about.
async fn load_reference(app: &App, id: ReferenceId) -> Result<ReferenceRow, ApiError> {
    let caches = app.store().caches();
    // The invalidation count is read with the miss, before the query: a download
    // that drops this entry while the query runs has changed the row this request
    // is about to read, and the guarded insert below then refuses to put it back.
    let (seen, cached) = caches.references.get_with_seen(&id);
    if let Some(row) = cached {
        return Ok((*row).clone());
    }

    let row = app
        .store()
        .get_reference(id)
        .await
        .map_err(storage_error)?
        .ok_or(ApiError::NotFound)?;
    caches
        .references
        .insert_if_current(id, Arc::new(row.clone()), approximate_bytes(&row), seen);
    Ok(row)
}

fn approximate_bytes(row: &ReferenceRow) -> u64 {
    (row.reference.name.len()
        + row.reference.version.len()
        + row.reference.filename.len()
        + row.reference.upstream_url.as_str().len()) as u64
        + 512
}

/// The cached branch and the cold branch, with the same answer: an open file of
/// verified bytes, and the digests this instance has pinned for them.
async fn open_or_download(
    app: &Arc<App>,
    row: &ReferenceRow,
    pinned: Vec<Digest>,
    origin: Option<&url::Url>,
    private_cidrs: &[ipnet::IpNet],
    read_authorization: Option<&str>,
    go_archive: Option<&url::Url>,
) -> Result<(PinnedFile, Vec<Digest>, bool), ApiError> {
    // C1028: a credential-bearing read (the caller's own upstream credential, or any request
    // the allow-list of LS-F4 classed request-scoped) is never served from and never
    // written to the shared content store; its body lives in a request-owned file.
    if app.service_policy().is_some()
        && (read_authorization.is_some() || crate::http::logging::request_scoped())
    {
        let scoped = download::fetch_request_scoped(
            app,
            row,
            origin,
            private_cidrs,
            read_authorization.map(str::to_owned),
            go_archive,
        )
        .await
        .map_err(|err| service_download_error(app, &err))?;
        let mut pinned = pinned;
        if pinned.is_empty() {
            pinned = vec![
                Digest {
                    algorithm: crate::policy::HashAlgorithm::Sha256,
                    bytes: Box::from(scoped.sha256.as_slice()),
                },
                Digest {
                    algorithm: crate::policy::HashAlgorithm::Sha512,
                    bytes: Box::from(scoped.sha512.as_slice()),
                },
            ];
        }
        app.store().caches().references.remove(&row.id);
        let file = PinnedFile::request_scoped(scoped.file, scoped.size);
        return Ok((file, pinned, true));
    }
    if let (Some(key), Some(size)) = (row.content_key, row.pinned_size) {
        match app.content.open_verified(&key, size).await {
            Ok(file) => return Ok((file, pinned, false)),
            // SPEC §9: "Detect missing files and size mismatches and discard their
            // cache mappings." The pins are not discarded with them.
            Err(err) => {
                tracing::warn!(
                    reference = %row.id.to_hex(),
                    content = %key,
                    error = %err,
                    "the cached file is unusable; dropping the mapping and refetching"
                );
                // A wrong-sized file is not this key's content. It goes before its
                // mapping, as an evicted one does, so nothing on disk answers to the
                // key once the mapping is gone.
                if matches!(err, ContentError::SizeMismatch { .. }) {
                    app.content.evict(&key).await;
                }
                if let Err(err) = app.store().clear_content_key(key).await {
                    tracing::warn!(error = %err, "the stale content mapping could not be cleared");
                }
                app.store().caches().references.remove(&row.id);
            }
        }
    }

    let verified = download::fetch_at(
        app,
        row,
        origin.cloned(),
        private_cidrs.to_vec(),
        read_authorization.map(str::to_owned),
        go_archive.cloned(),
    )
    .await
    .map_err(|err| service_download_error(app, &err))?;
    // The row in hand predates the pins this download just established.
    app.store().caches().references.remove(&row.id);

    let file = app
        .content
        .open_verified(&verified.key, verified.size)
        .await
        .map_err(|err| {
            tracing::error!(
                reference = %row.id.to_hex(),
                error = %err,
                "the artifact was published and then could not be opened"
            );
            ApiError::CapacityExhausted
        })?;

    let mut pinned = pinned;
    if pinned.is_empty() {
        pinned = vec![
            Digest {
                algorithm: crate::policy::HashAlgorithm::Sha256,
                bytes: Box::from(verified.sha256.as_slice()),
            },
            Digest {
                algorithm: crate::policy::HashAlgorithm::Sha512,
                bytes: Box::from(verified.sha512.as_slice()),
            },
        ];
    }
    Ok((file, pinned, true))
}

pub(crate) fn decision_error(decision: Decision, now: i64) -> ApiError {
    match decision {
        // Not reachable: a caller only asks for the error of a non-`Allow` decision.
        // Refusing is still the right answer if one ever does.
        Decision::Allow => ApiError::Blocked {
            reason: "the artifact is not authorized",
        },
        Decision::Hold { eligible_at_micros } => ApiError::held(eligible_at_micros, now),
        Decision::Deny(reason) => ApiError::Blocked {
            reason: deny_reason(reason),
        },
        Decision::Unavailable => ApiError::PolicyUnavailable,
    }
}

const fn deny_reason(reason: DenyReason) -> &'static str {
    match reason {
        DenyReason::BlockedPackage => "the package is blocked",
        DenyReason::BlockedVersion => "the version is blocked",
        DenyReason::BlockedDigest => "the artifact digest is blocked",
        DenyReason::MalformedTimestamp => "the upstream publication time is malformed",
        DenyReason::FutureTimestamp => "the upstream publication time is in the future",
        DenyReason::NoTimestamp => "no publication time has been established",
        DenyReason::BlockedByOsv => {
            "the artifact is blocked by a known OSV malicious-package advisory"
        }
    }
}

/// SPEC §11's rows, from the failure that produced them.
/// Taken by reference because one transfer's error is shared by every waiter on it
/// (SPEC §9: "returned consistently to waiters"), and `DownloadError` carries an
/// `io::Error` and a `turso::Error`, neither of which clones.
/// In shared-service mode an upstream 401/403 on an artifact is the caller's credential
/// being refused, as it is on metadata; elsewhere it stays an upstream failure.
fn service_download_error(app: &App, err: &DownloadError) -> ApiError {
    if app.service_policy().is_some() {
        match err {
            DownloadError::Upstream(crate::upstream::UpstreamError::Status(401)) => {
                return ApiError::UpstreamUnauthenticated;
            }
            DownloadError::Upstream(crate::upstream::UpstreamError::Status(403)) => {
                return ApiError::UpstreamDenied;
            }
            _ => {}
        }
    }
    download_error(err, app.clock.now_utc_micros())
}

fn download_error(err: &DownloadError, now: i64) -> ApiError {
    match err {
        DownloadError::Refused(_) => {
            tracing::info!(error = %err, "policy refused verified artifact bytes");
        }
        // SPEC §10: "never relax policy to free space".
        DownloadError::Capacity(_) => {
            tracing::error!(error = %err, "local storage could not take the artifact");
        }
        _ => tracing::warn!(error = %err, "an artifact download failed"),
    }

    match err {
        DownloadError::Refused(decision) => decision_error(*decision, now),
        DownloadError::Capacity(_) => ApiError::CapacityExhausted,
        DownloadError::Temp(crate::http::credential_temp::TempError::TooLarge) => {
            ApiError::PayloadTooLarge
        }
        DownloadError::Temp(crate::http::credential_temp::TempError::Busy) => ApiError::Overloaded,
        DownloadError::Temp(_) => ApiError::CapacityExhausted,
        DownloadError::Upstream(crate::upstream::UpstreamError::Timeout) => {
            ApiError::UpstreamTimeout
        }
        DownloadError::Upstream(_) => ApiError::UpstreamFailure,
        DownloadError::IntegrityMismatch { .. }
        | DownloadError::PinConflict
        | DownloadError::SizeMismatch { .. } => ApiError::IntegrityMismatch,
        DownloadError::TooLarge { .. } => ApiError::UpstreamInvalid,
        DownloadError::Storage(err) => storage_error(err),
        // SPEC §10: no download permit was free, so the request is refused rather
        // than queued behind the transfers that hold them.
        DownloadError::Overloaded => ApiError::Overloaded,
        // Not reachable: a transfer is cancelled only when no waiter is left to be
        // told. Refusing is still the right answer if one ever is.
        DownloadError::Cancelled => ApiError::Overloaded,
        // The transfer task died. Slice 9 ruled on the provisional mapping it
        // inherited: SPEC §11 needs no internal-failure row, because `503` already is
        // the instance-local row and this is an instance-local failure — `502` would
        // blame upstream for a fault that is ours. What did change is the reason: this
        // is no longer reported as `OVERLOADED`, because nothing was at capacity.
        DownloadError::Aborted => ApiError::InternalFailure,
    }
}

/// `url` is on `base`'s scheme, host and port and under its path prefix (whole segments).
fn url_under(base: &url::Url, url: &url::Url) -> bool {
    if base.origin() != url.origin() || url.path().split('/').any(|segment| segment == "..") {
        return false;
    }
    let prefix = base.path().trim_end_matches('/');
    prefix.is_empty() || url.path() == prefix || url.path().starts_with(&format!("{prefix}/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::StoreError;

    /// The exhaustive match compiles, and the new arm renders a real, non-empty
    /// reason string rather than the placeholder every other arm already has.
    #[test]
    fn deny_reason_maps_blocked_by_osv_in_artifacts_mod() {
        assert_eq!(
            deny_reason(DenyReason::BlockedByOsv),
            "the artifact is blocked by a known OSV malicious-package advisory"
        );
    }

    /// SPEC §11's rows for a refused decision: a hold carries its deadline, a
    /// denial its reason, and no policy in force is `503`.
    #[test]
    fn every_decision_maps_to_its_row() {
        assert_eq!(
            decision_error(
                Decision::Hold {
                    eligible_at_micros: 3_000_000
                },
                1_000_000
            ),
            ApiError::held(3_000_000, 1_000_000)
        );
        assert_eq!(
            decision_error(Decision::Unavailable, 0),
            ApiError::PolicyUnavailable
        );
        assert!(matches!(
            decision_error(Decision::Allow, 0),
            ApiError::Blocked { .. }
        ));
        for reason in [
            DenyReason::BlockedPackage,
            DenyReason::BlockedVersion,
            DenyReason::BlockedDigest,
            DenyReason::MalformedTimestamp,
            DenyReason::FutureTimestamp,
            DenyReason::NoTimestamp,
        ] {
            assert_eq!(
                decision_error(Decision::Deny(reason), 0),
                ApiError::Blocked {
                    reason: deny_reason(reason)
                }
            );
            assert!(!deny_reason(reason).is_empty());
        }
    }

    /// SPEC §11's rows for a failed transfer, one per way it can fail — and each
    /// failure says what it was.
    #[test]
    fn every_download_failure_maps_to_its_row() {
        use crate::artifacts::content::ContentError;
        use crate::policy::HashAlgorithm;
        use crate::upstream::UpstreamError;

        let digest = |byte| Digest {
            algorithm: HashAlgorithm::Sha256,
            bytes: vec![byte; 32].into_boxed_slice(),
        };
        let rows = [
            (
                DownloadError::Upstream(UpstreamError::Timeout),
                ApiError::UpstreamTimeout,
                "timed out",
            ),
            (
                DownloadError::Upstream(UpstreamError::Status(500)),
                ApiError::UpstreamFailure,
                "upstream answered 500",
            ),
            (
                DownloadError::IntegrityMismatch {
                    expected: digest(1),
                    computed: digest(2),
                },
                ApiError::IntegrityMismatch,
                "but upstream advertised",
            ),
            (
                DownloadError::PinConflict,
                ApiError::IntegrityMismatch,
                "permanently pinned",
            ),
            (
                DownloadError::SizeMismatch {
                    declared: 2,
                    actual: 1,
                },
                ApiError::IntegrityMismatch,
                "declared 2 bytes and delivered 1",
            ),
            (
                DownloadError::TooLarge { limit: 9 },
                ApiError::UpstreamInvalid,
                "exceeds the 9-byte cap",
            ),
            (
                DownloadError::Capacity(ContentError::NoCapacity {
                    wanted: 2,
                    capacity: 1,
                }),
                ApiError::CapacityExhausted,
                "cannot reserve 2 bytes",
            ),
            (
                DownloadError::Refused(Decision::Deny(DenyReason::BlockedDigest)),
                ApiError::Blocked {
                    reason: deny_reason(DenyReason::BlockedDigest),
                },
                "policy refused the verified bytes",
            ),
            (
                DownloadError::Storage(StoreError::Busy),
                ApiError::Overloaded,
                "the storage queue is full",
            ),
            (
                DownloadError::Storage(StoreError::Corrupt("x".to_owned())),
                ApiError::StorageUnusable,
                "the store is unusable",
            ),
            (
                DownloadError::Overloaded,
                ApiError::Overloaded,
                "no artifact download permit",
            ),
            (
                DownloadError::Cancelled,
                ApiError::Overloaded,
                "the last waiter left",
            ),
            (
                DownloadError::Aborted,
                ApiError::InternalFailure,
                "ended without completing",
            ),
        ];
        for (failure, row, text) in rows {
            assert_eq!(download_error(&failure, 0), row, "{failure}");
            assert!(failure.to_string().contains(text), "{failure}");
        }
    }
    /// A credential-read temporary file that refuses the body maps by why: too large is
    /// `413`'s row, a busy total is retryable overload, anything else is local capacity.
    #[test]
    fn a_refused_temporary_file_maps_by_its_reason() {
        use crate::http::credential_temp::TempError;
        for (refusal, row) in [
            (TempError::TooLarge, ApiError::PayloadTooLarge),
            (TempError::Busy, ApiError::Overloaded),
            (TempError::NoSpace, ApiError::CapacityExhausted),
            (TempError::Io, ApiError::CapacityExhausted),
        ] {
            let failure = DownloadError::Temp(refusal);
            assert_eq!(download_error(&failure, 0), row, "{failure}");
        }
        assert_eq!(
            DownloadError::Temp(TempError::TooLarge).to_string(),
            "the credential-read temporary file refused the body: TooLarge"
        );
    }
}
