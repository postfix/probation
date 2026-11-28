//! The cold path: fetch one artifact, verify it completely, pin what it taught us,
//! and only then publish it.
//!
//! The whole of SPEC §9's verification block is here, in its order:
//!
//! ```text
//! stream upstream bytes to a temporary file
//! compute SHA-256 and SHA-512 in the same pass
//! verify upstream integrity and expected size when available
//! require digests equal previously pinned digests for this reference, if any
//! persist computed digests, even when policy now blocks them
//! reevaluate the latest policy
//! atomically publish allowed bytes in the content cache
//! ```
//!
//! Three properties are structural rather than remembered. The bytes never exist as
//! one buffer — they go to a [`TempDownload`] chunk by chunk, so a 5 GiB artifact
//! costs one chunk of memory. The three hashers are fed from that same chunk, so
//! SHA-256, SHA-512 and SHA-1 cost one pass over the body and not three. And the
//! running total is checked against the cap inside that pass, so an artifact that
//! exceeds it is abandoned on the chunk that crosses it rather than after the body
//! has finished arriving.
//!
//! Content decoding is off for this transfer — the artifact client sets
//! `no_gzip`/`no_brotli`/`no_zstd` (SPEC §9) — so the bytes hashed here are the bytes
//! upstream served.
//!
//! # One transfer per reference (FLOW-01)
//!
//! SPEC §9: "Concurrent requests for one reference share one fetch and verification
//! result. […] A disconnected waiter releases its request resources without
//! cancelling other waiters. If the last waiter leaves before artifact publication,
//! cancel the fetch and remove its temporary file and reservation. Once the durable
//! publication transaction starts, finish that bounded operation."
//!
//! [`DownloadCoordinator`] is where that lives, and two decisions carry it:
//!
//! * the transfer runs in a **task of its own**, never in a requesting task. A
//!   request that disappears drops its own future and nothing else, so "one waiter
//!   cancelling leaves the others running" is structural rather than remembered.
//! * everything else — the waiter accounting, the publish-or-cancel latch and the
//!   guard that answers the waiters on every way out — is
//!   [`crate::concurrency::SingleFlight`], which is also what coalesces metadata
//!   refreshes (SPEC §10). One latch, two callers.

use std::fmt;
use std::sync::Arc;

use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};

use crate::App;
use crate::artifacts::content::{ContentError, ContentKey};
use crate::concurrency::{Resolution, SingleFlight, Slot};
use crate::http::error::ApiError;
use crate::managed::report::Call;
use crate::policy::{Candidate, Decision, Digest, Ecosystem, HashAlgorithm};
use crate::store::cache::{CachedProject, ProjectKey};
use crate::store::rows::{ReferenceId, ReferenceRow};
use crate::store::{PinOutcome, StoreError};
use crate::upstream::{ArtifactRequest, OriginKind, UpstreamError, UrlRejection};

/// What a complete, verified download produced.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedContent {
    pub key: ContentKey,
    pub sha256: [u8; 32],
    pub sha512: [u8; 64],
    pub size: u64,
}

/// The digests of one complete body, all three from one pass.
#[derive(Clone, Copy, Debug)]
struct Computed {
    sha256: [u8; 32],
    sha512: [u8; 64],
    sha1: [u8; 20],
    /// Only for Conan's manifest check (a manifest lists MD5 digests).
    md5: [u8; 16],
    size: u64,
}

impl Computed {
    fn digest(&self, algorithm: HashAlgorithm) -> Digest {
        let bytes: Box<[u8]> = match algorithm {
            HashAlgorithm::Sha256 => Box::from(self.sha256.as_slice()),
            HashAlgorithm::Sha512 => Box::from(self.sha512.as_slice()),
            HashAlgorithm::Sha1 => Box::from(self.sha1.as_slice()),
        };
        Digest { algorithm, bytes }
    }

    /// The two SPEC §9 pins, as `policy::evaluate` takes them.
    fn pinned_digests(&self) -> Vec<Digest> {
        vec![
            self.digest(HashAlgorithm::Sha256),
            self.digest(HashAlgorithm::Sha512),
        ]
    }
}

/// What one transfer produced, shared by every waiter on it. The error is behind an
/// `Arc` because `DownloadError` carries an `io::Error` and a `turso::Error`, neither
/// of which can be cloned per waiter.
#[derive(Clone)]
enum SlotOutcome {
    Verified(VerifiedContent),
    Failed(Arc<DownloadError>),
}

/// What one coalesced metadata refresh produced, shared by every request that joined
/// it. `ApiError` is `Copy`, so unlike a transfer's error it needs no `Arc`; the
/// project itself is behind one, so joining costs an `Arc` clone rather than a copy of
/// the whole document and its per-reference maps.
pub type RefreshOutcome = Result<Arc<CachedProject>, ApiError>;

/// The in-flight upstream work this instance coalesces: one artifact transfer per
/// reference (SPEC §9, FLOW-01) and one metadata refresh per project (SPEC §10).
///
/// Two tables, one primitive, and neither knows anything about the other. They live
/// behind one `App` field because that is the field `App` has for in-flight upstream
/// work; the mechanism itself is [`crate::concurrency::SingleFlight`], which is where
/// the races are decided.
#[derive(Default)]
pub struct DownloadCoordinator {
    transfers: SingleFlight<ReferenceId, SlotOutcome>,
    metadata: SingleFlight<ProjectKey, RefreshOutcome>,
}

impl DownloadCoordinator {
    pub fn new() -> DownloadCoordinator {
        DownloadCoordinator::default()
    }

    /// One transfer per reference.
    fn transfers(&self) -> &SingleFlight<ReferenceId, SlotOutcome> {
        &self.transfers
    }

    /// One metadata refresh per project. npm and PyPI share this one table:
    /// `ProjectKey` carries the ecosystem, so two projects of the same name in the two
    /// ecosystems are still two pieces of work.
    pub fn metadata(&self) -> &SingleFlight<ProjectKey, RefreshOutcome> {
        &self.metadata
    }

    /// How many requests are currently sharing this reference's transfer. Zero when
    /// none is in flight.
    pub fn waiting_on(&self, id: &ReferenceId) -> usize {
        self.transfers.waiting_on(id)
    }

    /// Whether this reference has a transfer in the table at all.
    pub fn in_flight(&self, id: &ReferenceId) -> bool {
        self.transfers.in_flight(id)
    }

    /// Whether this reference's transfer has passed the point after which it always
    /// completes.
    pub fn publishing(&self, id: &ReferenceId) -> bool {
        self.transfers.publishing(id)
    }
}

/// One cold artifact, start to finish, shared with every other request for the same
/// reference. Returns only when the bytes are verified, durable, and their mapping is
/// committed.
pub async fn fetch(
    app: &Arc<App>,
    row: &ReferenceRow,
) -> Result<VerifiedContent, Arc<DownloadError>> {
    fetch_at(app, row, None, Vec::new(), None, None).await
}

pub async fn fetch_at(
    app: &Arc<App>,
    row: &ReferenceRow,
    origin: Option<url::Url>,
    private_cidrs: Vec<ipnet::IpNet>,
    read_authorization: Option<String>,
    archive: Option<url::Url>,
) -> Result<VerifiedContent, Arc<DownloadError>> {
    #[cfg(feature = "test-support")]
    crate::pause::at("before transfer join", &row.reference.filename).await;
    let (slot, leader, _waiter) = app.downloads.transfers().join(row.id);

    if leader {
        // Its own task: this request's future may be dropped at any moment, and SPEC
        // §9 says that must not cancel the transfer the other waiters are on.
        let app = Arc::clone(app);
        let row = row.clone();
        let started = Arc::clone(&slot);
        tokio::spawn(async move {
            run(
                app,
                row,
                origin,
                private_cidrs,
                read_authorization,
                archive,
                started,
            )
            .await
        });
    }

    match slot.wait().await {
        Some(SlotOutcome::Verified(content)) => Ok(content),
        Some(SlotOutcome::Failed(err)) => Err(err),
        // The task went away without recording an outcome and without its `Resolution`
        // running, which happens only if the runtime itself is going away.
        None => Err(Arc::new(DownloadError::Cancelled)),
    }
}

/// The transfer task: one complete attempt, then one outcome for every waiter.
///
/// The [`Resolution`] is what makes that "every way out" rather than "every way out
/// this code thought of" — see `concurrency::single_flight` for why it is a `Drop`
/// guard and not a `catch_unwind` around `transfer`.
async fn run(
    app: Arc<App>,
    row: ReferenceRow,
    origin: Option<url::Url>,
    private_cidrs: Vec<ipnet::IpNet>,
    read_authorization: Option<String>,
    archive: Option<url::Url>,
    slot: Arc<Slot<SlotOutcome>>,
) {
    let mut resolution = Resolution::new(
        app.downloads.transfers().clone(),
        row.id,
        Arc::clone(&slot),
        SlotOutcome::Failed(Arc::new(DownloadError::Aborted)),
        row.id.to_hex(),
    );

    // A download of this reference can publish, commit its mapping and retire its slot
    // between the caller's row read and its join; its bytes are then served, not fetched
    // again.
    if let Some(content) = published(&app, row.id).await {
        resolution.answer(SlotOutcome::Verified(content));
        return;
    }
    let outcome = match transfer(
        &app,
        &row,
        origin.as_ref(),
        &private_cidrs,
        read_authorization,
        archive.as_ref(),
        &slot,
    )
    .await
    {
        Ok(content) => SlotOutcome::Verified(content),
        Err(err) => SlotOutcome::Failed(Arc::new(err)),
    };
    resolution.answer(outcome);
}

/// The bytes an earlier download of `id` published: its committed mapping, when the file
/// it names is still there.
async fn published(app: &App, id: ReferenceId) -> Option<VerifiedContent> {
    let row = app.store().get_reference(id).await.ok()??;
    let (Some(key), Some(size), Some(sha256), Some(sha512)) = (
        row.content_key,
        row.pinned_size,
        row.pinned_sha256,
        row.pinned_sha512,
    ) else {
        return None;
    };
    app.content.open_verified(&key, size).await.ok()?;
    Some(VerifiedContent {
        key,
        sha256,
        sha512,
        size,
    })
}

async fn transfer(
    app: &App,
    row: &ReferenceRow,
    origin: Option<&url::Url>,
    private_cidrs: &[ipnet::IpNet],
    read_authorization: Option<String>,
    archive: Option<&url::Url>,
    slot: &Slot<SlotOutcome>,
) -> Result<VerifiedContent, DownloadError> {
    // SPEC §9: "Bound active downloads globally." One permit per transfer, not per
    // waiter — the waiters above are sharing this one. The wait for it is short and
    // bounded (`Limits::download_permit`), and it ends when the last waiter leaves.
    let permit = tokio::select! {
        biased;
        () = slot.cancelled() => return Err(DownloadError::Cancelled),
        permit = async { if is_small_metadata(row) { app.limits.small_download_permit().await } else { app.limits.download_permit().await } } => permit,
    };
    let _permit = permit.ok_or(DownloadError::Overloaded)?;

    let cap = transfer_cap(row, app.config.max_artifact_bytes.get());
    let read_authorization = selected_catalog_authorization(app, row, origin, read_authorization);
    let read_authorization = crate::oci::serve::ambient_authorization(
        app,
        &row.reference,
        row.registry_id,
        origin,
        private_cidrs,
        read_authorization,
    )
    .await
    .map_err(DownloadError::Upstream)?;
    let sidecar_authorization = read_authorization.clone();
    let opened = match own_origin(app, row, origin, private_cidrs) {
        Ok(()) => {
            app.transport
                .open_artifact(ArtifactRequest {
                    url: row.reference.upstream_url.clone(),
                    origin: origin.cloned(),
                    private_cidrs: private_cidrs.to_vec(),
                    read_authorization,
                    max_bytes: cap,
                    archive_origin: archive.cloned(),
                    allow_archive_redirect: allows_archive_redirect(row),
                })
                .await
        }
        Err(refused) => Err(refused),
    };
    // Recorded under the ecosystem of the request, never by the URL (C69).
    let call = match row.reference.ecosystem {
        Ecosystem::Npm => Call::Npm,
        Ecosystem::PyPi => Call::PypiArtifacts,
        Ecosystem::RubyGems => Call::Rubygems,
        Ecosystem::Cargo => Call::Cargo,
        Ecosystem::Go => Call::Go,
        Ecosystem::NuGet => Call::Nuget,
        Ecosystem::Maven => Call::Maven,
        Ecosystem::Conan => Call::Conan,
        Ecosystem::Oci => Call::Oci,
    };
    app.upstreams.record_upstream(call, &opened);
    let body = opened.map_err(DownloadError::Upstream)?;

    // A declared length over the cap is refused before a byte is transferred. The
    // counted loop below is what refuses one that never declares a length at all.
    if body.declared_length.is_some_and(|declared| declared > cap) {
        return Err(DownloadError::TooLarge { limit: cap });
    }

    // SPEC §10: an unknown-length download counts against `max_artifact_bytes` until
    // its final size is known, and a reservation that cannot be taken refuses the
    // cold request rather than freeing space by force.
    let mut temp = content_write(app, app.content.create_temp(cap).await)?;

    let mut sha256 = Sha256::new();
    let mut sha512 = Sha512::new();
    let legacy_digests = row.reference.ecosystem != Ecosystem::Oci;
    let mut sha1 = Sha1::new();
    let mut md5 = <md5::Md5 as md5::Digest>::new();
    let mut size = 0u64;

    let mut stream = body.stream;
    loop {
        // The one place a cancellation is observed. A transfer whose last waiter has
        // gone stops here rather than after the body has finished arriving, and
        // dropping `temp` on the way out is what removes the temporary file and
        // releases its reservation (SPEC §9).
        let next = tokio::select! {
            biased;
            () = slot.cancelled() => return Err(DownloadError::Cancelled),
            next = futures_util::StreamExt::next(&mut stream) => next,
        };
        let Some(chunk) = next else { break };
        let chunk = chunk.map_err(DownloadError::Upstream)?;
        size = size.saturating_add(chunk.len() as u64);
        if size > cap {
            return Err(DownloadError::TooLarge { limit: cap });
        }
        sha256.update(&chunk);
        sha512.update(&chunk);
        // (sha1 and md5 are for Maven's and Conan's sidecars: an OCI layer is hashed once, with the two digests it is judged and pinned by)
        if legacy_digests {
            sha1.update(&chunk);
            md5::Digest::update(&mut md5, &chunk);
        }
        content_write(app, temp.write_all(&chunk).await)?;
    }

    let computed = Computed {
        sha256: sha256.finalize().into(),
        sha512: sha512.finalize().into(),
        sha1: sha1.finalize().into(),
        md5: md5::Digest::finalize(md5).into(),
        size,
    };

    // A body that stopped early is a truncated download, not a short artifact.
    if let Some(declared) = body.declared_length
        && declared != computed.size
    {
        return Err(DownloadError::SizeMismatch {
            declared,
            actual: computed.size,
        });
    }

    verify_advertised(&row.reference.expected, &computed)?;
    verify_maven_sidecar(
        app,
        row,
        origin,
        private_cidrs,
        sidecar_authorization.clone(),
        &computed,
    )
    .await?;
    verify_conan_manifest(
        app,
        row,
        origin,
        private_cidrs,
        sidecar_authorization,
        &computed,
    )
    .await?;

    // STATE-01. This runs before the policy re-check on purpose: SPEC §9 says
    // "persist computed digests, even when policy now blocks them", so a block
    // discovered from our own digest is remembered rather than re-learned on every
    // later attempt.
    match app
        .store()
        .pin_computed_digests(row.id, computed.sha256, computed.sha512, computed.size)
        .await
        .map_err(DownloadError::Storage)?
    {
        PinOutcome::Established => {
            // The cached project snapshot predates this pin, and a listing rendered
            // from it would judge the version without a digest we now hold. Dropping
            // it is what makes SPEC §9's "the next resolution hides the affected
            // artifact" true for a block that arrives later, too.
            //
            // Unconditional, and this is the one place that is written down. The
            // commit above and this removal are two steps, so a `current_project` that
            // read the entry before the commit reaches its own insert after the
            // removal, holding a pins snapshot that predates this digest. It cannot
            // install it: `ShardedCache::remove` counts this invalidation, and that
            // reader took the count *before* it read, so its guarded insert is refused
            // and the next resolution loads the project afresh. Reuse is
            // generation-checked, the way `RenderedResponse::is_reusable` already is,
            // rather than bounded by `metadata_ttl_seconds`.
            //
            // Managed mode has no one policy to decide with here, and some key's policy
            // may block this digest. So every listing rendered without it goes stale:
            // the generation is bumped before the cached snapshot is dropped, and the
            // next resolution reloads the project with both (C104, SPEC §9).
            if app.managed().is_some() {
                bump_digest_generation(
                    app,
                    row.registry_id,
                    row.reference.ecosystem,
                    &row.reference.name,
                )
                .await;
            }
            app.store()
                .caches()
                .projects
                .remove(&ProjectKey::in_registry(
                    row.registry_id,
                    row.reference.ecosystem,
                    row.reference.name.as_str(),
                ));
        }
        PinOutcome::MatchedExisting => {}
        PinOutcome::Conflict => {
            tracing::error!(
                reference = %row.id.to_hex(),
                package = %row.reference.name,
                version = %row.reference.version,
                computed = %computed.digest(HashAlgorithm::Sha256),
                "the same reference now serves different bytes; keeping the original pins \
                 and discarding these"
            );
            return Err(DownloadError::PinConflict);
        }
    }

    // The latest policy, against digests upstream may never have advertised.
    let now = app.clock.now_utc_micros();
    let pinned = computed.pinned_digests();
    // Managed modes decide per waiter, including the service's selected registry:
    // each waiter decides with its own
    // once the bytes are verified, so one tenant's block cannot refuse another's
    // download (C104). The bytes are published either way.
    let decision = if app.managed().is_some() || app.service_policy().is_some() {
        Decision::Allow
    } else {
        match app.policy() {
            Some(policy) => {
                let candidate = Candidate {
                    ecosystem: row.reference.ecosystem,
                    name: &row.reference.name,
                    version: &row.reference.version,
                    publication: row.publication_time(),
                    advertised_digests: &row.reference.expected,
                    pinned_digests: &pinned,
                };
                crate::osv::evaluate(&app.osv, &policy, now, &candidate).await
            }
            // No blocklist has ever been in force: `evaluate`'s own answer to a missing
            // snapshot.
            None => Decision::Unavailable,
        }
    };
    if decision != Decision::Allow {
        // SPEC §9: "If a computed digest reveals a block not visible in upstream
        // metadata, invalidate that project's filtered metadata."
        if matches!(decision, Decision::Deny(_)) {
            bump_digest_generation(
                app,
                row.registry_id,
                row.reference.ecosystem,
                &row.reference.name,
            )
            .await;
        }
        // The temporary file goes with `temp`; the pins stay.
        return Err(DownloadError::Refused(decision));
    }

    // The latch. SPEC §9: "Once the durable publication transaction starts, finish
    // that bounded operation and leave a valid cache entry." Nothing below this line
    // consults the cancellation token, and a waiter leaving from here on cannot take
    // `CANCELLED` because this exchange has already taken `PUBLISHING`.
    if !slot.begin_publishing() {
        return Err(DownloadError::Cancelled);
    }

    let key = ContentKey::from_sha256(computed.sha256);
    let published = content_write(app, app.content.publish(temp, &key).await)?;
    app.store().note_content_write(true);
    tracing::debug!(
        reference = %row.id.to_hex(),
        content = %key,
        size = computed.size,
        reused = published.reused,
        steps = ?published.steps,
        "published verified artifact bytes"
    );

    // Only now, with the bytes durable on disk (REL-01).
    app.store()
        .publish_content(key, computed.sha512, computed.size, row.id, now)
        .await
        .map_err(DownloadError::Storage)?;

    Ok(VerifiedContent {
        key,
        sha256: computed.sha256,
        sha512: computed.sha512,
        size: computed.size,
    })
}

/// A service caller's registry credential belongs to the selected catalog, not a separate
/// artifact host (for example PyPI's files origin).
/// The most a transfer may read: the configured artifact cap, and for a Go `.info` (a few hundred bytes) 256 KiB and for a
/// `.mod` 16 MiB (what `go` itself accepts), so the small places cannot be held by a hostile upstream's large "tiny" file.
fn transfer_cap(row: &ReferenceRow, configured: u64) -> u64 {
    if is_nuget_small(row) || is_maven_small(row) || is_conan_small(row) {
        // A nuspec, a readme and an icon are kilobytes; nuget.org limits an icon to 1 MB. A POM, a module file, a checksum
        // and a signature are kilobytes too (the largest real POM sampled is under 1 MB).
        return configured.min(16 << 20);
    }
    if row.reference.ecosystem != Ecosystem::Go {
        return configured;
    }
    if row.reference.filename.ends_with(".info") {
        configured.min(256 << 10)
    } else if row.reference.filename.ends_with(".mod") {
        configured.min(16 << 20)
    } else {
        configured
    }
}

/// A Go `.info` or `.mod`: a few hundred bytes that precede every zip and must not queue behind the large transfers.
fn is_small_metadata(row: &ReferenceRow) -> bool {
    (row.reference.ecosystem == Ecosystem::Go
        && (row.reference.filename.ends_with(".info") || row.reference.filename.ends_with(".mod")))
        || is_nuget_small(row)
        || is_maven_small(row)
        || is_conan_small(row)
}

/// A NuGet `.nuspec`, `readme` or `icon`: the small files that accompany every `.nupkg`.
fn is_nuget_small(row: &ReferenceRow) -> bool {
    row.reference.ecosystem == Ecosystem::NuGet && !row.reference.filename.ends_with(".nupkg")
}

/// A Maven POM, Gradle module file, checksum or signature: the small files that accompany every artifact and that must not
/// queue behind the large transfers (a jar or a distribution archive is everything else).
fn is_maven_small(row: &ReferenceRow) -> bool {
    row.reference.ecosystem == Ecosystem::Maven
        && [
            ".pom", ".module", ".sha1", ".md5", ".sha256", ".sha512", ".asc", ".xml",
        ]
        .iter()
        .any(|ext| row.reference.filename.ends_with(ext))
}

/// A Conan recipe or package file that is not an archive (`conanfile.py`, `conanmanifest.txt`, `conaninfo.txt`, metadata): kilobytes that must
/// not queue behind the `conan_export.tgz`, `conan_sources.tgz` and `conan_package.tgz` transfers.
fn is_conan_small(row: &ReferenceRow) -> bool {
    row.reference.ecosystem == Ecosystem::Conan && !row.reference.filename.ends_with(".tgz")
}

/// A Go `.zip` is the one transfer whose redirect may land on an archive origin (the proxy's bucket or
/// the registry's declared one); `.info` and `.mod` never follow it.
fn allows_archive_redirect(row: &ReferenceRow) -> bool {
    (row.reference.ecosystem == Ecosystem::Go && row.reference.filename.ends_with(".zip")) || (row.reference.ecosystem == Ecosystem::NuGet && row.reference.filename.ends_with(".nupkg"))
        // A registry's jar or archive may be answered with a redirect to its storage; its small files never are.
        || (row.reference.ecosystem == Ecosystem::Maven && !is_maven_small(row))
        || (row.reference.ecosystem == Ecosystem::Conan && !is_conan_small(row))
        // A blob is answered with a redirect to the registry's storage (a signed URL); the credential never follows it.
        || row.reference.ecosystem == Ecosystem::Oci
}

fn selected_catalog_authorization(
    app: &App,
    row: &ReferenceRow,
    origin: Option<&url::Url>,
    read_authorization: Option<String>,
) -> Option<String> {
    if app.service_policy().is_some() {
        let metadata_kind = match row.reference.ecosystem {
            crate::policy::Ecosystem::Npm => OriginKind::NpmMetadata,
            crate::policy::Ecosystem::PyPi => OriginKind::PypiMetadata,
            crate::policy::Ecosystem::RubyGems => OriginKind::RubygemsMetadata,
            crate::policy::Ecosystem::Cargo => OriginKind::CargoIndex,
            crate::policy::Ecosystem::Go => OriginKind::GoProxy,
            crate::policy::Ecosystem::NuGet => OriginKind::NugetIndex,
            crate::policy::Ecosystem::Maven => OriginKind::MavenRepo,
            crate::policy::Ecosystem::Conan => OriginKind::ConanRemote,
            crate::policy::Ecosystem::Oci => OriginKind::OciRegistry,
        };
        let selected = origin.unwrap_or_else(|| app.origins.origin(metadata_kind));
        read_authorization.filter(|_| row.reference.upstream_url.origin() == selected.origin())
    } else {
        read_authorization
    }
}

/// A fully received, verified body that lives only in a request-owned temporary file.
pub struct RequestScoped {
    pub file: crate::http::credential_temp::CompletedTemp,
    pub size: u64,
    pub sha256: [u8; 32],
    pub sha512: [u8; 64],
}

/// C1028: the transfer of a credential-bearing read. The body goes to a request-owned
/// file (LS-F16) and never to the shared content store; there is no single-flight, so no
/// other caller can join a transfer made with this caller's credential. First-seen and
/// digest pins hold identity only and are still recorded (cooldown and pin correctness).
pub async fn fetch_request_scoped(
    app: &Arc<App>,
    row: &ReferenceRow,
    origin: Option<&url::Url>,
    private_cidrs: &[ipnet::IpNet],
    read_authorization: Option<String>,
    archive: Option<&url::Url>,
) -> Result<RequestScoped, DownloadError> {
    let temp_dir = app
        .credential_temp
        .as_ref()
        .ok_or(DownloadError::Overloaded)?;
    let permit = if is_small_metadata(row) {
        app.limits.small_download_permit().await
    } else {
        app.limits.download_permit().await
    }
    .ok_or(DownloadError::Overloaded)?;
    let _permit = permit;
    let cap = transfer_cap(row, app.config.max_artifact_bytes.get());
    let read_authorization = selected_catalog_authorization(app, row, origin, read_authorization);
    let read_authorization = crate::oci::serve::ambient_authorization(
        app,
        &row.reference,
        row.registry_id,
        origin,
        private_cidrs,
        read_authorization,
    )
    .await
    .map_err(DownloadError::Upstream)?;
    let sidecar_authorization = read_authorization.clone();
    let opened = match own_origin(app, row, origin, private_cidrs) {
        Ok(()) => {
            app.transport
                .open_artifact(ArtifactRequest {
                    url: row.reference.upstream_url.clone(),
                    origin: origin.cloned(),
                    private_cidrs: private_cidrs.to_vec(),
                    read_authorization,
                    max_bytes: cap,
                    archive_origin: archive.cloned(),
                    allow_archive_redirect: allows_archive_redirect(row),
                })
                .await
        }
        Err(refused) => Err(refused),
    };
    let call = match row.reference.ecosystem {
        Ecosystem::Npm => Call::Npm,
        Ecosystem::PyPi => Call::PypiArtifacts,
        Ecosystem::RubyGems => Call::Rubygems,
        Ecosystem::Cargo => Call::Cargo,
        Ecosystem::Go => Call::Go,
        Ecosystem::NuGet => Call::Nuget,
        Ecosystem::Maven => Call::Maven,
        Ecosystem::Conan => Call::Conan,
        Ecosystem::Oci => Call::Oci,
    };
    app.upstreams.record_upstream(call, &opened);
    let body = opened.map_err(DownloadError::Upstream)?;
    if body.declared_length.is_some_and(|declared| declared > cap) {
        return Err(DownloadError::TooLarge { limit: cap });
    }
    let mut temp = temp_dir
        .begin(body.declared_length)
        .map_err(DownloadError::Temp)?;
    let legacy_digests = row.reference.ecosystem != Ecosystem::Oci;
    let (mut sha256, mut sha512, mut sha1, mut size) =
        (Sha256::new(), Sha512::new(), Sha1::new(), 0u64);
    let mut md5 = <md5::Md5 as md5::Digest>::new();
    let mut stream = body.stream;
    while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
        let chunk = chunk.map_err(DownloadError::Upstream)?;
        size = size.saturating_add(chunk.len() as u64);
        if size > cap {
            return Err(DownloadError::TooLarge { limit: cap });
        }
        sha256.update(&chunk);
        sha512.update(&chunk);
        // (sha1 and md5 are for Maven's and Conan's sidecars: an OCI layer is hashed once, with the two digests it is judged and pinned by)
        if legacy_digests {
            sha1.update(&chunk);
            md5::Digest::update(&mut md5, &chunk);
        }
        // Off the async worker: the temporary file is a plain blocking file.
        temp = temp
            .write_blocking(chunk.to_vec())
            .await
            .map_err(DownloadError::Temp)?;
    }
    if let Some(declared) = body.declared_length
        && declared != size
    {
        return Err(DownloadError::SizeMismatch {
            declared,
            actual: size,
        });
    }
    let completed = temp.into_file();
    let computed = Computed {
        sha256: sha256.finalize().into(),
        sha512: sha512.finalize().into(),
        sha1: sha1.finalize().into(),
        md5: md5::Digest::finalize(md5).into(),
        size,
    };
    let (sha256, sha512) = (computed.sha256, computed.sha512);
    verify_advertised(&row.reference.expected, &computed)?;
    verify_maven_sidecar(
        app,
        row,
        origin,
        private_cidrs,
        sidecar_authorization.clone(),
        &computed,
    )
    .await?;
    verify_conan_manifest(
        app,
        row,
        origin,
        private_cidrs,
        sidecar_authorization,
        &computed,
    )
    .await?;
    match app
        .store()
        .pin_computed_digests(row.id, sha256, sha512, size)
        .await
        .map_err(DownloadError::Storage)?
    {
        PinOutcome::Established => {
            app.store()
                .caches()
                .projects
                .remove(&ProjectKey::in_registry(
                    row.registry_id,
                    row.reference.ecosystem,
                    row.reference.name.as_str(),
                ));
        }
        PinOutcome::MatchedExisting => {}
        PinOutcome::Conflict => return Err(DownloadError::PinConflict),
    }
    Ok(RequestScoped {
        file: completed,
        size,
        sha256,
        sha512,
    })
}

/// SPEC §10: "Storage write failures make readiness false". A write the content
/// directory refused is one; a full budget is not, because nothing was written.
fn content_write<T>(app: &App, result: Result<T, ContentError>) -> Result<T, DownloadError> {
    if matches!(result, Err(ContentError::Write { .. })) {
        app.store().note_content_write(false);
    }
    result.map_err(DownloadError::Capacity)
}

/// F10: an artifact is fetched only from its own ecosystem's origins — an npm tarball
/// from the npm origin, a PyPI file from the files or the index origin. The transport
/// admits any configured origin, so without this a document could send a fetch to
/// the other ecosystem's host.
fn own_origin(
    app: &App,
    row: &ReferenceRow,
    origin: Option<&url::Url>,
    private_cidrs: &[ipnet::IpNet],
) -> Result<(), UpstreamError> {
    let selected = origin
        .map(|origin| {
            crate::upstream::OriginSet::selected_npm_with_private(
                origin.clone(),
                private_cidrs.to_vec(),
            )
        })
        .transpose()
        .map_err(UpstreamError::RejectedUrl)?;
    let origins = selected.as_ref().unwrap_or(&app.origins);
    let own: &[OriginKind] = match row.reference.ecosystem {
        Ecosystem::Npm => &[OriginKind::NpmMetadata],
        Ecosystem::PyPi => &[OriginKind::PypiArtifacts, OriginKind::PypiMetadata],
        // A selected registry's origin travels in the slot `selected_npm_with_private` fills.
        Ecosystem::RubyGems => &[OriginKind::RubygemsMetadata, OriginKind::NpmMetadata],
        // The crate files live on the `dl` host of `config.json`; a selected registry travels in the npm slot.
        Ecosystem::Cargo => &[
            OriginKind::CargoArtifacts,
            OriginKind::CargoIndex,
            OriginKind::NpmMetadata,
        ],
        // Go's archives are served by the proxy itself (proxy.golang.org answers `.zip` directly);
        // a selected registry travels in the npm slot.
        Ecosystem::Go => &[OriginKind::GoProxy, OriginKind::NpmMetadata],
        // The flat container is on the index host; a selected registry travels in the npm slot.
        Ecosystem::NuGet => &[OriginKind::NugetIndex, OriginKind::NpmMetadata],
        // Every file of a version is in the repository's own tree; a selected registry travels in the npm slot.
        Ecosystem::Maven => &[OriginKind::MavenRepo, OriginKind::NpmMetadata],
        // Every file of a recipe or package revision is under the remote's own `v2/conans` tree; a selected registry travels in the npm slot.
        Ecosystem::Conan => &[OriginKind::ConanRemote, OriginKind::NpmMetadata],
        // A blob is under the registry's own `/v2/{name}/blobs/` tree; a selected registry travels in the npm slot.
        Ecosystem::Oci => &[OriginKind::OciRegistry, OriginKind::NpmMetadata],
    };
    let url = &row.reference.upstream_url;
    // An OCI foreign layer is fetched from the URL its manifest names, when the operator's list admits that host.
    if row.reference.ecosystem == Ecosystem::Oci && app.origins.admits_foreign(url) {
        return Ok(());
    }
    // Admitted against each own origin rather than by `kind_of`, which names only the
    // first of several origins configured to the same URL.
    if own.iter().any(|kind| origins.admit(url, *kind).is_ok()) {
        return Ok(());
    }
    let rejection = origins.admit_any(url).err();
    Err(UpstreamError::RejectedUrl(
        rejection.unwrap_or(UrlRejection::ForeignOrigin),
    ))
}

/// A failed bump is logged and not fatal. Standalone refuses the artifact either way,
/// and the worst consequence is a rendered response that stays current one generation
/// too long. In managed mode the bump follows a new pin and nothing is refused here:
/// a failed one leaves other keys' listings rendered before the pin reusable, showing
/// a version their policy blocks by this digest, until their metadata TTL ends. The
/// artifact itself is still refused to them by their own final check.
async fn bump_digest_generation(app: &App, registry_id: u64, ecosystem: Ecosystem, name: &str) {
    if let Err(err) = app
        .store()
        .bump_digest_generation_in(registry_id, ecosystem, name)
        .await
    {
        tracing::warn!(
            package = %name,
            error = %err,
            "could not invalidate the project's rendered metadata after a new pin or a \
             computed digest that revealed a block"
        );
    }
}

/// SRI verification semantics over digests we computed ourselves: the strongest
/// algorithm upstream advertised is the one that decides, and at least one entry of
/// that algorithm has to match.
///
/// A weaker entry alongside a stronger one is not a second chance — that is exactly
/// what "the strongest algorithm decides" exists to prevent — and a reference that
/// advertises nothing has nothing to check here, which is what makes the permanent
/// pins load-bearing for it (SPEC §15, STATE-01).
///
/// The comparison is over digest *bytes*, decoded strictly by `policy::digest`
/// when the metadata was parsed. The `ssri` crate is deliberately not used: its
/// `Integrity::to_hex` unwraps and its parser does not check digest length, and
/// checking with it would mean holding the whole artifact in memory, which the
/// streaming download above exists to avoid.
/// A Maven file is checked against the `.sha1` the registry publishes next to it before its digests are pinned, when it publishes one:
/// corruption in transit or in a mirror's cache is then a refusal, not a permanent pin. A missing (404) or unreadable (not hex) sidecar
/// is no check; any other failure to read it fails closed. A sidecar, a signature and a metadata document have no sidecar of their own.
async fn verify_maven_sidecar(
    app: &App,
    row: &ReferenceRow,
    origin: Option<&url::Url>,
    private_cidrs: &[ipnet::IpNet],
    read_authorization: Option<String>,
    computed: &Computed,
) -> Result<(), DownloadError> {
    let name = row.reference.filename.as_str();
    if row.reference.ecosystem != Ecosystem::Maven
        || [
            ".sha1",
            ".md5",
            ".sha256",
            ".sha512",
            ".asc",
            "maven-metadata.xml",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
    {
        return Ok(());
    }
    let mut url = row.reference.upstream_url.clone();
    let path = format!("{}.sha1", url.path());
    url.set_path(&path);
    let fetched = app
        .transport
        .fetch_metadata(crate::upstream::MetadataRequest {
            url,
            origin: origin.cloned(),
            private_cidrs: private_cidrs.to_vec(),
            read_authorization,
            accept: "text/plain",
            validators: None,
            max_bytes: 4096,
        })
        .await;
    app.upstreams.record_upstream(Call::Maven, &fetched);
    let body = match fetched {
        Ok(crate::upstream::MetadataResponse::Fresh { body, .. }) => body,
        Ok(crate::upstream::MetadataResponse::Missing) => return Ok(()),
        Ok(crate::upstream::MetadataResponse::NotModified { .. }) => {
            return Err(DownloadError::Upstream(UpstreamError::Status(304)));
        }
        // A registry that has no such file may answer 403 (a bucket that does not list what is absent) as well as 404: the sidecar is
        // absent, not a failure of the file.
        Err(UpstreamError::Status(403)) => return Ok(()),
        Err(error) => return Err(DownloadError::Upstream(error)),
    };
    let Some(published) = std::str::from_utf8(&body)
        .ok()
        .and_then(|text| text.split_whitespace().next())
        .and_then(|token| Digest::parse_hex(HashAlgorithm::Sha1, &token.to_ascii_lowercase()).ok())
    else {
        return Ok(());
    };
    let ours = computed.digest(HashAlgorithm::Sha1);
    if published == ours {
        return Ok(());
    }
    Err(DownloadError::IntegrityMismatch {
        expected: published,
        computed: ours,
    })
}

/// A Conan file is checked against the `conanmanifest.txt` of its own revision (`name: md5` lines) before its digests are pinned, when the
/// manifest lists it: corruption or substitution is then a refusal, not a permanent pin. A manifest itself, a nested (metadata) file, a file the
/// manifest does not list and a manifest the remote does not have (404, 403) are no check; any other failure to read it fails closed.
async fn verify_conan_manifest(
    app: &App,
    row: &ReferenceRow,
    origin: Option<&url::Url>,
    private_cidrs: &[ipnet::IpNet],
    read_authorization: Option<String>,
    computed: &Computed,
) -> Result<(), DownloadError> {
    let name = row.reference.filename.as_str();
    let Some((_, file)) = name.rsplit_once("/files/") else {
        return Ok(());
    };
    if row.reference.ecosystem != Ecosystem::Conan
        || file == "conanmanifest.txt"
        || file.contains('/')
    {
        return Ok(());
    }
    // The manifest is the file's sibling: the last path segment of the URL (percent-encoded as it is) is replaced.
    let mut url = row.reference.upstream_url.clone();
    let Ok(mut segments) = url.path_segments_mut() else {
        return Ok(());
    };
    segments.pop().push("conanmanifest.txt");
    drop(segments);
    let fetched = app
        .transport
        .fetch_metadata(crate::upstream::MetadataRequest {
            url,
            origin: origin.cloned(),
            private_cidrs: private_cidrs.to_vec(),
            read_authorization,
            accept: "text/plain",
            validators: None,
            max_bytes: 1 << 20,
        })
        .await;
    app.upstreams.record_upstream(Call::Conan, &fetched);
    let body = match fetched {
        Ok(crate::upstream::MetadataResponse::Fresh { body, .. }) => body,
        Ok(crate::upstream::MetadataResponse::Missing) | Err(UpstreamError::Status(403)) => {
            return Ok(());
        }
        Ok(crate::upstream::MetadataResponse::NotModified { .. }) => {
            return Err(DownloadError::Upstream(UpstreamError::Status(304)));
        }
        Err(error) => return Err(DownloadError::Upstream(error)),
    };
    let Ok(text) = std::str::from_utf8(&body) else {
        return Ok(());
    };
    let ours: String = computed.md5.iter().map(|b| format!("{b:02x}")).collect();
    for line in text.lines() {
        if let Some((listed, digest)) = line.rsplit_once(": ")
            && listed == file
            && digest.trim().len() == 32
            && !digest.trim().eq_ignore_ascii_case(&ours)
        {
            // ponytail: no HashAlgorithm for MD5, so the mismatch is reported as the remote's bad answer (502), still fail closed.
            return Err(DownloadError::Upstream(UpstreamError::Status(502)));
        }
    }
    Ok(())
}

fn verify_advertised(expected: &[Digest], computed: &Computed) -> Result<(), DownloadError> {
    let strongest = [
        HashAlgorithm::Sha512,
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha1,
    ]
    .into_iter()
    .find(|algorithm| expected.iter().any(|digest| digest.algorithm == *algorithm));

    let Some(algorithm) = strongest else {
        return Ok(());
    };
    let ours = computed.digest(algorithm);
    if expected
        .iter()
        .filter(|digest| digest.algorithm == algorithm)
        .any(|digest| *digest == ours)
    {
        return Ok(());
    }

    Err(DownloadError::IntegrityMismatch {
        expected: expected
            .iter()
            .find(|digest| digest.algorithm == algorithm)
            .cloned()
            .unwrap_or_else(|| ours.clone()),
        computed: ours,
    })
}

#[derive(Debug)]
pub enum DownloadError {
    Upstream(UpstreamError),
    /// The bytes do not match what upstream said they would be.
    IntegrityMismatch {
        expected: Digest,
        computed: Digest,
    },
    /// The bytes do not match what this reference has always meant (STATE-01).
    PinConflict,
    SizeMismatch {
        declared: u64,
        actual: u64,
    },
    TooLarge {
        limit: u64,
    },
    /// The local filesystem could not take the bytes. SPEC §10: a `503`, never a
    /// relaxation of policy.
    Capacity(ContentError),
    /// The request-owned temporary file of a credential-bearing read refused the body.
    Temp(crate::http::credential_temp::TempError),
    /// Policy answered something other than `Allow` after the download completed.
    Refused(Decision),
    Storage(StoreError),
    /// No download permit was free. SPEC §10: refused, never queued.
    Overloaded,
    /// The last waiter left before publication began, so the transfer stopped and its
    /// temporary file and reservation went with it (FLOW-01). No request observes
    /// this: cancellation happens only when none is left to.
    Cancelled,
    /// The transfer task ended without an outcome — it panicked, or the runtime took
    /// it. The permit, the temporary file and its reservation are released by their
    /// own `Drop` during the unwind; this is what releases the *slot*, so one failure
    /// costs one request rather than the reference.
    Aborted,
}

impl fmt::Display for DownloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DownloadError::Upstream(err) => write!(f, "{err}"),
            DownloadError::IntegrityMismatch { expected, computed } => write!(
                f,
                "the artifact hashes to {computed}, but upstream advertised {expected}"
            ),
            DownloadError::PinConflict => f.write_str(
                "the artifact no longer matches the digests permanently pinned for this reference",
            ),
            DownloadError::SizeMismatch { declared, actual } => write!(
                f,
                "upstream declared {declared} bytes and delivered {actual}"
            ),
            DownloadError::TooLarge { limit } => {
                write!(f, "the artifact exceeds the {limit}-byte cap")
            }
            DownloadError::Capacity(err) => write!(f, "{err}"),
            DownloadError::Temp(err) => write!(
                f,
                "the credential-read temporary file refused the body: {err:?}"
            ),
            DownloadError::Refused(decision) => {
                write!(f, "policy refused the verified bytes: {decision:?}")
            }
            DownloadError::Storage(err) => write!(f, "{err}"),
            DownloadError::Overloaded => f.write_str("no artifact download permit was available"),
            DownloadError::Cancelled => {
                f.write_str("the last waiter left before the download was published")
            }
            DownloadError::Aborted => f.write_str("the artifact transfer ended without completing"),
        }
    }
}

impl std::error::Error for DownloadError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn computed() -> Computed {
        Computed {
            sha256: [1; 32],
            sha512: [2; 64],
            sha1: [3; 20],
            md5: [4; 16],
            size: 10,
        }
    }

    fn digest(algorithm: HashAlgorithm, byte: u8) -> Digest {
        Digest {
            algorithm,
            bytes: vec![byte; algorithm.digest_len()].into_boxed_slice(),
        }
    }

    #[test]
    fn nothing_advertised_leaves_nothing_to_check() {
        assert!(verify_advertised(&[], &computed()).is_ok());
    }

    /// The case `pin_established_without_a_strong_advertised_digest` rests on: an old
    /// npm release carries only `dist.shasum`, and that is what gets verified.
    #[test]
    fn a_lone_legacy_sha1_is_what_decides() {
        assert!(verify_advertised(&[digest(HashAlgorithm::Sha1, 3)], &computed()).is_ok());
        assert!(matches!(
            verify_advertised(&[digest(HashAlgorithm::Sha1, 9)], &computed()),
            Err(DownloadError::IntegrityMismatch { .. })
        ));
    }

    /// A matching weak digest must not rescue a mismatching strong one, or an
    /// attacker who can forge SHA-1 could choose which check applies.
    #[test]
    fn the_strongest_advertised_algorithm_decides_alone() {
        let expected = vec![
            digest(HashAlgorithm::Sha1, 3),
            digest(HashAlgorithm::Sha512, 99),
        ];
        assert!(matches!(
            verify_advertised(&expected, &computed()),
            Err(DownloadError::IntegrityMismatch { .. })
        ));

        let expected = vec![
            digest(HashAlgorithm::Sha1, 9),
            digest(HashAlgorithm::Sha512, 2),
        ];
        assert!(
            verify_advertised(&expected, &computed()).is_ok(),
            "and a mismatching weak digest does not veto a matching strong one"
        );
    }

    fn fresh_slot() -> Slot<SlotOutcome> {
        Slot::new()
    }

    /// FLOW-01's whole race, in the one place it is decided: whichever of the two
    /// transitions happens first, the other is refused. A publication can never begin
    /// after a cancellation, and a cancellation can never abandon a publication.
    #[test]
    fn publishing_and_cancelling_cannot_both_win() {
        let slot = fresh_slot();
        assert!(slot.begin_publishing());
        assert!(
            !slot.begin_cancel(),
            "a waiter leaving after publication began does not cancel it"
        );
        assert!(!slot.begin_publishing(), "and publication begins once");

        let slot = fresh_slot();
        assert!(slot.begin_cancel());
        assert!(
            !slot.begin_publishing(),
            "a cancelled transfer never starts publishing"
        );
        assert!(!slot.begin_cancel(), "and is cancelled once");
    }

    /// The count a cancellation is decided on: joining twice and leaving twice
    /// returns to zero, and the slot is gone rather than left behind at zero.
    #[test]
    fn waiter_accounting_returns_to_zero_and_removes_the_slot() {
        let coordinator = DownloadCoordinator::new();
        let id = ReferenceId::from_bytes([9; 32]);

        let (_slot, leader, first) = coordinator.transfers().join(id);
        assert!(leader, "the first request starts the transfer");
        let (_slot, leader, second) = coordinator.transfers().join(id);
        assert!(!leader, "the second joins it");
        assert_eq!(coordinator.waiting_on(&id), 2);

        drop(second);
        assert_eq!(
            coordinator.waiting_on(&id),
            1,
            "one leaving leaves the other"
        );

        drop(first);
        assert_eq!(coordinator.waiting_on(&id), 0);
        let (_slot, leader, _third) = coordinator.transfers().join(id);
        assert!(
            leader,
            "and the next request starts a new transfer rather than joining a cancelled one"
        );
    }

    /// npm sometimes advertises several SRI entries of one algorithm; any of them
    /// matching is a match.
    #[test]
    fn one_of_several_entries_of_the_strongest_algorithm_is_enough() {
        let expected = vec![
            digest(HashAlgorithm::Sha512, 7),
            digest(HashAlgorithm::Sha512, 2),
        ];
        assert!(verify_advertised(&expected, &computed()).is_ok());
    }
}
