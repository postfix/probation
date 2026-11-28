//! The npm version-unpublish lease: only a listed, member-bound destination can be deleted.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Arc;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use axum::http::Method;
use axum::response::{IntoResponse, Response};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use url::Url;

use crate::App;
use crate::http::error::ApiError;
use crate::managed::Principal;
use crate::npm::document::VersionEntry;
use crate::store::action_leases::ActionLease;
use crate::store::rows::ReferenceId;
use crate::upstream::{ActionRequest, ActionResponse, OriginKind, UpstreamError};

const LEASE_LIFETIME_MICROS: i64 = 24 * 60 * 60 * 1_000_000;

fn lease_aad(registry: u64, member: u32, id: ReferenceId) -> String {
    if member == 0 {
        return format!("npm-service-unpublish:{registry}:{}", id.to_hex());
    }
    format!("npm-unpublish:{registry}:{member}:{}", id.to_hex())
}

fn lease_owner(app: &App, principal: &Principal) -> Result<u32, ApiError> {
    // Zero is the local store namespace; historical membership identities are positive.
    if app.service_policy().is_some() {
        return Ok(0);
    }
    if principal.place.id == 0 {
        return Err(ApiError::Unauthenticated);
    }
    Ok(principal.place.id)
}

fn data_key(app: &App) -> Result<[u8; 32], ApiError> {
    let path = app.config.data_dir.join("npm-unpublish.key");
    let marker = app.config.data_dir.join("npm-unpublish-key-created");
    if !path.exists() {
        if marker.exists() {
            return Err(ApiError::StorageUnusable);
        }
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|_| ApiError::StorageUnusable)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = match crate::delivery::owner_only(&mut options).open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return read_key(&path);
            }
            Err(_) => return Err(ApiError::StorageUnusable),
        };
        file.write_all(&key)
            .and_then(|_| file.sync_all())
            .map_err(|_| ApiError::StorageUnusable)?;
        fs::write(&marker, b"v1").map_err(|_| ApiError::StorageUnusable)?;
        crate::config::sync_directory(&app.config.data_dir)
            .map_err(|_| ApiError::StorageUnusable)?;
        return Ok(key);
    }
    read_key(&path)
}

fn read_key(path: &std::path::Path) -> Result<[u8; 32], ApiError> {
    fs::read(path)
        .map_err(|_| ApiError::StorageUnusable)?
        .try_into()
        .map_err(|_| ApiError::StorageUnusable)
}

fn seal_url(
    app: &App,
    registry: u64,
    member: u32,
    id: ReferenceId,
    url: &Url,
) -> Result<Vec<u8>, ApiError> {
    let key = data_key(app)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| ApiError::StorageUnusable)?;
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).map_err(|_| ApiError::StorageUnusable)?;
    let aad = lease_aad(registry, member, id);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: url.as_str().as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| ApiError::StorageUnusable)?;
    Ok([nonce.as_slice(), &ciphertext].concat())
}

pub(super) fn open_url(app: &App, lease: &ActionLease) -> Result<Url, ApiError> {
    let key = data_key(app)?;
    let (nonce, ciphertext) = lease
        .sealed_url
        .split_at_checked(12)
        .ok_or(ApiError::StorageUnusable)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| ApiError::StorageUnusable)?;
    let aad = lease_aad(lease.registry_id, lease.member_id, lease.reference_id);
    let clear = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| ApiError::StorageUnusable)?;
    Url::parse(std::str::from_utf8(&clear).map_err(|_| ApiError::StorageUnusable)?)
        .map_err(|_| ApiError::StorageUnusable)
}

fn unambiguous_url(url: &Url) -> bool {
    let path = url.path();
    url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && url.as_str().len() <= 2048
        && !path.contains('\\')
        && !path.contains("//")
        && !path.to_ascii_lowercase().contains("%2e")
        && !path.to_ascii_lowercase().contains("%2f")
        && !path.to_ascii_lowercase().contains("%5c")
        && !path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

fn unambiguous_raw_path(raw: &str) -> bool {
    let Some((_, authority_and_path)) = raw.split_once("://") else {
        return false;
    };
    let Some((_, path_and_query)) = authority_and_path.split_once('/') else {
        return false;
    };
    let path = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    !path.contains("//")
        && !path.contains('\\')
        && !path.contains("%2e")
        && !path.contains("%2f")
        && !path.contains("%5c")
        && !path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

fn same_origin(left: &Url, right: &Url) -> bool {
    left.origin() == right.origin()
}
fn within_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|tail| tail.starts_with('/'))
}

pub(super) fn approve_deletion_scope(
    app: &App,
    principal: &Principal,
    lease: &ActionLease,
    url: &Url,
) -> Result<(Url, bool), ApiError> {
    if !unambiguous_url(url) || !url.path().ends_with(&format!("/{}", lease.filename)) {
        return Err(ApiError::InvalidInput(
            "the advertised tarball destination is not approved",
        ));
    }
    let selected = principal
        .registry_origin
        .as_ref()
        .unwrap_or_else(|| app.origins.origin(OriginKind::NpmMetadata));
    if app.service_policy().is_some() && !same_origin(url, selected) {
        return Err(ApiError::InvalidInput(
            "service unpublish requires the selected registry origin",
        ));
    }
    let canonical = format!("/{}/-/{}", lease.package, lease.filename);
    if same_origin(url, selected)
        && url.path() == canonical
        && within_prefix(url.path(), selected.path().trim_end_matches('/'))
    {
        return Ok((selected.clone(), true));
    }
    for scope in &principal.deletion_scopes {
        let Ok(origin) = Url::parse(&scope.origin) else {
            continue;
        };
        if same_origin(url, &origin) && within_prefix(url.path(), &scope.path_prefix) {
            let bearer = same_origin(&origin, selected) || scope.forward_bearer;
            return Ok((origin, bearer));
        }
    }
    Err(ApiError::InvalidInput(
        "the advertised tarball destination is not approved",
    ))
}

pub async fn prepare_leases(
    app: &App,
    principal: &Principal,
    registry: u64,
    package: &str,
    entries: &[VersionEntry],
) -> Result<(), ApiError> {
    let now = app.clock.now_utc_micros();
    let owner = lease_owner(app, principal)?;
    let mut leases = Vec::with_capacity(entries.len());
    for entry in entries {
        let raw = entry
            .record
            .get("dist")
            .and_then(|dist| dist.get("tarball"))
            .and_then(serde_json::Value::as_str)
            .ok_or(ApiError::UpstreamInvalid)?;
        if !unambiguous_raw_path(raw) {
            return Err(ApiError::UpstreamInvalid);
        }
        let id = entry.id;
        let lease = ActionLease {
            registry_id: registry,
            member_id: owner,
            reference_id: id,
            package: entry.reference.name.clone(),
            version: entry.reference.version.clone(),
            filename: entry.reference.filename.clone(),
            sealed_url: Vec::new(),
            expires_at_micros: now.saturating_add(LEASE_LIFETIME_MICROS),
        };
        approve_deletion_scope(app, principal, &lease, &entry.reference.upstream_url)?;
        leases.push(ActionLease {
            sealed_url: seal_url(app, registry, owner, id, &entry.reference.upstream_url)?,
            ..lease
        });
    }
    app.store()
        .commit_action_leases(registry, owner, package, leases, now)
        .await
        .map_err(|_| ApiError::StorageUnusable)
}

async fn check_registry_reference(
    app: &App,
    principal: &Principal,
    registry: u64,
    id: ReferenceId,
    filename: &str,
) -> Result<ActionLease, ApiError> {
    let lease = app
        .store()
        .get_action_lease(registry, principal.place.id, id, app.clock.now_utc_micros())
        .await
        .map_err(|_| ApiError::StorageUnusable)?
        .ok_or(ApiError::NotFound)?;
    if lease.registry_id != registry
        || lease.member_id != principal.place.id
        || lease.filename != filename
    {
        return Err(ApiError::NotFound);
    }
    Ok(lease)
}

fn admit_stored_destination(
    app: &App,
    lease: &ActionLease,
    revision: &str,
) -> Result<Url, ApiError> {
    if !valid_revision(revision) {
        return Err(ApiError::InvalidInput("invalid revision"));
    }
    let mut url = open_url(app, lease)?;
    if !unambiguous_url(&url) || !url.path().ends_with(&format!("/{}", lease.filename)) {
        return Err(ApiError::InvalidInput("invalid stored destination"));
    }
    url.path_segments_mut()
        .map_err(|_| ApiError::InvalidInput("invalid destination"))?
        .push("-rev")
        .push(revision);
    Ok(url)
}

fn valid_revision(revision: &str) -> bool {
    !revision.is_empty()
        && revision.len() <= 100
        && revision
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

async fn check_removal_marker(
    app: &App,
    lease: &ActionLease,
    revision: &str,
) -> Result<(), ApiError> {
    let consumed = app
        .store()
        .consume_action_marker(
            lease.registry_id,
            lease.member_id,
            lease.reference_id,
            revision.to_owned(),
            app.clock.now_utc_micros(),
        )
        .await
        .map_err(|_| ApiError::StorageUnusable)?;
    if consumed {
        Ok(())
    } else {
        Err(ApiError::NotFound)
    }
}

pub async fn send_unpublish_delete(
    app: &Arc<App>,
    principal: &Principal,
    registry: u64,
    id: ReferenceId,
    filename: &str,
    revision: &str,
    authorization: String,
) -> Result<Response, ApiError> {
    let reference = check_registry_reference(app, principal, registry, id, filename).await?;
    let url = admit_stored_destination(app, &reference, revision)?;
    let advertised = open_url(app, &reference)?;
    let (origin, bearer) = approve_deletion_scope(app, principal, &reference, &advertised)?;
    let file =
        tempfile::tempfile_in(&app.config.data_dir).map_err(|_| ApiError::StorageUnusable)?;
    let marker = check_removal_marker(app, &reference, revision);
    marker.await?;
    let action = ActionRequest {
        url,
        origin,
        private_cidrs: principal.registry_private_cidrs.clone(),
        method: Method::DELETE,
        authorization: bearer.then_some(authorization),
        content_type: None,
        otp: None,
        api_key: None,
        body: tokio::fs::File::from_std(file),
        body_len: 0,
        max_bytes: app.config.max_metadata_bytes.get(),
    };
    let result = app
        .transport
        .send_action(action)
        .await
        .map_err(|error| match error {
            UpstreamError::Timeout => ApiError::UpstreamTimeout,
            _ => ApiError::UpstreamFailure,
        })?;
    let status =
        axum::http::StatusCode::from_u16(result.status).map_err(|_| ApiError::UpstreamInvalid)?;
    Ok((status, result.body).into_response())
}

struct RestoredRevision {
    body: Vec<u8>,
    removed: Vec<ActionLease>,
}

async fn restore_revision_links(
    app: &App,
    principal: &Principal,
    registry: u64,
    package: &str,
    body: &[u8],
) -> Result<RestoredRevision, ApiError> {
    let mut value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| ApiError::InvalidInput("invalid revision JSON"))?;
    if value.get("name").and_then(serde_json::Value::as_str) != Some(package) {
        return Err(ApiError::InvalidInput("revision package mismatch"));
    }
    let versions = value
        .get_mut("versions")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or(ApiError::InvalidInput("revision has no versions"))?;
    if versions.len() > app.config.max_references_per_project.get() as usize {
        return Err(ApiError::InvalidInput("too many revision references"));
    }
    let leases = app
        .store()
        .list_action_leases(
            registry,
            lease_owner(app, principal)?,
            package,
            app.clock.now_utc_micros(),
        )
        .await
        .map_err(|_| ApiError::StorageUnusable)?;
    let by_version: HashMap<_, _> = leases
        .iter()
        .map(|lease| (lease.version.as_str(), lease))
        .collect();
    for (version, record) in versions.iter_mut() {
        let tarball = record
            .get_mut("dist")
            .and_then(serde_json::Value::as_object_mut)
            .and_then(|dist| dist.get_mut("tarball"))
            .and_then(|value| value.as_str())
            .ok_or(ApiError::InvalidInput("revision tarball missing"))?
            .to_owned();
        if let Some(lease) = by_version.get(version.as_str()) {
            let old = open_url(app, lease)?;
            approve_deletion_scope(app, principal, lease, &old)?;
            let mut public_url = app.config.public_url.clone();
            public_url.set_path(&format!("/registry/npm/{registry}/"));
            let local = crate::npm::render::artifact_url(
                &public_url,
                crate::policy::Ecosystem::Npm,
                &lease.reference_id,
                &lease.filename,
            );
            if tarball != local && tarball != old.as_str() {
                return Err(ApiError::InvalidInput("revision link has no lease"));
            }
            record["dist"]["tarball"] = old.as_str().into();
            continue;
        }
        let local = Url::parse(&tarball)
            .map_err(|_| ApiError::InvalidInput("invalid local tarball link"))?;
        if !same_origin(&local, &app.config.public_url) {
            continue;
        }
        return Err(ApiError::InvalidInput("revision link has no lease"));
    }
    let removed = leases
        .iter()
        .filter(|lease| !versions.contains_key(&lease.version))
        .cloned()
        .collect();
    let body =
        serde_json::to_vec(&value).map_err(|_| ApiError::InvalidInput("invalid revision JSON"))?;
    if body.len() as u64 > app.config.max_metadata_bytes.get() {
        return Err(ApiError::InvalidInput("revision body too large"));
    }
    Ok(RestoredRevision { body, removed })
}

fn classify_accepted_removal(
    result: &ActionResponse,
    restored: &RestoredRevision,
) -> Result<Option<(Vec<ReferenceId>, String)>, ApiError> {
    if !(200..300).contains(&result.status) || restored.removed.is_empty() {
        return Ok(None);
    }
    let value: serde_json::Value =
        serde_json::from_slice(&result.body).map_err(|_| ApiError::PartialWriteUncertain)?;
    let revision = value
        .get("rev")
        .and_then(serde_json::Value::as_str)
        .filter(|value| valid_revision(value))
        .ok_or(ApiError::PartialWriteUncertain)?;
    Ok(Some((
        restored
            .removed
            .iter()
            .map(|lease| lease.reference_id)
            .collect(),
        revision.to_owned(),
    )))
}

async fn commit_removal_marker(
    app: &App,
    principal: &Principal,
    registry: u64,
    removal: Option<(Vec<ReferenceId>, String)>,
) -> Result<(), ApiError> {
    if let Some((removed, revision)) = removal {
        app.store()
            .mark_removed_leases(registry, principal.place.id, removed, revision)
            .await
            .map_err(|_| ApiError::PartialWriteUncertain)?;
    }
    Ok(())
}

fn return_put_success(result: ActionResponse) -> ActionResponse {
    result
}

async fn forward_owner_revision_put(
    app: &App,
    mut action: ActionRequest,
) -> Result<ActionResponse, ApiError> {
    action
        .body
        .rewind()
        .await
        .map_err(|_| ApiError::StorageUnusable)?;
    app.transport
        .send_action(action)
        .await
        .map_err(|error| match error {
            UpstreamError::Timeout => ApiError::UpstreamTimeout,
            _ => ApiError::UpstreamFailure,
        })
}

pub async fn forward_revision_put(
    app: &Arc<App>,
    principal: &Principal,
    registry: u64,
    package: &str,
    mut action: ActionRequest,
) -> Result<ActionResponse, ApiError> {
    if action.body_len > app.config.max_metadata_bytes.get() {
        return Err(ApiError::InvalidInput("revision body too large"));
    }
    let mut original = Vec::with_capacity(action.body_len as usize);
    action
        .body
        .read_to_end(&mut original)
        .await
        .map_err(|_| ApiError::StorageUnusable)?;
    let shape: serde_json::Value = serde_json::from_slice(&original)
        .map_err(|_| ApiError::InvalidInput("invalid revision JSON"))?;
    if shape.get("versions").is_none() {
        return forward_owner_revision_put(app, action).await;
    }
    let outgoing = restore_revision_links(app, principal, registry, package, &original).await?;
    let file =
        tempfile::tempfile_in(&app.config.data_dir).map_err(|_| ApiError::StorageUnusable)?;
    let mut file = tokio::fs::File::from_std(file);
    file.write_all(&outgoing.body)
        .await
        .map_err(|_| ApiError::StorageUnusable)?;
    file.flush().await.map_err(|_| ApiError::StorageUnusable)?;
    file.rewind().await.map_err(|_| ApiError::StorageUnusable)?;
    action.body = file;
    action.body_len = outgoing.body.len() as u64;
    let service_removal = super::service_unpublish::ServiceRemoval {
        app,
        registry,
        package,
        removed: &outgoing.removed,
        origin: action.origin.clone(),
        private_cidrs: action.private_cidrs.clone(),
        authorization: action.authorization.clone(),
    };
    let result = app
        .transport
        .send_action(action)
        .await
        .map_err(|error| match error {
            UpstreamError::Timeout => ApiError::UpstreamTimeout,
            _ => ApiError::UpstreamFailure,
        })?;
    if app.service_policy().is_some() {
        super::service_unpublish::record_successful_service_removal(&result, service_removal)
            .await?;
    } else {
        let removal = classify_accepted_removal(&result, &outgoing)?;
        let marker = commit_removal_marker(app, principal, registry, removal);
        marker.await?;
    }
    Ok(return_put_success(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpublish_lease_lives_for_exactly_24_hours() {
        assert_eq!(LEASE_LIFETIME_MICROS, 24 * 60 * 60 * 1_000_000);
    }

    #[test]
    fn deletion_scope_uses_segment_boundaries_including_root() {
        assert!(within_prefix("/packages/one/file.tgz", "/packages"));
        assert!(!within_prefix("/packages-extra/file.tgz", "/packages"));
        assert!(within_prefix("/packages/file.tgz", "/"));
    }

    #[test]
    fn advertised_url_rejects_ambiguous_raw_path() {
        for candidate in [
            "https://registry.example/a/../b/file.tgz",
            "https://registry.example/a/%2e%2e/b/file.tgz",
            "https://registry.example/a/%2f/b/file.tgz",
            "https://registry.example/a/\\/b/file.tgz",
            "https://registry.example/a//b/file.tgz",
        ] {
            assert!(!unambiguous_raw_path(candidate), "{candidate}");
        }
    }

    use crate::artifacts::reference::ArtifactReference;
    use crate::clock::SystemClock;
    use crate::config::Config;
    use crate::policy::{Ecosystem, PublicationTime};
    use crate::upstream::{
        ArtifactBody, ArtifactRequest, MetadataRequest, MetadataResponse, OriginSet, Transport,
    };
    use crate::{AppDeps, Running};
    use probation_policy::{
        Layer, LayerKind, PlaceRef,
        api::{KeyId, LimitSource, OrgId, RegistryDeletionScope},
    };
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// Method, URL, authorization and body of one sent action.
    type Sent = (String, String, Option<String>, Vec<u8>);

    const REGISTRY: u64 = 3;
    const MEMBER: u32 = 5;

    /// Records every action it is asked to send and answers from a queue (`200 {}` when the queue is empty).
    struct Stub {
        replies: Mutex<VecDeque<Result<ActionResponse, UpstreamError>>>,
        sent: Mutex<Vec<Sent>>,
    }

    #[async_trait::async_trait]
    impl Transport for Stub {
        async fn fetch_metadata(
            &self,
            _: MetadataRequest,
        ) -> Result<MetadataResponse, UpstreamError> {
            Err(UpstreamError::Status(404))
        }
        async fn open_artifact(&self, _: ArtifactRequest) -> Result<ArtifactBody, UpstreamError> {
            Err(UpstreamError::Status(404))
        }
        async fn send_action(
            &self,
            mut request: ActionRequest,
        ) -> Result<ActionResponse, UpstreamError> {
            let mut body = Vec::new();
            request.body.read_to_end(&mut body).await.unwrap();
            self.sent.lock().unwrap().push((
                request.method.to_string(),
                request.url.to_string(),
                request.authorization.clone(),
                body,
            ));
            self.replies
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(ActionResponse {
                    status: 200,
                    content_type: None,
                    body: bytes::Bytes::from_static(b"{}"),
                }))
        }
    }

    struct Fixture {
        running: Running,
        stub: Arc<Stub>,
        _dir: tempfile::TempDir,
    }

    impl Fixture {
        fn app(&self) -> &Arc<App> {
            self.running.app()
        }
        fn reply(&self, status: u16, body: &str) {
            self.stub
                .replies
                .lock()
                .unwrap()
                .push_back(Ok(ActionResponse {
                    status,
                    content_type: None,
                    body: bytes::Bytes::from(body.to_owned()),
                }));
        }
        fn fail(&self, error: UpstreamError) {
            self.stub.replies.lock().unwrap().push_back(Err(error));
        }
        fn sent(&self) -> Vec<Sent> {
            self.stub.sent.lock().unwrap().clone()
        }
    }

    async fn fixture(tune: impl FnOnce(&mut Config)) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let mut text = std::fs::read_to_string("config.sample.toml").unwrap();
        for (old, file) in [
            ("data_dir = \"/var/lib/probation\"", "data"),
            (
                "blocklist_file = \"/etc/probation/blocklist.json\"",
                "blocklist.json",
            ),
        ] {
            assert!(text.contains(old), "config.sample.toml changed: {old}");
            let key = old.split(' ').next().unwrap();
            text = text.replace(
                old,
                &format!("{key} = '{}'", dir.path().join(file).display()),
            );
        }
        let mut config = Config::from_toml_str(&text).unwrap();
        config.listen = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        std::fs::create_dir_all(&config.data_dir).unwrap();
        tune(&mut config);
        let stub = Arc::new(Stub {
            replies: Mutex::new(VecDeque::new()),
            sent: Mutex::new(Vec::new()),
        });
        let origin = |host: &str| Url::parse(host).unwrap();
        // The release constructor with the three origins the tests name configured.
        config.npm_upstream_url = Some(origin("https://npm.example"));
        config.pypi_upstream_url = Some(origin("https://pypi.example"));
        config.pypi_artifacts_url = Some(origin("https://files.example"));
        let origins = OriginSet::configured(&config);
        let running = App::start(AppDeps {
            config,
            clock: Arc::new(SystemClock),
            transport: stub.clone(),
            origins,
            osv_client: crate::osv::unreachable_client(),
            osv_base_url: None,
            osv_server_origin_override: None,
        })
        .await
        .expect("the app starts");
        Fixture {
            running,
            stub,
            _dir: dir,
        }
    }

    fn principal(member: u32, scopes: Vec<RegistryDeletionScope>) -> Principal {
        let platform = PlaceRef {
            kind: LayerKind::Platform,
            id: 1,
        };
        let place = PlaceRef {
            kind: LayerKind::Org,
            id: member,
        };
        Principal {
            authority: None,
            place,
            key_id: KeyId(0),
            policy: Arc::new(crate::policy::CompiledPolicy::managed(
                probation_policy::resolve(&[
                    Layer::empty(LayerKind::Platform),
                    Layer::empty(LayerKind::Org),
                ]),
            )),
            account: place,
            rate_limit: None,
            rate_limit_source: LimitSource::Default,
            org: Some(OrgId(member)),
            chain: Arc::from([platform, place]),
            registry_origin: Some(Url::parse("https://npm.example").unwrap()),
            registry_archive_origin: None,
            registry_resource_prefix: None,
            registry_token_origin: None,
            registry_read_authorization: None,
            registry_trusted: false,
            registry_private_cidrs: vec![],
            deletion_scopes: scopes,
        }
    }

    fn scope(origin: &str, prefix: &str, bearer: bool) -> RegistryDeletionScope {
        RegistryDeletionScope {
            origin: origin.into(),
            path_prefix: prefix.into(),
            forward_bearer: bearer,
        }
    }

    fn entry(package: &str, version: &str, url: &str) -> VersionEntry {
        let filename = format!("{package}-{version}.tgz");
        let reference = ArtifactReference {
            ecosystem: Ecosystem::Npm,
            name: package.into(),
            version: version.into(),
            filename,
            upstream_url: Url::parse(url).unwrap(),
            expected: vec![],
        };
        VersionEntry {
            id: ReferenceId::compute_in_registry(REGISTRY, &reference),
            record: serde_json::json!({"dist": {"tarball": url}}),
            publication: PublicationTime::Unknown,
            reference,
        }
    }

    fn canonical(package: &str, version: &str) -> String {
        format!("https://npm.example/{package}/-/{package}-{version}.tgz")
    }

    /// Leases for `versions` of `pkg` on the canonical selected-registry URLs.
    async fn leased(
        fx: &Fixture,
        who: &Principal,
        pkg: &str,
        versions: &[&str],
    ) -> Vec<VersionEntry> {
        let entries: Vec<_> = versions
            .iter()
            .map(|v| entry(pkg, v, &canonical(pkg, v)))
            .collect();
        prepare_leases(fx.app(), who, REGISTRY, pkg, &entries)
            .await
            .expect("canonical leases are prepared");
        entries
    }

    #[test]
    fn lease_aad_separates_service_and_member_namespaces() {
        let id = ReferenceId::from_bytes([0xab; 32]);
        assert_eq!(
            lease_aad(3, 0, id),
            format!("npm-service-unpublish:3:{}", "ab".repeat(32))
        );
        assert_eq!(
            lease_aad(3, 7, id),
            format!("npm-unpublish:3:7:{}", "ab".repeat(32))
        );
    }

    #[tokio::test]
    async fn the_sealing_key_is_made_once_reused_and_never_silently_replaced() {
        let fx = fixture(|_| {}).await;
        let dir = fx.app().config.data_dir.clone();
        let first = data_key(fx.app()).unwrap();
        assert_eq!(data_key(fx.app()).unwrap(), first, "the same key is reused");
        assert_eq!(std::fs::read(dir.join("npm-unpublish.key")).unwrap(), first);
        assert_eq!(
            std::fs::read(dir.join("npm-unpublish-key-created")).unwrap(),
            b"v1"
        );
        // A truncated key file is refused rather than padded.
        std::fs::write(dir.join("npm-unpublish.key"), b"short").unwrap();
        assert_eq!(data_key(fx.app()), Err(ApiError::StorageUnusable));
        // A vanished key whose creation marker remains would orphan every sealed URL: refuse.
        std::fs::remove_file(dir.join("npm-unpublish.key")).unwrap();
        assert_eq!(data_key(fx.app()), Err(ApiError::StorageUnusable));
        // With both gone the store starts over with a fresh key.
        std::fs::remove_file(dir.join("npm-unpublish-key-created")).unwrap();
        assert_ne!(data_key(fx.app()).unwrap(), first);
    }

    #[tokio::test]
    async fn a_key_path_that_cannot_be_created_is_refused() {
        let fx = fixture(|_| {}).await;
        // A directory squatting on the key path makes the key unreadable and uncreatable.
        let key = fx.app().config.data_dir.join("npm-unpublish.key");
        std::fs::create_dir(&key).unwrap();
        assert_eq!(data_key(fx.app()), Err(ApiError::StorageUnusable));
    }

    #[tokio::test]
    async fn a_sealed_url_opens_only_with_its_own_binding() {
        let fx = fixture(|_| {}).await;
        let who = principal(MEMBER, vec![]);
        let entries = leased(&fx, &who, "pkg", &["1.0.0"]).await;
        let lease = fx
            .app()
            .store()
            .get_action_lease(REGISTRY, MEMBER, entries[0].id, 0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            open_url(fx.app(), &lease).unwrap().as_str(),
            canonical("pkg", "1.0.0")
        );
        let mut moved = lease.clone();
        moved.member_id = MEMBER + 1;
        assert_eq!(open_url(fx.app(), &moved), Err(ApiError::StorageUnusable));
        let mut short = lease;
        short.sealed_url = vec![1, 2, 3];
        assert_eq!(open_url(fx.app(), &short), Err(ApiError::StorageUnusable));
    }

    #[test]
    fn raw_advertised_url_without_a_path_is_ambiguous() {
        assert!(
            !unambiguous_raw_path("registry.example/a/b.tgz"),
            "no scheme"
        );
        assert!(!unambiguous_raw_path("https://registry.example"), "no path");
        assert!(unambiguous_raw_path(
            "https://registry.example/a/b.tgz?x=//"
        ));
    }

    #[tokio::test]
    async fn a_stored_destination_that_no_longer_passes_the_url_rules_is_refused_before_sending() {
        let fx = fixture(|_| {}).await;
        let who = principal(MEMBER, vec![]);
        let entry = entry("pkg", "1.0.0", &canonical("pkg", "1.0.0"));
        // A persisted lease whose sealed URL does not end in the lease's file name.
        let tampered = Url::parse("https://npm.example/pkg/-/other.tgz").unwrap();
        let lease = ActionLease {
            registry_id: REGISTRY,
            member_id: MEMBER,
            reference_id: entry.id,
            package: "pkg".into(),
            version: "1.0.0".into(),
            filename: "pkg-1.0.0.tgz".into(),
            sealed_url: seal_url(fx.app(), REGISTRY, MEMBER, entry.id, &tampered).unwrap(),
            expires_at_micros: i64::MAX,
        };
        let store = fx.app().store();
        store
            .commit_action_leases(REGISTRY, MEMBER, "pkg", vec![lease], 0)
            .await
            .unwrap();
        store
            .mark_removed_leases(REGISTRY, MEMBER, vec![entry.id], "2".into())
            .await
            .unwrap();
        let refused = send_unpublish_delete(
            fx.app(),
            &who,
            REGISTRY,
            entry.id,
            "pkg-1.0.0.tgz",
            "2",
            "Bearer dev".into(),
        )
        .await;
        assert!(matches!(
            refused,
            Err(ApiError::InvalidInput("invalid stored destination"))
        ));
        assert!(fx.sent().is_empty());
        assert!(
            store
                .consume_action_marker(REGISTRY, MEMBER, entry.id, "2".into(), 0)
                .await
                .unwrap(),
            "the marker survives a refusal that happened before it was consumed"
        );
    }

    #[tokio::test]
    async fn prepare_leases_refuses_anonymous_and_unlistable_versions() {
        let fx = fixture(|_| {}).await;
        let good = entry("pkg", "1.0.0", &canonical("pkg", "1.0.0"));
        let anonymous = principal(0, vec![]);
        assert_eq!(
            prepare_leases(
                fx.app(),
                &anonymous,
                REGISTRY,
                "pkg",
                std::slice::from_ref(&good)
            )
            .await,
            Err(ApiError::Unauthenticated),
            "place 0 is the service namespace, not a member"
        );
        let who = principal(MEMBER, vec![]);
        let mut no_tarball = entry("pkg", "1.0.0", &canonical("pkg", "1.0.0"));
        no_tarball.record = serde_json::json!({"dist": {}});
        let mut ambiguous = entry("pkg", "1.0.0", &canonical("pkg", "1.0.0"));
        ambiguous.record =
            serde_json::json!({"dist": {"tarball": "https://npm.example/a/../b/pkg-1.0.0.tgz"}});
        for bad in [no_tarball, ambiguous] {
            assert_eq!(
                prepare_leases(fx.app(), &who, REGISTRY, "pkg", &[bad]).await,
                Err(ApiError::UpstreamInvalid)
            );
        }
        let foreign = entry(
            "pkg",
            "1.0.0",
            "https://foreign.example/pkg/-/pkg-1.0.0.tgz",
        );
        assert!(matches!(
            prepare_leases(fx.app(), &who, REGISTRY, "pkg", &[foreign]).await,
            Err(ApiError::InvalidInput(_))
        ));
        assert!(
            fx.app()
                .store()
                .get_action_lease(REGISTRY, MEMBER, good.id, 0)
                .await
                .unwrap()
                .is_none(),
            "a refused listing stores nothing"
        );
    }

    #[tokio::test]
    async fn deletion_scope_approval_names_the_origin_and_whether_the_bearer_follows() {
        let fx = fixture(|_| {}).await;
        let lease = ActionLease {
            registry_id: REGISTRY,
            member_id: MEMBER,
            reference_id: ReferenceId::from_bytes([1; 32]),
            package: "pkg".into(),
            version: "1.0.0".into(),
            filename: "pkg-1.0.0.tgz".into(),
            sealed_url: vec![],
            expires_at_micros: 0,
        };
        let who = principal(
            MEMBER,
            vec![
                scope("not a url", "/", true),
                scope("https://cdn.example", "/files", false),
                scope("https://npm.example", "/mirror", false),
                scope("https://other.example", "/files", true),
            ],
        );
        let approve =
            |url: &str| approve_deletion_scope(fx.app(), &who, &lease, &Url::parse(url).unwrap());
        let (origin, bearer) = approve(&canonical("pkg", "1.0.0")).unwrap();
        assert_eq!((origin.as_str(), bearer), ("https://npm.example/", true));
        let (origin, bearer) = approve("https://cdn.example/files/x/pkg-1.0.0.tgz").unwrap();
        assert_eq!((origin.as_str(), bearer), ("https://cdn.example/", false));
        let (_, bearer) = approve("https://npm.example/mirror/pkg-1.0.0.tgz").unwrap();
        assert!(
            bearer,
            "a scope on the selected origin always carries the bearer"
        );
        let (_, bearer) = approve("https://other.example/files/pkg-1.0.0.tgz").unwrap();
        assert!(bearer, "forward_bearer opts a foreign scope in");
        for refused in [
            "http://npm.example/pkg/-/pkg-1.0.0.tgz",
            "https://npm.example/pkg/-/other-1.0.0.tgz",
            "https://user@npm.example/pkg/-/pkg-1.0.0.tgz",
            "https://npm.example/a%2fb/pkg-1.0.0.tgz",
            "https://cdn.example/elsewhere/pkg-1.0.0.tgz",
            "https://cdn.example/filesx/pkg-1.0.0.tgz",
            "https://unlisted.example/files/pkg-1.0.0.tgz",
        ] {
            assert!(
                matches!(approve(refused), Err(ApiError::InvalidInput(_))),
                "{refused}"
            );
        }
    }

    #[tokio::test]
    async fn an_accepted_removal_marker_sends_one_delete_with_the_stored_destination() {
        let fx = fixture(|_| {}).await;
        let who = principal(MEMBER, vec![]);
        let entries = leased(&fx, &who, "pkg", &["1.0.0", "1.0.1"]).await;
        let store = fx.app().store();
        store
            .mark_removed_leases(REGISTRY, MEMBER, vec![entries[0].id], "2-abc".into())
            .await
            .unwrap();
        fx.reply(200, r#"{"ok":true}"#);
        let send = |id, name: &'static str, rev: &'static str| {
            send_unpublish_delete(fx.app(), &who, REGISTRY, id, name, rev, "Bearer dev".into())
        };
        let response = send(entries[0].id, "pkg-1.0.0.tgz", "2-abc").await.unwrap();
        assert_eq!(response.status(), 200);
        let sent = fx.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, "DELETE");
        assert_eq!(
            sent[0].1,
            "https://npm.example/pkg/-/pkg-1.0.0.tgz/-rev/2-abc"
        );
        assert_eq!(sent[0].2.as_deref(), Some("Bearer dev"));
        assert!(sent[0].3.is_empty(), "a DELETE carries no body");
        // One marker, one send: the replay, a wrong file name, an unmarked lease and a bad revision all refuse.
        assert_eq!(
            send(entries[0].id, "pkg-1.0.0.tgz", "2-abc")
                .await
                .err()
                .unwrap(),
            ApiError::NotFound
        );
        assert_eq!(
            send(entries[0].id, "other.tgz", "2-abc")
                .await
                .err()
                .unwrap(),
            ApiError::NotFound
        );
        assert_eq!(
            send(entries[1].id, "pkg-1.0.1.tgz", "2-abc")
                .await
                .err()
                .unwrap(),
            ApiError::NotFound
        );
        assert!(matches!(
            send(entries[1].id, "pkg-1.0.1.tgz", "bad/rev").await,
            Err(ApiError::InvalidInput("invalid revision"))
        ));
        assert_eq!(
            send(ReferenceId::from_bytes([9; 32]), "x.tgz", "1")
                .await
                .err()
                .unwrap(),
            ApiError::NotFound
        );
        assert_eq!(fx.sent().len(), 1, "no refusal reached the registry");
    }

    #[tokio::test]
    async fn delete_transport_failures_map_to_gateway_errors_and_foreign_scope_withholds_the_bearer()
     {
        let fx = fixture(|_| {}).await;
        let who = principal(MEMBER, vec![scope("https://cdn.example", "/files", false)]);
        let versions = ["1.0.0", "1.0.1", "1.0.2", "1.0.3"];
        let mut entries: Vec<_> = versions
            .iter()
            .map(|v| entry("pkg", v, &canonical("pkg", v)))
            .collect();
        entries[3] = entry("pkg", "1.0.3", "https://cdn.example/files/pkg-1.0.3.tgz");
        prepare_leases(fx.app(), &who, REGISTRY, "pkg", &entries)
            .await
            .unwrap();
        let ids: Vec<_> = entries.iter().map(|e| e.id).collect();
        fx.app()
            .store()
            .mark_removed_leases(REGISTRY, MEMBER, ids.clone(), "9".into())
            .await
            .unwrap();
        fx.fail(UpstreamError::Timeout);
        fx.fail(UpstreamError::Status(500));
        fx.reply(0, "");
        fx.reply(204, "");
        let mut got = Vec::new();
        for (index, version) in versions.iter().enumerate() {
            got.push(
                send_unpublish_delete(
                    fx.app(),
                    &who,
                    REGISTRY,
                    ids[index],
                    &format!("pkg-{version}.tgz"),
                    "9",
                    "Bearer dev".into(),
                )
                .await
                .map(|r| r.status().as_u16()),
            );
        }
        assert_eq!(
            got,
            vec![
                Err(ApiError::UpstreamTimeout),
                Err(ApiError::UpstreamFailure),
                Err(ApiError::UpstreamInvalid),
                Ok(204)
            ]
        );
        assert_eq!(
            fx.sent()[3].2,
            None,
            "the foreign scope does not receive the developer bearer"
        );
    }

    fn put_action(fx: &Fixture, body: &str, declared: Option<u64>) -> ActionRequest {
        let mut file = tempfile::tempfile_in(&fx.app().config.data_dir).unwrap();
        file.write_all(body.as_bytes()).unwrap();
        std::io::Seek::rewind(&mut file).unwrap();
        ActionRequest {
            url: Url::parse("https://npm.example/pkg/-rev/1").unwrap(),
            origin: Url::parse("https://npm.example").unwrap(),
            private_cidrs: vec![],
            method: Method::PUT,
            authorization: Some("Bearer dev".into()),
            content_type: None,
            otp: None,
            api_key: None,
            body: tokio::fs::File::from_std(file),
            body_len: declared.unwrap_or(body.len() as u64),
            max_bytes: 1 << 20,
        }
    }

    fn local_link(fx: &Fixture, entry: &VersionEntry) -> String {
        let mut public = fx.app().config.public_url.clone();
        public.set_path(&format!("/registry/npm/{REGISTRY}/"));
        crate::npm::render::artifact_url(
            &public,
            Ecosystem::Npm,
            &entry.id,
            &entry.reference.filename,
        )
    }

    fn document(name: &str, versions: &[(&str, &str)]) -> String {
        let versions: serde_json::Map<_, _> = versions
            .iter()
            .map(|(v, link)| {
                (
                    (*v).to_owned(),
                    serde_json::json!({"dist": {"tarball": link}}),
                )
            })
            .collect();
        serde_json::json!({"name": name, "versions": versions}).to_string()
    }

    #[tokio::test]
    async fn a_revision_put_without_versions_is_forwarded_untouched() {
        let fx = fixture(|_| {}).await;
        let who = principal(MEMBER, vec![]);
        let body = r#"{"name":"pkg","maintainers":[]}"#;
        fx.reply(201, r#"{"ok":true}"#);
        let result =
            forward_revision_put(fx.app(), &who, REGISTRY, "pkg", put_action(&fx, body, None))
                .await
                .unwrap();
        assert_eq!(
            (result.status, &result.body[..]),
            (201, &br#"{"ok":true}"#[..])
        );
        assert_eq!(
            fx.sent()[0].3,
            body.as_bytes(),
            "the owner document goes through byte for byte"
        );
        fx.fail(UpstreamError::Timeout);
        assert_eq!(
            forward_revision_put(fx.app(), &who, REGISTRY, "pkg", put_action(&fx, body, None))
                .await
                .err()
                .unwrap(),
            ApiError::UpstreamTimeout
        );
        fx.fail(UpstreamError::Status(502));
        assert_eq!(
            forward_revision_put(fx.app(), &who, REGISTRY, "pkg", put_action(&fx, body, None))
                .await
                .err()
                .unwrap(),
            ApiError::UpstreamFailure
        );
    }

    #[tokio::test]
    async fn a_revision_put_that_drops_a_version_restores_links_and_records_the_removal() {
        let fx = fixture(|_| {}).await;
        let who = principal(MEMBER, vec![]);
        let entries = leased(&fx, &who, "pkg", &["1.0.0", "1.0.1"]).await;
        let body = document(
            "pkg",
            &[
                ("1.0.1", &local_link(&fx, &entries[1])),
                // A tarball that is not served here is left exactly as written.
                ("2.0.0", "https://elsewhere.example/pkg-2.0.0.tgz"),
            ],
        );
        fx.reply(201, r#"{"rev":"4-def"}"#);
        let result = forward_revision_put(
            fx.app(),
            &who,
            REGISTRY,
            "pkg",
            put_action(&fx, &body, None),
        )
        .await
        .unwrap();
        assert_eq!(result.status, 201);
        let forwarded: serde_json::Value = serde_json::from_slice(&fx.sent()[0].3).unwrap();
        assert_eq!(
            forwarded["versions"]["1.0.1"]["dist"]["tarball"],
            canonical("pkg", "1.0.1")
        );
        assert_eq!(
            forwarded["versions"]["2.0.0"]["dist"]["tarball"],
            "https://elsewhere.example/pkg-2.0.0.tgz"
        );
        let store = fx.app().store();
        assert!(
            store
                .consume_action_marker(REGISTRY, MEMBER, entries[0].id, "4-def".into(), 0)
                .await
                .unwrap(),
            "the dropped version holds a marker for the accepted revision"
        );
        assert!(
            !store
                .consume_action_marker(REGISTRY, MEMBER, entries[1].id, "4-def".into(), 0)
                .await
                .unwrap(),
            "the kept version holds none"
        );
    }

    #[tokio::test]
    async fn a_revision_put_the_registry_refuses_or_leaves_unchanged_records_no_removal() {
        let fx = fixture(|_| {}).await;
        let who = principal(MEMBER, vec![]);
        let entries = leased(&fx, &who, "pkg", &["1.0.0", "1.0.1"]).await;
        let dropped = document("pkg", &[("1.0.1", &canonical("pkg", "1.0.1"))]);
        let unchanged = document(
            "pkg",
            &[
                ("1.0.0", &canonical("pkg", "1.0.0")),
                ("1.0.1", &canonical("pkg", "1.0.1")),
            ],
        );
        fx.reply(403, "{}");
        let refused = forward_revision_put(
            fx.app(),
            &who,
            REGISTRY,
            "pkg",
            put_action(&fx, &dropped, None),
        )
        .await
        .unwrap();
        assert_eq!(refused.status, 403);
        fx.reply(201, "not even parsed");
        let kept = forward_revision_put(
            fx.app(),
            &who,
            REGISTRY,
            "pkg",
            put_action(&fx, &unchanged, None),
        )
        .await
        .unwrap();
        assert_eq!(kept.status, 201);
        assert!(
            !fx.app()
                .store()
                .consume_action_marker(REGISTRY, MEMBER, entries[0].id, "1".into(), 0)
                .await
                .unwrap()
        );
        // An accepted removal whose reply has no usable revision is flagged, never guessed.
        for reply in ["not json", r#"{"rev":"bad/rev"}"#, "{}"] {
            fx.reply(201, reply);
            assert_eq!(
                forward_revision_put(
                    fx.app(),
                    &who,
                    REGISTRY,
                    "pkg",
                    put_action(&fx, &dropped, None)
                )
                .await
                .err()
                .unwrap(),
                ApiError::PartialWriteUncertain,
                "{reply}"
            );
        }
        fx.fail(UpstreamError::Timeout);
        assert_eq!(
            forward_revision_put(
                fx.app(),
                &who,
                REGISTRY,
                "pkg",
                put_action(&fx, &dropped, None)
            )
            .await
            .err()
            .unwrap(),
            ApiError::UpstreamTimeout
        );
        fx.fail(UpstreamError::Transport("reset".into()));
        assert_eq!(
            forward_revision_put(
                fx.app(),
                &who,
                REGISTRY,
                "pkg",
                put_action(&fx, &dropped, None)
            )
            .await
            .err()
            .unwrap(),
            ApiError::UpstreamFailure
        );
    }

    #[tokio::test]
    async fn a_revision_put_with_bad_links_or_shape_is_refused_before_sending() {
        let fx = fixture(|_| {}).await;
        let who = principal(MEMBER, vec![]);
        let entries = leased(&fx, &who, "pkg", &["1.0.0"]).await;
        let local = local_link(&fx, &entries[0]);
        let cases: Vec<(String, &str)> = vec![
            ("not json".into(), "invalid revision JSON"),
            (
                document("other", &[("1.0.0", &local)]),
                "revision package mismatch",
            ),
            (
                r#"{"name":"pkg","versions":5}"#.into(),
                "revision has no versions",
            ),
            (
                r#"{"name":"pkg","versions":{"1.0.0":{}}}"#.into(),
                "revision tarball missing",
            ),
            (
                document("pkg", &[("1.0.0", "https://npm.example/stolen.tgz")]),
                "revision link has no lease",
            ),
            (
                document(
                    "pkg",
                    &[(
                        "9.9.9",
                        &format!(
                            "{}/registry/npm/3/artifacts/x/y.tgz",
                            fx.app().config.public_url.as_str().trim_end_matches('/')
                        ),
                    )],
                ),
                "revision link has no lease",
            ),
            (
                document("pkg", &[("9.9.9", "::not a url::")]),
                "invalid local tarball link",
            ),
        ];
        for (body, want) in cases {
            assert_eq!(
                forward_revision_put(
                    fx.app(),
                    &who,
                    REGISTRY,
                    "pkg",
                    put_action(&fx, &body, None)
                )
                .await
                .err()
                .unwrap(),
                ApiError::InvalidInput(want),
                "{body}"
            );
        }
        assert_eq!(
            forward_revision_put(
                fx.app(),
                &who,
                REGISTRY,
                "pkg",
                put_action(&fx, "{}", Some(u64::MAX))
            )
            .await
            .err()
            .unwrap(),
            ApiError::InvalidInput("revision body too large")
        );
        assert!(
            fx.sent().is_empty(),
            "every refusal happened before the registry was contacted"
        );
    }

    #[tokio::test]
    async fn a_revision_put_over_the_reference_or_size_cap_is_refused() {
        let fx = fixture(|config| {
            config.max_references_per_project = std::num::NonZeroU32::new(1).unwrap();
        })
        .await;
        let who = principal(MEMBER, vec![]);
        let two = document(
            "pkg",
            &[
                ("1.0.0", "https://elsewhere.example/a.tgz"),
                ("1.0.1", "https://elsewhere.example/b.tgz"),
            ],
        );
        assert_eq!(
            forward_revision_put(fx.app(), &who, REGISTRY, "pkg", put_action(&fx, &two, None))
                .await
                .err()
                .unwrap(),
            ApiError::InvalidInput("too many revision references")
        );
        // The rewritten document must still fit: a long upstream link grows it past the cap.
        let long_origin = "https://cdn.example";
        let long_path = format!("/files/{}", "a".repeat(600));
        let who = principal(MEMBER, vec![scope(long_origin, "/files", true)]);
        let url = format!("{long_origin}{long_path}/pkg-1.0.0.tgz");
        let entries = vec![entry("pkg", "1.0.0", &url)];
        prepare_leases(fx.app(), &who, REGISTRY, "pkg", &entries)
            .await
            .unwrap();
        let body = document("pkg", &[("1.0.0", &local_link(&fx, &entries[0]))]);
        let limit = body.len() as u64;
        let tight = fixture(move |config| {
            config.max_metadata_bytes = std::num::NonZeroU64::new(limit).unwrap();
        })
        .await;
        prepare_leases(tight.app(), &who, REGISTRY, "pkg", &entries)
            .await
            .unwrap();
        assert_eq!(
            forward_revision_put(
                tight.app(),
                &who,
                REGISTRY,
                "pkg",
                put_action(&tight, &body, None)
            )
            .await
            .err()
            .unwrap(),
            ApiError::InvalidInput("revision body too large")
        );
    }
}
