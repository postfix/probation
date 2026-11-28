//! Coverage group `core`: the request-owned temporary files of credential-bearing reads, through
//! their public interface.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;

use probation::http::credential_temp::{CredentialTemp, Limits, TempError};

#[test]
fn io_errors_map_to_no_space_only_when_the_disk_is_full() {
    use std::io::{Error, ErrorKind};
    assert_eq!(
        TempError::from_io(&Error::from(ErrorKind::StorageFull)),
        TempError::NoSpace
    );
    assert_eq!(
        TempError::from_io(&Error::from_raw_os_error(28)),
        TempError::NoSpace
    );
    assert_eq!(
        TempError::from_io(&Error::from(ErrorKind::PermissionDenied)),
        TempError::Io
    );
    assert_eq!(
        (
            TempError::NoSpace.status(),
            TempError::NoSpace.retry_after()
        ),
        (503, false)
    );
    assert_eq!(
        (TempError::TooLarge.status(), TempError::Busy.retry_after()),
        (413, true)
    );
}

/// A body that outgrows the per-request bound while it streams (no length was declared) is refused
/// as too large, and what it had written is released.
#[test]
fn a_streamed_body_past_the_request_bound_is_too_large() {
    let dir = tempfile::tempdir().unwrap();
    let temp = CredentialTemp::open(
        dir.path(),
        Limits {
            max_request_bytes: Some(10),
            max_total_bytes: None,
        },
    )
    .unwrap();
    let mut body = temp.begin(None).unwrap();
    body.write(b"123456").unwrap();

    assert_eq!(body.write(b"789012"), Err(TempError::TooLarge));

    drop(body);
    assert_eq!(temp.used_bytes(), 0);
}

/// Two bodies that each fit the shared total alone but not together: the second write is refused as
/// busy (retryable) and hands back what it had reserved.
#[test]
fn a_write_past_the_shared_total_is_busy_and_releases_its_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let temp = CredentialTemp::open(
        dir.path(),
        Limits {
            max_request_bytes: None,
            max_total_bytes: Some(10),
        },
    )
    .unwrap();
    let mut first = temp.begin(None).unwrap();
    first.write(b"12345678").unwrap();
    let mut second = temp.begin(None).unwrap();

    let refused = second.write(b"12345").unwrap_err();

    assert_eq!(refused, TempError::Busy);
    assert_eq!(temp.used_bytes(), 8, "only the first body is still counted");
    drop(first);
    second.write(b"12345").expect("fits once the first is gone");
    assert_eq!(temp.used_bytes(), 5);
}

#[test]
fn an_unsearchable_data_dir_is_an_io_error() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o000)).unwrap();
    let outcome = CredentialTemp::open(&data, Limits::default());
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Where the permission bits do not bind this user (root) the failure cannot be staged.
    if let Err(error) = outcome {
        assert_eq!(error, TempError::Io);
    }
}

/// The start-up sweep removes a dead process's folder with everything nested inside it, and leaves
/// alone a stray file and a folder whose lock it cannot open.
#[test]
fn the_sweep_removes_dead_folders_and_leaves_what_is_not_theirs() {
    let dir = tempfile::tempdir().unwrap();
    let reads = dir.path().join("credential-reads");
    let dead = reads.join("999999-dead");
    std::fs::create_dir_all(dead.join("nested/deeper")).unwrap();
    std::fs::write(dead.join("lock"), b"").unwrap();
    std::fs::write(dead.join("nested/deeper/body"), b"secret").unwrap();
    std::os::unix::fs::symlink("/nonexistent-target", dead.join("nested/link")).unwrap();
    let stray = reads.join("not-a-folder");
    std::fs::write(&stray, b"x").unwrap();
    let guarded = reads.join("999998-guarded");
    std::fs::create_dir(&guarded).unwrap();
    let lock = guarded.join("lock");
    std::fs::write(&lock, b"").unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o000)).unwrap();
    let lock_binds = std::fs::File::open(&lock).is_err();

    let _live = CredentialTemp::open(dir.path(), Limits::default()).unwrap();

    assert!(!dead.exists(), "the orphan and all it held are gone");
    assert!(stray.exists(), "a file is not a process folder");
    if lock_binds {
        assert!(
            guarded.exists(),
            "a lock that cannot be opened is not taken"
        );
    }
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o600)).unwrap();
}
