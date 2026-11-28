//! Coverage group `core`: the rotating operational log, through its public handle.

use std::io::Write;

use probation::service_log::{RotatingFile, SharedLog};

#[test]
fn a_log_without_backups_starts_over_when_the_bound_is_reached() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("probation.log");
    let mut log = RotatingFile::open(&path, 10, 0).unwrap();

    log.write_all(b"123456").unwrap();
    log.write_all(b"abcdef").unwrap(); // 6 + 6 > 10: the live file is removed, not kept

    assert_eq!(std::fs::read(&path).unwrap(), b"abcdef");
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, [std::ffi::OsString::from("probation.log")]);
}

#[test]
fn a_shared_handle_writes_flushes_and_rolls_into_numbered_backups() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("probation.log");
    let mut shared = SharedLog::new(RotatingFile::open(&path, 8, 2).unwrap());
    let mut clone = shared.clone();

    assert_eq!(shared.write(b"aaaaaa").unwrap(), 6);
    shared.flush().unwrap();
    assert_eq!(clone.write(b"bbbbbb").unwrap(), 6); // rolls: "aaaaaa" -> probation.log.1
    clone.flush().unwrap();
    shared.write_all(b"cccccc").unwrap(); // rolls again: .1 -> .2, live -> .1

    assert_eq!(std::fs::read(&path).unwrap(), b"cccccc");
    assert_eq!(
        std::fs::read(dir.path().join("probation.log.1")).unwrap(),
        b"bbbbbb"
    );
    assert_eq!(
        std::fs::read(dir.path().join("probation.log.2")).unwrap(),
        b"aaaaaa"
    );
}

#[test]
fn an_event_larger_than_the_bound_is_cut_to_it_and_reported_as_taken() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("probation.log");
    let mut log = RotatingFile::open(&path, 4, 1).unwrap();

    assert_eq!(log.write(b"0123456789").unwrap(), 10);

    assert_eq!(std::fs::read(&path).unwrap(), b"0123");
}

#[test]
fn a_failure_record_is_bounded_on_a_character_boundary_and_names_its_exit_code() {
    use probation::service_failure::{FailureKind, MAX_BYTES, record};
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(FailureKind::LogUnavailable.code(), 73);

    // Two messages one byte apart: whichever way the 4096-byte cut falls against the
    // two-byte characters, the file stays valid text within the bound.
    for prefix in ["", "x"] {
        let message = format!("{prefix}{}", "é".repeat(3000));
        record(dir.path(), FailureKind::LogUnavailable, &message).unwrap();
        let written = std::fs::read(dir.path().join("service-failure.txt")).unwrap();
        assert!(written.len() as u64 <= MAX_BYTES);
        let text = String::from_utf8(written).expect("cut on a character boundary");
        assert!(text.starts_with("probation service failed: log unavailable (exit code 73)\n"));
    }
}
