//! Coverage group `core`: `serve` as a shared-service endpoint, started through the binary.

#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

const BINARY: &str = env!("CARGO_BIN_EXE_probation");

/// A `[service_policy]` file makes `serve` dial snapshot registries under the denylist
/// naming its own listener; the process still starts, answers liveness and stops on SIGTERM.
#[test]
fn a_service_policy_serve_listens_and_stops_gracefully_on_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    // The service-policy rules need a fixed port, so one is asked for and given back.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let key = dir.path().join("service-key");
    std::fs::write(&key, "prb_0123456789abcdefghijklmnopqrstuv\n").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let sample = std::fs::read_to_string("config.sample.toml").unwrap();
    let mut config = sample
        .replace(
            "listen = \"127.0.0.1:8080\"",
            &format!("listen = \"127.0.0.1:{port}\""),
        )
        .replace(
            "data_dir = \"/var/lib/probation\"",
            &format!("data_dir = \"{}\"", dir.path().join("data").display()),
        )
        .replace(
            "blocklist_file = \"/etc/probation/blocklist.json\"",
            &format!(
                "blocklist_file = \"{}\"",
                dir.path().join("none.json").display()
            ),
        );
    config.push_str(&format!(
        "\n[service_policy]\nserver_url = \"https://127.0.0.1:1\"\nservice_key_file = \"{}\"\n",
        key.display()
    ));
    let path = dir.path().join("config.toml");
    std::fs::write(&path, config).unwrap();

    let mut child = Command::new(BINARY)
        .args(["serve", "--config", path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut seen = Vec::new();
    for line in lines.by_ref() {
        let line = line.unwrap();
        let listening = line.contains("\"listening\"");
        seen.push(line);
        if listening {
            break;
        }
    }
    assert!(
        seen.last()
            .is_some_and(|line| line.contains("\"listening\"")),
        "the process never listened:\n{}",
        seen.join("\n")
    );
    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());

    let status = child.wait().unwrap();
    let rest: Vec<String> = lines.map_while(Result::ok).collect();
    assert_eq!(status.code(), Some(0), "{status}:\n{}", rest.join("\n"));
    assert!(
        rest.iter()
            .any(|line| line.contains("shutting down") && line.contains("SIGTERM")),
        "{}",
        rest.join("\n")
    );
}

fn service_config(dir: &std::path::Path, data: &std::path::Path) -> std::path::PathBuf {
    let key = dir.join("service-key");
    std::fs::write(&key, "prb_0123456789abcdefghijklmnopqrstuv\n").unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let sample = std::fs::read_to_string("config.sample.toml").unwrap();
    let mut config = sample
        .replace(
            "data_dir = \"/var/lib/probation\"",
            &format!("data_dir = \"{}\"", data.display()),
        )
        .replace(
            "blocklist_file = \"/etc/probation/blocklist.json\"",
            &format!("blocklist_file = \"{}\"", dir.join("none.json").display()),
        );
    config.push_str(&format!(
        "\n[service_policy]\nserver_url = \"https://127.0.0.1:1\"\nservice_key_file = \"{}\"\n",
        key.display()
    ));
    let path = dir.join("config.toml");
    std::fs::write(&path, config).unwrap();
    path
}

/// `reset-revision-floor` clears the persisted floor where it can write, and says so; where the data
/// directory cannot be written it fails with that reason and the nonzero exit an operator script checks.
#[test]
fn reset_revision_floor_reports_success_and_an_unwritable_data_directory() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let config = service_config(dir.path(), &data);

    let ok = Command::new(BINARY)
        .args(["reset-revision-floor", "--config", config.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    assert!(
        String::from_utf8_lossy(&ok.stdout)
            .contains("revision floor reset; the next valid snapshot sets the new floor")
    );

    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o500)).unwrap();
    let writable = std::fs::File::create(data.join("probe")).is_ok();
    if writable {
        return; // permission bits do not bind this user (root): the refusal cannot be staged
    }
    let refused = Command::new(BINARY)
        .args(["reset-revision-floor", "--config", config.to_str().unwrap()])
        .output()
        .unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("cannot write the data directory"),
        "{refused:?}"
    );
}
