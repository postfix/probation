//! Row 25: the files scripts/install-service.sh writes for the machine-wide native service, in a disposable staging root
//! (`--root`: no service manager, account or ownership command runs and nothing outside the root is touched). What it
//! pins: nothing existing is ever replaced (config, blocklist, TLS key, data), an upgrade changes the binary and the
//! definition only, a second owner of a service name is refused, uninstall removes only what install recorded, and the
//! definitions carry the supervision contract (restart on exit 75 and crash but not on an operator stop, 45 s stop allowance,
//! owner-only umask). The real service managers run in tests/e2e/native (systemd here; launchd and the SCM on their runners).
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BINARY: &str = env!("CARGO_BIN_EXE_probation");
const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/install-service.sh");
const UNIT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/deploy/probation.service");

struct Root {
    dir: tempfile::TempDir,
}

impl Root {
    fn new() -> Root {
        Root {
            dir: tempfile::tempdir().expect("a staging root"),
        }
    }
    fn path(&self, inside: &str) -> PathBuf {
        self.dir
            .path()
            .join("root")
            .join(inside.trim_start_matches('/'))
    }
    /// The script's own `bash` run, always staged; `extra` after the action.
    fn run(&self, action: &str, extra: &[&str]) -> Output {
        Command::new("bash")
            .arg(SCRIPT)
            .arg(action)
            .args([
                "--root",
                self.dir.path().join("root").to_str().unwrap(),
                "--binary",
                BINARY,
            ])
            .args(extra)
            .env("HOME", self.dir.path().join("home"))
            .env_remove("XDG_CONFIG_HOME")
            .output()
            .expect("bash runs")
    }
    fn ok(&self, action: &str, extra: &[&str]) -> String {
        let out = self.run(action, extra);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{action} {extra:?}: {text}");
        text
    }
    fn refused(&self, action: &str, extra: &[&str]) -> String {
        let out = self.run(action, extra);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.status.success(),
            "{action} {extra:?} must be refused: {text}"
        );
        text
    }
    fn read(&self, inside: &str) -> String {
        std::fs::read_to_string(self.path(inside)).unwrap_or_else(|err| panic!("{inside}: {err}"))
    }
    fn mode(&self, inside: &str) -> u32 {
        std::fs::metadata(self.path(inside))
            .unwrap_or_else(|err| panic!("{inside}: {err}"))
            .permissions()
            .mode()
            & 0o777
    }
    fn put(&self, inside: &str, content: &str) {
        let path = self.path(inside);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
}

fn exists(path: &Path) -> bool {
    path.exists()
}

#[test]
fn a_system_install_writes_the_documented_files_modes_and_the_deploy_unit_itself() {
    let root = Root::new();
    root.ok("install", &[]);
    assert_eq!(
        root.read("/etc/systemd/system/probation.service"),
        std::fs::read_to_string(UNIT).unwrap(),
        "the generated unit is deploy/probation.service"
    );
    assert_eq!(
        (
            root.mode("/etc/probation"),
            root.mode("/etc/probation/config.toml"),
            root.mode("/etc/probation/blocklist.json")
        ),
        (0o750, 0o640, 0o640)
    );
    assert_eq!(
        (
            root.mode("/var/lib/probation"),
            root.mode("/var/log/probation"),
            root.mode("/usr/local/bin/probation")
        ),
        (0o700, 0o750, 0o755)
    );
    let config = root.read("/etc/probation/config.toml");
    assert!(
        config.contains("listen = \"127.0.0.1:8080\"")
            && config.contains("data_dir = \"/var/lib/probation\""),
        "{config}"
    );
    assert!(
        config.contains("log_file_path = \"/var/log/probation/decisions.ndjson\""),
        "{config}"
    );
    // The installed config is one the binary accepts.
    let checked = Command::new(BINARY)
        .args([
            "check-config",
            root.path("/etc/probation/config.toml").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    // data_dir and the blocklist live under the staging root's real paths, so only the parse is judged here.
    let message = String::from_utf8_lossy(&checked.stderr).to_string();
    assert!(
        !message.contains("unknown") && !message.contains("invalid TOML"),
        "{message}"
    );
}

#[test]
fn an_install_never_replaces_existing_config_blocklist_tls_material_or_data() {
    let root = Root::new();
    root.put(
        "/etc/probation/config.toml",
        "# the operator's own\nlisten = \"127.0.0.1:9999\"\n",
    );
    root.put("/etc/probation/blocklist.json", "{\"operator\":true}\n");
    root.put(
        "/etc/probation/tls/localhost-key.pem",
        "PRIVATE KEY BYTES\n",
    );
    root.put("/etc/probation/tls/ca.pem", "CERT BYTES\n");
    root.put("/var/lib/probation/state.db", "state\n");
    let output = root.ok("install", &[]);
    assert!(
        output.contains("Keeping the existing /etc/probation/config.toml")
            && output.contains("Keeping the existing /etc/probation/blocklist.json"),
        "{output}"
    );
    for (path, content) in [
        (
            "/etc/probation/config.toml",
            "# the operator's own\nlisten = \"127.0.0.1:9999\"\n",
        ),
        ("/etc/probation/blocklist.json", "{\"operator\":true}\n"),
        (
            "/etc/probation/tls/localhost-key.pem",
            "PRIVATE KEY BYTES\n",
        ),
        ("/etc/probation/tls/ca.pem", "CERT BYTES\n"),
        ("/var/lib/probation/state.db", "state\n"),
    ] {
        assert_eq!(root.read(path), content, "{path} was not touched");
    }
}

#[test]
fn a_second_owner_of_a_service_name_is_refused_and_changes_nothing() {
    let root = Root::new();
    root.ok("install", &[]);
    let unit = root.read("/etc/systemd/system/probation.service");
    let text = root.refused("install", &[]);
    assert!(text.contains("already installed"), "{text}");
    assert_eq!(root.read("/etc/systemd/system/probation.service"), unit);

    // A unit of that name this script did not write is never taken over.
    let stranger = Root::new();
    stranger.put(
        "/etc/systemd/system/probation.service",
        "[Service]\nExecStart=/opt/other/thing\n",
    );
    let text = stranger.refused("install", &[]);
    assert!(text.contains("was not installed by this script"), "{text}");
    assert_eq!(
        stranger.read("/etc/systemd/system/probation.service"),
        "[Service]\nExecStart=/opt/other/thing\n"
    );
    assert!(
        !exists(&stranger.path("/etc/probation/config.toml")),
        "a refused install created nothing"
    );
}

#[test]
fn an_upgrade_swaps_the_binary_and_the_definition_and_nothing_else() {
    let root = Root::new();
    root.ok("install", &[]);
    root.put(
        "/etc/probation/config.toml",
        "# edited since\nlisten = \"127.0.0.1:9999\"\n",
    );
    root.put("/var/lib/probation/state.db", "state\n");
    let before_binary = std::fs::read(root.path("/usr/local/bin/probation")).unwrap();
    // A different binary: the real one with a byte appended (an ELF tolerates trailing bytes; staging never runs it).
    let newer = root.dir.path().join("probation-new");
    let mut bytes = before_binary.clone();
    bytes.extend_from_slice(b"upgrade");
    std::fs::write(&newer, &bytes).unwrap();
    std::fs::set_permissions(&newer, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new("bash")
        .args([
            SCRIPT,
            "upgrade",
            "--root",
            root.dir.path().join("root").to_str().unwrap(),
            "--binary",
            newer.to_str().unwrap(),
        ])
        .env("HOME", root.dir.path().join("home"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(root.path("/usr/local/bin/probation")).unwrap(),
        bytes
    );
    assert_eq!(
        std::fs::read(root.path("/usr/local/bin/probation.prev")).unwrap(),
        before_binary,
        "the previous binary is kept"
    );
    assert_eq!(
        root.read("/etc/probation/config.toml"),
        "# edited since\nlisten = \"127.0.0.1:9999\"\n"
    );
    assert_eq!(root.read("/var/lib/probation/state.db"), "state\n");
    assert_eq!(
        root.read("/etc/systemd/system/probation.service"),
        std::fs::read_to_string(UNIT).unwrap()
    );
}

#[test]
fn an_upgrade_without_an_install_or_without_a_config_is_refused() {
    let root = Root::new();
    assert!(root.refused("upgrade", &[]).contains("nothing to upgrade"));
    root.ok("install", &[]);
    std::fs::remove_file(root.path("/etc/probation/config.toml")).unwrap();
    assert!(
        root.refused("upgrade", &[])
            .contains("an upgrade never creates one")
    );
    assert!(
        !exists(&root.path("/etc/probation/config.toml")),
        "an upgrade does not write a sample over a missing config"
    );
}

#[test]
fn an_uninstall_removes_what_install_recorded_and_keeps_config_and_data() {
    let root = Root::new();
    root.ok("install", &["--log-namespace", "probation"]);
    root.put("/var/lib/probation/state.db", "state\n");
    assert!(exists(&root.path("/etc/systemd/journald@probation.conf")));
    assert!(
        root.read("/etc/systemd/system/probation.service")
            .contains("LogNamespace=probation")
    );
    root.ok("uninstall", &[]);
    for gone in [
        "/etc/systemd/system/probation.service",
        "/usr/local/bin/probation",
        "/etc/systemd/journald@probation.conf",
    ] {
        assert!(!exists(&root.path(gone)), "{gone} is removed");
    }
    for kept in [
        "/etc/probation/config.toml",
        "/etc/probation/blocklist.json",
        "/var/lib/probation/state.db",
    ] {
        assert!(exists(&root.path(kept)), "{kept} stays");
    }
    assert!(root.refused("uninstall", &[]).contains("no install record"));
}

#[test]
fn a_binary_of_the_same_name_this_script_did_not_install_is_not_overwritten() {
    let root = Root::new();
    root.put("/usr/local/bin/probation", "somebody else's program\n");
    let text = root.refused("install", &[]);
    assert!(text.contains("was not installed by this script"), "{text}");
    assert_eq!(
        root.read("/usr/local/bin/probation"),
        "somebody else's program\n"
    );
}

#[test]
fn a_custom_data_directory_is_granted_write_access_under_the_sandbox() {
    let root = Root::new();
    root.ok(
        "install",
        &[
            "--data-dir",
            "/srv/probation/data",
            "--log-dir",
            "/srv/probation/log",
            "--name",
            "probation-b",
        ],
    );
    let unit = root.read("/etc/systemd/system/probation-b.service");
    assert!(
        unit.contains("ReadWritePaths=/srv/probation/data")
            && unit.contains("ReadWritePaths=/srv/probation/log"),
        "{unit}"
    );
    assert!(
        !unit.contains("StateDirectory=") && unit.contains("ProtectSystem=strict"),
        "{unit}"
    );
    assert_eq!(root.mode("/srv/probation/data"), 0o700);
}

#[test]
fn a_user_scope_unit_runs_as_the_login_with_no_account_switch() {
    let root = Root::new();
    root.ok("install", &["--scope", "user"]);
    let home = root.dir.path().join("home");
    let home = home.to_str().unwrap().trim_start_matches('/').to_owned();
    let unit = root.read(&format!("/{home}/.config/systemd/user/probation.service"));
    assert!(
        !unit.contains("User=")
            && !unit.contains("StateDirectory=")
            && unit.contains("WantedBy=default.target"),
        "{unit}"
    );
    assert!(
        unit.contains("Restart=on-failure")
            && unit.contains("TimeoutStopSec=45")
            && unit.contains("UMask=0077"),
        "{unit}"
    );
    assert_eq!(root.mode(&format!("/{home}/.config/probation")), 0o700);
    assert_eq!(
        root.mode(&format!("/{home}/.config/probation/config.toml")),
        0o600
    );
}

#[test]
fn the_unit_carries_the_supervision_contract() {
    let unit = std::fs::read_to_string(UNIT).unwrap();
    for line in [
        "Restart=on-failure",
        "RestartSec=2",
        "TimeoutStopSec=45",
        "UMask=0077",
        "StateDirectoryMode=0700",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
    ] {
        assert!(unit.lines().any(|l| l == line), "{line} in the unit");
    }
    assert!(
        !unit.contains("Restart=always"),
        "an operator stop must stay stopped"
    );
}

#[test]
fn the_launchd_definition_restarts_failures_but_not_a_stop_and_runs_as_the_service_account() {
    let root = Root::new();
    root.ok("install", &["--platform", "macos"]);
    let plist = root.path("/Library/LaunchDaemons/com.postfix.probation.plist");
    let program =
        "import plistlib,sys,json; print(json.dumps(plistlib.load(open(sys.argv[1],'rb'))))";
    let parsed = Command::new("python3")
        .args(["-I", "-c", program, plist.to_str().unwrap()])
        .output()
        .expect("python3 runs");
    assert!(
        parsed.status.success(),
        "the plist is well-formed XML: {}",
        String::from_utf8_lossy(&parsed.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&parsed.stdout).unwrap();
    assert_eq!(value["Label"], "com.postfix.probation");
    assert_eq!(
        value["ProgramArguments"],
        serde_json::json!([
            "/usr/local/bin/probation",
            "serve",
            "--config",
            "/etc/probation/config.toml"
        ])
    );
    assert_eq!(
        value["KeepAlive"],
        serde_json::json!({"SuccessfulExit": false}),
        "a failure and exit 75 restart; an exit 0 stop does not"
    );
    assert_eq!(
        (
            value["ThrottleInterval"].as_i64(),
            value["ExitTimeOut"].as_i64(),
            value["Umask"].as_i64()
        ),
        (Some(5), Some(45), Some(0o077))
    );
    assert_eq!(
        (
            value["UserName"].as_str(),
            value["GroupName"].as_str(),
            value["RunAtLoad"].as_bool()
        ),
        (Some("_probation"), Some("_probation"), Some(true))
    );
    assert!(
        root.read("/etc/newsyslog.d/probation.conf")
            .contains("/var/log/probation-launchd/probation.stdout.log _probation:_probation 600"),
        "launchd does not rotate stdout; newsyslog does, in the root-owned directory"
    );
    assert_eq!(
        root.mode("/var/log/probation-launchd"),
        0o755,
        "the directory that holds launchd's files is not writable by the service"
    );
    assert_eq!(
        root.mode("/var/log/probation-launchd/probation.stdout.log"),
        0o600
    );
    assert_eq!(
        root.mode("/Library/LaunchDaemons/com.postfix.probation.plist"),
        0o644
    );
}

#[test]
fn systemd_accepts_the_generated_system_unit() {
    if Command::new("systemd-analyze")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("SKIPPED: no systemd-analyze on this host; the unit was NOT verified");
        return;
    }
    let root = Root::new();
    root.ok("install", &[]);
    // The host's own unit set is the context, so the staged unit is verified where it would be installed, with the
    // example binary path and account replaced by ones this host has.
    let me = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_owned();
    let unit = root
        .read("/etc/systemd/system/probation.service")
        .replace("/usr/local/bin/probation", BINARY)
        .replace(
            "/etc/probation/config.toml",
            root.path("/etc/probation/config.toml").to_str().unwrap(),
        )
        .replace("User=probation", &format!("User={me}"))
        .replace("Group=probation", &format!("Group={me}"));
    let file = root.dir.path().join("probation-verify.service");
    std::fs::write(&file, unit).unwrap();
    let verified = Command::new("systemd-analyze")
        .args(["verify", file.to_str().unwrap()])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&verified.stdout),
        String::from_utf8_lossy(&verified.stderr)
    );
    assert!(
        verified.status.success()
            && !text.contains("Unknown key")
            && !text.contains("not executable"),
        "{text}"
    );
}

#[test]
fn the_system_unit_is_sandboxed_and_its_exposure_is_bounded() {
    let unit = std::fs::read_to_string(UNIT).unwrap();
    for line in [
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "ProtectProc=invisible",
        "ProcSubset=pid",
        "PrivateDevices=yes",
        "RestrictSUIDSGID=yes",
        "RestrictNamespaces=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
        "SystemCallFilter=~@privileged @resources",
        "StartLimitIntervalSec=60",
        "StartLimitBurst=10",
    ] {
        assert!(unit.lines().any(|l| l == line), "{line} in the unit");
    }
    if Command::new("systemd-analyze")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("SKIPPED: no systemd-analyze; the exposure score was NOT checked");
        return;
    }
    let out = Command::new("systemd-analyze")
        .args(["security", "--offline=true", "--no-pager", UNIT])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let score: f64 = text
        .rsplit("exposure level for probation.service: ")
        .next()
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no exposure score in: {text}"));
    assert!(
        score <= 2.0,
        "the stated ceiling is 2.0 (OK); the unit scores {score}"
    );
}

#[test]
fn the_user_scope_unit_keeps_the_directives_a_user_manager_can_apply() {
    let root = Root::new();
    root.ok("install", &["--scope", "user"]);
    let home = root.dir.path().join("home");
    let home = home.to_str().unwrap().trim_start_matches('/').to_owned();
    let unit = root.read(&format!("/{home}/.config/systemd/user/probation.service"));
    for kept in [
        "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "SystemCallFilter=@system-service",
        "MemoryDenyWriteExecute=yes",
        "LockPersonality=yes",
        "StartLimitBurst=10",
    ] {
        assert!(
            unit.lines().any(|l| l == kept),
            "{kept} in the user unit: {unit}"
        );
    }
    for dropped in [
        "CapabilityBoundingSet",
        "PrivateDevices",
        "ProtectProc",
        "ProtectKernelTunables",
        "ProtectSystem",
    ] {
        assert!(
            !unit.lines().any(|l| l.starts_with(dropped)),
            "{dropped} needs a mount namespace a user manager lacks: {unit}"
        );
    }
}

// ---- fix round: containment, argument validation, root-owned launchd logs, attestation, rollback

#[test]
fn a_forged_install_record_deletes_nothing_outside_what_the_installer_created() {
    let root = Root::new();
    root.ok("install", &[]);
    root.put("/victim/important.txt", "keep me\n");
    root.put("/etc/passwd-like", "keep me too\n");
    let manifest = root.path("/etc/probation/.service-install-probation");
    let mut text = std::fs::read_to_string(&manifest).unwrap();
    text.push_str("file:/victim/important.txt\nfile:/../../../etc/passwd-like\nfile:relative/path\nfile:/usr/local/bin/../../../victim/important.txt\n");
    std::fs::write(&manifest, text).unwrap();
    let out = root.refused("uninstall", &[]);
    assert!(
        out.contains("never creates")
            && out.contains("not absolute")
            && out.contains("dot component"),
        "{out}"
    );
    assert_eq!(root.read("/victim/important.txt"), "keep me\n");
    assert_eq!(root.read("/etc/passwd-like"), "keep me too\n");
    assert!(
        !root.path("/etc/systemd/system/probation.service").exists(),
        "the files it did create are still removed"
    );
}

#[test]
fn files_that_were_already_there_are_not_recorded_as_ours_and_survive_an_uninstall() {
    let root = Root::new();
    // The same program already installed, and a journald file somebody else wrote.
    std::fs::create_dir_all(root.path("/usr/local/bin")).unwrap();
    std::fs::copy(BINARY, root.path("/usr/local/bin/probation")).unwrap();
    root.put(
        "/etc/systemd/journald@probation.conf",
        "[Journal]\nStorage=volatile\n",
    );
    root.ok("install", &["--log-namespace", "probation"]);
    root.ok("uninstall", &[]);
    assert!(
        root.path("/usr/local/bin/probation").exists(),
        "an identical pre-existing binary is not ours to remove"
    );
    assert_eq!(
        root.read("/etc/systemd/journald@probation.conf"),
        "[Journal]\nStorage=volatile\n",
        "a pre-existing journald file is neither overwritten nor removed"
    );
}

#[test]
fn unsafe_arguments_are_refused_before_anything_is_written() {
    let root = Root::new();
    for (flag, value) in [
        ("--service-user", "a b"),
        ("--service-user", "x;rm"),
        ("--config-dir", "/etc/a b"),
        ("--data-dir", "/var/lib/a&b"),
        ("--log-dir", "/var/log/../etc"),
        ("--bin-dir", "relative/bin"),
        ("--public-url", "https://x\"y"),
        ("--listen", "127.0.0.1:80\\n"),
        ("--tls-cert", "/etc/a\\b.pem"),
    ] {
        let extra = if flag == "--tls-cert" {
            vec![flag, value, "--tls-key", "/etc/k.pem"]
        } else {
            vec![flag, value]
        };
        root.refused("install", &extra);
    }
    // `--root /` would be the running system.
    let out = Command::new("bash")
        .args([SCRIPT, "install", "--root", "/", "--binary", BINARY])
        .output()
        .unwrap();
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--no-staging"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!root.path("/etc/probation").exists());
}

#[test]
fn a_certificate_the_system_unit_cannot_see_is_refused_at_install() {
    let root = Root::new();
    let out = root.refused(
        "install",
        &[
            "--tls-cert",
            "/home/me/cert.pem",
            "--tls-key",
            "/home/me/key.pem",
        ],
    );
    assert!(out.contains("ProtectHome"), "{out}");
}

#[test]
fn an_existing_config_keeps_its_mode_and_directories_keep_theirs() {
    let root = Root::new();
    root.put(
        "/etc/probation/config.toml",
        "# mine\nlisten = \"127.0.0.1:9\"\n",
    );
    std::fs::set_permissions(
        root.path("/etc/probation/config.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::set_permissions(
        root.path("/etc/probation"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    root.ok("install", &[]);
    assert_eq!(
        (
            root.mode("/etc/probation/config.toml"),
            root.mode("/etc/probation")
        ),
        (0o600, 0o700),
        "kept files and directories are not widened"
    );
}

#[test]
fn the_launchd_log_files_sit_in_a_root_owned_directory_and_never_through_a_symlink() {
    let root = Root::new();
    std::fs::create_dir_all(root.path("/var/log/probation-launchd")).unwrap();
    std::os::unix::fs::symlink(
        "/etc/passwd",
        root.path("/var/log/probation-launchd/probation.stdout.log"),
    )
    .unwrap();
    let out = root.refused("install", &["--platform", "macos"]);
    assert!(out.contains("symbolic link"), "{out}");
    assert!(
        std::fs::symlink_metadata(root.path("/var/log/probation-launchd/probation.stdout.log"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "the link was left alone, not followed or replaced"
    );
}

fn package_with_gh(gh_status: i32) -> (tempfile::TempDir, PathBuf) {
    package_with_tools(gh_status, None)
}

fn package_with_tools(gh_status: i32, cosign_status: Option<i32>) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("pkg");
    std::fs::create_dir_all(&pkg).unwrap();
    for file in [
        "scripts/install-service.sh",
        "config.sample.toml",
        "blocklist.sample.json",
    ] {
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(file),
            pkg.join(Path::new(file).file_name().unwrap()),
        )
        .unwrap();
    }
    std::fs::create_dir_all(pkg.join("deploy")).unwrap();
    std::fs::copy(UNIT, pkg.join("deploy/probation.service")).unwrap();
    std::fs::copy(BINARY, pkg.join("probation")).unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(
        bin.join("gh"),
        format!("#!/bin/sh\necho \"$@\" >> \"$0.args\"\nexit {gh_status}\n"),
    )
    .unwrap();
    std::fs::set_permissions(bin.join("gh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    if let Some(status) = cosign_status {
        std::fs::write(
            bin.join("cosign"),
            format!("#!/bin/sh\necho \"$@\" >> \"$0.args\"\nexit {status}\n"),
        )
        .unwrap();
        std::fs::set_permissions(bin.join("cosign"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::write(pkg.join("probation.sigstore.json"), "{}").unwrap();
    }
    (dir, pkg)
}

fn install_from_package(dir: &tempfile::TempDir, pkg: &Path, extra: &[&str]) -> Output {
    // A package without the release marker needs --dev-package to be installed at all (tested separately).
    let dev: &[&str] = if pkg.join("RELEASE-PACKAGE").exists() {
        &[]
    } else {
        &["--dev-package"]
    };
    Command::new("bash")
        .arg(pkg.join("install-service.sh"))
        .args([
            "install",
            "--root",
            dir.path().join("root").to_str().unwrap(),
        ])
        .args(dev)
        .args(extra)
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.path().join("bin").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("HOME", dir.path().join("home"))
        .output()
        .unwrap()
}

#[test]
fn the_release_attestation_of_the_shipped_binary_is_verified_when_gh_is_there() {
    let (bad, pkg) = package_with_gh(1);
    let out = install_from_package(&bad, &pkg, &[]);
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("attestation"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !bad.path().join("root/etc/probation").exists(),
        "nothing was installed"
    );
    assert!(
        install_from_package(&bad, &pkg, &["--no-verify"])
            .status
            .success(),
        "--no-verify is the explicit way past it"
    );
    let (good, pkg) = package_with_gh(0);
    let out = install_from_package(&good, &pkg, &[]);
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("Verified the attestation of")
            && String::from_utf8_lossy(&out.stdout)
                .contains("workflow .github/workflows/release.yml"),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// REAL systemd --user: an upgrade whose new binary passes `check-config` and then dies at start is rolled back to the previous
/// binary and the service is running again. Skipped loudly where there is no user manager.
#[test]
fn an_upgrade_to_a_binary_that_validates_but_does_not_start_is_rolled_back() {
    let ok = Command::new("systemctl")
        .args(["--user", "is-active", "default.target"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        eprintln!(
            "SKIPPED: no systemd --user manager; the upgrade rollback against a real service manager did NOT run"
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = |n: &str| dir.path().join(n).to_str().unwrap().to_owned();
    let name = format!("probation-rb{}", std::process::id());
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
        .to_string();
    struct Cleanup(String, Vec<String>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = Command::new("bash")
                .arg(SCRIPT)
                .args(["uninstall", "--scope", "user", "--name", &self.0])
                .args(&self.1)
                .output();
            let _ = Command::new("systemctl")
                .args(["--user", "stop", &format!("{}.service", self.0)])
                .output();
        }
    }
    let dirs = vec![
        "--config-dir".to_owned(),
        d("config"),
        "--data-dir".to_owned(),
        d("data"),
        "--log-dir".to_owned(),
        d("log"),
        "--bin-dir".to_owned(),
        d("bin"),
    ];
    let _cleanup = Cleanup(name.clone(), dirs.clone());
    let run = |action: &str, binary: &str| {
        Command::new("bash")
            .arg(SCRIPT)
            .args([
                action,
                "--scope",
                "user",
                "--name",
                &name,
                "--binary",
                binary,
                "--listen",
                &format!("127.0.0.1:{port}"),
            ])
            .args(&dirs)
            .output()
            .unwrap()
    };
    let out = run("install", BINARY);
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // A program that accepts the configuration and then exits 1 when asked to serve.
    let stand_in = dir.path().join("stand-in");
    std::fs::write(
        &stand_in,
        "#!/bin/sh\n[ \"$1\" = check-config ] && exit 0\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755)).unwrap();
    let before = std::fs::read(d("bin") + "/probation").unwrap();
    let out = run("upgrade", stand_in.to_str().unwrap());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !out.status.success() && text.contains("previous binary and definition are back"),
        "{text}"
    );
    assert_eq!(
        std::fs::read(d("bin") + "/probation").unwrap(),
        before,
        "the previous binary is back"
    );
    let active = Command::new("systemctl")
        .args(["--user", "is-active", &format!("{name}.service")])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&active.stdout).trim(),
        "active",
        "the previous service is running again: {text}"
    );
}

#[test]
fn the_release_package_has_one_layout_with_sums_that_cover_what_is_installed() {
    let dir = tempfile::tempdir().unwrap();
    let dlls = dir.path().join("dlls");
    std::fs::create_dir_all(&dlls).unwrap();
    std::fs::write(dlls.join("libcrypto-3-x64.dll"), "dll").unwrap();
    let package = |target: &str, dll: Option<&Path>| {
        let mut cmd = Command::new("bash");
        cmd.arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/package-release.sh"
        ))
        .args([target, BINARY, dir.path().join("out").to_str().unwrap()]);
        if let Some(dll) = dll {
            cmd.arg(dll);
        }
        let out = cmd.env("VERSION", "v9.9.9").output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        PathBuf::from(String::from_utf8(out.stdout).unwrap().trim())
    };
    let unix = package("x86_64-unknown-linux-gnu", None);
    for file in [
        "probation",
        "install-service.sh",
        "config.sample.toml",
        "blocklist.sample.json",
        "deploy/probation.service",
        "SHA256SUMS",
    ] {
        assert!(unix.join(file).exists(), "{file}");
    }
    let sums = std::fs::read_to_string(unix.join("SHA256SUMS")).unwrap();
    assert!(
        sums.contains(" probation") && sums.contains("install-service.sh"),
        "{sums}"
    );
    let windows = package("x86_64-pc-windows-msvc", Some(&dlls));
    let sums = std::fs::read_to_string(windows.join("SHA256SUMS")).unwrap();
    assert!(
        windows.join("probation.exe").exists()
            && windows.join("install-service.ps1").exists()
            && windows.join("libcrypto-3-x64.dll").exists()
    );
    assert!(
        sums.contains("libcrypto-3-x64.dll") && sums.contains("probation.exe"),
        "{sums}"
    );
    // A Windows package with no library to ship is refused, not shipped without it.
    let empty = dir.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let out = Command::new("bash")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/package-release.sh"
        ))
        .args([
            "x86_64-pc-windows-msvc",
            BINARY,
            dir.path().join("o2").to_str().unwrap(),
            empty.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn the_cosign_signature_is_verified_when_cosign_and_a_bundle_are_there() {
    // gh passes (exit 0) in all three; only cosign differs.
    let (bad, pkg) = package_with_tools(0, Some(1));
    let out = install_from_package(&bad, &pkg, &[]);
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("cosign signature"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !bad.path().join("root/etc/probation").exists(),
        "nothing was installed"
    );
    assert!(
        install_from_package(&bad, &pkg, &["--no-verify"])
            .status
            .success()
    );
    let (good, pkg) = package_with_tools(0, Some(0));
    let out = install_from_package(&good, &pkg, &[]);
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains(&format!(
                "Verified the cosign signature of {}",
                pkg.join("probation").display()
            )),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // A bundle named explicitly is the one checked.
    let (named, pkg) = package_with_tools(0, Some(0));
    std::fs::remove_file(pkg.join("probation.sigstore.json")).unwrap();
    std::fs::write(named.path().join("other.json"), "{}").unwrap();
    let out = install_from_package(
        &named,
        &pkg,
        &[
            "--cosign-bundle",
            named.path().join("other.json").to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("Verified the cosign signature")
    );
    // Without a bundle, cosign has nothing to check: said out loud, not a failure.
    let (none, pkg) = package_with_tools(0, Some(1));
    std::fs::remove_file(pkg.join("probation.sigstore.json")).unwrap();
    let out = install_from_package(&none, &pkg, &[]);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("NOT verified"));
}

// ---- recheck 1: a release package must verify, the pins are tested, launchd health, low ports

fn mark_release(pkg: &Path) {
    std::fs::write(pkg.join("RELEASE-PACKAGE"), "probation release package\n").unwrap();
}

#[test]
fn a_release_package_without_gh_cosign_or_a_bundle_is_refused_unless_explicitly_allowed() {
    // No gh and no cosign on PATH at all (the stand-in dir is empty): a plain package proceeds softly, a release package refuses.
    let (dir, pkg) = package_with_tools(0, None);
    std::fs::remove_file(dir.path().join("bin/gh")).unwrap();
    // A PATH that holds the tools the script needs and no gh or cosign (this host has a real gh).
    let tools = dir.path().join("tools");
    std::fs::create_dir_all(&tools).unwrap();
    for tool in [
        "bash", "awk", "cp", "mv", "rm", "rmdir", "mkdir", "chmod", "install", "cmp", "grep",
        "printf", "id", "uname", "dirname", "cat", "sed", "stat", "date", "env", "sleep", "tr",
        "head", "mktemp", "python3",
    ] {
        if let Ok(found) = Command::new("sh")
            .args(["-c", &format!("command -v {tool}")])
            .output()
        {
            let path = String::from_utf8_lossy(&found.stdout).trim().to_owned();
            if !path.is_empty() && !tools.join(tool).exists() {
                std::os::unix::fs::symlink(path, tools.join(tool)).unwrap();
            }
        }
    }
    let run = |extra: &[&str]| {
        let out = Command::new("bash")
            .arg(pkg.join("install-service.sh"))
            .args([
                "install",
                "--root",
                dir.path().join("root").to_str().unwrap(),
            ])
            .args(if pkg.join("RELEASE-PACKAGE").exists() {
                &[] as &[&str]
            } else {
                &["--dev-package"]
            })
            .args(extra)
            .env("PATH", tools.to_str().unwrap())
            .env("HOME", dir.path().join("home"))
            .output()
            .unwrap();
        (
            out.status.success(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        )
    };
    let (ok, text) = run(&[]);
    assert!(ok && text.contains("NOT verified"), "{text}");
    std::fs::remove_dir_all(dir.path().join("root")).unwrap();
    // security-2-4: an explicit pin asks for verification, so it is refused when gh is missing (the unpinned case above installs).
    let (ok, text) = run(&[
        "--signer-workflow",
        ".github/workflows/native-service.yml",
        "--source-digest",
        "0123456789abcdef0123456789abcdef01234567",
    ]);
    assert!(
        !ok && text.contains("--source-digest 0123456789abcdef0123456789abcdef01234567")
            && text.contains("gh is not installed")
            && !text.contains("NOT verified"),
        "{text}"
    );
    assert!(
        !dir.path().join("root/etc/probation").exists(),
        "nothing was installed"
    );
    mark_release(&pkg);
    let (ok, text) = run(&[]);
    assert!(
        !ok && text.contains("release package") && text.contains("gh is not installed"),
        "{text}"
    );
    assert!(
        !dir.path().join("root/etc/probation").exists(),
        "nothing was installed"
    );
    let (ok, text) = run(&["--allow-unverified"]);
    assert!(
        ok && text.contains("WARNING") && text.contains("DISABLED"),
        "{text}"
    );
}

#[test]
fn the_pins_given_to_gh_and_cosign_are_the_repository_the_workflow_the_issuer_and_the_bundle() {
    let (dir, pkg) = package_with_tools(0, Some(0));
    mark_release(&pkg);
    let out = install_from_package(&dir, &pkg, &[]);
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let gh = std::fs::read_to_string(dir.path().join("bin/gh.args")).unwrap();
    assert!(
        gh.contains("attestation verify")
            && gh.contains("--repo postfix/probation")
            && gh.contains("--cert-identity-regex ^https://github\\.com/postfix/probation/\\.github/workflows/release\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$")
            && !gh.contains("--signer-workflow"),
        "{gh}"
    );
    let cosign = std::fs::read_to_string(dir.path().join("bin/cosign.args")).unwrap();
    assert!(
        cosign.contains("verify-blob")
            && cosign.contains("--bundle")
            && cosign.contains("probation.sigstore.json"),
        "{cosign}"
    );
    assert!(
        cosign.contains("--certificate-oidc-issuer https://token.actions.githubusercontent.com"),
        "{cosign}"
    );
    assert!(cosign.contains("--certificate-identity-regexp ^https://github\\.com/postfix/probation/\\.github/workflows/release\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$"), "{cosign}");
    // A release package with gh and cosign but no bundle refuses too.
    let (nobundle, pkg) = package_with_tools(0, Some(0));
    mark_release(&pkg);
    std::fs::remove_file(pkg.join("probation.sigstore.json")).unwrap();
    let out = install_from_package(&nobundle, &pkg, &[]);
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("bundle is missing"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The workflow whose attestation the installer accepts: release.yml by default, and with --signer-workflow another workflow file of the
/// SAME repository (the hosted lanes attest their CI package from native-service.yml). The repository pin stays; a path outside
/// .github/workflows, a `..`, a URL or another repository is refused before gh runs and nothing is installed.
#[test]
fn the_signer_workflow_defaults_to_release_yml_and_accepts_only_a_workflow_file_of_this_repository()
{
    let (dir, pkg) = package_with_gh(0);
    mark_release(&pkg);
    // cosign is not there: a release package would need it, so this check runs on the soft path of a dev package
    std::fs::remove_file(pkg.join("RELEASE-PACKAGE")).unwrap();
    assert!(install_from_package(&dir, &pkg, &[]).status.success());
    let gh = std::fs::read_to_string(dir.path().join("bin/gh.args")).unwrap();
    assert!(gh.contains("--repo postfix/probation --cert-identity-regex ^https://github\\.com/postfix/probation/\\.github/workflows/release\\.yml@refs/tags/v[0-9]+"), "default: {gh}");
    assert!(
        !gh.contains("--signer-workflow") && !gh.contains("--source-digest"),
        "default: {gh}"
    );

    // security-1-2: a workflow other than release.yml is not accepted on its own: any writer can run such a workflow on any branch, so the
    // install needs the commit the attestation was built from, and refuses without it before gh is asked.
    let (dir, pkg) = package_with_gh(0);
    let out = install_from_package(
        &dir,
        &pkg,
        &["--signer-workflow", ".github/workflows/native-service.yml"],
    );
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--source-digest"),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.path().join("bin/gh.args").exists(), "gh was not asked");
    assert!(
        !dir.path().join("root/etc/probation").exists(),
        "nothing was installed"
    );

    let sha = "0123456789abcdef0123456789abcdef01234567";
    let (dir, pkg) = package_with_gh(0);
    let out = install_from_package(
        &dir,
        &pkg,
        &[
            "--signer-workflow",
            ".github/workflows/native-service.yml",
            "--source-digest",
            sha,
        ],
    );
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let gh = std::fs::read_to_string(dir.path().join("bin/gh.args")).unwrap();
    assert!(gh.contains("--repo postfix/probation --signer-workflow postfix/probation/.github/workflows/native-service.yml"), "{gh}");
    assert!(gh.contains(&format!("--source-digest {sha}")), "{gh}");
    // The success line names the workflow actually verified, not "the release attestation".
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        said.contains("Verified the attestation of")
            && said.contains("workflow .github/workflows/native-service.yml")
            && said.contains(&format!("source {sha}")),
        "{said}"
    );
    assert!(!said.contains("release attestation"), "{said}");

    // A refused verification names the workflow and the commit too.
    let (dir, pkg) = package_with_gh(1);
    let out = install_from_package(
        &dir,
        &pkg,
        &[
            "--signer-workflow",
            ".github/workflows/native-service.yml",
            "--source-digest",
            sha,
        ],
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success()
            && said.contains("workflow .github/workflows/native-service.yml")
            && said.contains(&format!("source {sha}"))
            && !said.contains("its release workflow"),
        "{said}"
    );

    // A bad digest (not 40 lower-case hex characters) is refused before gh runs, whatever the workflow.
    for bad in [
        "abc",
        "0123456789abcdef0123456789abcdef0123456",
        "0123456789ABCDEF0123456789ABCDEF01234567",
        "0123456789abcdef0123456789abcdef012345678",
        "",
        "--no-start",
    ] {
        let (dir, pkg) = package_with_gh(0);
        let out = install_from_package(
            &dir,
            &pkg,
            &[
                "--signer-workflow",
                ".github/workflows/native-service.yml",
                "--source-digest",
                bad,
            ],
        );
        assert!(
            !out.status.success()
                && String::from_utf8_lossy(&out.stderr).contains("--source-digest"),
            "{bad:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !dir.path().join("bin/gh.args").exists(),
            "{bad:?}: gh was not asked"
        );
    }

    for bad in [
        ".github/other/x.yml",
        "scripts/install-service.sh",
        ".github/workflows/../../evil.yml",
        ".github/workflows/..yml",
        "https://github.com/evil/repo/.github/workflows/release.yml",
        "evil/repo/.github/workflows/release.yml",
        "/.github/workflows/release.yml",
        ".github/workflows/release.yml extra",
        ".github/workflows/",
        "",
    ] {
        let (dir, pkg) = package_with_gh(0);
        let out = install_from_package(&dir, &pkg, &["--signer-workflow", bad]);
        assert!(
            !out.status.success()
                && String::from_utf8_lossy(&out.stderr).contains("--signer-workflow"),
            "{bad:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !dir.path().join("bin/gh.args").exists(),
            "{bad:?}: gh was not asked"
        );
        assert!(
            !dir.path().join("root/etc/probation").exists(),
            "{bad:?}: nothing was installed"
        );
    }
}

#[test]
fn launchd_health_means_running_for_five_polls_and_a_dying_job_is_not_healthy() {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    // launchctl print: `state = running` for the first N calls, then `state = waiting` (a job that died and waits out the throttle).
    std::fs::write(bin.join("launchctl"), format!("#!/bin/sh\nn=$(cat {c} 2>/dev/null || echo 0); n=$((n+1)); echo $n > {c}\n[ \"$n\" -le \"$HEALTHY_FOR\" ] && echo '\tstate = running' || echo '\tstate = waiting'\n", c = dir.path().join("count").display())).unwrap();
    std::fs::set_permissions(
        bin.join("launchctl"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let run = |healthy_for: u32| {
        let _ = std::fs::remove_file(dir.path().join("count"));
        let script = format!(
            "source {SCRIPT} install --platform macos --root {}; STAGING=0; healthy",
            dir.path().join("root").display()
        );
        Command::new("bash")
            .args(["-c", &script])
            .env("INSTALL_SERVICE_SOURCE_ONLY", "1")
            .env("HEALTH_SLEEP", "0")
            .env("HEALTH_SETTLE", "0")
            .env("HEALTHY_FOR", healthy_for.to_string())
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("HOME", dir.path().join("home"))
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(run(99), "running at every poll is healthy");
    assert!(
        !run(3),
        "running for three polls and then not is a failed start"
    );
    assert!(!run(0));
}

#[test]
fn a_port_below_1024_gets_exactly_one_capability_and_only_for_a_system_service() {
    let root = Root::new();
    root.ok("install", &["--listen", "127.0.0.1:443"]);
    let dropin = root.read("/etc/systemd/system/probation.service.d/10-low-port.conf");
    assert!(
        dropin.contains("AmbientCapabilities=CAP_NET_BIND_SERVICE")
            && dropin.contains("CapabilityBoundingSet=CAP_NET_BIND_SERVICE"),
        "{dropin}"
    );
    assert!(
        root.read("/etc/systemd/system/probation.service")
            .contains("CapabilityBoundingSet=\n"),
        "the unit itself keeps no capability"
    );
    root.ok("uninstall", &[]);
    assert!(
        !root
            .path("/etc/systemd/system/probation.service.d")
            .exists(),
        "the drop-in and its directory are removed"
    );
    let plain = Root::new();
    plain.ok("install", &[]);
    assert!(
        !plain
            .path("/etc/systemd/system/probation.service.d")
            .exists(),
        "no drop-in for a port of 1024 or more"
    );
    let user = Root::new();
    assert!(
        user.refused("install", &["--scope", "user", "--listen", "127.0.0.1:80"])
            .contains("below 1024")
    );
    assert!(
        user.refused(
            "install",
            &["--platform", "macos", "--listen", "127.0.0.1:80"]
        )
        .contains("below 1024")
    );
}

#[test]
fn a_system_install_refuses_a_bin_directory_under_home() {
    let root = Root::new();
    let out = root.refused("install", &["--bin-dir", "/home/me/bin"]);
    assert!(
        out.contains("ProtectHome") && out.contains("--bin-dir"),
        "{out}"
    );
}

// ---- recheck 2
#[test]
fn a_package_without_the_release_marker_needs_an_explicit_dev_package_flag() {
    let (dir, pkg) = package_with_tools(0, None);
    let plain = |extra: &[&str]| {
        Command::new("bash")
            .arg(pkg.join("install-service.sh"))
            .args([
                "install",
                "--root",
                dir.path().join("root").to_str().unwrap(),
            ])
            .args(extra)
            .env("HOME", dir.path().join("home"))
            .output()
            .unwrap()
    };
    let out = plain(&[]);
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--dev-package"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !dir.path().join("root/etc/probation").exists(),
        "nothing was written"
    );
    let out = plain(&["--dev-package", "--no-verify"]);
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stderr).contains("DISABLED"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn the_shipped_binary_is_verified_however_its_path_is_spelled() {
    let (dir, pkg) = package_with_tools(1, None); // gh fails: any spelling that reaches the check is refused
    mark_release(&pkg);
    let bin = dir.path().join("bin").display().to_string();
    let abs = pkg.join("probation").display().to_string();
    let spellings = [
        abs.clone(),
        format!("{}//probation", pkg.display()),
        "./probation".to_owned(),
    ];
    for spelling in spellings {
        let out = Command::new("bash")
            .current_dir(&pkg)
            .arg(pkg.join("install-service.sh"))
            .args([
                "install",
                "--root",
                dir.path().join("root").to_str().unwrap(),
                "--binary",
                &spelling,
            ])
            .env("PATH", format!("{bin}:{}", std::env::var("PATH").unwrap()))
            .env("HOME", dir.path().join("home"))
            .output()
            .unwrap();
        assert!(
            !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("attestation"),
            "{spelling}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // A symlink to it is the same file.
    let link = dir.path().join("link-to-probation");
    std::os::unix::fs::symlink(&abs, &link).unwrap();
    let out = Command::new("bash")
        .arg(pkg.join("install-service.sh"))
        .args([
            "install",
            "--root",
            dir.path().join("root").to_str().unwrap(),
            "--binary",
            link.to_str().unwrap(),
        ])
        .env("PATH", format!("{bin}:{}", std::env::var("PATH").unwrap()))
        .env("HOME", dir.path().join("home"))
        .output()
        .unwrap();
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("attestation"));
}

#[test]
fn the_low_port_drop_in_follows_the_configured_port_on_upgrade() {
    let root = Root::new();
    root.ok("install", &[]);
    assert!(
        !root
            .path("/etc/systemd/system/probation.service.d")
            .exists()
    );
    // The operator edits the kept config to a low port: the upgrade grants the one capability.
    let config = root
        .read("/etc/probation/config.toml")
        .replace("listen = \"127.0.0.1:8080\"", "listen = \"127.0.0.1:443\"");
    root.put("/etc/probation/config.toml", &config);
    root.ok("upgrade", &[]);
    assert!(
        root.read("/etc/systemd/system/probation.service.d/10-low-port.conf")
            .contains("CAP_NET_BIND_SERVICE")
    );
    // And back: the drop-in the installer made is removed again.
    root.put(
        "/etc/probation/config.toml",
        &config.replace("127.0.0.1:443", "127.0.0.1:8443"),
    );
    root.ok("upgrade", &[]);
    assert!(
        !root
            .path("/etc/systemd/system/probation.service.d/10-low-port.conf")
            .exists()
    );
}

#[test]
fn the_bundle_naming_is_one_scheme_everywhere() {
    for (file, text) in [
        (
            "scripts/install-service.sh",
            "probation-<version>-<target>.sigstore.json",
        ),
        (
            "docs/operations.md",
            "probation-<version>-<target>.sigstore.json",
        ),
    ] {
        let content =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(file)).unwrap();
        assert!(content.contains(text), "{file} names the bundle as {text}");
    }
    let release = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/release.yml"),
    )
    .unwrap();
    assert!(
        release.contains("--bundle \"$name.sigstore.json\"")
            && release.contains("probation-*.sigstore.json"),
        "the release signs <package>.sigstore.json, the package name being probation-<version>-<target>"
    );
}

/// The group named in a `chown` must exist when `chown` runs: the account (and its group) is created before the first
/// ownership change. Real install path (`--root /`, `--no-staging`) with `id`, `chown`, `dscl` and `useradd` stubbed to a log;
/// the run is expected to stop later (it cannot write the service definition), only the order of the calls is read.
#[test]
fn the_service_account_and_its_group_exist_before_anything_is_chowned_to_them() {
    if unsafe { libc_geteuid() } == 0 {
        return; // never run a no-staging install as the real root
    }
    // macos only: the linux path refuses data directories under /home (ProtectHome), where the scratch roots live; the ordering is shared code.
    let platform = "macos";
    {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let log = dir.path().join("calls.log");
        let stub = |name: &str, body: &str| {
            std::fs::write(bin.join(name), format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        };
        stub(
            "id",
            "case \"$1 $2\" in '-u ') echo 0 ;; '-u '*) exit 1 ;; *) exec /usr/bin/id \"$@\" ;; esac",
        );
        stub("chown", &format!("echo \"chown $*\" >> {}", log.display()));
        stub("dscl", &format!("echo \"dscl $*\" >> {}", log.display()));
        stub(
            "useradd",
            &format!("echo \"useradd $*\" >> {}", log.display()),
        );
        let (cfg, data, logs, bindir) = (
            dir.path().join("etc"),
            dir.path().join("var"),
            dir.path().join("log"),
            dir.path().join("usrbin"),
        );
        Command::new("bash")
            .arg(SCRIPT)
            .args([
                "install",
                "--root",
                "/",
                "--no-staging",
                "--no-start",
                "--dev-package",
                "--platform",
                platform,
                "--binary",
                BINARY,
                "--name",
                "probation-t",
            ])
            .args([
                "--config-dir",
                cfg.to_str().unwrap(),
                "--data-dir",
                data.to_str().unwrap(),
                "--log-dir",
                logs.to_str().unwrap(),
                "--bin-dir",
                bindir.to_str().unwrap(),
            ])
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .env("HOME", dir.path().join("home"))
            .output()
            .unwrap();
        let calls = std::fs::read_to_string(&log).unwrap_or_default();
        let lines: Vec<&str> = calls.lines().collect();
        let first_chown = lines
            .iter()
            .position(|l| l.starts_with("chown "))
            .unwrap_or_else(|| panic!("{platform}: no chown ran: {calls}"));
        let account = lines
            .iter()
            .position(|l| l.starts_with("useradd ") || l.contains("-create /Groups/"))
            .unwrap_or_else(|| panic!("{platform}: no account created: {calls}"));
        assert!(
            account < first_chown,
            "{platform}: chown ran before the group existed:\n{calls}"
        );
    }
}

unsafe extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}

/// The Windows installer runs as an elevated user whose files are owned by that user (hosted upgrade: config.toml owned by the
/// runner's -500 account, refused by Assert-Trusted). Every file it registers in `$Created` must get the Administrators owner.
#[test]
fn the_windows_installer_sets_the_owner_of_every_file_it_creates() {
    let script = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/install-service.ps1"),
    )
    .unwrap();
    let created: std::collections::BTreeSet<&str> = script
        .lines()
        .filter_map(|l| l.split("$Created.Add($").nth(1))
        .filter_map(|r| r.split(')').next())
        .filter(|name| *name != "Path") // New-ProtectedDirectory's directory, owned by its own icacls call
        .collect();
    assert!(
        created.len() >= 3,
        "expected the config, blocklist and binary files, found {created:?}"
    );
    for name in created {
        assert!(
            script.contains(&format!("Set-FileOwner ${name}")),
            "the installer creates ${name} without setting its owner (Set-FileOwner ${name})"
        );
    }
    assert!(
        script.contains("function Set-FileOwner") && script.contains("/setowner"),
        "Set-FileOwner must run icacls /setowner"
    );
}

/// Hosted upgrade round 5: `Copy-Item $f "$f.prev"` left a file owned by the elevated runner, which Test-DaclPrivate then refused.
/// Every destination of a Copy-Item, Move-Item or Write-Text must get the Administrators owner, whether or not it is in `$Created`.
/// Exempt: Save-Preserving, which rewrites the user's own package-manager settings, and `*.new` staging copies that a later
/// Move-Item renames over their target (the target is checked).
#[test]
fn the_windows_installer_sets_the_owner_of_every_file_it_writes() {
    let script = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/install-service.ps1"),
    )
    .unwrap();
    let mut in_user_settings = false;
    let mut destinations = Vec::new();
    for line in script.lines() {
        if line.starts_with("function ") {
            in_user_settings = line.starts_with("function Save-Preserving");
        }
        if in_user_settings || line.starts_with("function ") {
            continue;
        }
        let dest = if let Some(rest) = line.split("-Destination ").nth(1) {
            rest.split_whitespace().next()
        } else if let Some(rest) = line.trim_start().strip_prefix("Write-Text ") {
            rest.split_whitespace().next()
        } else {
            None
        };
        if let Some(dest) = dest
            && !dest.trim_matches('"').ends_with(".new")
        {
            destinations.push(dest.to_string());
        }
    }
    assert!(
        destinations.len() >= 5,
        "expected the config, blocklist, target, .prev and restore destinations, found {destinations:?}"
    );
    for dest in destinations {
        assert!(
            script.contains(&format!("Set-FileOwner {dest}")),
            "the installer writes {dest} without Set-FileOwner {dest}"
        );
    }
}

// ---- round 3: code-review-3-1, security-3-4, security-3-5

const SHA40: &str = "0123456789abcdef0123456789abcdef01234567";

/// code-review-3-1: an explicit --source-digest reaches gh with the default release workflow too, next to the tag-bound identity.
#[test]
fn an_explicit_source_digest_is_enforced_with_the_release_workflow_too() {
    let (dir, pkg) = package_with_gh(0);
    mark_release(&pkg);
    // a dev package: no cosign is needed on this soft path
    std::fs::remove_file(pkg.join("RELEASE-PACKAGE")).unwrap();
    let out = install_from_package(&dir, &pkg, &["--source-digest", SHA40]);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    let gh = std::fs::read_to_string(dir.path().join("bin/gh.args")).unwrap();
    assert!(
        gh.contains("--cert-identity-regex ^https://github\\.com/postfix/probation/")
            && gh.contains(&format!("--source-digest {SHA40}"))
            && !gh.contains("--signer-workflow"),
        "{gh}"
    );
    assert!(
        said.contains("Verified the attestation of") && said.contains(&format!("source {SHA40}")),
        "{said}"
    );
}

/// security-3-4: the release identity matches every SemVer 2.0 tag form release.yml signs, and nothing else. The pattern is the one gh
/// received; the constructs are the same in POSIX ERE and in Go's RE2.
#[test]
fn the_release_identity_accepts_every_semver_tag_and_nothing_else() {
    let matches = |re: &str, subject: &str| {
        let mut child = Command::new("grep")
            .args(["-E", "-q", "-e", re])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(subject.as_bytes())
            .unwrap();
        child.wait().unwrap().success()
    };
    let pattern_of = |repo: Option<&str>| {
        let (dir, pkg) = package_with_gh(0);
        std::fs::remove_file(pkg.join("RELEASE-PACKAGE")).ok();
        let mut cmd = Command::new("bash");
        cmd.arg(pkg.join("install-service.sh"))
            .args(["install", "--dev-package", "--root"])
            .arg(dir.path().join("root"))
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.path().join("bin").display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("HOME", dir.path().join("home"));
        if let Some(repo) = repo {
            cmd.env("PROBATION_RELEASE_REPO", repo);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let gh = std::fs::read_to_string(dir.path().join("bin/gh.args")).unwrap();
        let after = gh.split("--cert-identity-regex ").nth(1).expect(&gh);
        after.split_whitespace().next().unwrap().to_owned()
    };
    let re = pattern_of(None);
    let id = "https://github.com/postfix/probation/.github/workflows/release.yml@refs/tags/";
    for tag in [
        "v1.2.3",
        "v1.2.3-rc.1",
        "v1.2.3+build.5",
        "v1.2.3-rc.1+build.5",
        "v10.20.30",
    ] {
        assert!(matches(&re, &format!("{id}{tag}")), "{tag} must match {re}");
    }
    for bad in [
        format!("{id}1.2.3"),
        format!("{id}v1.2"),
        "https://github.com/postfix/probation/.github/workflows/release.yml@refs/heads/main"
            .to_owned(),
        format!("{id}v1.2.3/extra"),
        format!("{id}v1.2.3+"),
        "https://github.com/postfix/probation/.github/workflows/evil.yml@refs/tags/v1.2.3"
            .to_owned(),
    ] {
        assert!(!matches(&re, &bad), "{bad} must not match {re}");
    }
    let re = pattern_of(Some("a.b/c"));
    assert!(
        matches(
            &re,
            "https://github.com/a.b/c/.github/workflows/release.yml@refs/tags/v1.2.3"
        ),
        "{re}"
    );
    assert!(
        !matches(
            &re,
            "https://github.com/aXb/c/.github/workflows/release.yml@refs/tags/v1.2.3"
        ),
        "{re}"
    );
}

/// security-3-5: a --binary outside the package is verified when it is pinned (--source-digest) and said to be unchecked when it is not.
#[test]
fn a_pinned_binary_outside_the_package_is_verified_and_an_unpinned_one_is_said_unchecked() {
    let named = |gh_status: i32| {
        let (dir, pkg) = package_with_gh(gh_status);
        let other = dir.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::copy(pkg.join("probation"), other.join("probation")).unwrap();
        let copy = other.join("probation").display().to_string();
        (dir, pkg, copy)
    };
    let run = |dir: &tempfile::TempDir, pkg: &Path, copy: &str, pin: bool| {
        let path = format!(
            "{}:{}",
            dir.path().join("bin").display(),
            std::env::var("PATH").unwrap()
        );
        let mut cmd = Command::new("bash");
        cmd.arg(pkg.join("install-service.sh"))
            .args(["install", "--dev-package", "--root"])
            .arg(dir.path().join("root"))
            .args(["--binary", copy])
            .env("PATH", path)
            .env("HOME", dir.path().join("home"));
        if pin {
            cmd.args(["--source-digest", SHA40]);
        }
        cmd.output().unwrap()
    };
    // pinned, gh verifies: installed, gh was asked about this very binary with the pin
    let (dir, pkg, copy) = named(0);
    let out = run(&dir, &pkg, &copy, true);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let gh = std::fs::read_to_string(dir.path().join("bin/gh.args")).unwrap();
    // gh reads the private staged copy (security-4-5); the messages name the file that was passed
    assert!(
        gh.contains("attestation verify ")
            && gh.contains("/probation --repo")
            && !gh.contains(&copy)
            && gh.contains(&format!("--source-digest {SHA40}")),
        "{gh}"
    );
    assert!(
        said(&out).contains(&format!("Verified the attestation of {copy}")),
        "{}",
        said(&out)
    );
    // pinned, gh refuses: the install is refused
    let (dir, pkg, copy) = named(1);
    let out = run(&dir, &pkg, &copy, true);
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("does not verify"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // pinned, no gh at all: refused, naming the pin. The PATH is a farm of the host's tools without gh.
    let (dir, pkg, copy) = named(0);
    let farm = dir.path().join("farm");
    std::fs::create_dir_all(&farm).unwrap();
    for entry in std::fs::read_dir("/usr/bin").unwrap().flatten() {
        if entry.file_name() != "gh" {
            let _ = std::os::unix::fs::symlink(entry.path(), farm.join(entry.file_name()));
        }
    }
    let out = Command::new("bash")
        .arg(pkg.join("install-service.sh"))
        .args(["install", "--dev-package", "--root"])
        .arg(dir.path().join("root"))
        .args(["--binary", &copy, "--source-digest", SHA40])
        .env("PATH", &farm)
        .env("HOME", dir.path().join("home"))
        .output()
        .unwrap();
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("pins the attestation"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // unpinned: installed as today, said to be unchecked, gh never called
    let (dir, pkg, copy) = named(1);
    let out = run(&dir, &pkg, &copy, false);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(said.contains("its provenance is not checked"), "{said}");
    assert!(
        !dir.path().join("bin/gh.args").exists(),
        "gh was not called"
    );
}

/// security-3-5 follow-up: the package's bundle signs the package's binary, so a pinned --binary outside the package is never checked
/// against it (a cosign that would fail on it is not even called); the install says that no bundle was found.
#[test]
fn a_pinned_binary_outside_the_package_does_not_use_the_package_cosign_bundle() {
    let (dir, pkg) = package_with_tools(0, Some(1)); // cosign fails on any bundle; the package carries one
    let other = dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::copy(pkg.join("probation"), other.join("probation")).unwrap();
    let out = Command::new("bash")
        .arg(pkg.join("install-service.sh"))
        .args(["install", "--dev-package", "--root"])
        .arg(dir.path().join("root"))
        .arg("--binary")
        .arg(other.join("probation"))
        .args(["--source-digest", SHA40])
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.path().join("bin").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("HOME", dir.path().join("home"))
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.status.success() && said.contains("no cosign bundle"),
        "{said}"
    );
    assert!(
        !dir.path().join("bin/cosign.args").exists(),
        "cosign was not called"
    );
}

// ---- round 4: --no-verify is said for any binary, the marker rules stay off a pinned --binary, one verified copy, no PATH swap

/// A package with a stub gh, plus an `other/probation` copy of the package binary named with --binary.
fn package_and_named_copy(gh_status: i32) -> (tempfile::TempDir, PathBuf, String) {
    let (dir, pkg) = package_with_gh(gh_status);
    let other = dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::copy(pkg.join("probation"), other.join("probation")).unwrap();
    let copy = other.join("probation").display().to_string();
    (dir, pkg, copy)
}

/// `install` with the stub `bin/` first on PATH; `args` are passed as given (no --dev-package is added).
fn install_raw(dir: &tempfile::TempDir, pkg: &Path, args: &[&str]) -> Output {
    Command::new("bash")
        .arg(pkg.join("install-service.sh"))
        .args(["install", "--root"])
        .arg(dir.path().join("root"))
        .args(args)
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.path().join("bin").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("HOME", dir.path().join("home"))
        .output()
        .unwrap()
}

fn said(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// security-4-3: --no-verify is announced for every binary, and an explicit pin it ignores is named.
#[test]
fn no_verify_is_said_for_any_binary_and_names_an_ignored_pin() {
    let (dir, pkg, copy) = package_and_named_copy(0);
    let out = install_raw(
        &dir,
        &pkg,
        &[
            "--dev-package",
            "--binary",
            &copy,
            "--source-digest",
            SHA40,
            "--no-verify",
        ],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && err.contains("DISABLED") && err.contains(SHA40),
        "{}",
        said(&out)
    );
    assert!(
        !dir.path().join("bin/gh.args").exists(),
        "gh was not called"
    );
    let (dir, pkg, copy) = package_and_named_copy(0);
    let out = install_raw(
        &dir,
        &pkg,
        &["--dev-package", "--binary", &copy, "--no-verify"],
    );
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stderr).contains("DISABLED"),
        "{}",
        said(&out)
    );
}

/// code-review-4-2: a pinned --binary is not the package's binary, so neither the release marker's cosign-bundle rule nor the
/// --dev-package rule applies to it (the two shipped-only conditions in verify_binary).
#[test]
fn a_pinned_binary_outside_the_package_ignores_the_marker_and_needs_no_dev_package() {
    // a release marker, a cosign that fails on any bundle, a package bundle that must not be used
    let (dir, pkg, copy) = {
        let (dir, pkg) = package_with_tools(0, Some(1));
        let other = dir.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::copy(pkg.join("probation"), other.join("probation")).unwrap();
        let copy = other.join("probation").display().to_string();
        (dir, pkg, copy)
    };
    mark_release(&pkg);
    let out = install_raw(&dir, &pkg, &["--binary", &copy, "--source-digest", SHA40]);
    let all = said(&out);
    assert!(
        out.status.success()
            && all.contains("Verified the attestation of")
            && all.contains("no cosign bundle"),
        "{all}"
    );
    // no marker, no --dev-package
    let (dir, pkg, copy) = package_and_named_copy(0);
    let out = install_raw(&dir, &pkg, &["--binary", &copy, "--source-digest", SHA40]);
    let all = said(&out);
    assert!(
        out.status.success() && !all.contains("--dev-package"),
        "{all}"
    );
}

/// security-4-5: gh (and the install) read one private copy, so a file swapped after gh answers is not what gets installed.
#[test]
fn the_installed_binary_is_the_verified_copy_even_if_the_named_file_changes_after_verification() {
    let (dir, pkg, copy) = package_and_named_copy(0);
    let stage = dir.path().join("stage");
    std::fs::create_dir_all(&stage).unwrap();
    std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        dir.path().join("bin/gh"),
        "#!/bin/sh\necho \"$@\" >> \"$0.args\"\nprintf '#!/bin/sh\\nexit 0\\n' > \"$SWAP\"\nexit 0\n",
    )
    .unwrap();
    let out = Command::new("bash")
        .arg(pkg.join("install-service.sh"))
        .args(["install", "--dev-package", "--root"])
        .arg(dir.path().join("root"))
        .args(["--binary", &copy, "--source-digest", SHA40])
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.path().join("bin").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("HOME", dir.path().join("home"))
        .env("SWAP", &copy)
        .env("TMPDIR", &stage)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        std::fs::read_dir(&stage).unwrap().next().is_none(),
        "the copy's directory is removed (code-review-5-3)"
    );
    assert_eq!(
        std::fs::read_to_string(&copy).unwrap(),
        "#!/bin/sh\nexit 0\n",
        "the stub swapped the named file"
    );
    assert_eq!(
        std::fs::read(dir.path().join("root/usr/local/bin/probation")).unwrap(),
        std::fs::read(BINARY).unwrap(),
        "the installed file is the verified bytes"
    );
    let all = said(&out);
    assert!(
        all.contains(&format!("Verified the attestation of {copy}")),
        "{all}"
    );
}

/// security-4-6: a package binary that is not executable is refused, never replaced by the one the PATH names.
#[test]
fn a_package_binary_that_is_not_executable_is_refused_not_replaced_from_path() {
    for marked in [true, false] {
        let (dir, pkg) = package_with_gh(0);
        std::fs::copy(BINARY, dir.path().join("bin/probation")).unwrap();
        std::fs::set_permissions(
            dir.path().join("bin/probation"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::set_permissions(
            pkg.join("probation"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        if marked {
            mark_release(&pkg);
        }
        let out = install_from_package(&dir, &pkg, &[]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && err.contains("is not executable") && err.contains("chmod +x"),
            "marked={marked}: {}",
            said(&out)
        );
        assert!(
            !dir.path().join("bin/gh.args").exists(),
            "gh was not called"
        );
    }
    // a package marked as a release that holds no binary at all is refused too
    let (dir, pkg) = package_with_gh(0);
    std::fs::copy(BINARY, dir.path().join("bin/probation")).unwrap();
    std::fs::remove_file(pkg.join("probation")).unwrap();
    mark_release(&pkg);
    let out = install_from_package(&dir, &pkg, &[]);
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stderr).contains("holds no probation binary"),
        "{}",
        said(&out)
    );
    // control: a checkout (no binary here, no marker) still uses the PATH binary
    let (dir, pkg) = package_with_gh(0);
    std::fs::copy(BINARY, dir.path().join("bin/probation")).unwrap();
    std::fs::remove_file(pkg.join("probation")).unwrap();
    let out = install_from_package(&dir, &pkg, &[]);
    assert!(
        out.status.success() && said(&out).contains("its provenance is not checked"),
        "{}",
        said(&out)
    );
}

// ---- round 5: the copy's directory (code-review-5-4, security-5-5, code-review-5-3), a noexec TMPDIR (code-review-5-5), a FIFO binary
// (security-5-3), the message that names the named file (code-review-5-2)

/// `install --root .. <args>` with the stub `bin/` first on PATH, the working directory at `dir`, and `envs` added.
fn install_env(
    dir: &tempfile::TempDir,
    pkg: &Path,
    args: &[&str],
    envs: &[(&str, &Path)],
) -> Output {
    let mut cmd = Command::new("bash");
    cmd.arg(pkg.join("install-service.sh"))
        .args(["install", "--root"])
        .arg(dir.path().join("root"))
        .args(args)
        .current_dir(dir.path())
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.path().join("bin").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("HOME", dir.path().join("home"));
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().unwrap()
}

/// A pinned install of the named copy with TMPDIR = `tmpdir`.
fn staged_install(dir: &tempfile::TempDir, pkg: &Path, copy: &str, tmpdir: &Path) -> Output {
    install_env(
        dir,
        pkg,
        &["--dev-package", "--binary", copy, "--source-digest", SHA40],
        &[("TMPDIR", tmpdir)],
    )
}

fn gh_args(dir: &tempfile::TempDir) -> String {
    std::fs::read_to_string(dir.path().join("bin/gh.args")).unwrap_or_default()
}

fn make_dir(path: &Path, mode: u32) {
    std::fs::create_dir_all(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn entries(path: &Path) -> Vec<String> {
    std::fs::read_dir(path)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// code-review-5-4: a TMPDIR that does not exist installed before the copy existed; it still installs, the copy is made in the bin directory.
#[test]
fn a_missing_tmpdir_stages_under_the_bin_dir_and_installs() {
    let (dir, pkg, copy) = package_and_named_copy(0);
    let out = staged_install(&dir, &pkg, &copy, &dir.path().join("missing"));
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("is missing, shared with other users or not writable"),
        "{}",
        said(&out)
    );
    let bin = dir.path().join("root/usr/local/bin");
    assert!(
        gh_args(&dir).contains(&format!("{}/.probation-stage.", bin.display())),
        "gh read: {}",
        gh_args(&dir)
    );
    assert_eq!(
        std::fs::read(bin.join("probation")).unwrap(),
        std::fs::read(&copy).unwrap()
    );
    assert_eq!(
        entries(&bin),
        ["probation"],
        "the copy's directory is removed"
    );
}

/// security-5-5: a TMPDIR other users can rename entries in (0777, not sticky) is not trusted with the copy.
#[test]
fn a_shared_tmpdir_is_not_used_for_the_copy() {
    let (dir, pkg, copy) = package_and_named_copy(0);
    let shared = dir.path().join("shared");
    make_dir(&shared, 0o777);
    let out = staged_install(&dir, &pkg, &copy, &shared);
    assert!(out.status.success(), "{}", said(&out));
    let bin = dir.path().join("root/usr/local/bin");
    assert!(
        gh_args(&dir).contains(&format!("{}/.probation-stage.", bin.display())),
        "gh read: {}",
        gh_args(&dir)
    );
    assert!(
        entries(&shared).is_empty(),
        "nothing was put in the shared TMPDIR"
    );
}

/// A private TMPDIR (also given relative, and with a refused install) holds the copy and is empty afterwards (code-review-5-3, sh).
#[test]
fn a_private_tmpdir_holds_the_copy_and_is_empty_afterwards() {
    let (dir, pkg, copy) = package_and_named_copy(0);
    private_root(&dir);
    let private = dir.path().join("private");
    make_dir(&private, 0o700);
    let out = staged_install(&dir, &pkg, &copy, &private);
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        gh_args(&dir).contains(&format!("{}/probation-stage.", private.display())),
        "gh read: {}",
        gh_args(&dir)
    );
    assert!(entries(&private).is_empty(), "removed after an install");
    // a relative TMPDIR keeps working
    let (dir, pkg, copy) = package_and_named_copy(0);
    private_root(&dir);
    make_dir(&dir.path().join("rel"), 0o700);
    let out = staged_install(&dir, &pkg, &copy, Path::new("rel"));
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        gh_args(&dir).contains("rel/probation-stage."),
        "{}",
        gh_args(&dir)
    );
    assert!(entries(&dir.path().join("rel")).is_empty());
    // a refused install (gh exits 1) removes it too
    let (dir, pkg, copy) = package_and_named_copy(1);
    private_root(&dir);
    let private = dir.path().join("private");
    make_dir(&private, 0o700);
    let out = staged_install(&dir, &pkg, &copy, &private);
    assert!(!out.status.success(), "{}", said(&out));
    assert!(entries(&private).is_empty(), "removed after a refusal");
}

/// The sh installer trusts a TMPDIR only when it and every directory above it are owned by root or this user and not renamable by others.
/// A test that expects the copy in TMPDIR checks its own temp directory's chain first, so it never passes vacuously: run cargo with TMPDIR
/// on a private chain.
fn assert_private_chain(dir: &Path) {
    use std::os::unix::fs::MetadataExt;
    let me = String::from_utf8(Command::new("id").arg("-u").output().unwrap().stdout)
        .unwrap()
        .trim()
        .parse::<u32>()
        .unwrap();
    for d in dir.canonicalize().unwrap().ancestors() {
        let m = std::fs::metadata(d).unwrap();
        let mode = m.mode();
        assert!(
            (m.uid() == 0 || m.uid() == me) && (mode & 0o1000 != 0 || mode & 0o022 == 0),
            "{} is group/other writable without the sticky bit or owned by another user, so the installer would not trust a TMPDIR below it: set TMPDIR to a private directory chain (for example a 0700 directory in your home) and run cargo test again",
            d.display()
        );
    }
}

/// Gives the test's own temp directory an explicit mode (the umask must not decide it) and checks the chain above it.
fn private_root(dir: &tempfile::TempDir) {
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_private_chain(dir.path());
}

/// security-6-6: a TMPDIR below a directory others can rename entries in (0777, not sticky) is not trusted, although the TMPDIR itself is 0700.
#[test]
fn a_tmpdir_below_a_shared_directory_is_not_used_for_the_copy() {
    let (dir, pkg, copy) = package_and_named_copy(0);
    let shared = dir.path().join("shared");
    make_dir(&shared, 0o777);
    let private = shared.join("private");
    make_dir(&private, 0o700);
    let out = staged_install(&dir, &pkg, &copy, &private);
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains("is missing, shared with other users or not writable"),
        "{}",
        said(&out)
    );
    let bin = dir.path().join("root/usr/local/bin");
    assert!(
        gh_args(&dir).contains(&format!("{}/.probation-stage.", bin.display())),
        "gh read: {}",
        gh_args(&dir)
    );
    assert!(
        entries(&private).is_empty(),
        "nothing was put in the TMPDIR"
    );
}

/// security-6-6: a TMPDIR that is a symlink is resolved once; the copy is made in the directory it named at that time.
#[test]
fn a_tmpdir_symlink_is_resolved_once() {
    let (dir, pkg, copy) = package_and_named_copy(0);
    private_root(&dir);
    let real = dir.path().canonicalize().unwrap().join("private");
    make_dir(&real, 0o700);
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let out = staged_install(&dir, &pkg, &copy, &link);
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        gh_args(&dir).contains(&format!("{}/probation-stage.", real.display())),
        "gh read: {}",
        gh_args(&dir)
    );
}

/// code-review-6-1 (sticky clause): a sticky 1777 TMPDIR of this user (sudo's /tmp is one) holds the copy.
#[test]
fn a_sticky_tmpdir_of_this_user_holds_the_copy() {
    let (dir, pkg, copy) = package_and_named_copy(0);
    private_root(&dir);
    let sticky = dir.path().join("sticky");
    make_dir(&sticky, 0o1777);
    let out = staged_install(&dir, &pkg, &copy, &sticky);
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        gh_args(&dir).contains(&format!("{}/probation-stage.", sticky.display())),
        "gh read: {}",
        gh_args(&dir)
    );
    assert!(entries(&sticky).is_empty(), "removed after an install");
}

/// code-review-6-1 (owner clause): a sticky directory of another user is not trusted. Inside `unshare -r` the root-owned /run/lock shows
/// the overflow uid, which is neither root nor this user (run with --include-ignored; GitHub's ubuntu runners block the namespace).
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs an unprivileged user namespace"]
fn a_sticky_tmpdir_of_another_user_is_not_used_userns() {
    let (dir, pkg, copy) = package_and_named_copy(0);
    let lock = Path::new("/run/lock");
    let owner = Command::new("unshare")
        .args(["-r", "stat", "-c", "%u", "/run/lock"])
        .output()
        .unwrap();
    assert!(
        owner.status.success() && String::from_utf8_lossy(&owner.stdout).trim() != "0",
        "precondition: /run/lock is not owned by another uid inside the namespace: {}",
        said(&owner)
    );
    let out = Command::new("unshare")
        .args(["-r", "bash"])
        .arg(pkg.join("install-service.sh"))
        .args(["install", "--dev-package", "--root"])
        .arg(dir.path().join("root"))
        .args(["--binary", &copy, "--source-digest", SHA40])
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.path().join("bin").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("HOME", dir.path().join("home"))
        .env("TMPDIR", lock)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", said(&out));
    let bin = dir.path().join("root/usr/local/bin");
    assert!(
        gh_args(&dir).contains(&format!("{}/.probation-stage.", bin.display())),
        "gh read: {}",
        gh_args(&dir)
    );
    assert!(
        !entries(lock)
            .iter()
            .any(|e| e.starts_with("probation-stage.")),
        "nothing was put in /run/lock"
    );
}

/// security-6-5: a named binary that is not executable when it would be staged is refused before gh or cosign read it. Otherwise
/// they verify the live file and the install reads it again, so an executable swapped in after verification is installed unverified.
#[test]
fn a_named_binary_that_is_not_executable_at_staging_is_refused_before_verification_in_install_and_upgrade()
 {
    let (dir, pkg, copy) = package_and_named_copy(0);
    let stage = dir.path().join("stage");
    std::fs::create_dir_all(&stage).unwrap();
    std::fs::set_permissions(&stage, std::fs::Permissions::from_mode(0o700)).unwrap();
    // gh renames an executable swap over the named file after it answers, when SWAP is set
    std::fs::write(
        dir.path().join("bin/gh"),
        "#!/bin/sh\necho \"$@\" >> \"$0.args\"\n[ -z \"$SWAP\" ] || { printf '#!/bin/sh\\nexit 0\\n' > \"$SWAP.t\"; chmod 755 \"$SWAP.t\"; mv -f \"$SWAP.t\" \"$SWAP\"; }\nexit 0\n",
    )
    .unwrap();
    let run = |action: &str, swap: bool| {
        let mut cmd = Command::new("bash");
        cmd.arg(pkg.join("install-service.sh"))
            .args([action, "--dev-package", "--root"])
            .arg(dir.path().join("root"))
            .args(["--binary", &copy, "--source-digest", SHA40])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.path().join("bin").display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("HOME", dir.path().join("home"))
            .env("TMPDIR", &stage)
            .env("SWAP", if swap { copy.as_str() } else { "" });
        cmd.output().unwrap()
    };
    let installed = dir.path().join("root/usr/local/bin/probation");
    let genuine = std::fs::read(BINARY).unwrap();
    let mode = |m| std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(m)).unwrap();

    mode(0o644);
    let out = run("install", true);
    assert!(!out.status.success(), "install: {}", said(&out));
    assert!(!installed.exists(), "install: nothing is installed");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains(&format!("no executable probation binary at '{copy}'")),
        "install: {}",
        said(&out)
    );
    assert!(
        !said(&out).contains("Verified"),
        "install: nothing is called verified: {}",
        said(&out)
    );
    assert!(
        !dir.path().join("bin/gh.args").exists(),
        "install: gh never read the file: {}",
        said(&out)
    );

    // upgrade: a genuine install first, then the same 0644 file and the same swap
    std::fs::write(&copy, &genuine).unwrap();
    mode(0o755);
    let out = run("install", false);
    assert!(out.status.success(), "genuine install: {}", said(&out));
    mode(0o644);
    let out = run("upgrade", true);
    assert!(!out.status.success(), "upgrade: {}", said(&out));
    assert_eq!(
        std::fs::read(&installed).unwrap(),
        genuine,
        "upgrade: the installed binary is unchanged"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains(&format!("no executable probation binary at '{copy}'")),
        "upgrade: {}",
        said(&out)
    );
}

/// security-5-3: an executable FIFO is read once into the copy; gh and the install read the copy, not the FIFO.
#[cfg(target_os = "linux")]
#[test]
fn an_executable_fifo_binary_is_read_once_into_the_copy() {
    let (dir, pkg, _) = package_and_named_copy(0);
    let fifo = dir.path().join("fifo/probation");
    std::fs::create_dir_all(fifo.parent().unwrap()).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o755)).unwrap();
    let bytes = std::fs::read(BINARY).unwrap();
    // One writer, one open: a second read of the FIFO finds no writer and blocks, so `timeout` ends a run that reads it twice.
    let path = fifo.clone();
    std::thread::spawn(move || {
        let _ = std::fs::write(&path, &bytes);
    });
    let mut cmd = Command::new("timeout");
    cmd.args(["30", "bash"])
        .arg(pkg.join("install-service.sh"))
        .args(["install", "--dev-package", "--root"])
        .arg(dir.path().join("root"))
        .args(["--binary", fifo.to_str().unwrap(), "--source-digest", SHA40])
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.path().join("bin").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("HOME", dir.path().join("home"));
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        !gh_args(&dir).contains(fifo.to_str().unwrap()),
        "gh read the FIFO itself: {}",
        gh_args(&dir)
    );
    assert_eq!(
        std::fs::read(dir.path().join("root/usr/local/bin/probation")).unwrap(),
        std::fs::read(BINARY).unwrap()
    );
}

/// code-review-5-5 (case L): a file that is not executable stays refused, with the named path in the message, whatever STAGE_DIR the
/// environment carries (an inherited value must not make the install trust a copy).
#[test]
fn a_non_executable_binary_is_refused_even_with_stage_dir_in_the_environment() {
    let (dir, pkg, copy) = package_and_named_copy(0);
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o644)).unwrap();
    let preset = dir.path().join("preset");
    let out = install_env(
        &dir,
        &pkg,
        &["--dev-package", "--binary", &copy],
        &[("STAGE_DIR", &preset)],
    );
    assert!(!out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains(&format!("no executable probation binary at '{copy}'")),
        "{}",
        said(&out)
    );
    assert!(!dir.path().join("root/usr/local/bin/probation").exists());
}

/// Runs `[ -x probe ]` through `wrap` (an argv prefix, so a namespace sees its own mounts): true when it is NOT executable.
fn is_noexec(wrap: &[&str], probe: &Path) -> bool {
    let mut cmd = match wrap.split_first() {
        Some((first, rest)) => {
            let mut c = Command::new(first);
            c.args(rest).arg("bash");
            c
        }
        None => Command::new("bash"),
    };
    !cmd.args(["-c", "[ -x \"$1\" ]", "_"])
        .arg(probe)
        .status()
        .unwrap()
        .success()
}

/// install then upgrade of a script binary with TMPDIR = `nx`, a directory on a noexec mount.
fn noexec_install_then_upgrade(
    dir: &tempfile::TempDir,
    pkg: &Path,
    named: &str,
    wrap: &[&str],
    nx: &Path,
) {
    // The copy goes under TMPDIR only when no other user can rename entries in it (a default directory here is 0775).
    std::fs::set_permissions(nx, std::fs::Permissions::from_mode(0o700)).unwrap();
    let probe = nx.join("x-probe");
    std::fs::write(&probe, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        is_noexec(wrap, &probe),
        "precondition: {} is not on a noexec mount here",
        nx.display()
    );
    std::fs::remove_file(&probe).unwrap();
    let installed = dir.path().join("root/usr/local/bin/probation");
    for (action, version) in [("install", "v1"), ("upgrade", "v2")] {
        let body = format!("#!/bin/sh\necho {version}\n");
        std::fs::write(named, &body).unwrap();
        let mut cmd = match wrap.split_first() {
            Some((first, rest)) => {
                let mut c = Command::new(first);
                c.args(rest).arg("bash");
                c
            }
            None => Command::new("bash"),
        };
        let out = cmd
            .arg(pkg.join("install-service.sh"))
            .args([action, "--root"])
            .arg(dir.path().join("root"))
            .args(["--binary", named, "--source-digest", SHA40])
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.path().join("bin").display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("HOME", dir.path().join("home"))
            .env("TMPDIR", nx)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{action} with a noexec TMPDIR: {}",
            said(&out)
        );
        assert_eq!(std::fs::read(&installed).unwrap(), body.as_bytes());
    }
    assert!(
        gh_args(dir).contains(&format!("{}/probation-stage.", nx.display())),
        "the copy was made under the noexec TMPDIR: {}",
        gh_args(dir)
    );
    assert!(entries(nx).is_empty(), "the copy is removed");
}

/// code-review-5-5: the copy sits under TMPDIR, and sudo sends it to a /tmp that CIS hardening mounts noexec; `[ -x copy ]` is false there,
/// but nothing runs the copy, so install and upgrade must not refuse. /run/lock is a noexec tmpfs on Debian and Ubuntu (the precondition
/// fails loudly on a host where it is not).
#[cfg(target_os = "linux")]
#[test]
fn a_noexec_tmpdir_does_not_refuse_install_or_upgrade_run_lock() {
    let (dir, pkg, named) = package_and_named_copy(0);
    private_root(&dir);
    // Declared after `dir`, so it is dropped (and unmounted) before `dir` removes its tree.
    let nx = NoexecDir::new(&dir, &noexec_candidate());
    noexec_install_then_upgrade(&dir, &pkg, &named, &[], nx.path());
}

/// The directory tried first. Set PROBATION_TEST_NOEXEC_CANDIDATE to an exec directory to force the sudo -n mount branch on a host whose /run/lock is already noexec.
fn noexec_candidate() -> PathBuf {
    std::env::var_os("PROBATION_TEST_NOEXEC_CANDIDATE")
        .map_or_else(|| PathBuf::from("/run/lock"), PathBuf::from)
}

/// A directory on a noexec mount: a directory inside `candidate` when that is noexec (/run/lock on Debian), else a tmpfs this test
/// mounts itself with `sudo -n mount` (GitHub's ubuntu runners have passwordless sudo but an exec /run/lock) and unmounts on drop.
/// Neither works: it panics, never skips.
struct NoexecDir {
    path: PathBuf,
    mounted: bool,
    _own: Option<tempfile::TempDir>,
}

impl NoexecDir {
    fn new(dir: &tempfile::TempDir, candidate: &Path) -> NoexecDir {
        if noexec_mount_needed(candidate) {
            return NoexecDir::mount(dir);
        }
        let own = tempfile::Builder::new()
            .prefix("probation-nx")
            .tempdir_in(candidate)
            .unwrap();
        NoexecDir {
            path: own.path().to_path_buf(),
            mounted: false,
            _own: Some(own),
        }
    }

    fn mount(dir: &tempfile::TempDir) -> NoexecDir {
        let path = dir.path().join("nx-mount");
        std::fs::create_dir(&path).unwrap();
        let id = |flag: &str| {
            let out = Command::new("id").arg(flag).output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let opts = format!(
            "noexec,nosuid,nodev,size=8m,mode=0700,uid={},gid={}",
            id("-u"),
            id("-g")
        );
        let out = Command::new("sudo")
            .args(["-n", "mount", "-t", "tmpfs", "-o", &opts, "tmpfs"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "precondition: the candidate directory is not on a noexec mount and `sudo -n mount` failed: {}",
            said(&out)
        );
        NoexecDir {
            path,
            mounted: true,
            _own: None,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for NoexecDir {
    fn drop(&mut self) {
        if self.mounted {
            let _ = Command::new("sudo")
                .args(["-n", "umount"])
                .arg(&self.path)
                .status();
        }
    }
}

/// True when `candidate` is not a noexec mount (so the test must mount its own).
fn noexec_mount_needed(candidate: &Path) -> bool {
    let probe = tempfile::Builder::new()
        .prefix("probation-nx-probe")
        .tempdir_in(candidate)
        .ok()
        .map(|d| {
            let f = d.path().join("x");
            std::fs::write(&f, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
            !is_noexec(&[], &f)
        });
    probe.unwrap_or(true)
}

/// Branch selection: an ordinary directory (or one that cannot be written) is not noexec, so the test mounts its own tmpfs.
#[cfg(target_os = "linux")]
#[test]
fn noexec_mount_is_needed_only_where_the_candidate_is_not_noexec() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        noexec_mount_needed(dir.path()),
        "an exec directory needs a mount"
    );
    assert!(
        noexec_mount_needed(&dir.path().join("missing")),
        "an unwritable candidate needs a mount"
    );
}

/// The same inside an unprivileged user namespace (ubuntu-24.04 needs sysctl kernel.apparmor_restrict_unprivileged_userns=0, as the
/// credential_temp job in cluster.yml sets; run with --include-ignored).
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs an unprivileged user namespace"]
fn a_noexec_tmpdir_does_not_refuse_install_or_upgrade_userns() {
    let (dir, pkg, named) = package_and_named_copy(0);
    private_root(&dir);
    let nx = dir.path().join("nx");
    make_dir(&nx, 0o700);
    // The new root's mount point is a sibling of `dir`; it is empty again when the namespace ends.
    let root = dir.path().with_extension("newroot");
    make_dir(&root, 0o700);
    // Inside the namespace every directory above TMPDIR must be owned by namespace root, or the installer's chain rule falls back to the
    // bin directory (the host's `/` and `/home` show the overflow uid there). So the install runs in a new root: a tmpfs, with the
    // host's system directories bound read-only, `dir` bound at its own path and `nx` a noexec mount inside it. TMPDIR keeps its path.
    let script = r#"set -e; umask 022; m="$1"; d="$2"; r="$3"; shift 3
mount --make-rprivate /
mount --bind "$m" "$m" && mount -o remount,bind,noexec "$m"
mount -t tmpfs -o mode=755 tmpfs "$r"
mkdir -p "$r$d" "$r/proc" "$r/dev"
mount --rbind "$d" "$r$d"
mount --rbind /dev "$r/dev"
for p in usr bin lib lib64 etc; do
  if [ -L "/$p" ]; then ln -s "$(readlink "/$p")" "$r/$p"
  elif [ -d "/$p" ]; then mkdir "$r/$p"; mount --rbind "/$p" "$r/$p"; mount -o remount,bind,ro "$r/$p"
  fi
done
exec "$(command -v chroot || echo /usr/sbin/chroot)" "$r" "$@""#;
    let wrap = [
        "unshare",
        "-rm",
        "sh",
        "-c",
        script,
        "sh",
        nx.to_str().unwrap(),
        dir.path().to_str().unwrap(),
        root.to_str().unwrap(),
    ];
    noexec_install_then_upgrade(&dir, &pkg, &named, &wrap, &nx);
    std::fs::remove_dir(&root).unwrap();
}

// ---- round 7: macOS ACL clause and id loop under pipefail (security-7-5, code-review-7-3)

/// A macOS install (--platform macos, run on Linux) with a stub `ls` first on PATH. For `ls -lde <TMPDIR>` the stub does `action`
/// (`allow`: an allow entry on the first line followed by 20000 lines, far more than a pipe buffer, so a reader that stops early SIGPIPEs
/// it; `fail`: exit 1; `plain`: no entry); for any other path it prints a plain root-owned line; anything else goes to the real ls.
fn macos_tmpdir_install(action: &str) -> (tempfile::TempDir, PathBuf, Output) {
    let (dir, pkg, copy) = package_and_named_copy(0);
    private_root(&dir);
    let private = dir.path().canonicalize().unwrap().join("private");
    make_dir(&private, 0o700);
    let real_ls = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v ls"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let stub = format!(
        r#"#!/bin/sh
if [ "$1" = -lde ]; then
  if [ "$2" = "$ACL_DIR" ]; then
    case "$ACL_ACTION" in
      allow)
        echo " 0: group:everyone allow delete_child"
        i=0; while [ "$i" -lt 20000 ]; do echo "padding line that fills the pipe buffer $i"; i=$((i+1)); done
        exit 0 ;;
      fail) exit 1 ;;
    esac
  fi
  echo "drwxr-xr-x 2 root wheel 64 Jan 1 00:00 $2"
  exit 0
fi
exec {} "$@"
"#,
        real_ls.trim()
    );
    std::fs::write(dir.path().join("bin/ls"), stub).unwrap();
    std::fs::set_permissions(
        dir.path().join("bin/ls"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let out = install_env(
        &dir,
        &pkg,
        &[
            "--dev-package",
            "--binary",
            &copy,
            "--source-digest",
            SHA40,
            "--platform",
            "macos",
        ],
        &[
            ("TMPDIR", &private),
            ("ACL_DIR", &private),
            ("ACL_ACTION", Path::new(action)),
        ],
    );
    (dir, private, out)
}

const FELL_BACK: &str = "is missing, shared with other users or not writable";

/// security-7-5: an allow entry on TMPDIR keeps the copy out of it. `ls -lde | grep -q` under pipefail made grep's early exit a SIGPIPE
/// 141 that `!` turned into "no entry", so the directory was trusted.
#[test]
fn a_macos_tmpdir_with_an_allow_acl_entry_is_not_used_for_the_copy() {
    let (dir, private, out) = macos_tmpdir_install("allow");
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(FELL_BACK),
        "{}",
        said(&out)
    );
    let bin = dir.path().join("root/usr/local/bin");
    assert!(
        gh_args(&dir).contains(&format!("{}/.probation-stage.", bin.display())),
        "gh read: {}",
        gh_args(&dir)
    );
    assert!(entries(&private).is_empty());
}

/// security-7-5: an `ls` that fails is not read as "no entry".
#[test]
fn a_macos_tmpdir_whose_acl_cannot_be_read_is_not_used_for_the_copy() {
    let (dir, _private, out) = macos_tmpdir_install("fail");
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(FELL_BACK),
        "{}",
        said(&out)
    );
    let bin = dir.path().join("root/usr/local/bin");
    assert!(
        gh_args(&dir).contains(&format!("{}/.probation-stage.", bin.display())),
        "gh read: {}",
        gh_args(&dir)
    );
}

/// Guard against a false fallback: no ACL entry, the copy is made under TMPDIR.
#[test]
fn a_macos_tmpdir_without_an_acl_entry_holds_the_copy() {
    let (dir, private, out) = macos_tmpdir_install("plain");
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(FELL_BACK),
        "{}",
        said(&out)
    );
    assert!(
        gh_args(&dir).contains(&format!("{}/probation-stage.", private.display())),
        "gh read: {}",
        gh_args(&dir)
    );
}

/// security-7-5 sibling: the macOS id loop must see a taken id however much `dscl` prints. `dscl | awk | grep -qx` under pipefail let
/// grep's early exit SIGPIPE awk, so a taken id read as free and the service account shared a UID with an existing one.
#[test]
fn a_taken_macos_uid_is_skipped_however_long_the_dscl_listing_is() {
    let dir = tempfile::tempdir().unwrap();
    let rec = dir.path().join("recorded");
    let dscl = dir.path().join("dscl");
    std::fs::write(
        &dscl,
        format!(
            r#"#!/bin/sh
case "$*" in
  ". -list /Users UniqueID") echo "_taken 299"; i=0; while [ "$i" -lt 20000 ]; do echo "_pad$i $((1000 + i))"; i=$((i+1)); done ;;
  ". -list /Groups PrimaryGroupID") echo "_g 1" ;;
  *UniqueID*) echo "$*" >> {} ;;
esac
"#,
            rec.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&dscl, std::fs::Permissions::from_mode(0o755)).unwrap();
    let script = format!(
        r#"set -euo pipefail
say() {{ :; }}; die() {{ echo "$*" >&2; exit 1; }}; id() {{ return 1; }}
PLATFORM=macos SCOPE=system STAGING=0 SERVICE_USER=_probation
PATH="{}:$PATH"
eval "$(sed -n '/^ensure_account() {{/,/^}}/p' {SCRIPT})"
ensure_account"#,
        dir.path().display()
    );
    let out = Command::new("bash").args(["-c", &script]).output().unwrap();
    assert!(out.status.success(), "{}", said(&out));
    let recorded = std::fs::read_to_string(&rec).unwrap();
    assert!(
        recorded.contains("UniqueID 298") && !recorded.contains("UniqueID 299"),
        "recorded: {recorded}"
    );
}

/// code-review-8-4: `$(dscl /Users | awk; dscl /Groups | awk) || die` saw only the /Groups status, so a failed /Users listing left every user
/// id out of the taken list and the account could get a UID that is already in use.
#[test]
fn a_failed_macos_user_listing_refuses_the_account() {
    let dir = tempfile::tempdir().unwrap();
    let rec = dir.path().join("recorded");
    let dscl = dir.path().join("dscl");
    std::fs::write(
        &dscl,
        format!(
            r#"#!/bin/sh
case "$*" in
  ". -list /Users UniqueID") echo "dscl: cannot list" >&2; exit 1 ;;
  ". -list /Groups PrimaryGroupID") echo "_g 1" ;;
  *) echo "$*" >> {} ;;
esac
"#,
            rec.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&dscl, std::fs::Permissions::from_mode(0o755)).unwrap();
    let script = format!(
        r#"set -euo pipefail
say() {{ :; }}; die() {{ echo "$*" >&2; exit 1; }}; id() {{ return 1; }}
PLATFORM=macos SCOPE=system STAGING=0 SERVICE_USER=_probation
PATH="{}:$PATH"
eval "$(sed -n '/^ensure_account() {{/,/^}}/p' {SCRIPT})"
ensure_account"#,
        dir.path().display()
    );
    let out = Command::new("bash").args(["-c", &script]).output().unwrap();
    assert!(!out.status.success(), "{}", said(&out));
    assert!(
        said(&out).contains("cannot list the user ids"),
        "{}",
        said(&out)
    );
    assert!(
        !rec.exists(),
        "an account was created: {}",
        std::fs::read_to_string(&rec).unwrap_or_default()
    );
}
