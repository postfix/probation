//! Coverage group `core`: the configuration rules and the start-up paths that the other
//! suites reach only on their success side. Every test asserts the refusal's reason, the
//! file it leaves behind or the error the caller sees.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use probation::clock::SystemClock;
use probation::config::{Config, PREVIOUS_SETTINGS_OVERLAY, SETTINGS_OVERLAY, SettingsState};
use probation::upstream::{OriginSet, ReqwestTransport};
use probation::{AppDeps, StartupError};

/// A valid standalone configuration; `overrides` replaces or (with an empty value) drops a
/// top-level key, `tables` is appended after them.
fn text(dir: &Path, overrides: &[(&str, &str)], tables: &str) -> String {
    let mut keys: BTreeMap<String, String> = [
        ("listen", "\"127.0.0.1:8080\"".to_owned()),
        ("public_url", "\"https://packages.example.org\"".to_owned()),
        ("data_dir", format!("'{}'", dir.display())),
        (
            "blocklist_file",
            format!("'{}'", dir.join("blocklist.json").display()),
        ),
        ("cooldown_seconds", "86400".to_owned()),
        ("metadata_ttl_seconds", "300".to_owned()),
        ("blocklist_poll_seconds", "5".to_owned()),
        ("cache_max_bytes", "1073741824".to_owned()),
        ("memory_cache_max_bytes", "1048576".to_owned()),
        ("max_artifact_bytes", "1048576".to_owned()),
        ("max_metadata_bytes", "1048576".to_owned()),
        ("max_blocklist_bytes", "1048576".to_owned()),
        ("max_upstream_requests", "4".to_owned()),
        ("max_artifact_downloads", "2".to_owned()),
        ("max_active_requests", "16".to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    for (key, value) in overrides {
        if value.is_empty() {
            keys.remove(*key);
        } else {
            keys.insert((*key).to_owned(), (*value).to_owned());
        }
    }
    let mut out = String::new();
    for (key, value) in keys {
        out.push_str(&format!("{key} = {value}\n"));
    }
    out + tables
}

fn refusal(dir: &Path, overrides: &[(&str, &str)], tables: &str) -> String {
    Config::from_toml_str(&text(dir, overrides, tables))
        .expect_err("the configuration is refused")
        .to_string()
}

fn key_file(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn service_table(url: &str, key_file: &str, extra: &str) -> String {
    format!("[service_policy]\nserver_url = '{url}'\nservice_key_file = '{key_file}'\n{extra}")
}

const GOOD_KEY: &str = "prb_0123456789abcdefghijklmnopqrstuv";

#[test]
fn a_config_prints_its_file_text_as_a_placeholder() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config::from_toml_str(&text(dir.path(), &[], "")).unwrap();
    assert_eq!(format!("{:?}", config.local), "LocalText(..)");
    assert!(!format!("{config:?}").contains("packages.example.org/x"));
}

#[test]
fn more_than_sixty_four_foreign_layer_hosts_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let hosts: Vec<String> = (0..65).map(|n| format!("\"h{n}.example.org\"")).collect();
    let list = format!("[{}]", hosts.join(", "));
    let reason = refusal(dir.path(), &[("oci_foreign_layer_hosts", &list)], "");
    assert_eq!(
        reason,
        "invalid `oci_foreign_layer_hosts`: at most 64 hosts"
    );
}

#[test]
fn management_and_service_policy_cannot_both_be_set() {
    let dir = tempfile::tempdir().unwrap();
    let tables = format!(
        "[management]\nurl = 'https://m.example.org'\ntoken_file = '/nowhere'\n{}",
        service_table("https://s.example.org", "/nowhere", "")
    );
    let reason = refusal(dir.path(), &[], &tables);
    assert_eq!(
        reason,
        "invalid `service_policy`: cannot be combined with management"
    );
}

#[test]
fn an_unparsable_allowed_peer_cidr_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let reason = refusal(
        dir.path(),
        &[("allowed_peer_cidrs", "[\"not-a-cidr\"]")],
        "",
    );
    assert_eq!(
        reason,
        "invalid `allowed_peer_cidrs`: must contain valid CIDRs"
    );
}

#[test]
fn a_management_client_allowance_of_zero_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let token = key_file(dir.path(), "token", b"tok\n", 0o600);
    let tables = format!(
        "[management]\nurl = 'https://m.example.org'\ntoken_file = '{}'\nclient_lookup_allowance_per_second = 0\n",
        token.display()
    );
    let reason = refusal(dir.path(), &[], &tables);
    assert_eq!(
        reason,
        "invalid `management.client_lookup_allowance_per_second`: must not be zero"
    );
}

/// Each way a `[service_policy]` key file or URL is refused, with the reason it names.
#[test]
fn service_policy_refusals_name_their_reason() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let good = key_file(d, "good", format!("{GOOD_KEY}\n").as_bytes(), 0o600);
    let good = good.display().to_string();
    let cases: Vec<(String, String)> = vec![
        (
            service_table("not a url", &good, ""),
            "invalid `service_policy.server_url`: must be a valid URL".into(),
        ),
        (
            service_table("http://s.example.org", &good, ""),
            "invalid `service_policy.server_url`: requires an HTTPS origin: no path, credentials, query or fragment".into(),
        ),
        (
            service_table("https://s.example.org", "relative/key", ""),
            "invalid `service_policy.service_key_file`: must be an absolute path".into(),
        ),
        (
            service_table(
                "https://s.example.org",
                &d.join("absent").display().to_string(),
                "",
            ),
            "invalid `service_policy.service_key_file`: cannot be read".into(),
        ),
        (
            service_table(
                "https://s.example.org",
                &key_file(d, "shared", GOOD_KEY.as_bytes(), 0o644)
                    .display()
                    .to_string(),
                "",
            ),
            "invalid `service_policy.service_key_file`: requires a private regular file".into(),
        ),
        (
            service_table(
                "https://s.example.org",
                &key_file(d, "binary", &[0xff, 0xfe, 0x00], 0o600)
                    .display()
                    .to_string(),
                "",
            ),
            "invalid `service_policy.service_key_file`: cannot be read".into(),
        ),
        (
            service_table(
                "https://s.example.org",
                &key_file(d, "spaced", b"prb_has a space", 0o600)
                    .display()
                    .to_string(),
                "",
            ),
            "invalid `service_policy.service_key_file`: must hold one printable ASCII key of at most 512 bytes".into(),
        ),
        (
            service_table(
                "https://s.example.org",
                &key_file(d, "short", b"prb_short", 0o600).display().to_string(),
                "",
            ),
            "invalid `service_policy.service_key_file`: requires a service API key".into(),
        ),
        (
            service_table("https://s.example.org", &good, "trusted_proxies = [\"nope\"]\n"),
            "invalid `service_policy.trusted_proxies`: \"nope\" is not an address range".into(),
        ),
    ];
    for (tables, expected) in cases {
        assert_eq!(refusal(d, &[], &tables), expected, "for\n{tables}");
    }
    let ok = Config::from_toml_str(&text(
        d,
        &[],
        &service_table("https://s.example.org", &good, ""),
    ))
    .expect("the same table with a good key is accepted");
    assert_eq!(
        ok.service_policy
            .unwrap()
            .service_key
            .expose_for_test_support(),
        GOOD_KEY
    );
}

#[test]
fn an_overlay_naming_an_existing_log_file_is_checked_by_opening_it_for_append() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("decisions.ndjson");
    std::fs::write(&log, b"{}\n").unwrap();
    let config = Config::from_toml_str(&text(dir.path(), &[], "")).unwrap();

    let merged = config
        .with_overlay(&format!("log_file_path = '{}'\n", log.display()))
        .expect("an appendable file under data_dir is accepted");
    assert_eq!(merged.log_file_path.as_deref(), Some(log.as_path()));
    assert_eq!(std::fs::read(&log).unwrap(), b"{}\n", "nothing was written");

    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o400)).unwrap();
    if std::fs::OpenOptions::new().append(true).open(&log).is_ok() {
        return; // running as a user the mode does not bind (root): the refusal cannot be staged
    }
    let reason = config
        .with_overlay(&format!("log_file_path = '{}'\n", log.display()))
        .expect_err("a file that cannot be appended to is refused");
    assert!(
        reason.starts_with("`log_file_path` cannot be opened"),
        "{reason}"
    );
}

fn managed_text(dir: &Path, listen: &str) -> String {
    let token = key_file(dir, "token", b"a-token\n", 0o600);
    let tables = format!(
        "[management]\nurl = 'https://127.0.0.1:1'\ntoken_file = '{}'\n",
        token.display()
    );
    text(dir, &[("listen", &format!("\"{listen}\""))], &tables)
}

#[tokio::test]
async fn a_standalone_config_and_a_managed_one_without_an_overlay_are_returned_as_they_are() {
    let dir = tempfile::tempdir().unwrap();
    let standalone = Config::from_toml_str(&text(dir.path(), &[], "")).unwrap();
    let same = probation::with_settings_overlay(standalone.clone()).await;
    assert_eq!(same.max_active_requests, standalone.max_active_requests);

    let managed = Config::from_toml_str(&managed_text(dir.path(), "127.0.0.1:0")).unwrap();
    let same = probation::with_settings_overlay(managed.clone()).await;
    assert_eq!(same.max_active_requests, managed.max_active_requests);
    assert!(!dir.path().join(SETTINGS_OVERLAY).exists());
}

#[tokio::test]
async fn a_bad_overlay_without_a_previous_one_is_set_aside_and_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let managed = Config::from_toml_str(&managed_text(dir.path(), "127.0.0.1:0")).unwrap();
    std::fs::write(
        dir.path().join(SETTINGS_OVERLAY),
        "max_active_requests = 0\n",
    )
    .unwrap();
    SettingsState {
        settings_revision: 5,
        ..SettingsState::default()
    }
    .save(dir.path())
    .unwrap();

    let config = probation::with_settings_overlay(managed.clone()).await;

    assert_eq!(config.max_active_requests, managed.max_active_requests);
    assert!(!dir.path().join(SETTINGS_OVERLAY).exists());
    assert_eq!(
        std::fs::read_to_string(dir.path().join("managed-settings.failed.toml")).unwrap(),
        "max_active_requests = 0\n"
    );
    let state = SettingsState::load(dir.path());
    assert_eq!(state.failed_revision, Some(5));
    assert!(
        state
            .last_apply_error
            .unwrap()
            .contains("max_active_requests")
    );
}

#[tokio::test]
async fn an_overlay_that_cannot_be_set_aside_leaves_the_local_config_in_force() {
    let dir = tempfile::tempdir().unwrap();
    let managed = Config::from_toml_str(&managed_text(dir.path(), "127.0.0.1:0")).unwrap();
    std::fs::write(
        dir.path().join(SETTINGS_OVERLAY),
        "max_active_requests = 0\n",
    )
    .unwrap();
    // A directory where the state file belongs makes the record of the failure impossible.
    std::fs::create_dir(dir.path().join("managed-settings.state")).unwrap();

    let config = probation::with_settings_overlay(managed.clone()).await;

    assert_eq!(config.max_active_requests, managed.max_active_requests);
}

fn deps(config: Config) -> AppDeps {
    let origins = OriginSet::configured(&config);
    AppDeps {
        config,
        clock: Arc::new(SystemClock),
        transport: Arc::new(ReqwestTransport::for_origins(origins.clone())),
        origins,
        osv_client: probation::osv::unreachable_client(),
        osv_base_url: Some(probation::osv::unreachable_base_url()),
        osv_server_origin_override: None,
    }
}

#[tokio::test]
async fn a_managed_start_without_an_overlay_is_returned_as_it_started() {
    let dir = tempfile::tempdir().unwrap();
    let managed = Config::from_toml_str(&managed_text(dir.path(), "127.0.0.1:0")).unwrap();
    let running = probation::start_with_settings(managed, deps)
        .await
        .expect("started");
    assert_eq!(
        running.app().config.max_active_requests.get(),
        16,
        "the local file is in force"
    );
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_managed_start_on_an_uncreatable_data_dir_names_the_directory() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("a-file");
    std::fs::write(&blocker, b"x").unwrap();
    let inside = blocker.join("data");
    let mut config = Config::from_toml_str(&managed_text(dir.path(), "127.0.0.1:0")).unwrap();
    config.data_dir = inside.clone();

    let err = probation::start_with_settings(config, deps)
        .await
        .err()
        .expect("the start is refused");

    assert!(matches!(err, StartupError::DataDir(_)), "{err:?}");
    assert!(
        err.to_string().contains(&inside.display().to_string()),
        "{err}"
    );
}

/// A push that passes every check and still breaks the start is rolled back; when even the
/// record of that cannot be written, the start's own error is what the caller gets.
#[tokio::test]
async fn a_failed_overlay_start_whose_rollback_cannot_be_recorded_returns_the_start_error() {
    let dir = tempfile::tempdir().unwrap();
    let managed = Config::from_toml_str(&managed_text(dir.path(), "127.0.0.1:0")).unwrap();
    std::fs::write(
        dir.path().join(SETTINGS_OVERLAY),
        "max_active_requests = 64\n",
    )
    .unwrap();
    std::fs::create_dir(dir.path().join("managed-settings.state")).unwrap();

    let err = probation::start_with_settings(managed, |mut config| {
        if config.max_active_requests.get() == 64 {
            // What the pushed settings can cause: a log file start-up cannot open while peer addresses are recorded.
            config.log_file_path = Some(PathBuf::from("/nonexistent-probation-dir/x.ndjson"));
            config.log_consumer_identification = true;
        }
        deps(config)
    })
    .await
    .err()
    .expect("the start fails");

    assert!(matches!(err, StartupError::Delivery(_)), "{err:?}");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("managed-settings.failed.toml")).unwrap(),
        "max_active_requests = 64\n",
        "the overlay was set aside though the record of it could not be written"
    );
}

#[tokio::test]
async fn a_credential_reads_folder_that_is_a_file_refuses_the_service_policy_start() {
    let dir = tempfile::tempdir().unwrap();
    let key = key_file(
        dir.path(),
        "svc-key",
        format!("{GOOD_KEY}\n").as_bytes(),
        0o600,
    );
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    std::fs::write(data.join("credential-reads"), b"not a folder").unwrap();
    let mut overrides = vec![("data_dir", format!("'{}'", data.display()))];
    overrides.push(("blocklist_file", String::new()));
    let overrides: Vec<(&str, &str)> = overrides.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let tables = service_table("https://127.0.0.1:1", &key.display().to_string(), "");
    let config = Config::from_toml_str(&text(dir.path(), &overrides, &tables)).unwrap();

    let err = probation::App::start(deps(config))
        .await
        .err()
        .expect("the start is refused");

    assert!(matches!(err, StartupError::Delivery(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "the credential-reads directory is unsafe or cannot be created"
    );
}

#[test]
fn the_serve_error_displays_and_exposes_its_cause() {
    use std::error::Error;
    let err = StartupError::Serve(std::io::Error::other("listener gone"));
    assert_eq!(err.to_string(), "server stopped: listener gone");
    assert_eq!(err.source().unwrap().to_string(), "listener gone");
}

#[test]
fn an_upstream_origin_that_is_not_a_url_is_refused_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let reason = refusal(dir.path(), &[("npm_upstream_url", "\"not a url\"")], "");
    assert_eq!(reason, "invalid `npm_upstream_url`: must be a valid URL");
}

/// A pushed overlay is refused, with the reason a push's author can act on, when it is not TOML, names
/// a path that is not a string, cannot be merged over a damaged local file, or names a path the
/// firewall owns or one outside its data directory.
#[test]
fn a_pushed_overlay_is_refused_with_the_reason_it_breaks() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let config = Config::from_toml_str(&text(data, &[], "")).unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), data.join("a-link")).unwrap();
    let under = |name: &str| format!("log_file_path = '{}'\n", data.join(name).display());

    for (overlay, reason) in [
        (
            "max_active_requests = [".to_owned(),
            "the pushed settings are not TOML",
        ),
        (
            "log_file_path = 5\n".to_owned(),
            "`log_file_path` must be a path",
        ),
        (
            format!(
                "log_file_path = '{}'\n",
                outside.path().join("x.log").display()
            ),
            "`log_file_path` must name a file of its own under data_dir",
        ),
        (
            "log_file_path = 'relative.log'\n".to_owned(),
            "`log_file_path` must name a file of its own under data_dir",
        ),
        (
            format!("log_file_path = '{}/../x.log'\n", data.display()),
            "`log_file_path` must name a file of its own under data_dir",
        ),
        (
            under("a-link"),
            "`log_file_path` must name a file of its own under data_dir",
        ),
        (
            under("lock"),
            "`log_file_path` must name a file of its own under data_dir",
        ),
        (
            under("managed-settings.toml"),
            "`log_file_path` must name a file of its own under data_dir",
        ),
        (
            under("firewall.db-wal"),
            "`log_file_path` must name a file of its own under data_dir",
        ),
        (
            under(".tmp-pushed"),
            "`log_file_path` must name a file of its own under data_dir",
        ),
        (
            "listen = \"0.0.0.0:1\"\n".to_owned(),
            "`listen` is set on the firewall only and cannot be pushed",
        ),
    ] {
        let refused = config.with_overlay(&overlay).expect_err(&overlay);
        assert!(refused.starts_with(reason), "{overlay}: {refused}");
    }
    assert!(
        config.with_overlay(&under("pushed.log")).is_ok(),
        "a file of its own under data_dir is accepted"
    );
}

#[test]
fn an_overlay_cannot_be_merged_over_a_damaged_local_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config::from_toml_str(&text(dir.path(), &[], "")).unwrap();
    config.local = probation::config::LocalText("[[broken".into());
    let refused = config
        .with_overlay("max_active_requests = 3\n")
        .unwrap_err();
    assert!(
        refused.starts_with("the local configuration is not TOML"),
        "{refused}"
    );
}

#[tokio::test]
async fn a_standalone_start_ignores_settings_files_and_never_asks_for_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let config =
        Config::from_toml_str(&text(dir.path(), &[("listen", "\"127.0.0.1:0\"")], "")).unwrap();
    // A pushed-settings file is only read in managed mode.
    std::fs::write(
        dir.path().join(SETTINGS_OVERLAY),
        "max_active_requests = 1\n",
    )
    .unwrap();

    let running = probation::start_with_settings(config, deps).await.unwrap();

    assert_eq!(running.app().config.max_active_requests.get(), 16);
    let restart = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        running.restart_requested(),
    )
    .await;
    assert!(
        restart.is_err(),
        "a standalone firewall is never asked to restart"
    );
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_valid_pushed_overlay_is_in_force_for_the_start_and_for_the_overlay_read() {
    let dir = tempfile::tempdir().unwrap();
    let managed = Config::from_toml_str(&managed_text(dir.path(), "127.0.0.1:0")).unwrap();
    std::fs::write(
        dir.path().join(SETTINGS_OVERLAY),
        "max_active_requests = 7\n",
    )
    .unwrap();

    let merged = probation::with_settings_overlay(managed.clone()).await;
    assert_eq!(merged.max_active_requests.get(), 7);
    assert_eq!(
        merged.listen, managed.listen,
        "local-only keys stay the file's"
    );

    let running = probation::start_with_settings(managed, deps).await.unwrap();
    assert_eq!(running.app().config.max_active_requests.get(), 7);
    running.shutdown().await.unwrap();
}

/// A push that passes every check and still breaks the start is rolled back to the previous push,
/// and the start is tried once more on that.
#[tokio::test]
async fn an_overlay_that_breaks_the_start_is_replaced_by_the_previous_one() {
    let dir = tempfile::tempdir().unwrap();
    let managed = Config::from_toml_str(&managed_text(dir.path(), "127.0.0.1:0")).unwrap();
    std::fs::write(
        dir.path().join(SETTINGS_OVERLAY),
        "max_active_requests = 64\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join(PREVIOUS_SETTINGS_OVERLAY),
        "max_active_requests = 7\n",
    )
    .unwrap();
    SettingsState {
        settings_revision: 3,
        previous_revision: 2,
        ..SettingsState::default()
    }
    .save(dir.path())
    .unwrap();

    let running = probation::start_with_settings(managed, |mut config| {
        if config.max_active_requests.get() == 64 {
            config.log_file_path = Some(PathBuf::from("/nonexistent-probation-dir/x.ndjson"));
            config.log_consumer_identification = true;
        }
        deps(config)
    })
    .await
    .expect("started again on the previous overlay");

    assert_eq!(running.app().config.max_active_requests.get(), 7);
    let state = SettingsState::load(dir.path());
    assert_eq!(
        (state.settings_revision, state.failed_revision),
        (2, Some(3))
    );
    assert!(state.last_apply_error.unwrap().contains("log_file_path"));
    running.shutdown().await.unwrap();
}
