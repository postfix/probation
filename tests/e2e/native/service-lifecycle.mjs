// The native service lifecycle driver (row 25): install, start, stop, restart, crash, settings-restart (exit 75), second owner and
// state preservation for the REAL probation binary under the REAL service manager of the host: systemd (system or --user) on
// Linux, launchd (LaunchDaemon or LaunchAgent) on macOS, the service control manager on Windows. The command builders and parsers
// are pure and tested on every OS (service-lifecycle.test.mjs); `exercise` runs them for real, so a lane only counts when the
// host's own service manager executed it. Used by tests/e2e/scenarios/service-native.mjs.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import net from "node:net";
import { dirname, join } from "node:path";
import { startPolicyFake } from "./policy-fake.mjs";
import { fileURLToPath } from "node:url";

/// install-service.ps1 declares `[switch]$NoStart`; the POSIX installer takes `--no-start`.
export const noStartFlag = (platform) => (platform === "win32" ? "-NoStart" : "--no-start");

/// The installer's verification flags the driver passes. The installer always verifies in full (attestation, and SHA256SUMS on Windows):
/// there is no way to switch it off here. A build from the tree (no package) has no SHA256SUMS on Windows, which needs -NoVerify. A package
/// built in CI is not a release (no RELEASE-PACKAGE marker, so --dev-package) and is attested by the workflow that built it, named with
/// --signer-workflow (the installer pins the repository and defaults to release.yml), together with --source-digest, the commit it was built
/// from: the installer refuses another workflow without it, so a missing or malformed digest fails here, before the installer runs.
export const installVerifyFlags = ({ platform, packageDir, release, signerWorkflow, sourceDigest }) => {
  const win = platform === "win32";
  if (!packageDir) return win ? ["-NoVerify"] : [];
  if (signerWorkflow && !/^[0-9a-f]{40}$/.test(sourceDigest ?? "")) throw new Error(`a signer workflow needs its source digest (40 lower-case hex characters, E2E_SERVICE_SOURCE_DIGEST), got ${JSON.stringify(sourceDigest)}`);
  return [
    ...(release ? [] : [win ? "-DevPackage" : "--dev-package"]),
    ...(signerWorkflow ? [win ? "-SignerWorkflow" : "--signer-workflow", signerWorkflow, win ? "-SourceDigest" : "--source-digest", sourceDigest] : []),
  ];
};

export const LABEL_PREFIX = "com.postfix.";

/// The command lines (argv arrays) of one platform's lifecycle for the service `name` in `scope` ("system" | "user").
export function commands({ platform, scope = "system", name = "probation", script, binary, dirs = {}, listen = "127.0.0.1:8080", uid = 0 }) {
  const flags = [
    ...(dirs.config ? ["--config-dir", dirs.config] : []),
    ...(dirs.data ? ["--data-dir", dirs.data] : []),
    ...(dirs.log ? ["--log-dir", dirs.log] : []),
    ...(dirs.bin ? ["--bin-dir", dirs.bin] : []),
  ];
  if (platform === "linux") {
    const sc = scope === "user" ? ["systemctl", "--user"] : ["systemctl"];
    const unit = `${name}.service`;
    const show = (property) => [...sc, "show", "-p", property, "--value", unit];
    return {
      manager: "systemd",
      install: (extra = []) => ["bash", script, "install", "--scope", scope, "--name", name, "--binary", binary, "--listen", listen, ...flags, ...extra],
      upgrade: (extra = []) => ["bash", script, "upgrade", "--scope", scope, "--name", name, "--binary", binary, ...flags, ...extra],
      uninstall: () => ["bash", script, "uninstall", "--scope", scope, "--name", name, ...flags],
      start: [...sc, "start", unit],
      stop: [...sc, "stop", unit],
      restart: [...sc, "restart", unit],
      reload: [...sc, "daemon-reload"],
      isActive: [...sc, "is-active", unit],
      mainPid: show("MainPID"),
      restarts: show("NRestarts"),
      lastStatus: show("ExecMainStatus"),
      kill: (pid) => ["kill", "-KILL", String(pid)],
    };
  }
  if (platform === "darwin") {
    const domain = scope === "user" ? `gui/${uid}` : "system";
    const label = `${LABEL_PREFIX}${name}`;
    return {
      manager: "launchd",
      install: (extra = []) => ["bash", script, "install", "--scope", scope, "--name", name, "--binary", binary, "--listen", listen, ...flags, ...extra],
      upgrade: (extra = []) => ["bash", script, "upgrade", "--scope", scope, "--name", name, "--binary", binary, ...flags, ...extra],
      uninstall: () => ["bash", script, "uninstall", "--scope", scope, "--name", name, ...flags],
      // A deliberate stop unloads the job (research-native-supervision.md): launchd never restarts an unloaded job.
      stop: ["launchctl", "bootout", `${domain}/${label}`],
      start: (plist) => ["launchctl", "bootstrap", domain, plist],
      restart: ["launchctl", "kickstart", "-k", `${domain}/${label}`],
      print: ["launchctl", "print", `${domain}/${label}`],
      kill: (pid) => ["kill", "-KILL", String(pid)],
    };
  }
  if (platform === "win32") {
    const ps = (text) => ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", text];
    const file = (action, extra) => ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, action, "-Name", name, ...(action === "uninstall" ? [] : ["-Binary", binary]), ...(action === "install" ? ["-Listen", listen] : []), ...winFlags(dirs), ...extra];
    return {
      manager: "scm",
      install: (extra = []) => file("install", extra),
      upgrade: (extra = []) => file("upgrade", extra),
      uninstall: () => file("uninstall", []),
      stop: ps(`Stop-Service -Name ${name} -Force; (Get-Service -Name ${name}).WaitForStatus('Stopped','00:01:00')`),
      start: ps(`Start-Service -Name ${name}; (Get-Service -Name ${name}).WaitForStatus('Running','00:00:30')`),
      query: ["sc.exe", "queryex", name],
      failureActions: ["sc.exe", "qfailure", name],
      acl: (path) => ["icacls", path],
      owner: (path) => ps(`(Get-Acl -LiteralPath '${path}').GetOwner([System.Security.Principal.SecurityIdentifier]).Value`),
      kill: (pid) => ["taskkill", "/F", "/PID", String(pid)],
    };
  }
  throw new Error(`no service manager for ${platform}`);
}

function winFlags(dirs) {
  return [
    ...(dirs.config ? ["-ConfigDir", dirs.config] : []),
    ...(dirs.data ? ["-DataDir", dirs.data] : []),
    ...(dirs.log ? ["-LogDir", dirs.log] : []),
    ...(dirs.bin ? ["-BinDir", dirs.bin] : []),
  ];
}

export const parseLaunchctl = (text) => ({
  pid: /\bpid = (\d+)/.exec(text)?.[1] ? Number(/\bpid = (\d+)/.exec(text)[1]) : null,
  runs: /\bruns = (\d+)/.exec(text)?.[1] ? Number(/\bruns = (\d+)/.exec(text)[1]) : null,
  lastExit: /\blast exit code = (\d+)/.exec(text)?.[1] ? Number(/\blast exit code = (\d+)/.exec(text)[1]) : null,
});
export const parseScQuery = (text) => ({
  state: /STATE\s*:\s*\d+\s+(\w+)/.exec(text)?.[1] ?? null,
  pid: /PID\s*:\s*(\d+)/.exec(text) ? Number(/PID\s*:\s*(\d+)/.exec(text)[1]) : 0,
});

/// What `sc.exe qfailure` must show for the restart policy the installer configures (5 s, 5 s, 60 s; reset 24 h).
export function failurePolicyProblems(text) {
  const problems = [];
  if (!/RESET_PERIOD[^:]*:\s*86400/.test(text)) problems.push("reset period is not 86400 s");
  const restarts = [...text.matchAll(/RESTART -- Delay = (\d+) milliseconds/g)].map((m) => Number(m[1]));
  if (restarts.join(",") !== "5000,5000,60000") problems.push(`restart delays are [${restarts}], want [5000,5000,60000]`);
  return problems;
}

export const sha256 = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");

/// The SID of NT SERVICE\<name>, as install-service.ps1 Get-ServiceSid computes it: SHA-1 of the upper-cased name in UTF-16LE, five little-endian words under S-1-5-80.
export const serviceSid = (name) => { const h = createHash("sha1").update(Buffer.from(name.toUpperCase(), "utf16le")).digest(); return "S-1-5-80-" + [0, 1, 2, 3, 4].map((i) => h.readUInt32LE(4 * i)).join("-"); };

/// Every regular file under `dir` (relative path -> sha256), except the lock file (rewritten by every run).
export function treeHashes(dir) {
  const rows = {};
  const walk = (current) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile() && entry.name !== "lock") rows[path.slice(dir.length + 1)] = sha256(path);
    }
  };
  walk(dir);
  return rows;
}

export function sh(argv, { env, input, timeout = 120_000 } = {}) {
  const r = spawnSync(argv[0], argv.slice(1), { encoding: "utf8", env: { ...process.env, ...env }, input, timeout });
  return { status: r.status ?? (r.error ? 127 : 1), stdout: r.stdout ?? "", stderr: `${r.stderr ?? ""}${r.error ?? ""}` };
}

export async function waitFor(what, within, condition, step = 250) {
  const deadline = Date.now() + within;
  for (;;) {
    const value = await condition();
    if (value) return value;
    if (Date.now() > deadline) throw new Error(`${what} did not happen within ${within} ms`);
    await new Promise((resolve) => setTimeout(resolve, step));
  }
}

export const listening = (port, host = "127.0.0.1") => new Promise((resolve) => {
  const socket = net.connect({ port, host }, () => { socket.destroy(); resolve(true); });
  socket.on("error", () => resolve(false));
  socket.setTimeout(1000, () => { socket.destroy(); resolve(false); });
});

/// Runs the lifecycle for real. `ctx`: { platform, scope, name, script, binary, dirs, port, expect(cond, message), log }.
/// Returns the evidence record. Throws on the first violated expectation (via ctx.expect).
export async function exercise(ctx) {
  const { platform, scope, name, dirs, port, expect, log = () => {} } = ctx;
  const listen = `127.0.0.1:${port}`;
  const c = commands({ platform, scope, name, script: ctx.script, binary: ctx.binary, dirs, listen, uid: process.getuid?.() ?? 0 });
  const run = (argv, options) => sh(argv, options);
  // security-4-5, code-review-5-3: the installer's private copy of the binary (probation-stage-*) is removed after every action, refused or not.
  // Only Windows stages in a temp directory the harness can name (the PowerShell child inherits TEMP); install-service.sh is covered by tests/service_scripts.rs.
  const noStageLeft = (what) => {
    if (platform !== "win32") return;
    // the stage is made under %SystemRoot%\Temp, or under the bin directory when that Temp cannot be trusted (security-7-1); TEMP is read too
    // as a leak check. The bin directory is not a stage root otherwise, but a refused run must not leave one made only for the stage.
    const bin = dirs.bin ?? join(process.env.ProgramFiles ?? "C:\\Program Files", "Probation");
    const roots = [process.env.TEMP ?? tmpdir(), join(process.env.SystemRoot ?? "C:\\Windows", "Temp"), bin];
    // code-review-9-5, security-10-2: in the bin directory the stage is the first free of <bin>\s, s0 ... s9; a TEMP may hold an unrelated "s", so only the bin root counts those names
    const left = roots.flatMap((root) => (existsSync(root) ? readdirSync(root) : []).filter((entry) => entry.startsWith("probation-stage-") || (root === bin && /^s\d?$/.test(entry))));
    expect(left.length === 0, `${what}: the installer left its private copy behind: ${left.join(", ")}`);
  };
  const must = (argv, what) => { const r = run(argv); expect(r.status === 0, `${what}: ${argv.join(" ")} -> ${r.status}: ${r.stdout}${r.stderr}`); noStageLeft(what); return r; };
  const evidence = { manager: c.manager, platform, scope, steps: [] };
  const note = (step, detail) => { evidence.steps.push({ step, detail }); log(`${step}: ${detail}`); };
  const configFile = join(dirs.config, "config.toml");
  const mainPid = () => {
    if (platform === "linux") return Number(run(c.mainPid).stdout.trim()) || 0;
    if (platform === "darwin") return parseLaunchctl(run(c.print).stdout).pid ?? 0;
    return parseScQuery(run(c.query).stdout).pid;
  };
  const plistFile = () => (scope === "user" ? join(process.env.HOME, "Library/LaunchAgents") : "/Library/LaunchDaemons") + `/${LABEL_PREFIX}${name}.plist`;
  const startAgain = () => must(platform === "darwin" ? c.start(plistFile()) : c.start, "start");
  const serviceUp = async () => (await listening(port)) && mainPid() > 0;
  // An install that must be refused (Windows): non-zero, the installer's text (whitespace-normalized: Windows PowerShell wraps the thrown
  // message at the console width), and no install record left behind.
  const refusedWith = (what, text) => {
    const r = run(c.install([noStartFlag(platform), ...(ctx.installExtra ?? [])]));
    const out = `${r.stdout}${r.stderr}`.replace(/\s+/g, " ");
    expect(r.status !== 0 && out.includes(text), `${what}: want a refusal naming "${text}", got ${r.status}: ${out.slice(-600)}`);
    expect(!existsSync(join(dirs.config, `.service-install-${name}`)), `${what}: the failed install left its install record behind`);
    noStageLeft(what);
  };

  // 1. Install: files, modes, no start yet needed to judge them.
  const installed = must(c.install([noStartFlag(platform), ...(ctx.installExtra ?? [])]), "install");
  // A lane that names the attesting workflow must have VERIFIED: gh missing from PATH would only be said softly by a CI (dev) package.
  if (ctx.requireAttestation) expect(/Verified the attestation of .* \(workflow \.github\/workflows\/native-service\.yml, source [0-9a-f]{40}\)/.test(`${installed.stdout}${installed.stderr}`), `the installer verified the attestation: ${installed.stdout}${installed.stderr}`);
  // security-7-5: sudo's /tmp is /private/tmp, which has no ACL entry, so a fallback to the bin directory here is a false positive of the ACL check.
  if (platform === "darwin") expect(!/is missing, shared with other users or not writable/.test(`${installed.stdout}${installed.stderr}`), `the installer trusted TMPDIR with its copy: ${installed.stdout}${installed.stderr}`);
  // security-9-1: the default directories (C:\ProgramData, C:\Program Files) give no other account a rename or delete right, so nothing is said about them.
  if (platform === "win32") expect(!/can be replaced by another account/.test(`${installed.stdout}${installed.stderr}`), `the installer found a default directory another account can replace: ${installed.stdout}${installed.stderr}`);
  expect(existsSync(configFile), "install created config.toml");
  note("install", `config ${configFile}`);

  // 2. Permissions.
  if (platform !== "win32") {
    const mode = (path) => statSync(path).mode & 0o777;
    const expected = scope === "user" ? [0o600, 0o700] : [0o640, 0o750];
    expect(mode(configFile) === expected[0], `config.toml mode ${mode(configFile).toString(8)} want ${expected[0].toString(8)}`);
    expect(mode(dirs.config) === expected[1], `config dir mode ${mode(dirs.config).toString(8)} want ${expected[1].toString(8)}`);
    expect(mode(dirs.data) === 0o700, `data dir mode ${mode(dirs.data).toString(8)} want 700`);
    note("permissions", `config ${mode(configFile).toString(8)}, config dir ${mode(dirs.config).toString(8)}, data ${mode(dirs.data).toString(8)}`);
  } else {
    const acl = run(c.acl(dirs.config)).stdout;
    expect(acl.includes(`NT SERVICE\\${name}:(I)(OI)(CI)(RX)`) || acl.includes(`NT SERVICE\\${name}:(OI)(CI)(RX)`), `the service account can only read the config dir: ${acl}`);
    expect(!/BUILTIN\\Users|Everyone/.test(acl), `no broad group on the config dir: ${acl}`);
    const policy = failurePolicyProblems(run(c.failureActions).stdout);
    expect(policy.length === 0, `failure actions: ${policy.join("; ")}`);
    note("permissions", "config dir ACL: service read-only, no Users/Everyone; failure actions 5 s/5 s/60 s");
  }

  // 3. Start. A listener on the loopback port is the readiness proof.
  if (platform === "linux") must(c.reload, "daemon-reload");
  startAgain();
  await waitFor("the service listening", 30_000, serviceUp);
  const firstPid = mainPid();
  note("start", `listening on ${listen}, pid ${firstPid}`);

  // 4. Second owner: another process on the same data directory is refused at the lock and changes nothing.
  const second = join(dirs.config, "second-owner.toml");
  writeFileSync(second, readFileSync(configFile, "utf8").replace(/^listen = .*$/m, `listen = "127.0.0.1:0"`));
  const before = treeHashes(dirs.data);
  const refused = run([ctx.binary, "serve", "--config", second], { timeout: 60_000 });
  expect(refused.status === 1 && /another instance holds the data-directory lock/.test(refused.stdout + refused.stderr), `second owner refused: ${refused.status} ${refused.stdout.slice(-300)}`);
  expect(JSON.stringify(treeHashes(dirs.data)) === JSON.stringify(before), "the refused second owner changed nothing in the data directory");
  expect(await listening(port), "the first owner keeps serving");
  rmSync(second, { force: true }); // a runner-owned file left in config makes the Windows reinstall refuse (Get-DaclViolation)
  note("second owner", "refused with status 1, data tree unchanged, first owner still listening");

  // 5. Stop: no listener, no restart, state intact. Then start again on the same state.
  writeFileSync(join(dirs.data, "operator-note.txt"), "kept\n");
  const stateBeforeStop = treeHashes(dirs.data);
  must(c.stop, "stop");
  await waitFor("the listener to go", 20_000, async () => !(await listening(port)));
  await new Promise((resolve) => setTimeout(resolve, 8000)); // longer than the 5 s restart delay: a stop must STAY stopped
  expect(!(await listening(port)) && mainPid() === 0, "an operator stop stays stopped past the restart delay");
  if (platform === "linux") expect(run(c.lastStatus).stdout.trim() === "0", `the stop was a clean exit (status ${run(c.lastStatus).stdout.trim()})`);
  note("stop", "listener gone, still stopped after 8 s (longer than the restart delay)");
  startAgain();
  await waitFor("the service listening again", 30_000, serviceUp);
  const stateAfterRestart = treeHashes(dirs.data);
  for (const file of Object.keys(stateBeforeStop)) expect(file in stateAfterRestart, `${file} still exists after stop/start`);
  expect(stateAfterRestart["operator-note.txt"] === stateBeforeStop["operator-note.txt"], "the operator's file is byte-identical");
  note("restart on same state", "operator note and stored files intact");

  // 6. Crash: the supervisor restarts it, within the restart allowance, on the same state.
  const victim = mainPid();
  must(c.kill(victim), "kill");
  await waitFor("the supervisor to restart the service", 40_000, async () => (await serviceUp()) && mainPid() !== victim);
  note("crash", `pid ${victim} killed; restarted as ${mainPid()}`);

  // 7. Settings restart (exit 75): the supervisor's reaction to a failure exit.
  const exit75 = ctx.exit75;
  if (exit75) note("exit75", await exit75({ ...ctx, commands: c, run, must, mainPid, serviceUp, plistFile }));
  // 7b. Windows: an upgrade to a binary that validates and then dies at start is rolled back (the POSIX equivalent is tests/service_scripts.rs,
  // run against a real systemd --user manager by native-service.yml).
  if (platform === "win32" && ctx.upgradeRollback !== false) note("upgrade rollback", await windowsUpgradeRollback({ ...ctx, commands: c, run, expect, serviceUp, listen }));

  // 8. Upgrade with the same binary keeps config, blocklist and data; then uninstall keeps them and removes the definition.
  must(c.stop, "stop before upgrade");
  const configBefore = sha256(configFile);
  must(c.upgrade([noStartFlag(platform), ...(ctx.installExtra ?? [])]), "upgrade");
  expect(sha256(configFile) === configBefore, "upgrade left config.toml untouched");
  note("upgrade", "config.toml unchanged, binary replaced, previous kept");
  must(c.uninstall(), "uninstall");
  expect(existsSync(configFile) && existsSync(join(dirs.data, "operator-note.txt")), "uninstall kept config and data");
  note("uninstall", "definition removed; config and data kept");

  // 9. Reinstall over the kept data and logs, which hold files the service itself created (on Windows owned by its virtual account).
  // credential-reads exists only in shared-service mode (src/lib.rs, service_policy); this lane is standalone, so check what a standalone
  // service always creates under data_dir and keeps through stop and uninstall: the lock file (src/store/lock.rs) and the state directory.
  expect(existsSync(join(dirs.data, "lock")) && existsSync(join(dirs.data, "state")), "the service created its lock file and state directory before the reinstall");
  if (platform === "win32") {
    const sid = serviceSid(name);
    for (const item of ["lock", "state"]) {
      const owner = run(c.owner(join(dirs.data, item))).stdout.trim();
      expect(owner === sid, `${item} is owned by the service account ${sid}, got ${owner}`);
      note("owner", `${item} owner SID ${owner} (NT SERVICE\\${name})`);
    }
    // The documented recovery command removes a planted junction without deleting its target (docs/operations.md, security-5-1).
    const canary = join(dirname(dirs.data), "junction-canary");
    mkdirSync(canary, { recursive: true });
    writeFileSync(join(canary, "keep.txt"), "kept\n");
    const planted = join(dirs.data, "credential-reads");
    must(["cmd", "/c", "mklink", "/J", planted, canary], "plant a credential-reads junction");
    must(["cmd", "/c", "rmdir", "/s", "/q", planted], "the documented recovery command");
    expect(!existsSync(planted) && existsSync(join(canary, "keep.txt")), "rmdir /s /q removed the junction and left its target's contents");
    rmSync(canary, { recursive: true, force: true });
    note("recovery", "the documented rmdir removed a planted credential-reads junction; its target kept its file");
    // A service-owned file where the service can only read (the config dir) is refused: the service-SID owner allowance is data and logs only.
    const serviceOwned = join(dirs.config, "service-owned.txt");
    writeFileSync(serviceOwned, "x\n");
    must(["icacls", serviceOwned, "/setowner", `*${sid}`], "make a config file owned by the service account");
    refusedWith("a service-owned file in the config dir", `service-owned.txt is owned by ${sid}`);
    rmSync(serviceOwned, { force: true });
    note("owner refusal", "a service-owned file in the config dir was refused; the install created nothing");
    // The owner refusal, executed (stack.mjs keyRefusalSteps' shape: refuse with the installer's text, revert, accept): the runner wrote
    // operator-note.txt in step 5, so an install over the kept data dir is refused and creates nothing.
    refusedWith("a runner-owned file in the data dir", "operator-note.txt is owned by S-1-5-21-");
    note("owner refusal", "a runner-owned file in the data dir was refused; the install created nothing");
  }
  // The revert: the operator's (runner-written) note goes, after "uninstall kept config and data" needed it.
  rmSync(join(dirs.data, "operator-note.txt"), { force: true });
  if (platform === "win32") {
    // A failed reinstall leaves nothing that blocks the next one (code-review-5-3): check-config rejects a broken config.toml after the
    // binary and the install record were written; the rollback removes both. Writing into the existing file keeps its owner.
    const goodConfig = readFileSync(configFile);
    writeFileSync(configFile, Buffer.concat([goodConfig, Buffer.from("\nthis line is not TOML\n")]));
    expect(run(c.owner(configFile)).stdout.trim() === "S-1-5-32-544", "config.toml is still owned by the Administrators after the edit");
    refusedWith("a reinstall that fails check-config", "rejects");
    writeFileSync(configFile, goodConfig);
    expect(!existsSync(join(dirs.bin, "probation.exe")), "the failed reinstall removed the binary it installed");
    note("failed reinstall", "check-config failure rolled back the binary and the install record");
  }
  // On darwin the reinstall runs without --no-start: the installer's own service_start (enable, then bootstrap, after the uninstall's
  // `launchctl disable`) is the product path under test, so the harness bootstraps nothing there. Elsewhere --no-start/-NoStart holds it back.
  const again = must(c.install([...(platform === "darwin" ? [] : [noStartFlag(platform)]), ...(ctx.installExtra ?? [])]), "reinstall over kept data");
  // code-review-10-3: the service's own account holds Modify on the kept data and log directories; that is not "another account"
  if (platform === "win32") expect(!/can be replaced by another account/.test(again.stdout + again.stderr), `reinstall over kept data: no replaceable warning about the service's own account (code-review-10-3): ${again.stdout}${again.stderr}`);
  if (platform !== "darwin") startAgain();
  await waitFor("the reinstalled service listening", 30_000, serviceUp);
  must(c.stop, "stop after reinstall");
  must(c.uninstall(), "uninstall after reinstall");
  note("reinstall", "install over kept data and logs accepted; the service started over its own lock file and state directory");
  return evidence;
}

export const dirsUnder = (root) => {
  const dirs = { config: join(root, "config"), data: join(root, "data"), log: join(root, "log"), bin: join(root, "bin") };
  // Only the root exists: the installer creates the four directories itself, with their documented modes (one that already exists
  // keeps whatever mode it has, so pre-creating them here would hide the modes the installer sets).
  mkdirSync(root, { recursive: true });
  return dirs;
};

/// The platform's own install locations (scripts/install-service.sh, install-service.ps1 defaults).
export function systemDirs(platform) {
  if (platform === "win32") {
    const base = join(process.env.ProgramData ?? "C:\\ProgramData", "Probation");
    return { config: join(base, "config"), data: join(base, "data"), log: join(base, "log"), bin: join(process.env.ProgramFiles ?? "C:\\Program Files", "Probation") };
  }
  return { config: "/etc/probation", data: "/var/lib/probation", log: "/var/log/probation", bin: "/usr/local/bin" };
}


/// The standalone config of a lane, made managed: the sync interval (a top-level key, so it goes above every table) and a
/// `[management]` table that names the policy server and the file holding its token. A managed firewall asks that server what changed
/// every `syncSeconds` and applies a settings push by writing the overlay and exiting 75 (C105).
export const managedConfigText = (text, { url, tokenFile, syncSeconds }) => {
  if (/^\s*\[management\]/m.test(text) || /^\s*sync_interval_seconds\s*=/m.test(text)) throw new Error("the config is already managed or sets its own sync interval");
  // TOML literal strings (single quotes) take a Windows path without escaping
  return `sync_interval_seconds = ${syncSeconds}\n${text.endsWith("\n") ? text : `${text}\n`}\n[management]\nurl = "${url}"\ntoken_file = '${tokenFile}'\n`;
};

/// The settings push the lane sends: a valid overlay (a key a push may set, tests/managed_sync.rs t_settings_push).
export const SETTINGS_PUSH = { revision: 1, toml: "max_active_requests = 64\n" };

/// Settings restart as the supervisor sees it: the process ends with 75. On systemd and launchd the supervisor's reaction to exactly that
/// exit status is exercised on the real installed definition with a stand-in that exits 75. On Windows the real thing runs: the installed
/// service is made a managed firewall of a stand-in policy server (policy-fake.mjs, under a certificate this host trusts), the server
/// pushes settings, and the real binary writes the overlay and exits 75 without reporting Stopped, which only the SCM's own failure
/// action can answer.
export async function exit75Hook(ctxArgs) {
  const { platform, scope, name, commands: c, run, must, expect, serviceUp, port, plistFile } = ctxArgs;
  if (platform === "linux") {
    const dropIn = scope === "user" ? join(process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "systemd/user", `${name}.service.d`) : `/etc/systemd/system/${name}.service.d`;
    mkdirSync(dropIn, { recursive: true });
    const file = join(dropIn, "exit75.conf");
    writeFileSync(file, "[Service]\nExecStartPre=\nExecStart=\nExecStart=/bin/sh -c 'exit 75'\n");
    try {
      const baseline = Number(run(c.restarts).stdout.trim());
      must(c.reload, "daemon-reload");
      must(c.restart, "restart onto the exit-75 stand-in");
      await waitFor("two supervisor restarts after exit 75", 20_000, () => Number(run(c.restarts).stdout.trim()) >= baseline + 2, 250);
      await waitFor("the stand-in's exit status 75", 10_000, () => run(c.lastStatus).stdout.trim() === "75", 100);
      expect(!(await listening(port)), "nothing listens while the stand-in exits");
    } finally {
      rmSync(dropIn, { recursive: true, force: true });
      must(c.reload, "daemon-reload");
      run([...c.stop.slice(0, -2), "reset-failed", c.stop.at(-1)]);
    }
    must(c.restart, "restart onto the real binary");
    await waitFor("the real binary listening again", 30_000, serviceUp);
    return "systemd restarted the unit after status 75 (NRestarts >= 2, Restart=on-failure, RestartSec=2), then the real binary came back on the same state";
  }
  if (platform === "darwin") {
    const plist = plistFile();
    const saved = `${plist}.real`;
    copyFileSync(plist, saved);
    try {
      must(c.stop, "bootout");
      must(["plutil", "-replace", "ProgramArguments", "-json", '["/bin/sh","-c","exit 75"]', plist], "stand-in plist");
      must(c.start(plist), "bootstrap the stand-in");
      await waitFor("two launchd runs after exit 75", 30_000, () => /runs = ([2-9]|\d\d+)/.test(run(c.print).stdout) && /last exit code = 75/.test(run(c.print).stdout), 1000);
    } finally {
      run(c.stop);
      copyFileSync(saved, plist);
      rmSync(saved, { force: true });
    }
    must(c.start(plist), "bootstrap the real definition");
    await waitFor("the real binary listening again", 30_000, serviceUp);
    return "launchd restarted the job after status 75 (runs >= 2, last exit code 75), then the real definition came back";
  }
  // Windows: the real thing (below).
  return windowsSettingsRestart(ctxArgs);
}

/// Windows: a certificate for 127.0.0.1 and localhost that this host trusts (LocalMachine\Root), and the PFX the stand-in policy server serves
/// it from. The firewall's TLS verifier is the platform's, so no environment variable could stand in for the trust store. The self-signed
/// certificate is an end entity (not a CA) and lives three hours; `remove` takes it out of both stores.
function windowsTrustedCertificate({ run, scratch }) {
  const pfx = join(scratch, "policy-fake.pfx");
  const cer = join(scratch, "policy-fake.cer");
  const passphrase = createHash("sha256").update(`${process.pid}-${Date.now()}`).digest("hex");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$cert = New-SelfSignedCertificate -Subject 'CN=probation-policy-fake' -TextExtension @('2.5.29.17={text}DNS=localhost&IPAddress=127.0.0.1') -KeyAlgorithm RSA -KeyLength 2048 -KeyExportPolicy Exportable -CertStoreLocation Cert:\\LocalMachine\\My -NotAfter (Get-Date).AddHours(3)",
    `$pw = ConvertTo-SecureString -String '${passphrase}' -AsPlainText -Force`,
    `Export-PfxCertificate -Cert $cert -FilePath '${pfx}' -Password $pw | Out-Null`,
    `Export-Certificate -Cert $cert -FilePath '${cer}' | Out-Null`,
    `Import-Certificate -FilePath '${cer}' -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null`,
    "$cert.Thumbprint",
  ].join("; ");
  const made = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]);
  const thumbprint = made.stdout.trim().split(/\s+/).pop();
  if (made.status !== 0 || !/^[0-9A-F]{40}$/i.test(thumbprint ?? "")) throw new Error(`cannot make the policy server's certificate: ${made.status}: ${made.stdout}${made.stderr}`);
  return {
    pfx: readFileSync(pfx),
    passphrase,
    remove() {
      run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", `Remove-Item -LiteralPath 'Cert:\\LocalMachine\\Root\\${thumbprint}', 'Cert:\\LocalMachine\\My\\${thumbprint}' -ErrorAction SilentlyContinue`]);
      rmSync(pfx, { force: true });
      rmSync(cer, { force: true });
    },
  };
}

/// Windows (02-design-and-slices.md, platform lifecycle: exit75): the installed service becomes a managed firewall of a stand-in policy
/// server, which then pushes settings. The real binary writes the overlay and ends with status 75 WITHOUT reporting Stopped, which the SCM
/// counts as a failure and answers with the restart action the installer configured; the restarted service must serve again and report
/// the pushed settings revision to the server. The standalone config is restored afterwards.
async function windowsSettingsRestart({ dirs, commands: c, run, must, expect, mainPid, serviceUp, port, platform, name }) {
  const scratch = process.env.NATIVE_TEST_SCRATCH ?? tmpdir();
  const configFile = join(dirs.config, "config.toml");
  const tokenFile = join(dirs.config, "policy.token");
  const original = readFileSync(configFile);
  const token = createHash("sha256").update(`token-${process.pid}-${Date.now()}`).digest("hex");
  const tls = windowsTrustedCertificate({ run, scratch });
  const fake = await startPolicyFake({ token, tls: { pfx: tls.pfx, passphrase: tls.passphrase } });
  try {
    must(c.stop, "stop before the managed config");
    writeFileSync(tokenFile, `${token}\n`);
    writeFileSync(configFile, managedConfigText(original.toString("utf8"), { url: fake.url, tokenFile, syncSeconds: 3 }));
    must(c.start, "start as a managed firewall");
    await waitFor("the managed service listening", 60_000, serviceUp);
    await waitFor("the managed firewall's first check-in with the stand-in policy server", 60_000, () => fake.reports.length > 0);
    expect(fake.refused.length === 0, `the policy server refused the firewall's token: ${fake.refused}`);
    expect(fake.reports[0].settings_revision === 0, `before any push the firewall reports settings revision 0, got ${fake.reports[0].settings_revision}`);
    const before = mainPid();
    expect(before > 0, "the managed service has a process");
    fake.push(SETTINGS_PUSH);
    // The process ends (exit 75, no Stopped); the SCM's failure action restarts it (5 s on the first and second failure, 60 s on the third).
    await waitFor("the SCM to restart the service after exit 75", 150_000, async () => (await serviceUp()) && mainPid() !== before);
    await waitFor("the restarted firewall to report the pushed settings revision", 90_000, () => fake.reports.some((report) => report.settings_revision === SETTINGS_PUSH.revision));
    expect(fake.reports.every((report) => report.failed_revision === null && report.last_apply_error === null), `a push was refused: ${JSON.stringify(fake.reports.filter((report) => report.last_apply_error))}`);
    const overlay = join(dirs.data, "managed-settings.toml");
    expect(existsSync(overlay) && readFileSync(overlay, "utf8") === SETTINGS_PUSH.toml, "the overlay holds exactly the pushed settings");
    expect(await listening(port), "the restarted firewall serves again");
  } finally {
    run(c.stop);
    writeFileSync(configFile, original);
    rmSync(tokenFile, { force: true });
    // what a managed firewall keeps in its data directory is not part of the standalone service's state
    for (const entry of readdirSync(dirs.data)) if (entry.startsWith("managed-")) rmSync(join(dirs.data, entry), { recursive: true, force: true });
    tls.remove();
    await fake.close();
  }
  must(c.start, "start the standalone service again");
  await waitFor("the standalone service listening again", 60_000, serviceUp);
  return `the installed ${name} service, made a managed firewall of a stand-in policy server, received a settings push, ended with status 75 without Stopped, was restarted by the SCM (pid ${mainPid()}) and reported settings revision ${SETTINGS_PUSH.revision}; the overlay held the push`;
}

/// Windows: an upgrade to a binary that passes check-config and then dies at start is rolled back (install-service.ps1, upgrade): the
/// previous binary is back byte for byte and the previous service runs again. The stand-in is a console program (built here with
/// Add-Type) that accepts `check-config` and exits 1 for anything else, which is what the service host sees as a process that ended
/// before it reported Running. It is not verified (-NoVerify): that is the installer's own check, tested elsewhere.
async function windowsUpgradeRollback({ dirs, run, expect, serviceUp, platform, name, script, listen }) {
  const scratch = process.env.NATIVE_TEST_SCRATCH ?? tmpdir();
  const standIn = join(scratch, `stand-in-${process.pid}.exe`);
  const built = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
    `Add-Type -OutputAssembly '${standIn}' -OutputType ConsoleApplication -TypeDefinition 'public static class P { public static int Main(string[] a) { return (a.Length > 0 && a[0] == "check-config") ? 0 : 1; } }'`]);
  expect(built.status === 0 && existsSync(standIn), `cannot build the stand-in program: ${built.status}: ${built.stdout}${built.stderr}`);
  const installed = join(dirs.bin, "probation.exe");
  const before = sha256(installed);
  try {
    const bad = commands({ platform, scope: "system", name, script, binary: standIn, dirs, listen });
    const out = run(bad.upgrade(["-NoVerify"]));
    const text = `${out.stdout}${out.stderr}`.replace(/\s+/g, " ");
    expect(out.status !== 0 && text.includes("The upgrade failed: restoring the previous files"), `an upgrade to a binary that dies at start must fail and roll back, got ${out.status}: ${text.slice(-600)}`);
    expect(sha256(installed) === before, "the previous binary is back, byte for byte");
    await waitFor("the previous service running again", 90_000, serviceUp);
  } finally {
    rmSync(standIn, { force: true });
  }
  return "an upgrade to a binary that passes check-config and dies at start failed with the installer's rollback text, the previous probation.exe is byte-identical, and the previous service serves again";
}


/// The whole of Part 1 for one host: disposable directories (or the platform's own with `systemLocations`), a unique service name,
/// the real lifecycle, and a best-effort removal of exactly this run's service afterwards. Returns the evidence record.
export async function runLifecycle({ root, binary: requestedBinary, scope, name, port, expect, log = () => {}, systemLocations = false, platform = process.platform }) {
  // E2E_SERVICE_PACKAGE: a directory made by scripts/package-release.sh. The installer and the binary then come from THAT layout (the
  // released one: its libraries beside the exe, SHA256SUMS), so what runs is what a user unpacks, not the build tree.
  let binary = requestedBinary;
  const packageDir = process.env.E2E_SERVICE_PACKAGE;
  const installer = platform === "win32" ? "install-service.ps1" : "install-service.sh";
  const script = packageDir ? join(packageDir, installer) : join(dirname(fileURLToPath(import.meta.url)), "../../../scripts", installer);
  if (packageDir) binary = join(packageDir, platform === "win32" ? "probation.exe" : "probation");
  rmSync(root, { recursive: true, force: true });
  const dirs = systemLocations ? systemDirs(platform) : dirsUnder(root);
  expect(existsSync(binary), `the native probation binary exists at ${binary} (cargo build --bin probation, or PROBATION_BIN)`);
  expect(!(await listening(port)), `port ${port} is free`);
  try {
    // Without a package (a build from the tree) there is no SHA256SUMS: the Windows installer must be told so, loudly.
    const release = Boolean(packageDir) && existsSync(join(packageDir, "RELEASE-PACKAGE"));
    const installExtra = installVerifyFlags({ platform, packageDir, release, signerWorkflow: process.env.E2E_SERVICE_SIGNER_WORKFLOW, sourceDigest: process.env.E2E_SERVICE_SOURCE_DIGEST });
    const requireAttestation = Boolean(packageDir && process.env.E2E_SERVICE_SIGNER_WORKFLOW);
    return await exercise({ platform, scope, name, script, binary, dirs, port, expect, log, exit75: exit75Hook, installExtra, requireAttestation });
  } finally {
    const argv = platform === "win32"
      ? ["powershell.exe", "-NoProfile", "-File", script, "uninstall", "-Name", name, "-ConfigDir", dirs.config, "-BinDir", dirs.bin, "-DataDir", dirs.data, "-LogDir", dirs.log]
      : ["bash", script, "uninstall", "--scope", scope, "--name", name, "--config-dir", dirs.config, "--data-dir", dirs.data, "--log-dir", dirs.log, "--bin-dir", dirs.bin];
    sh(argv);
  }
}
