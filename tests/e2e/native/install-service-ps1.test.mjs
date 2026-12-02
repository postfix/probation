// Runs the real scripts/install-service.ps1 (a text-patched COPY of it) under PowerShell, so the refusals that need no Windows service
// manager are observed, not grepped (security-5-1: a finally that read an unset variable made every uninstall exit 1).
// The copy loses the Test-Admin line and gets a Get-ServiceOrNull that finds no service; the product script is not touched.
// Windows PowerShell 5.1 (powershell.exe) on win32, pwsh elsewhere. A missing shell FAILS: the native-clients lanes all ship one.
// node tests/e2e/native/install-service-ps1.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import os from "node:os";
import { createHash } from "node:crypto";

const here = dirname(fileURLToPath(import.meta.url));
const original = readFileSync(join(here, "../../../scripts/install-service.ps1"), "utf8");

const ADMIN = "if (-not (Test-Admin)) { Die 'run this from an elevated PowerShell' }\n";
const LOOKUP = "function Get-ServiceOrNull { Get-Service -Name $Name -ErrorAction SilentlyContinue }";
assert.ok(original.includes(ADMIN), "the Test-Admin line is still there to be removed by text match");
assert.ok(original.includes(LOOKUP), "the service lookup is still there to be stubbed by text match");
const patched = original.replace(ADMIN, "").replace(LOOKUP, "function Get-ServiceOrNull { $null }");

const scratch = mkdtempSync(join(process.env.NATIVE_TEST_SCRATCH ?? os.tmpdir(), "ps1-smoke-"));
try {
  const script = join(scratch, "install-service.ps1");
  writeFileSync(script, patched);
  const shell = process.platform === "win32" ? "powershell.exe" : "pwsh";
  const prefix = process.platform === "win32" ? ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"] : ["-NoProfile", "-NonInteractive"];
  const none = join(scratch, "none");
  const missing = join(scratch, "missing.exe");
  const env = { ...process.env, ProgramData: join(scratch, "pd"), ProgramFiles: join(scratch, "pf"), TMPDIR: scratch, TEMP: scratch, TMP: scratch };
  mkdirSync(join(scratch, "pd")); mkdirSync(join(scratch, "pf"));
  // pwsh wraps and colours error text, and ConciseView starts each wrapped line with a "| " gutter (linux-x64 job 142530098174):
  // every check compares one line, without escapes or gutter (code-review-8-2)
  const flat = (r) => `${r.stdout}${r.stderr}`.replace(/\x1b\[[0-9;]*m/g, "").replace(/\r?\n[ \t]*\| /g, " ").replace(/\s+/g, " ");
  assert.ok(flat({ stdout: "", stderr: "x/window-new changed\n     | while it was being protected" }).includes("window-new changed while it was being protected"), "flat() removes the ConciseView gutter");
  const cases = [
    ["uninstall", ["uninstall", "-ConfigDir", none], "no install record"],
    ["install -NoVerify with no binary", ["install", "-ConfigDir", none, "-Binary", missing, "-NoVerify"], "no probation binary at"],
    ["upgrade with nothing installed", ["upgrade", "-ConfigDir", none, "-Binary", missing], "nothing to upgrade"],
  ];
  for (const [what, args, phrase] of cases) {
    const r = spawnSync(shell, [...prefix, "-File", script, ...args], { env, encoding: "utf8", timeout: 120_000 });
    assert.ok(!r.error, `${shell} started (${r.error?.message}): the native-clients lanes must have it`);
    const out = flat(r);
    assert.notEqual(r.status, 0, `${what}: refused (${out})`);
    assert.ok(out.includes(phrase), `${what}: says "${phrase}" (${out})`);
    assert.ok(!out.includes("cannot be retrieved"), `${what}: no unset-variable error replaces the refusal (${out})`);
  }

  // ---- the script's own functions, run (round 6: security-6-7 .. security-6-10). The copy is the real text up to `# ---- actions`
  // plus one driver block, so every parameter check and function runs as shipped and no action runs. Off Windows icacls is a recording
  // fake and Assert-Trusted (Get-Acl) is a no-op: that proves control flow, paths and the calls made. The ACL effects themselves are
  // asserted only where icacls is real (the hosted win32 jobs); a win32 run takes the driver's cases below with no fake.
  const posix = process.platform !== "win32";
  // Assert-Trusted refuses a parent owned by anyone but SYSTEM, the Administrators or TrustedInstaller. On a clean machine C:\ProgramData etc. are;
  // the runner's scratch directory is owned by runneradmin (S-1-5-21-...-500), so the driver gives it to the Administrators first (hosted run
  // 46590390036). The installer's own check is not weakened.
  if (!posix) {
    const own = spawnSync("icacls", [scratch, "/setowner", "*S-1-5-32-544", "/C"], { encoding: "utf8" });
    assert.equal(own.status, 0, `the scratch directory is handed to the Administrators (${own.stdout}${own.stderr})`);
  }
  const cut = original.indexOf("# ---- actions");
  assert.ok(cut > 0, "the script still has its `# ---- actions` marker");
  const sysroot = posix ? join(scratch, "sysroot") : process.env.SystemRoot;
  const log = join(scratch, "icacls.log");
  const fakebin = join(scratch, "fakebin");
  if (posix) {
    mkdirSync(join(sysroot, "Temp"), { recursive: true }); mkdirSync(fakebin);
    writeFileSync(join(fakebin, "icacls"), `#!/bin/sh\nprintf '%s\\n' "$*" >> '${log}'\n`); chmodSync(join(fakebin, "icacls"), 0o755);
    writeFileSync(log, "");
  }
  const pre = posix ? `$env:PATH = '${fakebin}:' + $env:PATH; $env:SystemRoot = '${sysroot}'\n` : "";   // off Windows nothing reads SystemRoot but the script itself: win32 never sets it
  // Off Windows nothing can call Get-Acl: the trust checks are stubs and the control flow around them is what runs.
  const NPD = "function New-PrivateDirectory([string]$Path) { New-Item -ItemType Directory -Path $Path | Out-Null; Invoke-Native icacls @($Path, '/private-at-creation') }\n";   // the CreateDirectoryW call is Windows-only: off Windows the fake icacls records that the directory was made private at creation
  const fakeTrust = posix ? `function Assert-Trusted {}\nfunction Get-StageParentRisk { $null }\nfunction Get-DaclViolation { $null }\n${NPD}` : "";
  const withPre = (text, extra = "") => text.replace("Set-StrictMode -Version Latest\n", `Set-StrictMode -Version Latest\n${pre}${extra}`);
  const GUID = "[guid]::NewGuid().ToString('N')";
  assert.ok(original.includes(GUID), "the stage name is still made from a guid, patched here to a known name");
  // code === null: the whole patched script runs (its try/finally included), with the stage named probation-stage-smoketest
  // stubs (full runs only): functions put before `# ---- actions`; sysroot: the system Temp for this run is <sysroot>\\Temp, on every platform. It is the script's `$script:SystemTemp` seam, NEVER $env:SystemRoot:
  // Windows reads that for the whole process (CNG, csc), and a fake one fails Get-FileHash and Add-Type on win32 (hosted runs 46628600325, 46628579537)
  const runDriver = (name, code, { ok, phrase, fullArgs, stubs = posix ? `function Get-StageParentRisk { $null }\n${NPD}` : "", sysroot: root, extra = "" }) => {
    const file = join(scratch, `driver-${name}.ps1`);
    const temp = root ?? (posix ? sysroot : undefined);   // sysroot: false leaves the script's own $script:SystemTemp (no SystemRoot: null)
    const setTemp = temp ? `$script:SystemTemp = '${join(temp, "Temp")}'\n` : "";   // after the script defined it, before the case runs
    writeFileSync(file, code === null ? withPre(patched.replace(GUID, "'smoketest'").replace("# ---- actions", `${stubs}${setTemp}# ---- actions`), extra) : `${withPre(original.slice(0, cut), extra)}\n${fakeTrust}${setTemp}& {\n${code}\n}\n`);
    const args = fullArgs ?? ["install", "-ConfigDir", join(scratch, "cfg"), "-DataDir", join(scratch, "data"), "-LogDir", join(scratch, "log"), "-BinDir", join(scratch, "bin"), "-Binary", join(scratch, "probation.exe"), "-NoVerify"];
    const r = spawnSync(shell, [...prefix, "-File", file, ...args], { env, encoding: "utf8", timeout: 120_000 });
    assert.ok(!r.error, `${name}: ${shell} started (${r.error?.message})`);
    const out = flat(r);
    assert.ok(!out.includes("cannot be retrieved"), `${name}: no unset-variable error (${out})`);
    assert.equal(r.status === 0, ok, `${name}: exit ${r.status} (${out})`);
    assert.ok(out.includes(phrase), `${name}: says "${phrase}" (${out})`);
    return out;
  };
  const sep = process.platform === "win32" ? "\\" : "/";
  const stageIs = (out, dir) => new RegExp(`STAGE=${dir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}( |$)`).test(out);   // the whole STAGE= value, not a prefix of a longer name
  const readLog = () => (posix ? readFileSync(log, "utf8") : "");
  const reset = () => { if (posix) writeFileSync(log, ""); };

  // security-6-9: bytes that are not the verified ones never reach the target, and nothing is left behind.
  {
    const a = join(scratch, "probation.exe"); writeFileSync(a, "not the verified bytes");
    runDriver("hash-mismatch", `New-ProtectedDirectory $BinDir; $script:Verified = $true; $script:Staged = '${a}'; $script:StagedHash = ('0' * 64); Install-BinaryFiles; 'CASE-OK'`, { ok: false, phrase: "does not hold the verified bytes" });
    assert.ok(!existsSync(join(scratch, "bin", "probation.exe")) && !existsSync(join(scratch, "bin", "probation.exe.new")), "a mismatching copy reaches neither the target nor leaves .new (security-6-9)");
  }

  // security-10-3: whatever -Binary is called, the verified binary is installed as probation.exe, the file the service runs and Test-Config pins.
  {
    const other = join(scratch, "other.exe"); writeFileSync(other, "other bytes");
    const sum = createHash("sha256").update("other bytes").digest("hex").toUpperCase();
    const cfg = join(scratch, "cfg-leaf"), bin = join(scratch, "bin");
    const out = runDriver("install-other-leaf", `New-ProtectedDirectory '${cfg}'; New-ProtectedDirectory $BinDir; $script:Verified = $true; $script:Staged = '${other}'; $script:StagedHash = '${sum}'; Install-BinaryFiles; "I=$script:Installed"`, { ok: true, phrase: `I=${join(bin, "probation.exe")}`, fullArgs: ["install", "-ConfigDir", cfg, "-DataDir", join(scratch, "data"), "-LogDir", join(scratch, "log"), "-BinDir", bin, "-Binary", other, "-NoVerify"] });
    assert.ok(existsSync(join(bin, "probation.exe")) && !existsSync(join(bin, "other.exe")) && !existsSync(join(bin, "probation.exe.new")), `install-other-leaf: the binary is installed as probation.exe, not under its own name (${out})`);
    rmSync(bin, { recursive: true, force: true }); rmSync(cfg, { recursive: true, force: true });
  }

  // code-review-7-2: the check BEFORE the rename is what keeps an existing target's bytes: the post-rename removal would delete it.
  // Planted owned by the Administrators, as an install leaves it (Set-FileOwner): a runner-owned target is refused by New-ProtectedDirectory first (code-review-8-1).
  {
    const old = join(scratch, "bin", "probation.exe");
    const a = join(scratch, "probation.exe");
    runDriver("hash-mismatch-existing", `New-ProtectedDirectory $BinDir; [IO.File]::WriteAllText('${old}', 'old bytes'); Set-FileOwner '${old}'; $Action = 'upgrade'; $script:Verified = $true; $script:Staged = '${a}'; $script:StagedHash = ('0' * 64); Install-BinaryFiles; 'CASE-OK'`, { ok: false, phrase: "probation.exe.new does not hold the verified bytes" });
    assert.equal(readFileSync(old, "utf8"), "old bytes", "a mismatching copy leaves the existing target as it was (code-review-7-2)");
    assert.ok(!existsSync(`${old}.new`), "no probation.exe.new is left (code-review-7-2)");
    rmSync(join(scratch, "bin"), { recursive: true, force: true });
  }

  // security-6-10: both branches of New-ProtectedDirectory drop every explicit ACE (/reset) between /setowner and /inheritance:r.
  {
    reset();
    const existing = join(scratch, "pre"); mkdirSync(existing);
    if (!posix) assert.equal(spawnSync("icacls", [existing, "/setowner", "*S-1-5-32-544"]).status, 0, "the pre-created directory is owned by the Administrators, as a trusted one is");
    const fresh = join(scratch, "fresh");
    const open = posix ? "" : `; if ($v = Get-DaclViolation '${fresh}' @('S-1-5-18','S-1-5-32-544')) { "OPEN $v" }`;
    const out = runDriver("protected-dir", `New-ProtectedDirectory '${existing}'; New-ProtectedDirectory '${fresh}'${open}; 'CASE-OK'`, { ok: true, phrase: "CASE-OK" });
    assert.ok(!out.includes("OPEN "), `a new protected directory carries no other grant once it exists (security-8-1): ${out}`);
    const calls = readLog().split("\n").filter(Boolean);
    if (posix) {   // the calls are recorded only by the fake icacls; on win32 the explicit-ace case below shows the effect
      const mine = calls.filter((c) => c.startsWith(`${existing} `));
      const at = (flag) => mine.findIndex((c) => c.includes(flag));
      assert.ok(at("/setowner") === 0 && at("/reset") === 1 && at("/inheritance:r") === 2, `${existing}: setowner, reset, then inheritance:r (security-6-10): ${mine.join(" | ")}`);
      // security-8-1: a NEW directory is private from creation: exactly that call, no /reset (it would bring inheritance back)
      assert.deepEqual(calls.filter((c) => c.startsWith(`${fresh} `)), [`${fresh} /private-at-creation`], "a new protected directory is made private at creation and touched by no other icacls call (security-8-1)");
    }
  }

  // security-6-7: the stage is made under %SystemRoot%\Temp, not TEMP, and the finally leaves none behind. Where icacls is the fake the
  // run ends at the DACL check (no Get-Acl off Windows); the stage path is read from the icacls calls.
  {
    reset();
    const bin = join(scratch, "probation.exe");
    const victim = join(scratch, "victim"); mkdirSync(victim); writeFileSync(join(victim, "sentinel.txt"), "keep");
    const binDir = join(scratch, "bin");
    const full = ["install", "-ConfigDir", join(scratch, "none"), "-BinDir", binDir, "-Binary", bin, "-NoVerify"];
    // a directory this run did not create is never removed, and a link planted inside it is not followed (Windows PowerShell 5.1's -Recurse would).
    // Planted in EVERY root and under EVERY name the script could stage under, on every platform, so a script that stages elsewhere is red for
    // this reason (code-review-7-1): <SystemRoot>\Temp and the bin directory (probation-stage-<guid>, which the driver makes "smoketest"), plus
    // <BinDir>\s and s0 ... s9, the short names the bin-directory fallback tries first (code-review-9-5, security-10-2). A directory that holds two files
    // is not a leftover to remove, so with all eleven taken the fallback uses the guid name. Whichever stage name is tried, CreateDirectoryW / New-Item says it already exists.
    // Inside the bin directory the real Get-DaclViolation (win32) refuses a link or a file owned by another account before any stage is made, so
    // there the planted entries are plain and owned by the Administrators; off Windows the verdict is a stub and a link is planted as well.
    // The cleanup runs whatever fails, so a persistent host does not stop the next run at mkdirSync (code-review-7-5).
    const cleanRoot = join(scratch, "sysroot-finally");
    const own = (path) => { if (!posix) assert.equal(spawnSync("icacls", [path, "/setowner", "*S-1-5-32-544"]).status, 0, `finally: ${path} is owned by the Administrators`); };
    const binStage = join(binDir, "probation-stage-smoketest"), binShorts = ["s", ...Array.from({ length: 10 }, (_, i) => `s${i}`)].map((n) => join(binDir, n));
    const planted = [join(sysroot, "Temp", "probation-stage-smoketest"), join(scratch, "probation-stage-smoketest"), join(cleanRoot, "Temp", "probation-stage-smoketest"), binStage, ...binShorts];
    try {
      // the bin directory exists and is private before the run, as an earlier install leaves it: the run then reaches the planted names
      runDriver("finally-prep", "New-ProtectedDirectory $BinDir; 'CASE-OK'", { ok: true, phrase: "CASE-OK" });
      mkdirSync(join(cleanRoot, "Temp"), { recursive: true });
      for (const dir of planted) {
        mkdirSync(dir);
        if (binShorts.includes(dir)) for (const f of ["a", "b"]) { writeFileSync(join(dir, f), "keep"); own(join(dir, f)); }
        else if (dir !== binStage || posix) symlinkSync(victim, join(dir, "j"), process.platform === "win32" ? "junction" : undefined);
        if (dir.startsWith(binDir)) own(dir);
      }
      const survives = (why) => {
        assert.ok(existsSync(join(victim, "sentinel.txt")), `${why}: the target of a planted link survives the finally (security-6-7)`);
        for (const dir of planted) assert.ok(existsSync(dir), `${why}: a stage directory this run did not create is left alone: ${dir} (security-6-7)`);
        assert.ok(binShorts.every((d) => existsSync(join(d, "a")) && existsSync(join(d, "b"))), `${why}: a <BinDir>\\s that holds two files is kept, not taken for a leftover (code-review-9-5)`);
      };
      // (a) the system Temp as the host has it: it is the stage root where it passes, the bin directory where it does not (win32: C:\Windows\Temp on a hosted runner)
      reset();
      runDriver("finally", null, { ok: false, phrase: "already exists", fullArgs: full });
      survives("finally");
      // (b) the bin-directory fallback, forced: the Temp is loosened on win32, the verdict stubbed elsewhere
      reset();
      const loose = join(cleanRoot, "Temp");
      if (!posix) for (const argv of [["/setowner", "*S-1-5-32-544"], ["/grant", "*S-1-5-32-545:(OI)(CI)(DC)"]]) assert.equal(spawnSync("icacls", [loose, ...argv]).status, 0, "finally-bindir: the Temp is loosened");
      const stubs = posix ? `function Get-StageParentRisk { 'forced' }\nfunction Assert-Trusted {}\nfunction Get-DaclViolation { $null }\n${NPD}` : "";
      const out = runDriver("finally-bindir", null, { ok: false, phrase: "already exists", fullArgs: full, stubs, sysroot: cleanRoot });
      assert.ok(out.includes("cannot hold the private copy"), `finally-bindir: the run took the bin-directory fallback (${out})`);
      survives("finally-bindir");
    } finally {
      for (const dir of planted) {   // remove the link itself (cmd rmdir never follows a junction), then the directory
        if (posix) rmSync(join(dir, "j"), { force: true }); else if (existsSync(join(dir, "j"))) spawnSync("cmd", ["/c", "rmdir", join(dir, "j")]);
        rmSync(dir, { recursive: true, force: true });
      }
      rmSync(binDir, { recursive: true, force: true }); rmSync(cleanRoot, { recursive: true, force: true });
    }
    if (posix) {
      // the stage this run makes is under SystemRoot\Temp, not TEMP, and the finally removes it (no Get-Acl off Windows: the run ends at the DACL check)
      reset();
      const out = runDriver("stage", null, { ok: false, phrase: "Get-Acl", fullArgs: full });
      const first = readLog().split("\n").filter(Boolean)[0] ?? "";
      assert.ok(first.startsWith(join(sysroot, "Temp", "probation-stage-")), `the stage is under SystemRoot\\Temp, not TEMP: ${first} ${out}`);
      assert.deepEqual(readdirSync(join(sysroot, "Temp")), [], `the finally removed the stage it made: ${out}`);
    }
  }

  // security-7-1, security-7-3: the stage goes under the system Temp only when nobody else can list it or rename entries in it or above it;
  // otherwise under the protected bin directory, which is removed again when this run made it only for the stage. Off Windows the verdict
  // is a stub (control flow); on win32 it is the real ACL of a Temp the test loosens.
  {
    const bin = join(scratch, "probation.exe");
    // stage-listable-generic (win32): GENERIC_READ in the list mask (security-8-2); icacls may store (GR) as specific rights, then it is a guard
    for (const [name, grant] of [["stage-loose", "(OI)(CI)(DC)"], ["stage-listable", "(OI)(CI)(RX)"], ...(posix ? [] : [["stage-listable-generic", "(OI)(CI)(GR)"]])]) {
      reset();
      const root = join(scratch, `sysroot-${name}`); mkdirSync(join(root, "Temp"), { recursive: true });
      let code = "Assert-PackageHashes; \"STAGE=$script:StageDir\"";
      if (posix) code = `function Get-StageParentRisk { 'forced' }; ${code}`;
      else for (const argv of [["/setowner", "*S-1-5-32-544"], ["/grant", `*S-1-5-32-545:${grant}`]]) assert.equal(spawnSync("icacls", [join(root, "Temp"), ...argv]).status, 0, `${name}: the Temp is loosened`);
      const out = runDriver(name, code, { ok: true, phrase: `STAGE=${join(scratch, "bin", "s")}`, sysroot: root });
      assert.ok(stageIs(out, join(scratch, "bin", "s")), `${name}: under the bin directory the stage is <bin>${sep}s (code-review-9-5): ${out}`);
      assert.ok(out.includes("cannot hold the private copy") && out.includes(posix ? "forced" : "S-1-5-32-545"), `${name}: the fallback says why (${out})`);
      assert.ok(!out.includes(`STAGE=${join(root, "Temp")}`), `${name}: nothing is staged in the loosened Temp (${out})`);
      rmSync(join(scratch, "bin"), { recursive: true, force: true });
    }
    // a package that does not verify leaves no bin directory made only for the stage (guard: the finally removes it)
    reset();
    const root = join(scratch, "sysroot-refused"); mkdirSync(join(root, "Temp"), { recursive: true });
    const stubs = posix ? `function Get-StageParentRisk { 'forced' }\nfunction Assert-Trusted {}\nfunction Get-DaclViolation { $null }\n${NPD}` : "";
    if (!posix) for (const argv of [["/setowner", "*S-1-5-32-544"], ["/grant", "*S-1-5-32-545:(OI)(CI)(DC)"]]) assert.equal(spawnSync("icacls", [join(root, "Temp"), ...argv]).status, 0, "the Temp is loosened");
    const out = runDriver("stage-fallback-refused", null, { ok: false, phrase: "has no SHA256SUMS", fullArgs: ["install", "-ConfigDir", join(scratch, "none"), "-BinDir", join(scratch, "bin2"), "-Binary", bin], stubs, sysroot: root });
    assert.ok(out.includes("cannot hold the private copy"), `the refused run still stages in the bin directory (${out})`);
    assert.ok(!existsSync(join(scratch, "bin2")), "a bin directory made only for the stage is removed again by the finally");
    if (posix) assert.ok(readLog().split("\n").some((c) => c.startsWith(`${join(scratch, "bin2", "s")} `)), "the stage is made private under the bin directory, as <bin>/s (code-review-9-5)");
  }

  // code-review-9-5, security-10-2: under the bin directory the stage takes the first free name of s, s0 ... s9 (its copy is never longer than the
  // <BinDir>\<leaf>.new every install writes), so a -BinDir that fits MAX_PATH for the install fits for the stage. Nothing is deleted before the
  // stage's own pin is open; a <BinDir>\s a stopped run left is then removed only when the bin directory checks out again under that pin and
  // s holds nothing but one plain file named like the binary (code-review-10-4); anything else is kept and named in a warning.
  {
    const bin = join(scratch, "bin"), s = join(bin, "s"), s0 = join(bin, "s0");
    const root = join(scratch, "sysroot-short"); mkdirSync(join(root, "Temp"), { recursive: true });
    const force = "function Get-StageParentRisk { 'forced' }; ";
    const stageCode = `${force}Assert-PackageHashes; "STAGE=$script:StageDir"`;
    // a private <bin>\s holding the named files, each owned by the Administrators as an install leaves them
    const plantS = (files) => `New-ProtectedDirectory '${bin}'; New-PrivateDirectory '${s}'; ${files.map((f) => `[IO.File]::WriteAllText('${join(s, f)}', 'x'); Set-FileOwner '${join(s, f)}'`).join("; ")}; `;
    const victim = join(scratch, "victim-s"); mkdirSync(victim); writeFileSync(join(victim, "probation.exe"), "keep");
    // stage-short
    let out = runDriver("stage-short", stageCode, { ok: true, phrase: "STAGE=", sysroot: root });
    assert.ok(stageIs(out, s), `stage-short: STAGE is ${s} (${out})`);
    rmSync(bin, { recursive: true, force: true });
    // stage-leftover: run 1 removes a private <bin>\s that holds one probation.exe, after the pin, and stages as s0; run 1b (no plant) reuses the name s
    out = runDriver("stage-leftover", `${force}${plantS(["probation.exe"])}Assert-PackageHashes; "STAGE=$script:StageDir"`, { ok: true, phrase: `Removed ${s}`, sysroot: root });
    assert.ok(stageIs(out, s0) && !existsSync(s), `stage-leftover: the leftover is removed under the pin and the stage is s0 (${out})`);
    out = runDriver("stage-leftover-reuse", stageCode, { ok: true, phrase: "STAGE=", sysroot: root });
    assert.ok(stageIs(out, s), `stage-leftover-reuse: with no leftover the name s is used again (${out})`);
    rmSync(bin, { recursive: true, force: true });
    // stage-leftover-two: two files are not a leftover of this installer: both are kept and the stage takes s0
    out = runDriver("stage-leftover-two", `${force}${plantS(["probation.exe", "other"])}Assert-PackageHashes; "STAGE=$script:StageDir"`, { ok: true, phrase: `left ${s} in place`, sysroot: root });
    assert.ok(stageIs(out, s0) && existsSync(join(s, "other")) && existsSync(join(s, "probation.exe")) && !out.includes(`Removed ${s}`), `stage-leftover-two: a leftover that holds two files is kept (${out})`);
    rmSync(bin, { recursive: true, force: true });
    // stage-leftover-foreign (code-review-10-4): a file that is not named like the binary is the operator's, never deleted
    out = runDriver("stage-leftover-foreign", `${force}${plantS(["note.txt"])}Assert-PackageHashes; "STAGE=$script:StageDir"`, { ok: true, phrase: `left ${s} in place`, sysroot: root });
    assert.ok(stageIs(out, s0) && existsSync(join(s, "note.txt")) && !out.includes(`Removed ${s}`), `stage-leftover-foreign: another file's name is kept (${out})`);
    rmSync(bin, { recursive: true, force: true });
    // stage-leftover-link (code-review-10-2): <bin>\s is a link to a directory holding a probation.exe: the target survives. Off Windows the trust
    // checks are stubs, so only the reparse guard stands between the link and the delete. On win32 Get-DaclViolation refuses a link below the bin directory first.
    const link = `New-Item -ItemType ${posix ? "SymbolicLink" : "Junction"} -Path '${s}' -Target '${victim}' | Out-Null; `;
    out = runDriver("stage-leftover-link", `${force}New-ProtectedDirectory '${bin}'; ${link}Assert-PackageHashes; "STAGE=$script:StageDir"`, posix ? { ok: true, phrase: `STAGE=${s0}`, sysroot: root } : { ok: false, phrase: "is a link", sysroot: root });
    assert.ok(existsSync(join(victim, "probation.exe")) && !out.includes(`Removed ${s}`), `stage-leftover-link: the target of a linked <bin>\\s survives (${out})`);
    if (!posix) spawnSync("cmd", ["/c", "rmdir", s]); else rmSync(s, { force: true });
    rmSync(bin, { recursive: true, force: true });
    // stage-leftover-swapped (security-10-2): the bin directory stops being private once the stage exists (a swapped BinDir): the leftover stays
    const swapped = posix
      ? `function Get-DaclViolation([string]$Path) { if ($Path -eq '${bin}' -and (Test-Path -LiteralPath '${s0}')) { "$Path grants access to S-1-5-32-545" } }\n`
      : `$realNew = \${function:New-PrivateDirectory}\nfunction script:New-PrivateDirectory([string]$Path) { & $realNew $Path; if ([IO.Path]::GetFileName($Path) -eq 's0') { icacls '${bin}' /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null } }\n`;
    out = runDriver("stage-leftover-swapped", `${force}${plantS(["probation.exe"])}${swapped}Assert-PackageHashes; "STAGE=$script:StageDir"`, { ok: true, phrase: `left ${s} in place`, sysroot: root });
    assert.ok(stageIs(out, s0) && existsSync(join(s, "probation.exe")) && !out.includes(`Removed ${s}`), `stage-leftover-swapped: a bin directory that is no longer private deletes nothing (${out})`);
    rmSync(bin, { recursive: true, force: true });
    // stage-names-full: s and s0 ... s9 all exist (two files each): the guid name is used and every file is kept
    const names = ["s", ...Array.from({ length: 10 }, (_, i) => `s${i}`)];
    const plantAll = `New-ProtectedDirectory '${bin}'; foreach ($n in @(${names.map((n) => `'${n}'`).join(",")})) { $d = Join-Path '${bin}' $n; New-PrivateDirectory $d; foreach ($f in @('probation.exe', 'other')) { $p = Join-Path $d $f; [IO.File]::WriteAllText($p, 'x'); Set-FileOwner $p } }; `;
    out = runDriver("stage-names-full", `${force}${plantAll}Assert-PackageHashes; "STAGE=$script:StageDir"`, { ok: true, phrase: `STAGE=${join(bin, "probation-stage-")}`, sysroot: root });
    assert.ok(names.every((n) => existsSync(join(bin, n, "probation.exe")) && existsSync(join(bin, n, "other"))), `stage-names-full: every planted file is kept (${out})`);
    rmSync(bin, { recursive: true, force: true });
    rmSync(victim, { recursive: true, force: true });
    // stage-long-bindir (win32, Windows PowerShell 5.1): a -BinDir of 230 characters installed at 4655c53 (its longest path is 248); the stage may not refuse it,
    // with no leftover and after a stopped run left <BinDir>\s with two files (stage-long-bindir-leftover: the stage is s0, still short).
    // Red at 82c7c9e: the stage directory <BinDir>\probation-stage-<32 hex> is 279 characters and CreateDirectoryW fails (error 206, "The filename or extension is too long").
    // The driver makes its own -ConfigDir (Add-Record writes the install record there), apart from the <scratch>\cfg the other cases share (code-review-10-1).
    if (!posix) {
      let long = join(scratch, "long");
      for (let rest = 230 - long.length; rest > 0;) { const take = rest > 62 ? 60 : rest - 1; long = join(long, "d".repeat(take)); rest -= take + 1; }
      assert.equal(long.length, 230, "stage-long-bindir: the bin directory is 230 characters");
      const cfgLong = join(scratch, "cfg-long");
      const fullArgs = ["install", "-ConfigDir", cfgLong, "-DataDir", join(scratch, "data"), "-LogDir", join(scratch, "log"), "-BinDir", long, "-Binary", join(scratch, "probation.exe"), "-NoVerify"];
      for (const [name, plant, stageName] of [["stage-long-bindir", "", "s"], ["stage-long-bindir-leftover", `New-PrivateDirectory '${join(long, "s")}'; foreach ($f in @('probation.exe', 'other')) { $p = Join-Path '${join(long, "s")}' $f; [IO.File]::WriteAllText($p, 'x'); Set-FileOwner $p }; `, "s0"]]) {
        try {
          // after Install-BinaryFiles the two calls Test-Config makes on the bin directory (security-10-1) run over the 230-character path
          out = runDriver(name, `${force}New-ProtectedDirectory '${cfgLong}'; New-ProtectedDirectory '${long}'; ${plant}Assert-PackageHashes; $script:Verified = $true; Install-BinaryFiles; "STAGE=$script:StageDir"; Assert-Trusted '${long}'; "V=[$(Get-DaclViolation '${long}')]"; $script:StagePin.Dispose()`, { ok: true, phrase: `STAGE=${long}\\${stageName}`, sysroot: root, fullArgs });
          assert.ok(stageIs(out, join(long, stageName)) && out.includes("V=[]"), `${name}: the stage is <BinDir>\\${stageName} and the bin directory checks out (${out})`);
          assert.ok(existsSync(join(long, "probation.exe")), `${name}: the binary is installed into the 230-character directory`);
        } finally { rmSync(join(scratch, "long"), { recursive: true, force: true }); rmSync(cfgLong, { recursive: true, force: true }); }
      }
    }
    // stage-temp-bindir (POSIX): a -BinDir equal to the system Temp: no fallback, so the short names do not apply and a planted <Temp>\s is never touched
    if (posix) {
      const victim2 = join(scratch, "victim-temp"); mkdirSync(victim2); writeFileSync(join(victim2, "probation.exe"), "keep");
      const temp = join(root, "Temp");
      const args = ["install", "-ConfigDir", join(scratch, "none"), "-BinDir", temp, "-Binary", join(scratch, "probation.exe"), "-NoVerify"];
      const clean = () => { for (const e of readdirSync(temp)) rmSync(join(temp, e), { recursive: true, force: true }); };
      try {
        out = runDriver("stage-temp-bindir", `Assert-PackageHashes; "STAGE=$script:StageDir"`, { ok: true, phrase: `STAGE=${join(temp, "probation-stage-")}`, sysroot: root, fullArgs: args });
        assert.ok(!stageIs(out, join(temp, "s")), `stage-temp-bindir: the system Temp stages under the guid name, not s (${out})`);
        clean();
        symlinkSync(victim2, join(temp, "s"));
        out = runDriver("stage-temp-bindir-link", `Assert-PackageHashes; "STAGE=$script:StageDir"`, { ok: true, phrase: `STAGE=${join(temp, "probation-stage-")}`, sysroot: root, fullArgs: args });
        assert.ok(existsSync(join(victim2, "probation.exe")), `stage-temp-bindir-link: the target of a planted <Temp>\\s survives (${out})`);
      } finally { clean(); rmSync(victim2, { recursive: true, force: true }); }
    }
  }

  // code-review-9-3: with no SystemRoot there is no system Temp; the copy is made under the bin directory, never in a user's TEMP (POSIX only: on
  // win32 a process without SystemRoot cannot Add-Type or Get-FileHash, 8dd7b58).
  if (posix) {
    const out = runDriver("no-systemroot", `Assert-PackageHashes; "STAGE=$script:StageDir"`, { ok: true, phrase: "SystemRoot is not set", sysroot: false, extra: "Remove-Item Env:\\SystemRoot\n" });
    assert.ok(stageIs(out, join(scratch, "bin", "s")), `no-systemroot: the stage is under the bin directory (${out})`);
    assert.deepEqual(readdirSync(scratch).filter((e) => e.startsWith("probation-stage-")), [], `no-systemroot: nothing is staged in TMPDIR (${out})`);
    rmSync(join(scratch, "bin"), { recursive: true, force: true });
  }

  // security-9-1, security-10-1: Test-Config runs the installed binary elevated, so it holds that file open, re-checks its hash and, under that pin,
  // checks the directory it loads libraries from (a bin directory replaced since the install, with the genuine bytes in it, never runs).
  {
    const f = join(scratch, posix ? "tc-stub" : "tc-where.exe");
    if (posix) { writeFileSync(f, "#!/bin/sh\nexit 0\n"); chmodSync(f, 0o755); } else copyFileSync(join(sysroot, "System32", "where.exe"), f);
    const swapped = runDriver("test-config-swapped", `$script:Installed = '${f}'; $script:StagedHash = ('0' * 64); Test-Config '${f}'; 'RAN'`, { ok: false, phrase: "no longer holds the verified bytes" });
    assert.ok(!swapped.includes("RAN"), `test-config-swapped: the swapped binary is not run (${swapped})`);
    // control: the verified hash lets it run (win32: where.exe itself rejects the config, which is past the new checks). A private directory, as an installed binary has.
    const hash = createHash("sha256").update(readFileSync(f)).digest("hex");
    const setup = (dir, g) => (posix ? "" : `New-ProtectedDirectory '${dir}'; Copy-Item -LiteralPath '${f}' -Destination '${g}'; Set-FileOwner '${g}'; `);
    const home = join(scratch, "tc"), g = posix ? f : join(home, "tc-where.exe");
    const ctl = runDriver("test-config-verified", `${setup(home, g)}$script:Installed = '${g}'; $script:StagedHash = '${hash}'; Test-Config '${g}'; 'RAN'`, posix ? { ok: true, phrase: "RAN" } : { ok: false, phrase: "rejects" });
    assert.ok(!ctl.includes("no longer holds") && !ctl.includes("is not private"), `test-config-verified: the verified bytes in a private directory pass the checks (${ctl})`);
    // test-config-dir-open: the bytes match and the directory is not private: refused, and the binary did not run
    const open = join(scratch, "tcopen"), ran = join(scratch, "tcopen.ran");
    let code;
    if (posix) {
      mkdirSync(open); writeFileSync(join(open, "tc-stub"), `#!/bin/sh\n: > '${ran}'\nexit 0\n`); chmodSync(join(open, "tc-stub"), 0o755);
      code = `function Get-DaclViolation([string]$Path) { if ($Path -eq '${open}') { "$Path grants access to S-1-5-32-545" } }; $script:Installed = '${join(open, "tc-stub")}'; $script:StagedHash = '${createHash("sha256").update(readFileSync(join(open, "tc-stub"))).digest("hex")}'; Test-Config '${join(open, "tc-stub")}'; 'RAN'`;
    } else {
      const h = join(open, "tc-where.exe");
      code = `${setup(open, h)}icacls '${open}' /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null; $script:Installed = '${h}'; $script:StagedHash = '${hash}'; Test-Config '${h}'; 'RAN'`;
    }
    const refused = runDriver("test-config-dir-open", code, { ok: false, phrase: "is not private" });
    assert.ok(!refused.includes("RAN") && !refused.includes("rejects") && !existsSync(ran), `test-config-dir-open: a directory that is not private never runs the binary elevated (${refused})`);
  }

  // security-9-1: a directory another account can rename or delete is said, not refused (it installs today).
  if (posix) {
    const pre = join(scratch, "warn-pre"); mkdirSync(pre);
    const fresh = join(scratch, "warn-fresh");
    const out = runDriver("replaceable-warned-posix", `function Get-StageParentRisk([string]$P, [switch]$RenameOnly) { "$P lets S-1-5-32-545 list or rename entries" }; New-ProtectedDirectory '${pre}'; New-ProtectedDirectory '${fresh}'; 'CASE-OK'`, { ok: true, phrase: "CASE-OK" });
    assert.ok(out.includes(`${pre} can be replaced by another account after this install`) && out.includes(`${scratch} can be replaced by another account after this install`), `an existing directory and the parent of a new one are warned about, not refused (${out})`);
  } else {
    // replaceable-warned (win32): <s>\loose is owned by the Administrators and Users may modify it, so Users can rename what is in it
    const loose = join(scratch, "loose"); mkdirSync(loose);
    for (const argv of [["/setowner", "*S-1-5-32-544"], ["/grant", "*S-1-5-32-545:(OI)(CI)M"]]) assert.equal(spawnSync("icacls", [loose, ...argv]).status, 0, "replaceable-warned: loose is loosened");
    const pre = join(loose, "pre");
    const out = runDriver("replaceable-warned", `New-ProtectedDirectory '${join(loose, "new")}'; New-Item -ItemType Directory '${pre}' | Out-Null; icacls '${pre}' /setowner *S-1-5-32-544 | Out-Null; New-ProtectedDirectory '${pre}'; "V1=$(Get-DaclViolation '${join(loose, "new")}')"; "V2=$(Get-DaclViolation '${pre}')"; 'CASE-OK'`, { ok: true, phrase: "CASE-OK" });
    assert.ok(out.includes(`${loose} can be replaced by another account after this install`) && out.includes(`${pre} can be replaced by another account after this install`) && out.includes("S-1-5-32-545"), `replaceable-warned: both directories are named with the account (${out})`);
    assert.ok(out.includes("V1= ") && out.includes("V2= "), `replaceable-warned: both end private (${out})`);
  }

  // stage-default (win32 only): the REAL, unmodified %SystemRoot%\Temp. Which location the runner gets is a fact to record, not to hard-code:
  // the location is compared with an independent reading of the same ACLs (Get-Acl, written separately from Get-StageParentRisk).
  if (!posix) {
    const real = join(sysroot, "Temp");
    const reading = spawnSync(shell, [...prefix, "-Command", `$ok = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'); $why = $null; $first = $true
$dir = Get-Item -LiteralPath '${real}' -Force
while ($dir -and -not $why) {
  $need = 0x10000 + 0x40 + 0x40000 + 0x80000 + 0x10000000; if ($first) { $need += 1 + 0x80000000 }   # ListDirectory and GENERIC_READ, as the installer's list mask (security-8-2)
  if ($dir.Attributes -band 0x400) { $why = "$($dir.FullName) is a link" }
  $acl = Get-Acl -LiteralPath $dir.FullName
  $o = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if (-not $why -and $o -notin $ok) { $why = "$($dir.FullName) is owned by $o" }
  foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($why -or $r.AccessControlType -ne 'Allow' -or [int]$r.PropagationFlags -band 2) { continue }
    $sid = $r.IdentityReference.Value
    $bits = [int64]$r.FileSystemRights
    if ($sid -notin $ok -and ($bits -band $need)) { $why = "$($dir.FullName) lets $sid list or rename entries (rights $($r.FileSystemRights))" }
  }
  $first = $false; $dir = $dir.Parent
}
if ($why) { "bindir $why" } else { 'systemtemp' }`], { encoding: "utf8" });
    assert.equal(reading.status, 0, `the independent reading of ${real} ran (${reading.stdout}${reading.stderr})`);
    const expected = flat(reading).trim();
    const left = (dir) => (existsSync(dir) ? readdirSync(dir).filter((e) => e.startsWith("probation-stage-") || (dir !== real && e === "s")) : []);
    const before = left(real);
    // (a) the install path works: the stage is made, and the notice names the location only when it is not the system Temp
    const out = runDriver("stage-default", "Assert-PackageHashes; \"STAGE=$script:StageDir\"", { ok: true, phrase: "STAGE=" });
    const notices = out.match(/cannot hold the private copy/g) ?? [];
    const inTemp = out.includes(`STAGE=${real}\\probation-stage-`);
    const inBin = stageIs(out, `${join(scratch, "bin")}\\s`);
    assert.ok(inTemp !== inBin && notices.length === (inBin ? 1 : 0), `exactly one location, and one notice only for the bin directory (${out})`);
    const why = /cannot hold the private copy of \S+ \((.*?)\): it is made under/.exec(out)?.[1] ?? "";
    console.log(`STAGE-DEFAULT=${inTemp ? "systemtemp" : "bindir"} ${why || "the system Temp passes"}`);
    assert.equal(inTemp ? "systemtemp" : "bindir", expected.split(" ")[0], `the location agrees with the independent reading (${expected}; installer: ${why})`);
    for (const d of [real, join(scratch, "bin")]) for (const e of left(d)) if (!before.includes(e)) { rmSync(join(d, e), { recursive: true, force: true }); }
    rmSync(join(scratch, "bin"), { recursive: true, force: true });
    // (b) a refused install through the whole script leaves no stage, and no bin directory made only for it
    const refused = runDriver("stage-default-refused", null, { ok: false, phrase: "has no SHA256SUMS", fullArgs: ["install", "-ConfigDir", join(scratch, "none"), "-BinDir", join(scratch, "bin3"), "-Binary", join(scratch, "probation.exe")] });
    assert.deepEqual(left(real).filter((e) => !before.includes(e)), [], `the refused run left no stage in ${real} (${refused})`);
    assert.ok(!existsSync(join(scratch, "bin3")), `the refused run left no bin directory (${refused})`);
  }

  // code-review-9-6 (hosted run 46722846520, win32 job 142912671801): an ACE whose name cannot be translated back to a SID (C:\Program Files carries
  // "APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES") made `IdentityReference.Translate` throw inside the round-9 warning, so a default install ended.
  // The rules are read as SIDs and an unknown one is judged by its rights, never an error.
  // win32 case "acl-untranslatable-sid", red at 7a6dec9: exit 1, "Exception calling "Translate" with "1" argument(s): "Some or all identity references could not be translated.""
  {
    const fn = (name) => new RegExp(`function ${name}[\\s\\S]*?\\n}\\n`).exec(original)[0];
    if (posix) {
      const dir = join(scratch, "untranslatable"); mkdirSync(dir);
      const head = `${fn("Get-StageParentRisk")}${fn("Write-ReplaceableWarning")}${fn("Get-DaclViolation")}
function New-Rule([string]$Sid, $Rights) {
  $id = New-Object psobject -Property @{ Value = $Sid }
  $id | Add-Member ScriptMethod Translate { throw 'Some or all identity references could not be translated.' }
  New-Object psobject -Property @{ IdentityReference = $id; AccessControlType = 'Allow'; PropagationFlags = [Security.AccessControl.PropagationFlags]::None; FileSystemRights = $Rights }
}
function Get-Acl { param([string]$LiteralPath)
  $o = New-Object psobject -Property @{ Access = $script:Rules }
  $o | Add-Member ScriptMethod GetOwner { param($t) New-Object psobject -Property @{ Value = 'S-1-5-18' } }
  $o | Add-Member ScriptMethod GetAccessRules { param($a, $b, $t) $this.Access }
  $o
}
`;
      const stub = `${head}$pkg = New-Rule 'S-1-15-2-1' ([Security.AccessControl.FileSystemRights]::ReadAndExecute)
$users = New-Rule 'S-1-5-32-545' ([Security.AccessControl.FileSystemRights]::Delete)
$script:Rules = @($pkg)
"R1=$(Get-StageParentRisk '${dir}' -RenameOnly)"
"R3=$(Get-DaclViolation '${dir}')"
$script:Rules = @($pkg, $users)
"R2=$(Get-StageParentRisk '${dir}' -RenameOnly)"
Write-ReplaceableWarning '${dir}'
'CASE-OK'`;
      const out = runDriver("acl-untranslatable-sid", stub, { ok: true, phrase: "CASE-OK" });
      assert.ok(out.includes("R1= R3="), `acl-untranslatable-sid: an unreadable name with no delete or rename right is no risk (${out})`);
      assert.ok(out.includes("grants access to S-1-15-2-1"), `acl-untranslatable-sid: the private-directory check names the SID it cannot place (${out})`);
      assert.ok(out.includes("R2=") && out.includes("lets S-1-5-32-545 list or rename entries"), `acl-untranslatable-sid: a real delete right is still found beside it (${out})`);
      assert.ok(out.includes(`${dir} can be replaced by another account after this install`), `acl-untranslatable-sid: and still warned about (${out})`);
      // code-review-10-3: this install's own service account (Modify on the data and log directories) is not "another account" in the advisory warning
      const dirW = join(scratch, "untranslatable-w"); mkdirSync(dirW);
      const own = runDriver("service-sid-not-warned", `${head}$modify = [Security.AccessControl.FileSystemRights]::Modify
$svc = Get-ServiceSid $Name
$script:Rules = @(New-Rule $svc $modify)
"S1=$(Get-StageParentRisk '${dir}' -RenameOnly)"
"S2=$(Get-StageParentRisk '${dir}')"
Write-ReplaceableWarning '${dirW}'
$script:Rules = @((New-Rule $svc $modify), (New-Rule 'S-1-5-32-545' ([Security.AccessControl.FileSystemRights]::Delete)))
"S3=$(Get-StageParentRisk '${dir}' -RenameOnly)"
'CASE-OK'`, { ok: true, phrase: "CASE-OK" });
      assert.ok(own.includes("S1= S2=") && !own.includes(`${dirW} can be replaced`), `service-sid-not-warned: the service's own account is not named by the advisory check or warned about (${own})`);
      assert.ok(own.includes(`S2=${dir} lets S-1-5-80-`) && own.includes(`S3=${dir} lets S-1-5-32-545`), `service-sid-not-warned: the stage-parent check still names it, and another account still shows beside it (${own})`);
    } else {
      const out = runDriver("acl-untranslatable-sid", `foreach ($p in @($env:ProgramFiles, $env:ProgramData)) { "R=$(Get-StageParentRisk $p -RenameOnly)"; Write-ReplaceableWarning $p }; 'CASE-OK'`, { ok: true, phrase: "CASE-OK" });
      assert.ok(!out.includes("could not be translated"), `acl-untranslatable-sid: the default directories are read without a translation error (${out})`);
    }
  }

  // code-review-7-4: the stage refusals no longer tell the operator to move TMP and TEMP, which does not move the stage.
  {
    const two = join(scratch, "two"); mkdirSync(two); writeFileSync(join(two, "a"), "x"); writeFileSync(join(two, "b"), "x");
    const out = runDriver("stage-two-files", `Assert-PrivateStage '${two}'; 'CASE-OK'`, { ok: false, phrase: "another account wrote into it" });
    assert.ok(!out.includes("TMP and TEMP"), `no TMP/TEMP remedy (${out})`);
  }

  // security-7-2: a file another account creates before the DACL is final keeps its owner, so Set-PrivateAcl looks again after /inheritance:r.
  // The hook plants it right after /reset, inside the window; the planted file stands in for one of another account (win32: an explicit Users ACE).
  for (const [name, preCreated] of [["window-existing", true], ["window-new", false]]) {
    const dir = join(scratch, name);
    if (preCreated) { mkdirSync(dir); if (!posix) assert.equal(spawnSync("icacls", [dir, "/setowner", "*S-1-5-32-544"]).status, 0, `${name} is owned by the Administrators`); }
    const stub = posix ? "function Get-DaclViolation([string]$Path) { if (Test-Path -LiteralPath (Join-Path $Path 'planted.txt')) { \"$Path\\planted.txt is owned by S-1-5-21-1\" } }\n" : "";
    const plant = posix ? "" : "; icacls (Join-Path $P 'planted.txt') /grant '*S-1-5-32-545:R' | Out-Null";
    // window-existing: right after /reset, inside Set-PrivateAcl's window. window-new: right after the directory was created (New-PrivateDirectory),
    // the only window a new directory has left (security-8-1).
    const hook = preCreated
      ? `$real = \${function:Invoke-Native}\nfunction script:Invoke-Native([string]$File, [string[]]$Arguments) { & $real $File $Arguments; $P = $Arguments[0]; if ($Arguments -contains '/reset' -and $P -like '*window-*') { Set-Content -LiteralPath (Join-Path $P 'planted.txt') x${plant} } }`
      : `$realNew = \${function:New-PrivateDirectory}\nfunction script:New-PrivateDirectory([string]$Path) { & $realNew $Path; $P = $Path; if ($P -like '*window-*') { Set-Content -LiteralPath (Join-Path $P 'planted.txt') x${plant} } }`;
    const out = runDriver(name, `${stub}${hook}\nNew-ProtectedDirectory '${dir}'; 'CASE-OK'`, { ok: false, phrase: "changed while it was being protected" });
    assert.ok(out.includes("planted.txt") && !out.includes("CASE-OK"), `${name}: the refusal names the file (${out})`);
  }

  // RC2-1 (evidence/slice-25.md:174): the release-marker refusals, observed through the whole script. The package is the scratch directory
  // (the script sits beside probation.exe, so the binary is the shipped one), with SHA256SUMS listing it. Unmarked: refused unless -DevPackage.
  // Marked: a missing gh, cosign or bundle refuses unless -NoVerify. gh and cosign are fakes that succeed, so only the bundle is missing.
  // POSIX-run: the fake icacls and the stubbed trust checks; win32-run: the real ones, and .cmd fakes for gh and cosign (hosted: pending (coordinator dispatch)).
  {
    reset();
    const pkgBin = join(scratch, "probation.exe"); writeFileSync(pkgBin, "package bytes");
    const sums = join(scratch, "SHA256SUMS"), marker = join(scratch, "RELEASE-PACKAGE");
    writeFileSync(sums, `${createHash("sha256").update("package bytes").digest("hex")}  probation.exe\n`);
    const root = join(scratch, "sysroot-marker"); mkdirSync(join(root, "Temp"), { recursive: true });
    const stubs = posix ? `function Get-StageParentRisk { $null }\nfunction Assert-Trusted {}\nfunction Get-DaclViolation { $null }\n${NPD}` : "";
    const fakes = join(scratch, "fakebin-verify"); mkdirSync(fakes);
    for (const tool of ["gh", "cosign"]) {
      if (posix) { writeFileSync(join(fakes, tool), "#!/bin/sh\nexit 0\n"); chmodSync(join(fakes, tool), 0o755); }
      else writeFileSync(join(fakes, `${tool}.cmd`), "@exit /b 0\r\n");
    }
    const withFakes = `$env:PATH = '${fakes}${posix ? ":" : ";"}' + $env:PATH\n`;
    const run = (name, extraArgs, { ok, phrase, fake }) => {
      const dirs = ["cfg-m", "data-m", "log-m", "bin-m"].map((d) => join(scratch, d));
      const out = runDriver(name, null, { ok, phrase, stubs, sysroot: root, extra: fake ? withFakes : "", fullArgs: ["install", "-ConfigDir", dirs[0], "-DataDir", dirs[1], "-LogDir", dirs[2], "-BinDir", dirs[3], "-Binary", pkgBin, ...extraArgs] });
      return { out, dirs };
    };
    const nothingWritten = (name, dirs) => {
      for (const d of dirs) assert.ok(!existsSync(d), `${name}: ${d} was not created`);
      assert.deepEqual(readdirSync(join(root, "Temp")), [], `${name}: no stage is left in the system Temp`);
    };
    try {
      // (a) no marker, no -DevPackage: refused before any directory, config or service record exists
      let r = run("marker-missing", [], { ok: false, phrase: "has no RELEASE-PACKAGE marker, so it is not a release package and its provenance cannot be verified: pass -DevPackage to install a build you made yourself anyway" });
      nothingWritten("marker-missing", r.dirs);
      assert.ok(!r.out.includes("Installed service"), `marker-missing: no install went on (${r.out})`);
      // the same package with -DevPackage gets past the marker, with the loud warning (the hosted-only tail is not asserted)
      r = run("marker-dev-package", ["-DevPackage"], { ok: false, phrase: "is not marked as a release (-DevPackage): it is installed without a provenance guarantee", fake: true });
      assert.ok(!r.out.includes("RELEASE-PACKAGE marker, so it is not"), `marker-dev-package: the marker refusal is gone (${r.out})`);
      // (b) the marker but no cosign bundle: refused; -NoVerify proceeds with the DISABLED warning
      writeFileSync(marker, "");
      r = run("bundle-missing", [], { ok: false, phrase: "this is a release package and its cosign bundle is missing", fake: true });
      assert.ok(r.out.includes("download probation-<version>-<target>.sigstore.json, or pass -NoVerify"), `bundle-missing: names the way out (${r.out})`);
      nothingWritten("bundle-missing", r.dirs);
      r = run("bundle-missing-noverify", ["-NoVerify"], { ok: false, phrase: "verification of", fake: true });
      assert.ok(r.out.includes("is DISABLED (-NoVerify): its hashes, attestation and signature are NOT checked"), `bundle-missing-noverify: the DISABLED warning (${r.out})`);
      assert.ok(!r.out.includes("cosign bundle is missing"), `bundle-missing-noverify: the bundle refusal is skipped (${r.out})`);
    } finally {
      for (const f of [sums, marker]) rmSync(f, { force: true });
      for (const d of ["cfg-m", "data-m", "log-m", "bin-m", "fakebin-verify"]) rmSync(join(scratch, d), { recursive: true, force: true });
    }
  }

  // Windows only: the ACL effects of security-6-8 and security-6-10, with the real icacls and Get-Acl.
  if (!posix) {
    const owner = `icacls '${scratch}' /setowner *S-1-5-32-544 | Out-Null\n`;
    const acl = (extra) => `icacls $d /setowner *S-1-5-32-544 /T | Out-Null; icacls $d /reset /T | Out-Null; icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' ${extra} | Out-Null\n`;
    const stage = (name, extra, ok, phrase) => {
      const d = join(scratch, name); mkdirSync(d); writeFileSync(join(d, "probation.exe"), "x");
      return runDriver(name, `${owner}$d = '${d}'\n${acl(extra)}Assert-PrivateStage $d; 'CASE-OK'`, { ok, phrase });
    };
    assert.ok(stage("creator-owner", "'*S-1-3-0:(OI)(CI)F'", false, "is not private").includes("S-1-3-0"), "the stage refuses CREATOR OWNER (security-6-8)");
    assert.ok(stage("service-sid", '"*$(Get-ServiceSid $Name):(OI)(CI)F"', false, "is not private").includes("S-1-5-80-"), "the stage refuses a service SID (security-6-8)");
    stage("only-private", "", true, "CASE-OK");
    // security-8-1: the stage is private from creation. Temp carries an INHERIT-ONLY Users grant, which Get-StageParentRisk rightly does not
    // count (it does not apply to Temp) but which a directory made with New-Item would inherit as an effective grant until the first icacls.
    // The verdict is forced (the ancestors of the runner's scratch are not trusted ones); the subject is the stage's birth. Red at a7187cb: BIRTH-OPEN.
    {
      const root = join(scratch, "sysroot-io"); mkdirSync(join(root, "Temp"), { recursive: true });
      assert.equal(spawnSync("icacls", [join(root, "Temp"), "/grant", "*S-1-5-32-545:(OI)(CI)(IO)M"]).status, 0, "stage-inherit-only: Temp gets an inherit-only Users grant");
      const users = "$_.IdentityReference.Value -eq 'S-1-5-32-545'";
      const out = runDriver("stage-inherit-only", `function Get-StageParentRisk { $null }\n$real = \${function:Invoke-Native}\nfunction script:Invoke-Native([string]$File, [string[]]$Arguments) { if ($Arguments[0] -like '*probation-stage-*' -and @((Get-Acl -LiteralPath $Arguments[0]).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { ${users} }).Count -gt 0) { 'BIRTH-OPEN' }; & $real $File $Arguments }\nAssert-PackageHashes; "STAGE=$script:StageDir"; if ($v = Get-DaclViolation $script:StageDir @('S-1-5-18','S-1-5-32-544')) { "OPEN $v" }`, { ok: true, phrase: `STAGE=${join(root, "Temp", "probation-stage-")}`, sysroot: root });
      assert.ok(!out.includes("BIRTH-OPEN") && !out.includes("OPEN "), `the stage never carried the inherited Users grant (security-8-1): ${out}`);
    }
    // security-8-1: New-PrivateDirectory makes the directory with its final descriptor and refuses an existing one
    {
      const x = join(scratch, "sysroot-io", "Temp", "private-x");
      const out = runDriver("private-at-creation", `New-PrivateDirectory '${x}'; "V=$(Get-DaclViolation '${x}' @('S-1-5-18','S-1-5-32-544'))"; try { New-PrivateDirectory '${x}'; 'TWICE-OK' } catch { "EXISTS $($_.Exception.Message)" }`, { ok: true, phrase: "EXISTS" });
      assert.ok(out.includes("V= EXISTS") && out.includes("already exists") && !out.includes("TWICE-OK"), `private from creation, and an existing path is an error (security-8-1): ${out}`);
    }
    // security-8-3: the staged copy is held open, so NTFS refuses to rename the stage or a directory above it (the runner is an administrator,
    // so only the open file can stop the rename). Red at a7187cb: MOVED.
    {
      const anc = join(scratch, "anc"), moved = join(scratch, "anc-moved");
      try {
        runDriver("stage-pinned", `function Get-StageParentRisk { 'forced' }; Assert-PackageHashes; try { Rename-Item -LiteralPath '${anc}' -NewName 'anc-moved' -ErrorAction Stop; 'MOVED' } catch { "PINNED $($_.Exception.Message)" }`, { ok: true, phrase: "PINNED", fullArgs: ["install", "-ConfigDir", join(scratch, "cfg"), "-DataDir", join(scratch, "data"), "-LogDir", join(scratch, "log"), "-BinDir", join(anc, "bin"), "-Binary", join(scratch, "probation.exe"), "-NoVerify"] });
        assert.ok(!existsSync(moved), "the directory above the stage was not renamed while the copy was held (security-8-3)");
      } finally {
        if (existsSync(moved)) renameSync(moved, anc);
        rmSync(anc, { recursive: true, force: true });
      }
    }
    runDriver("explicit-ace", `${owner}$d = '${join(scratch, "pre-win")}'; New-Item -ItemType Directory $d | Out-Null; icacls $d /setowner *S-1-5-32-544 | Out-Null; icacls $d /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null; New-ProtectedDirectory $d; if ($v = Get-DaclViolation $d) { "STILL-OPEN $v" } else { 'CASE-OK' }`, { ok: true, phrase: "CASE-OK" });
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
console.log("install-service-ps1.test: ok");
