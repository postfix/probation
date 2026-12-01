// Runs the real scripts/install-service.ps1 (a text-patched COPY of it) under PowerShell, so the refusals that need no Windows service
// manager are observed, not grepped (security-5-1: a finally that read an unset variable made every uninstall exit 1).
// The copy loses the Test-Admin line and gets a Get-ServiceOrNull that finds no service; the product script is not touched.
// Windows PowerShell 5.1 (powershell.exe) on win32, pwsh elsewhere. A missing shell FAILS: the native-clients lanes all ship one.
// node tests/e2e/native/install-service-ps1.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import os from "node:os";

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
  const cases = [
    ["uninstall", ["uninstall", "-ConfigDir", none], "no install record"],
    ["install -NoVerify with no binary", ["install", "-ConfigDir", none, "-Binary", missing, "-NoVerify"], "no probation binary at"],
    ["upgrade with nothing installed", ["upgrade", "-ConfigDir", none, "-Binary", missing], "nothing to upgrade"],
  ];
  for (const [what, args, phrase] of cases) {
    const r = spawnSync(shell, [...prefix, "-File", script, ...args], { env, encoding: "utf8", timeout: 120_000 });
    assert.ok(!r.error, `${shell} started (${r.error?.message}): the native-clients lanes must have it`);
    // pwsh wraps and colours error text: compare one line, without escapes
    const out = `${r.stdout}${r.stderr}`.replace(/\x1b\[[0-9;]*m/g, "").replace(/\s+/g, " ");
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
  const pre = posix ? `$env:PATH = '${fakebin}:' + $env:PATH; $env:SystemRoot = '${sysroot}'\n` : "";
  // Off Windows nothing can call Get-Acl: the trust checks are stubs and the control flow around them is what runs.
  const fakeTrust = posix ? "function Assert-Trusted {}\nfunction Get-StageParentRisk { $null }\nfunction Get-DaclViolation { $null }\n" : "";
  const flat = (r) => `${r.stdout}${r.stderr}`.replace(/\x1b\[[0-9;]*m/g, "").replace(/\s+/g, " ");
  const withPre = (text, extra = "") => text.replace("Set-StrictMode -Version Latest\n", `Set-StrictMode -Version Latest\n${pre}${extra}`);
  const GUID = "[guid]::NewGuid().ToString('N')";
  assert.ok(original.includes(GUID), "the stage name is still made from a guid, patched here to a known name");
  // code === null: the whole patched script runs (its try/finally included), with the stage named probation-stage-smoketest
  // stubs (full runs only): functions put before `# ---- actions`; sysroot: SystemRoot for this run, on every platform
  const runDriver = (name, code, { ok, phrase, fullArgs, stubs = posix ? "function Get-StageParentRisk { $null }\n" : "", sysroot: root }) => {
    const file = join(scratch, `driver-${name}.ps1`);
    const setRoot = root ? `$env:SystemRoot = '${root}'\n` : "";
    writeFileSync(file, code === null ? withPre(patched.replace(GUID, "'smoketest'").replace("# ---- actions", `${stubs}# ---- actions`), setRoot) : `${withPre(original.slice(0, cut), setRoot)}\n${fakeTrust}& {\n${code}\n}\n`);
    const args = fullArgs ?? ["install", "-ConfigDir", join(scratch, "cfg"), "-DataDir", join(scratch, "data"), "-LogDir", join(scratch, "log"), "-BinDir", join(scratch, "bin"), "-Binary", join(scratch, "probation.exe"), "-NoVerify"];
    const r = spawnSync(shell, [...prefix, "-File", file, ...args], { env, encoding: "utf8", timeout: 120_000 });
    assert.ok(!r.error, `${name}: ${shell} started (${r.error?.message})`);
    const out = flat(r);
    assert.ok(!out.includes("cannot be retrieved"), `${name}: no unset-variable error (${out})`);
    assert.equal(r.status === 0, ok, `${name}: exit ${r.status} (${out})`);
    assert.ok(out.includes(phrase), `${name}: says "${phrase}" (${out})`);
    return out;
  };
  const readLog = () => (posix ? readFileSync(log, "utf8") : "");
  const reset = () => { if (posix) writeFileSync(log, ""); };

  // security-6-9: bytes that are not the verified ones never reach the target, and nothing is left behind.
  {
    const a = join(scratch, "probation.exe"); writeFileSync(a, "not the verified bytes");
    runDriver("hash-mismatch", `New-ProtectedDirectory $BinDir; $script:Verified = $true; $script:Staged = '${a}'; $script:StagedHash = ('0' * 64); Install-BinaryFiles; 'CASE-OK'`, { ok: false, phrase: "does not hold the verified bytes" });
    assert.ok(!existsSync(join(scratch, "bin", "probation.exe")) && !existsSync(join(scratch, "bin", "probation.exe.new")), "a mismatching copy reaches neither the target nor leaves .new (security-6-9)");
  }

  // code-review-7-2: the check BEFORE the rename is what keeps an existing target's bytes: the post-rename removal would delete it.
  {
    const old = join(scratch, "bin", "probation.exe");
    const a = join(scratch, "probation.exe");
    runDriver("hash-mismatch-existing", `New-ProtectedDirectory $BinDir; [IO.File]::WriteAllText('${old}', 'old bytes'); $Action = 'upgrade'; $script:Verified = $true; $script:Staged = '${a}'; $script:StagedHash = ('0' * 64); Install-BinaryFiles; 'CASE-OK'`, { ok: false, phrase: "probation.exe.new does not hold the verified bytes" });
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
    runDriver("protected-dir", `New-ProtectedDirectory '${existing}'; New-ProtectedDirectory '${fresh}'; 'CASE-OK'`, { ok: true, phrase: "CASE-OK" });
    const calls = readLog().split("\n").filter(Boolean);
    for (const dir of posix ? [existing, fresh] : []) {   // the calls are recorded only by the fake icacls; on win32 the explicit-ace case below shows the effect
      const mine = calls.filter((c) => c.startsWith(`${dir} `));
      const at = (flag) => mine.findIndex((c) => c.includes(flag));
      assert.ok(at("/setowner") === 0 && at("/reset") === 1 && at("/inheritance:r") === 2, `${dir}: setowner, reset, then inheritance:r (security-6-10): ${mine.join(" | ")}`);
    }
  }

  // security-6-7: the stage is made under %SystemRoot%\Temp, not TEMP, and the finally leaves none behind. Where icacls is the fake the
  // run ends at the DACL check (no Get-Acl off Windows); the stage path is read from the icacls calls.
  {
    reset();
    const bin = join(scratch, "probation.exe");
    const victim = join(scratch, "victim"); mkdirSync(victim); writeFileSync(join(victim, "sentinel.txt"), "keep");
    const full = ["install", "-ConfigDir", join(scratch, "none"), "-Binary", bin, "-NoVerify"];
    // a directory this run did not create is never removed, and a link planted inside it is not followed (Windows PowerShell 5.1's -Recurse would).
    // Planted in EVERY root the script could stage in, on every platform, so a script that stages elsewhere is red for this reason (code-review-7-1);
    // the cleanup runs whatever fails, so a persistent host does not stop the next run at mkdirSync (code-review-7-5).
    const roots = [join(sysroot, "Temp"), scratch];
    const planted = (root) => join(root, "probation-stage-smoketest");
    try {
      for (const root of roots) { mkdirSync(planted(root)); symlinkSync(victim, join(planted(root), "j"), process.platform === "win32" ? "junction" : undefined); }
      runDriver("finally", null, { ok: false, phrase: "probation-stage-smoketest", fullArgs: full });
      assert.ok(existsSync(join(victim, "sentinel.txt")), "the target of a planted link survives the finally (security-6-7)");
      for (const root of roots) assert.ok(existsSync(planted(root)), `a stage directory this run did not create is left alone: ${root} (security-6-7)`);
    } finally {
      for (const root of roots) {   // remove the link itself (cmd rmdir never follows a junction), then the directory
        if (posix) rmSync(join(planted(root), "j"), { force: true }); else spawnSync("cmd", ["/c", "rmdir", join(planted(root), "j")]);
        rmSync(planted(root), { recursive: true, force: true });
      }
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
    for (const [name, grant] of [["stage-loose", "(OI)(CI)(DC)"], ["stage-listable", "(OI)(CI)(RX)"]]) {
      reset();
      const root = join(scratch, `sysroot-${name}`); mkdirSync(join(root, "Temp"), { recursive: true });
      let code = "Assert-PackageHashes; \"STAGE=$script:StageDir\"";
      if (posix) code = `function Get-StageParentRisk { 'forced' }; ${code}`;
      else for (const argv of [["/setowner", "*S-1-5-32-544"], ["/grant", `*S-1-5-32-545:${grant}`]]) assert.equal(spawnSync("icacls", [join(root, "Temp"), ...argv]).status, 0, `${name}: the Temp is loosened`);
      const out = runDriver(name, code, { ok: true, phrase: `STAGE=${join(scratch, "bin", "probation-stage-")}`, sysroot: root });
      assert.ok(out.includes("cannot hold the private copy") && out.includes(posix ? "forced" : "S-1-5-32-545"), `${name}: the fallback says why (${out})`);
      assert.ok(!out.includes(`STAGE=${join(root, "Temp")}`), `${name}: nothing is staged in the loosened Temp (${out})`);
      rmSync(join(scratch, "bin"), { recursive: true, force: true });
    }
    // a package that does not verify leaves no bin directory made only for the stage (guard: the finally removes it)
    reset();
    const root = join(scratch, "sysroot-refused"); mkdirSync(join(root, "Temp"), { recursive: true });
    const stubs = posix ? "function Get-StageParentRisk { 'forced' }\nfunction Assert-Trusted {}\nfunction Get-DaclViolation { $null }\n" : "";
    if (!posix) for (const argv of [["/setowner", "*S-1-5-32-544"], ["/grant", "*S-1-5-32-545:(OI)(CI)(DC)"]]) assert.equal(spawnSync("icacls", [join(root, "Temp"), ...argv]).status, 0, "the Temp is loosened");
    const out = runDriver("stage-fallback-refused", null, { ok: false, phrase: "has no SHA256SUMS", fullArgs: ["install", "-ConfigDir", join(scratch, "none"), "-BinDir", join(scratch, "bin2"), "-Binary", bin], stubs, sysroot: root });
    assert.ok(out.includes("cannot hold the private copy"), `the refused run still stages in the bin directory (${out})`);
    assert.ok(!existsSync(join(scratch, "bin2")), "a bin directory made only for the stage is removed again by the finally");
    if (posix) assert.ok(readLog().split("\n").some((c) => c.startsWith(join(scratch, "bin2", "probation-stage-"))), "the stage is made private under the bin directory");
  }

  // stage-default (win32 only): the REAL, unmodified %SystemRoot%\Temp. Which location the runner gets is a fact to record, not to hard-code:
  // the location is compared with an independent reading of the same ACLs (Get-Acl, written separately from Get-StageParentRisk).
  if (!posix) {
    const real = join(sysroot, "Temp");
    const reading = spawnSync(shell, [...prefix, "-Command", `$ok = @('S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'); $why = $null; $first = $true
$dir = Get-Item -LiteralPath '${real}' -Force
while ($dir -and -not $why) {
  $need = 0x10000 + 0x40 + 0x40000 + 0x80000 + 0x10000000; if ($first) { $need += 1 }
  if ($dir.Attributes -band 0x400) { $why = "$($dir.FullName) is a link" }
  $acl = Get-Acl -LiteralPath $dir.FullName
  $o = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if (-not $why -and $o -notin $ok) { $why = "$($dir.FullName) is owned by $o" }
  foreach ($r in $acl.Access) {
    if ($why -or $r.AccessControlType -ne 'Allow' -or [int]$r.PropagationFlags -band 2) { continue }
    $sid = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    $bits = [int64]$r.FileSystemRights
    if ($sid -notin $ok -and ($bits -band $need)) { $why = "$($dir.FullName) lets $sid list or rename entries (rights $($r.FileSystemRights))" }
  }
  $first = $false; $dir = $dir.Parent
}
if ($why) { "bindir $why" } else { 'systemtemp' }`], { encoding: "utf8" });
    assert.equal(reading.status, 0, `the independent reading of ${real} ran (${reading.stdout}${reading.stderr})`);
    const expected = flat(reading).trim();
    const left = (dir) => (existsSync(dir) ? readdirSync(dir).filter((e) => e.startsWith("probation-stage-")) : []);
    const before = left(real);
    // (a) the install path works: the stage is made, and the notice names the location only when it is not the system Temp
    const out = runDriver("stage-default", "Assert-PackageHashes; \"STAGE=$script:StageDir\"", { ok: true, phrase: "STAGE=" });
    const notices = out.match(/cannot hold the private copy/g) ?? [];
    const inTemp = out.includes(`STAGE=${real}\\probation-stage-`);
    const inBin = out.includes(`STAGE=${join(scratch, "bin")}\\probation-stage-`);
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
    const plant = posix ? "" : "; icacls (Join-Path $Arguments[0] 'planted.txt') /grant '*S-1-5-32-545:R' | Out-Null";
    const out = runDriver(name, `${stub}$real = \${function:Invoke-Native}\nfunction script:Invoke-Native([string]$File, [string[]]$Arguments) { & $real $File $Arguments; if ($Arguments -contains '/reset' -and $Arguments[0] -like '*window-*') { Set-Content -LiteralPath (Join-Path $Arguments[0] 'planted.txt') x${plant} } }\nNew-ProtectedDirectory '${dir}'; 'CASE-OK'`, { ok: false, phrase: "changed while it was being protected" });
    assert.ok(out.includes("planted.txt") && !out.includes("CASE-OK"), `${name}: the refusal names the file (${out})`);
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
    runDriver("explicit-ace", `${owner}$d = '${join(scratch, "pre-win")}'; New-Item -ItemType Directory $d | Out-Null; icacls $d /setowner *S-1-5-32-544 | Out-Null; icacls $d /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null; New-ProtectedDirectory $d; if ($v = Get-DaclViolation $d) { "STILL-OPEN $v" } else { 'CASE-OK' }`, { ok: true, phrase: "CASE-OK" });
  }
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
console.log("install-service-ps1.test: ok");
