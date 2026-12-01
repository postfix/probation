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
  const fakeTrust = posix ? "function Assert-Trusted {}\n" : "";
  const flat = (r) => `${r.stdout}${r.stderr}`.replace(/\x1b\[[0-9;]*m/g, "").replace(/\s+/g, " ");
  const withPre = (text) => text.replace("Set-StrictMode -Version Latest\n", `Set-StrictMode -Version Latest\n${pre}`);
  const GUID = "[guid]::NewGuid().ToString('N')";
  assert.ok(original.includes(GUID), "the stage name is still made from a guid, patched here to a known name");
  // code === null: the whole patched script runs (its try/finally included), with the stage named probation-stage-smoketest
  const runDriver = (name, code, { ok, phrase, fullArgs }) => {
    const file = join(scratch, `driver-${name}.ps1`);
    writeFileSync(file, code === null ? withPre(patched.replace(GUID, "'smoketest'")) : `${withPre(original.slice(0, cut))}\n${fakeTrust}& {\n${code}\n}\n`);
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
    // a directory this run did not create is never removed, and a link planted inside it is not followed (Windows PowerShell 5.1's -Recurse would)
    for (const root of posix ? [join(sysroot, "Temp")] : [join(sysroot, "Temp"), scratch]) {
      const planted = join(root, "probation-stage-smoketest"); mkdirSync(planted); symlinkSync(victim, join(planted, "j"), process.platform === "win32" ? "junction" : undefined);
    }
    runDriver("finally", null, { ok: false, phrase: "probation-stage-smoketest", fullArgs: full });
    assert.ok(existsSync(join(victim, "sentinel.txt")), "the target of a planted link survives the finally (security-6-7)");
    assert.ok(existsSync(join(sysroot, "Temp", "probation-stage-smoketest")), "a stage directory this run did not create is left alone (security-6-7)");
    for (const root of posix ? [join(sysroot, "Temp")] : [join(sysroot, "Temp"), scratch]) {   // remove the link itself (cmd rmdir never follows a junction), then the directory
      const planted = join(root, "probation-stage-smoketest");
      if (posix) rmSync(join(planted, "j"), { force: true }); else spawnSync("cmd", ["/c", "rmdir", join(planted, "j")]);
      rmSync(planted, { recursive: true, force: true });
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
