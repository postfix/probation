// Runs the real scripts/install-service.ps1 (a text-patched COPY of it) under PowerShell, so the refusals that need no Windows service
// manager are observed, not grepped (security-5-1: a finally that read an unset variable made every uninstall exit 1).
// The copy loses the Test-Admin line and gets a Get-ServiceOrNull that finds no service; the product script is not touched.
// Windows PowerShell 5.1 (powershell.exe) on win32, pwsh elsewhere. A missing shell FAILS: the native-clients lanes all ship one.
// node tests/e2e/native/install-service-ps1.test.mjs
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
console.log("install-service-ps1.test: ok");
