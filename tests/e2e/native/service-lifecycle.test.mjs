// Row 25: the command lines the native lifecycle driver issues on each OS, the parsers of what the service managers print, and
// the static contract of the Windows installer script (which only a Windows runner can execute). Runs on every host.
// node tests/e2e/native/service-lifecycle.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { commands, failurePolicyProblems, installVerifyFlags, noStartFlag, parseLaunchctl, parseScQuery, serviceSid } from "./service-lifecycle.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const dirs = { config: "/c", data: "/d", log: "/l", bin: "/b" };
const base = { script: "/s/install-service.sh", binary: "/b/probation", dirs, name: "pf" };

// Linux, system scope: systemctl, the script's flags in one place.
const sys = commands({ platform: "linux", scope: "system", ...base });
assert.deepEqual(sys.stop, ["systemctl", "stop", "pf.service"]);
assert.deepEqual(sys.restart, ["systemctl", "restart", "pf.service"]);
assert.deepEqual(sys.mainPid, ["systemctl", "show", "-p", "MainPID", "--value", "pf.service"]);
assert.deepEqual(sys.install(["--no-start"]).slice(0, 5), ["bash", "/s/install-service.sh", "install", "--scope", "system"]);
assert.ok(sys.install().join(" ").includes("--config-dir /c --data-dir /d --log-dir /l --bin-dir /b"));
assert.deepEqual(sys.kill(42), ["kill", "-KILL", "42"]);
// The hosted lanes install a package built (and attested by native-service.yml) in CI, with the installer's FULL verification: no
// --no-verify. A CI package carries no RELEASE-PACKAGE marker (it is not a release), so the installer is told it is a dev package, and
// the signer workflow of its attestation is named. A release package and a build from the tree get no extra flag, except that a build from
// the tree on Windows (no SHA256SUMS) needs -NoVerify.
// The installer refuses any signer workflow other than release.yml without the commit the attestation was built from (security-1-2).
const SIGNER = ".github/workflows/native-service.yml";
const SHA = "0123456789abcdef0123456789abcdef01234567";
assert.deepEqual(installVerifyFlags({ platform: "linux", packageDir: "/p", release: false, signerWorkflow: SIGNER, sourceDigest: SHA }), ["--dev-package", "--signer-workflow", SIGNER, "--source-digest", SHA]);
assert.deepEqual(installVerifyFlags({ platform: "darwin", packageDir: "/p", release: false, signerWorkflow: SIGNER, sourceDigest: SHA }), ["--dev-package", "--signer-workflow", SIGNER, "--source-digest", SHA]);
assert.deepEqual(installVerifyFlags({ platform: "win32", packageDir: "/p", release: false, signerWorkflow: SIGNER, sourceDigest: SHA }), ["-DevPackage", "-SignerWorkflow", SIGNER, "-SourceDigest", SHA]);
assert.throws(() => installVerifyFlags({ platform: "linux", packageDir: "/p", release: false, signerWorkflow: SIGNER }), /source digest/, "a signer workflow without the commit it was built from is refused before the installer runs");
assert.throws(() => installVerifyFlags({ platform: "win32", packageDir: "/p", release: false, signerWorkflow: SIGNER, sourceDigest: "abc" }), /source digest/);
assert.deepEqual(installVerifyFlags({ platform: "linux", packageDir: "/p", release: true }), []);
assert.deepEqual(installVerifyFlags({ platform: "win32", packageDir: "/p", release: true }), []);
assert.deepEqual(installVerifyFlags({ platform: "win32", packageDir: undefined }), ["-NoVerify"]);
assert.deepEqual(installVerifyFlags({ platform: "linux", packageDir: undefined }), []);
for (const platform of ["linux", "darwin", "win32"]) {
  assert.ok(!installVerifyFlags({ platform, packageDir: "/p", release: false, signerWorkflow: SIGNER, sourceDigest: SHA }).some((f) => /no-?verify|allow-unverified/i.test(f)), `${platform}: a package keeps the full verification`);
}
// install-service.ps1 declares [switch]$NoStart; a `--no-start` there is a parameter-binding error.
assert.equal(noStartFlag("win32"), "-NoStart");
assert.equal(noStartFlag("linux"), "--no-start");
assert.equal(noStartFlag("darwin"), "--no-start");
// Linux, user scope: the same through the user manager.
const usr = commands({ platform: "linux", scope: "user", ...base });
assert.deepEqual(usr.stop, ["systemctl", "--user", "stop", "pf.service"]);
assert.deepEqual(usr.isActive, ["systemctl", "--user", "is-active", "pf.service"]);
assert.ok(usr.install().includes("user"));

// macOS: a deliberate stop unloads the job; the domain follows the scope.
const mac = commands({ platform: "darwin", scope: "system", ...base });
assert.deepEqual(mac.stop, ["launchctl", "bootout", "system/com.postfix.pf"]);
assert.deepEqual(mac.start("/Library/LaunchDaemons/com.postfix.pf.plist"), ["launchctl", "bootstrap", "system", "/Library/LaunchDaemons/com.postfix.pf.plist"]);
assert.deepEqual(mac.print, ["launchctl", "print", "system/com.postfix.pf"]);
assert.deepEqual(commands({ platform: "darwin", scope: "user", uid: 501, ...base }).stop, ["launchctl", "bootout", "gui/501/com.postfix.pf"]);

// Windows: PowerShell wrappers around the script and the service control manager.
const win = commands({ platform: "win32", scope: "system", ...base, script: "C:\\s\\install-service.ps1" });
assert.equal(win.install()[0], "powershell.exe");
assert.ok(win.install().includes("-File") && win.install().includes("-ConfigDir") && win.install().includes("-Binary"));
assert.ok(!win.uninstall().includes("-Binary"), "an uninstall needs no binary");
assert.match(win.stop.at(-1), /Stop-Service -Name pf -Force/);
assert.deepEqual(win.query, ["sc.exe", "queryex", "pf"]);
assert.deepEqual(win.kill(7), ["taskkill", "/F", "/PID", "7"]);
assert.throws(() => commands({ platform: "plan9", ...base }), /no service manager/);

// What the managers print.
assert.deepEqual(parseLaunchctl("state = running\n\tpid = 812\n\truns = 3\n\tlast exit code = 75\n"), { pid: 812, runs: 3, lastExit: 75 });
assert.deepEqual(parseLaunchctl("state = waiting\n"), { pid: null, runs: null, lastExit: null });
assert.deepEqual(parseScQuery("        STATE              : 4  RUNNING\n        PID                : 4321\n"), { state: "RUNNING", pid: 4321 });
assert.deepEqual(parseScQuery("        STATE              : 1  STOPPED\n        PID                : 0\n"), { state: "STOPPED", pid: 0 });
const qfailure = "[SC] QueryServiceConfig2 SUCCESS\nSERVICE_NAME: Probation\n        RESET_PERIOD (in seconds)    : 86400\n        FAILURE_ACTIONS              : RESTART -- Delay = 5000 milliseconds.\n                                       RESTART -- Delay = 5000 milliseconds.\n                                       RESTART -- Delay = 60000 milliseconds.\n";
assert.deepEqual(failurePolicyProblems(qfailure), []);
assert.equal(failurePolicyProblems(qfailure.replace("5000", "1000")).length, 1, "a wrong delay is reported");
assert.equal(failurePolicyProblems("nothing").length, 2);

// The Windows installer's contract, read from the script (it runs only on a Windows runner).
const ps1 = readFileSync(join(here, "../../../scripts/install-service.ps1"), "utf8");
for (const needle of [
  "NT SERVICE\\$Name",                                  // virtual account, no stored password
  "restart/5000/restart/5000/restart/60000",             // 5 s restart delay
  "'reset=', '86400'",
  "ChangeServiceConfig2W",                               // 45 s allowance by the documented API, not a registry value
  "Set-PreshutdownTimeout 45000",
  "'failureflag', $Name, '0'",                           // only a crash-style end restarts it; a reported stop does not
  "icacls",
  "service --config",                                    // the SCM entry point
]) assert.ok(ps1.includes(needle), `install-service.ps1 has ${needle}`);
const install = ps1.slice(ps1.indexOf("'install' {"), ps1.indexOf("'upgrade' {"));
assert.ok(install.indexOf("Test-Config $BinPath") < install.indexOf("Register-Service"), "the configuration is validated before the service is registered");
assert.ok(install.indexOf("Register-Service") < install.indexOf("Set-ServiceAcls"), "the service account exists before ACLs name it");
assert.ok(install.indexOf("New-ProtectedDirectory $dir") < install.indexOf("New-ConfigIfAbsent"), "the directories are created and protected before any file is written");
assert.ok(install.indexOf("Set-ServiceAcls") < install.indexOf("-StartupType Automatic"), "the service becomes automatic only after its ACLs are in place");
assert.ok(install.includes("Invoke-InstallRollback"), "a failed install removes what it created");
assert.match(ps1, /New-Service[^\n]*-StartupType Disabled/, "registered Disabled, never as an automatic LocalSystem service");
assert.match(ps1, /sc\.exe @\('config', \$Name, 'obj=', \$Account\)/, "the virtual account is set at registration");
assert.ok(ps1.includes("Assert-Trusted $ConfigFile") && ps1.includes("GetOwner([Security.Principal.SecurityIdentifier])") && ps1.includes("S-1-5-32-544") && !/Owner -notmatch/.test(ps1), "an existing config.toml must be owned by SYSTEM or Administrators, compared as SIDs not names");
assert.ok(ps1.includes("Get-DaclViolation") && ps1.includes("An empty directory is ours to take over completely") && ps1.includes("it is not this installer's"), "a pre-existing directory is reset when empty and refused when its ACL is not private");
const verify = ps1.slice(ps1.indexOf("function Assert-PackageHashes"), ps1.indexOf("function Install-BinaryFiles"));
assert.ok(verify.includes("has no SHA256SUMS, so the files cannot be verified") && verify.includes("-NoVerify") && verify.includes("DISABLED"), "no SHA256SUMS refuses unless -NoVerify, which warns");
assert.ok(verify.includes("--signer-workflow") && verify.includes("--repo $repo") && verify.includes("--certificate-oidc-issuer https://token.actions.githubusercontent.com") && verify.includes("--certificate-identity-regexp") && verify.includes("--bundle $bundle"), "gh and cosign are pinned to the repository, the workflow, the issuer and the bundle");
assert.ok(verify.includes("$SourceDigest") && verify.includes("--source-digest") && verify.includes("Verified the attestation of") && !verify.includes("Verified the release attestation") && ps1.includes("needs -SourceDigest SHA"), "the Windows installer pins the source commit of another workflow's attestation and names the workflow it verified");
assert.ok(verify.includes("this is a release package and gh is not installed") && verify.includes("this is a release package and cosign is not installed") && verify.includes("its cosign bundle is missing"), "a release package refuses without gh, cosign or a bundle");
assert.ok(upgradeBlock().includes("Assert-PackageHashes"), "an upgrade verifies before touching anything");
assert.ok(install.indexOf("Assert-PackageHashes") < install.indexOf("New-ProtectedDirectory $dir"), "the package is verified before any directory or file is created");
assert.ok(ps1.includes("-DevPackage") && ps1.includes("has no RELEASE-PACKAGE marker, so it is not a release package"), "a package without the release marker needs -DevPackage");
assert.ok(ps1.includes("[IO.Path]::GetFullPath($Binary) -ieq") && ps1.includes("compared canonically"), "the shipped binary is recognized however its path is spelled");
assert.ok(ps1.includes("Get-ChildItem -LiteralPath $Path -Recurse -Force") && ps1.includes("anywhere below is refused outright"), "a pre-existing directory is judged with everything under it");
assert.ok(!ps1.includes("*> $null") && ps1.includes("2>$null | Out-Null"), "no PowerShell 7-only redirection of all streams");
assert.ok(ps1.includes('"^https://github\\.com/"') && ps1.includes("@refs/tags/v[0-9]+"), "the cosign identity is anchored and escaped");
assert.ok(ps1.includes("$SignerWorkflow -cne '.github/workflows/release.yml'") && !ps1.includes("$SignerWorkflow -ne") && ps1.includes("(?-i:\\.github/workflows/"), "the release-workflow comparison and the workflow pattern are case-sensitive (security-2-3)");
assert.ok(ps1.includes("--cert-identity-regex") && ps1.includes("refs/tags/v[0-9]+") && !ps1.includes("refs/tags/.+"), "the release identity is bound to a v<semver> tag in gh and cosign (security-2-3)");
assert.ok(verify.includes("if ($SourceDigest) { Die"), "a pinned -SourceDigest is refused when gh is missing (security-2-4)");
assert.ok(verify.includes("if ($SourceDigest) { $pinArgs += @('--source-digest', $SourceDigest)"), "an explicit -SourceDigest is passed with the release workflow too (code-review-3-1)");
// security-3-3: the full release identity of the ps1, anchored at the end.
const PS1_IDENTITY_TAIL = '"/\\.github/workflows/release\\.yml@refs/tags/v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$"';
assert.ok(ps1.includes(PS1_IDENTITY_TAIL), "the ps1 release identity is the full v<semver> literal, anchored at the end (security-3-3)");
assert.ok(ps1.includes('$releaseIdentity = "^https://github\\.com/" + [regex]::Escape($repo).Replace("\\/", "/") + ' + PS1_IDENTITY_TAIL), "the ps1 release identity escapes the repository with [regex]::Escape (security-4-4)");
assert.ok(verify.includes('; the pin -SourceDigest $SourceDigest is NOT checked'), "-NoVerify names an ignored -SourceDigest (security-4-3)");
assert.ok(!verify.includes("of probation.exe") && verify.includes('Say "Verified the attestation of $Binary ($pinned)"') && verify.includes('Say "Verified the cosign signature of $Binary"'), "the ps1 verify messages name the binary that was checked (code-review-4-3)");
// security-4-5: one private copy is hashed, verified, checked and installed.
assert.ok(verify.includes("[IO.File]::Open($script:Staged, [IO.FileMode]::CreateNew") && !verify.includes('Copy-Item -LiteralPath $Binary') && verify.includes("& gh attestation verify $script:Staged") && verify.includes("$script:Staged 2>$null"), "gh and cosign verify the staged copy (security-4-5)");
assert.ok(ps1.includes('$source = $script:Staged') && !ps1.includes('$source = if ($file -eq $Binary)') && upgradeBlock().includes("Test-Config $script:Staged") && !upgradeBlock().includes("Test-Config $Binary"), "the install and the upgrade's check read the staged copy (security-4-5)");
{
  const fin = ps1.slice(ps1.lastIndexOf("} finally {")).replace(/#.*$/gm, "");
  assert.ok(fin.includes("[IO.Directory]::Delete($script:StageDir, $false)") && fin.includes("Test-Reparse $script:StageDir") && !fin.includes("-Recurse"), "the staged copy is removed at the end, never recursively and never through a link (security-4-5, security-6-7)");
  const iTemp = verify.indexOf("$temp = $script:SystemTemp");
  assert.ok(ps1.includes("$script:SystemTemp = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'Temp' }"), "the system Temp is read once, at the top, from SystemRoot (8dd7b58: a fake SystemRoot broke Add-Type and Get-FileHash on win32)");
  assert.ok(iTemp > 0 && iTemp < verify.indexOf("Get-StageParentRisk $temp") && verify.indexOf("Get-StageParentRisk $temp") < verify.indexOf("New-ProtectedDirectory $BinDir") && !ps1.includes("GetTempPath()") && verify.indexOf("$script:StageDir = $stage") > verify.indexOf("New-PrivateDirectory $stage"), "the stage is made under SystemRoot\\Temp only after Get-StageParentRisk, else under the bin directory, and StageDir is set only after New-PrivateDirectory (security-6-7, security-7-1, security-8-1); no user TEMP anywhere in the script (security-7-1, code-review-9-3)");
  const risk = ps1.slice(ps1.indexOf("function Get-StageParentRisk"), ps1.indexOf("function New-ProtectedDirectory"));
  assert.ok(risk.includes("ListDirectory -bor 0x80000000"), "the stage parent's list mask holds GENERIC_READ (security-8-2, code-review-9-2)");
  assert.ok(ps1.includes("$script:SystemTemp = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'Temp' } else { $null }") && verify.includes("if (-not $temp) { 'SystemRoot is not set' }"), "with no SystemRoot there is no system Temp and the copy goes under the bin directory (code-review-9-3)");
  assert.ok(verify.includes("Join-Path $BinDir 's'") && verify.indexOf("Join-Path $BinDir 's'") > verify.indexOf("$stage = Join-Path $temp") && verify.indexOf("Join-Path $BinDir 's'") < verify.indexOf("New-PrivateDirectory $stage"), "under the bin directory the stage is <BinDir>\\s, so its copy is shorter than the <BinDir>\\<leaf>.new every install writes (code-review-9-5)");
  const tc = ps1.slice(ps1.indexOf("function Test-Config"), ps1.indexOf("function New-ConfigIfAbsent"));
  assert.ok(tc.indexOf("Get-DaclViolation $dir") > tc.indexOf("[IO.FileShare]::Read)") && tc.indexOf("Get-DaclViolation $dir") < tc.indexOf("& $Exe check-config") && tc.includes("Assert-Trusted $dir"), "Test-Config checks the directory the installed binary loads libraries from, under the pin, before running it elevated (security-10-1)");
  assert.ok(tc.indexOf("[IO.FileShare]::Read)") > 0 && tc.indexOf("[IO.FileShare]::Read)") < tc.indexOf("& $Exe check-config") && tc.includes("$pin.Dispose()") && tc.includes("no longer holds the verified bytes") && tc.includes("$script:Installed") && ps1.includes("$script:Installed = $target"), "Test-Config holds the binary this run installed open and re-checks its hash before running it elevated (security-9-1)");
  assert.ok(verify.indexOf("[IO.Directory]::Delete($short") > verify.indexOf("$script:StagePin = ") && verify.indexOf("Get-DaclViolation $BinDir") > verify.indexOf("$script:StagePin = ") && verify.indexOf("Get-DaclViolation $BinDir") < verify.indexOf("[IO.Directory]::Delete($short"), "a leftover <BinDir>\\s is removed only under the stage pin, after the bin directory is checked again (security-10-2)");
  assert.ok(ps1.includes("$target = $BinPath"), "the verified binary is installed as the file the service runs (security-10-3)");
  const npdw = ps1.slice(ps1.indexOf("function New-ProtectedDirectory"), ps1.indexOf("function Add-Record"));
  assert.ok(npdw.indexOf("Write-ReplaceableWarning $Path") > 0 && npdw.indexOf("Write-ReplaceableWarning $Path") < npdw.indexOf("Set-PrivateAcl $Path") && npdw.includes("Write-ReplaceableWarning $parent") && ps1.includes("can be replaced by another account after this install"), "an existing directory is looked at, and warned about, before Set-PrivateAcl replaces its ACL (security-9-1)");
  assert.ok(fin.includes("$script:StagePin.Dispose()") && fin.indexOf("$script:StagePin.Dispose()") < fin.indexOf("[IO.File]::Delete($script:Staged)") && verify.includes("$script:StagePin = [IO.File]::Open($script:Staged") && verify.indexOf("$script:StagePin = ") < verify.indexOf("Set-FileOwner $script:Staged"), "the staged copy is held open from the copy until the finally disposes it, before the delete (security-8-3)");
  assert.ok(fin.includes("$script:StageMadeDirs") && fin.includes("[IO.Directory]::Delete($d, $false)"), "a bin directory made only for the stage is removed again, never recursively (security-7-1)");
}
// security-5-1: the finally reads the stage variables, so they are set before the try even when the action never stages (uninstall).
assert.ok(ps1.indexOf("$script:StageDir = $null") > 0 && ps1.indexOf("$script:StageDir = $null") < ps1.indexOf("\ntry {"), "the stage variables are set before the try whose finally reads them (security-5-1)");
// security-5-2: only the verified, staged binary is installed; no directory listing feeds the copy.
{
  const files = ps1.slice(ps1.indexOf("function Install-BinaryFiles"), ps1.indexOf("function Set-PreshutdownTimeout") > 0 ? ps1.indexOf("function Set-PreshutdownTimeout") : undefined);
  assert.ok(!files.includes("Get-PackageFiles") && files.includes("$source = $script:Staged") && files.split("Copy-Item -LiteralPath $source").length === 2, "Install-BinaryFiles installs only the staged binary (security-5-2)");
}
// security-5-4: the stage must hold exactly the one private copy, its hash is recorded, and the installed target must match it.
assert.ok(verify.includes("Assert-PrivateStage $script:StageDir") && verify.includes("$script:StagedHash = (Get-FileHash -LiteralPath $script:Staged") && verify.includes("$temp = $script:SystemTemp"), "the stage is checked for strangers and hashed, and is made under the system Temp (security-5-4)");
assert.ok(ps1.slice(ps1.indexOf("function Install-BinaryFiles")).includes("-ne $script:StagedHash"), "the installed target must hold the staged bytes (security-5-4)");
// code-review-5-3: the runtime harness (service-windows) checks that no stage directory is left after any action.
assert.ok(readFileSync(join(here, "service-lifecycle.mjs"), "utf8").includes('startsWith("probation-stage-")'), "the lifecycle harness checks for a left-over stage directory (code-review-5-3)");
// security-5-4 (service-windows run 46443406698): an ACE for the elevated user (S-1-5-21-...-500) survived `/inheritance:r /grant:r` on the stage
// (`/inheritance:r` strips only INHERITED ACEs and `/grant:r` replaces only the named SIDs), so the stage's own DACL is reset to inherited-only
// first; a refusal prints the stage's icacls listing. Only a Windows run checks the behaviour; this pins the order.
{
  // security-8-1: the stage is created with its final descriptor (CreateDirectoryW), so no inherited grant ever applies to it; Set-PrivateAcl is for existing directories
  const at = verify.indexOf("New-PrivateDirectory $stage");
  assert.ok(at > 0 && verify.slice(at).includes("Get-DaclViolation $stage") && !verify.includes("New-Item -ItemType Directory -Path $stage") && !verify.includes("Set-PrivateAcl $script:StageDir"), "the stage is made private from creation by New-PrivateDirectory and looked at again (security-5-4, security-8-1)");
  const helper = ps1.slice(ps1.indexOf("function Set-PrivateAcl"), ps1.indexOf("function Assert-PrivateStage"));
  const reset = helper.indexOf("'/reset'"), strip = helper.indexOf("'/inheritance:r'");
  assert.ok(helper.indexOf("Get-DaclViolation $Path") > helper.indexOf("'/inheritance:r'"), "Set-PrivateAcl looks at the directory again once its ACL is final (security-7-2)");
  assert.ok(helper.indexOf("'/setowner'") > 0 && helper.indexOf("'/setowner'") < reset && reset < strip, "Set-PrivateAcl sets the owner, resets every explicit ACE, then removes inheritance and adds the two grants (security-5-4, security-6-10)");
  const npd = ps1.slice(ps1.indexOf("function New-ProtectedDirectory"), ps1.indexOf("function Add-Record"));
  assert.ok(npd.split("Set-PrivateAcl $Path").length === 2 && npd.includes("New-PrivateDirectory $Path") && !npd.includes("New-Item") && !npd.includes("'/inheritance:r'"), "the existing branch of New-ProtectedDirectory uses Set-PrivateAcl once, the new branch New-PrivateDirectory, never a bare /inheritance:r (security-6-10, security-8-1)");
  const npdFn = ps1.slice(ps1.indexOf("function New-PrivateDirectory"), ps1.indexOf("function Set-PrivateAcl"));
  assert.ok(npdFn.includes("CreateDirectoryW") && npdFn.includes("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"), "New-PrivateDirectory passes the final protected descriptor to CreateDirectoryW (security-8-1)");
  const priv = ps1.slice(ps1.indexOf("function Assert-PrivateStage"), ps1.indexOf("function New-ProtectedDirectory"));
  assert.ok(priv.includes("Get-DaclViolation $Dir @('S-1-5-18', 'S-1-5-32-544')") && priv.includes("icacls $Dir (Join-Path $Dir (Split-Path -Leaf $Binary)) | Out-String"), "the stage allows SYSTEM and the Administrators only and a refusal prints its icacls listing (security-5-4, security-6-8)");
  const inst = ps1.slice(ps1.indexOf("function Install-BinaryFiles"), ps1.indexOf("function Set-PreshutdownTimeout"));
  const iNew = inst.indexOf('(Get-FileHash -LiteralPath "$target.new"');
  assert.ok(iNew > 0 && iNew < inst.indexOf("Move-Item") && inst.slice(iNew, inst.indexOf("Move-Item")).includes('Remove-Item -LiteralPath "$target.new"') && !inst.includes("foreach"), "the staged bytes are hashed beside the target before the rename and removed on a mismatch (security-6-9)");
}
// security-3-5: a -Binary outside the package is verified when pinned and said to be unchecked when not.
assert.ok(verify.includes("if (-not $shipped -and -not $SourceDigest)") && !verify.includes("if (-not $shipped) { return }"), "a pinned -Binary outside the package is verified, an unpinned one is said unchecked (security-3-5)");
assert.ok(verify.includes("elseif ($shipped) { Join-Path $Here 'probation.sigstore.json' }"), "the package's cosign bundle is the fallback only for the shipped binary (security-3-5)");
// security-3-4: the pattern accepts every SemVer 2.0 tag form of release.yml and nothing else (JavaScript, .NET and RE2 agree on these constructs).
{
  const id = new RegExp("^https://github\\.com/postfix/probation" + PS1_IDENTITY_TAIL.slice(1, -1));
  const base = "https://github.com/postfix/probation/.github/workflows/release.yml@refs/tags/";
  for (const tag of ["v1.2.3", "v1.2.3-rc.1", "v1.2.3+build.5", "v1.2.3-rc.1+build.5", "v10.20.30"]) assert.ok(id.test(base + tag), `${tag} must match`);
  for (const bad of [base + "1.2.3", base + "v1.2", base.replace("tags/", "heads/") + "main", base + "v1.2.3/extra", base + "v1.2.3+", base.replace("release.yml", "evil.yml") + "v1.2.3"]) assert.ok(!id.test(bad), `${bad} must not match`);
  const dotted = new RegExp("^https://github\\.com/a\\.b/c" + PS1_IDENTITY_TAIL.slice(1, -1));
  assert.ok(dotted.test("https://github.com/a.b/c/.github/workflows/release.yml@refs/tags/v1.2.3") && !dotted.test("https://github.com/aXb/c/.github/workflows/release.yml@refs/tags/v1.2.3"), "an escaped dot in the repository part matches only a dot (the ps1 escape itself is asserted above)");
}
assert.ok(ps1.includes("PROBATION_SERVICE_NAME"), "the key-file check is told the service name");
assert.ok(ps1.includes("is, or sits behind, a link"), "package-manager files behind a link are refused");
assert.ok(ps1.includes("ReparsePoint") && ps1.includes("is a junction or other reparse point: refusing"), "reparse points are refused");
assert.ok(ps1.includes("-PublicUrl") && ps1.includes("'https://localhost:'") && ps1.includes("'^https://"), "public_url defaults to https and -PublicUrl must be https");
assert.ok(ps1.includes("-TlsCert") && ps1.includes("tls_cert_path"), "a certificate can be named");
assert.ok(ps1.includes("SHA256SUMS") && ps1.includes("does not match SHA256SUMS") && ps1.includes("the release ships none (OpenSSL is linked in): refusing"), "the exe is hash-verified and a package that carries a library is refused (OpenSSL is linked in statically)");
assert.ok(ps1.includes('$env:PATH = "$env:SystemRoot\\System32;$env:SystemRoot"'), "check-config runs with a clean PATH");
assert.ok(ps1.includes("UTF8Encoding($false)") && !/Set-Content|Get-Content/.test(ps1.replace(/<#[\s\S]*?#>/g, "")), "files are read and written as BOM-less UTF-8 bytes, not through the ANSI cmdlets");
assert.ok(ps1.includes("Get-Command npm"), "a missing npm is a branch, not an exception");
// Uninstall removes only paths it computes itself and that the record names; it never follows a reparse point.
const uninstall = ps1.slice(ps1.indexOf("'uninstall' {"), ps1.lastIndexOf("} finally {")); // the closing finally removes the staged copy, not uninstall's files
assert.ok(uninstall.includes("$ours") && uninstall.includes("which this installer never creates: refusing it") && uninstall.includes("is behind a reparse point: refusing it"));
const removes = [...uninstall.matchAll(/Remove-Item[^\n]*/g)].map((m) => m[0]);
assert.equal(removes.length, 2);
assert.ok(removes.every((line) => !/ConfigDir|DataDir|LogDir/.test(line)), `no Remove-Item in uninstall names a config or data directory: ${removes}`);
function upgradeBlock() { return ps1.slice(ps1.indexOf("'upgrade' {"), ps1.indexOf("'uninstall' {")); }
// An upgrade restores the previous files on any failure after the swap and checks the new service stays up.
const upgrade = ps1.slice(ps1.indexOf("'upgrade' {"), ps1.indexOf("'uninstall' {"));
assert.ok(upgrade.includes("catch") && upgrade.includes(".prev") && upgrade.includes("Wait-Stays-Up") && upgrade.includes("Set-ServiceDefinition"));
// A reinstall over kept data meets files the service created (owned by its virtual account): Get-DaclViolation accepts that owner strictly below the data and log directories only,
// Assert-Trusted (config, blocklist, key files, directory roots) stays strict.
const daclViolation = ps1.slice(ps1.indexOf("function Get-DaclViolation"), ps1.indexOf("function New-ProtectedDirectory"));
assert.ok(daclViolation.includes("$serviceRoots = @(@($DataDir, $LogDir) | ForEach-Object") && daclViolation.includes("$serviceOwned = ($owner -eq $serviceSid) -and") && daclViolation.includes("if ($owner -notin $TrustedOwnerSids -and -not $serviceOwned)") && !daclViolation.includes("$owners"), "Get-DaclViolation accepts the service SID as an owner only below the data and log directories, and no other extra owner");
const assertTrusted = ps1.slice(ps1.indexOf("function Assert-Trusted"), ps1.indexOf("function Get-ServiceSid"));
assert.ok(assertTrusted.includes("$TrustedOwnerSids") && !assertTrusted.includes("Get-ServiceSid"), "Assert-Trusted stays strict: the service never owns the config");
// The lifecycle driver reinstalls over the kept data and starts the service once more, on every OS.
const lifecycle = readFileSync(join(here, "service-lifecycle.mjs"), "utf8");
const reinstall = lifecycle.slice(lifecycle.indexOf("// 9."), lifecycle.indexOf("return evidence;"));
// credential-reads exists only in shared-service mode (src/lib.rs, service_policy); the lifecycle lane is standalone, so step 9 checks what a
// standalone service always creates in the data dir (the lock file and the state directory) and, on Windows, logs their owner SID.
assert.ok(!reinstall.includes('existsSync(join(dirs.data, "credential-reads"))'), "step 9 must not require credential-reads: the standalone service never creates it");
assert.ok(reinstall.includes('join(dirs.data, "lock")') && reinstall.includes('join(dirs.data, "state")'), "step 9 checks the lock file and the state directory the standalone service creates");
assert.ok(reinstall.includes("c.owner(") && reinstall.includes("owner === sid"), "step 9 asserts, not just logs, that the service's files are owned by its SID");
assert.equal(serviceSid("Probation"), "S-1-5-80-3327871205-9861390-3913828713-2233100391-2365768247", "serviceSid matches the hosted owner of the service's lock and state (round 8)");
const refusal = reinstall.indexOf('"operator-note.txt is owned by S-1-5-21-"');
assert.ok(refusal !== -1 && refusal < reinstall.indexOf('rmSync(join(dirs.data, "operator-note.txt")'), "step 9 runs the owner refusal on Windows before the note is removed");
// security-5-1: the documented Windows recovery command is the one the lifecycle runs on a planted junction, and chown -R is gone.
const ops = readFileSync(join(here, "../../../docs/operations.md"), "utf8");
assert.ok(ops.includes('cmd /c rmdir /s /q "<data dir>\\credential-reads"') && !ops.includes("`chown -R` that folder") && reinstall.includes('"rmdir", "/s", "/q", planted'), "the documented Windows recovery command is the one the lifecycle runs, and chown -R is gone");
// security-5-2: a service-owned file in the config dir (where the service can only read) is refused on Windows.
assert.ok(reinstall.includes('`service-owned.txt is owned by ${sid}`') && ops.includes("a service-owned file in the config or program directory, where the service can only read, is refused"), "step 9 refuses a service-owned config file, and the docs say so");
// code-review-5-3: a new install record is owned by the Administrators and removed by a rollback; step 9 forces a failed reinstall.
const addRecord = ps1.slice(ps1.indexOf("function Add-Record"), ps1.indexOf("function Test-Recorded"));
assert.ok(addRecord.includes("Set-FileOwner $Manifest") && addRecord.includes("$Created.Add($Manifest)"), "a new install record is owned by the Administrators and removed by a rollback");
const forced = reinstall.indexOf('"a reinstall that fails check-config"');
assert.ok(forced !== -1 && forced > reinstall.indexOf('rmSync(join(dirs.data, "operator-note.txt")') && forced < reinstall.indexOf('"reinstall over kept data"'), "step 9 forces a failed reinstall on Windows after the note is gone and before the real reinstall");
assert.ok(commands({ platform: "win32", ...base }).owner("C:\\d\\lock").join(" ").includes("GetOwner([System.Security.Principal.SecurityIdentifier])"), "the Windows owner command asks for the owner as a SID");
assert.ok(reinstall.includes('"reinstall over kept data"') && reinstall.includes('"reinstall over kept data"') && reinstall.includes("serviceUp") && reinstall.includes('"uninstall after reinstall"'), "the lifecycle reinstalls over the kept data, starts, waits until it listens and uninstalls");
assert.ok(reinstall.indexOf("c.install") < reinstall.indexOf("startAgain()") && reinstall.indexOf("startAgain()") < reinstall.indexOf("c.stop") && reinstall.indexOf("c.stop") < reinstall.indexOf("c.uninstall"), "reinstall, start, stop, uninstall in that order");
// Braces and quotes balance, so a syntax slip is caught on any host.
const code = ps1.replace(/<#[\s\S]*?#>/g, "").replace(/(^|\s)#[^\n]*/g, "$1");
assert.equal((code.match(/\{/g) ?? []).length, (code.match(/\}/g) ?? []).length, "braces balance");
assert.equal((code.match(/\(/g) ?? []).length, (code.match(/\)/g) ?? []).length, "parentheses balance");
// Harness-owned files must not make the reinstall refuse: the installer's Get-DaclViolation rejects a runner-owned file in config or data.
const body = lifecycle.slice(lifecycle.indexOf("// 4."), lifecycle.indexOf("// 5."));
assert.ok(/rmSync\(second, \{ force: true \}\)/.test(body), "the second-owner step removes second-owner.toml once it is done");
const noteGone = reinstall.indexOf('rmSync(join(dirs.data, "operator-note.txt")');
assert.ok(noteGone !== -1 && noteGone < reinstall.indexOf('"reinstall over kept data"'), "operator-note.txt is gone before the real reinstall");
assert.ok(!/^\s*startAgain\(\);/m.test(reinstall) && /platform !== "darwin"\) startAgain\(\)/.test(reinstall), "step 9 does not start again on darwin, where the install already bootstrapped the job");
// macOS: uninstall runs `launchctl disable`, launchd keeps that override, and bootstrapping a disabled label fails with
// `5: Input/output error`; so service_start enables the label BEFORE it bootstraps (system and gui branches).
const sh = readFileSync(join(here, "../../../scripts/install-service.sh"), "utf8");
const serviceStart = sh.slice(sh.indexOf("service_start() {"), sh.indexOf("service_disable() {"));
for (const target of ['"system/$LABEL"', '"gui/$UID_NOW/$LABEL"']) {
  assert.ok(serviceStart.indexOf(`launchctl enable ${target}`) !== -1 && serviceStart.indexOf(`launchctl enable ${target}`) < serviceStart.indexOf(target === '"system/$LABEL"' ? "launchctl bootstrap system" : 'launchctl bootstrap "gui/$UID_NOW"'), `service_start enables ${target} before bootstrapping it`);
}
// Step 9 on darwin reinstalls WITHOUT --no-start (the product path that must enable and bootstrap after an uninstall) and starts nothing itself.
assert.ok(/platform === "darwin" \? \[\] : \[noStartFlag\(platform\)\]/.test(reinstall), "step 9 on darwin reinstalls without --no-start");
console.log("service-lifecycle.test: ok");
