import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { delimiter, join, relative, resolve, sep } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { platform } from "node:os";

const repo = resolve(fileURLToPath(new URL("../../..", import.meta.url)));
mkdirSync(join(repo, ".scratch"), { recursive: true });
const dir = mkdtempSync(join(repo, ".scratch/docker-desktop-test-"));
const installer = join(dir, platform() === "win32" ? "installer.exe" : "installer\\with\nnewline.exe");
const contents = Buffer.from("pinned installer fixture\n");
const digest = createHash("sha256").update(contents).digest("hex");
const installerArg = platform() === "win32" ? installer : relative(repo, installer).split(sep).join("/");
const fakeBin = join(dir, "bin");
mkdirSync(fakeBin);
const fakeUname = join(fakeBin, "uname");
writeFileSync(fakeUname, '#!/bin/sh\ncase "$1" in -s) echo Darwin;; -m) echo "$FAKE_UNAME_M";; *) exit 1;; esac\n');
chmodSync(fakeUname, 0o755);
const fakeDocker = join(fakeBin, "docker");
writeFileSync(fakeDocker, '#!/bin/sh\ncase "$1 $2" in "context show") echo "${FAKE_CONTEXT:-desktop-linux}";; "context inspect") echo "${FAKE_ENDPOINT:-unix:///run/user/1000/docker.sock}";; *) exit 2;; esac\n');
chmodSync(fakeDocker, 0o755);

try {
  writeFileSync(installer, contents);
  const verify = (pin) => spawnSync("bash", [
    "-c",
    'source "$1"; INSTALLER_SHA256="$2"; verify_installer "$3"',
    "_",
    "tests/e2e/native/docker-desktop.sh",
    pin,
    installerArg,
  ], { cwd: repo, encoding: "utf8" });

  const accepted = verify(digest);
  assert.equal(accepted.status, 0, accepted.stderr);
  assert.match(accepted.stdout, new RegExp(`installer sha256 ${digest} \\(the published checksum\\)`));

  const rejected = verify("0".repeat(64));
  assert.equal(rejected.status, 1);
  assert.match(rejected.stderr, /refusing to run it/);

  const pinForMac = (arch) => spawnSync("bash", [
    "-c",
    'source "$1"; pin_for mac; printf "%s\\n%s\\n" "$INSTALLER_URL" "$INSTALLER_SHA256"',
    "_",
    "tests/e2e/native/docker-desktop.sh",
  ], { cwd: repo, encoding: "utf8", env: { ...process.env, PATH: `${fakeBin}${delimiter}${process.env.PATH}`, FAKE_UNAME_M: arch } });

  const intelPin = pinForMac("x86_64");
  assert.equal(intelPin.status, 0, intelPin.stderr);
  assert.match(intelPin.stdout, /\/mac\/main\/amd64\/244584\/Docker\.dmg/);
  assert.match(intelPin.stdout, /98da1a82dac734ba6a14c3e0379f5655ce0bd52a04cf8bb47f4e4642c914f695/);

  const armPin = pinForMac("arm64");
  assert.equal(armPin.status, 0, armPin.stderr);
  assert.match(armPin.stdout, /\/mac\/main\/arm64\/244584\/Docker\.dmg/);
  assert.match(armPin.stdout, /94e4ccec4a035b7dcdf67cfff0520d4b46ee873ae04b155abc0d22b333cc90ad/);

  const unsupportedPin = pinForMac("riscv64");
  assert.equal(unsupportedPin.status, 1);
  assert.match(unsupportedPin.stderr, /unsupported macOS architecture riscv64/);

  const windowsPin = spawnSync("bash", [
    "-c",
    'source "$1"; pin_for windows; printf "%s\\n%s\\n" "$INSTALLER_URL" "$INSTALLER_SHA256"',
    "_",
    "tests/e2e/native/docker-desktop.sh",
  ], { cwd: repo, encoding: "utf8", env: { ...process.env, PATH: `${fakeBin}${delimiter}${process.env.PATH}`, FAKE_UNAME_M: "x86_64", PROCESSOR_ARCHITECTURE: "AMD64" } });
  assert.equal(windowsPin.status, 0, windowsPin.stderr);
  assert.match(windowsPin.stdout, /\/win\/main\/amd64\/244584\/Docker%20Desktop%20Installer\.exe/);
  assert.match(windowsPin.stdout, /2668273f82b342a058a28f9ab53ea7bddde10bb6d51307ce2ec54c2d36459744/);

  const windowsArmPin = spawnSync("bash", [
    "-c",
    'source "$1"; pin_for windows; printf "%s\\n%s\\n" "$INSTALLER_URL" "$INSTALLER_SHA256"',
    "_",
    "tests/e2e/native/docker-desktop.sh",
  ], { cwd: repo, encoding: "utf8", env: { ...process.env, PATH: `${fakeBin}${delimiter}${process.env.PATH}`, FAKE_UNAME_M: "x86_64", RUNNER_ARCH: "ARM64", PROCESSOR_ARCHITECTURE: "AMD64" } });
  assert.equal(windowsArmPin.status, 0, windowsArmPin.stderr);
  assert.match(windowsArmPin.stdout, /\/win\/main\/arm64\/244584\/Docker%20Desktop%20Installer\.exe/);
  assert.match(windowsArmPin.stdout, /91d18626e6c297bebc9fadb73451844b7cb3300b38161aabba1aa44d87e8c40e/);

  const windowsArmWowPin = spawnSync("bash", [
    "-c",
    'source "$1"; pin_for windows; printf "%s\\n%s\\n" "$INSTALLER_URL" "$INSTALLER_SHA256"',
    "_",
    "tests/e2e/native/docker-desktop.sh",
  ], { cwd: repo, encoding: "utf8", env: { ...process.env, PATH: `${fakeBin}${delimiter}${process.env.PATH}`, FAKE_UNAME_M: "x86_64", RUNNER_ARCH: "", PROCESSOR_ARCHITEW6432: "ARM64", PROCESSOR_ARCHITECTURE: "AMD64" } });
  assert.equal(windowsArmWowPin.status, 0, windowsArmWowPin.stderr);
  assert.match(windowsArmWowPin.stdout, /\/win\/main\/arm64\/244584\/Docker%20Desktop%20Installer\.exe/);
  assert.match(windowsArmWowPin.stdout, /91d18626e6c297bebc9fadb73451844b7cb3300b38161aabba1aa44d87e8c40e/);

  const unsupportedWindowsPin = spawnSync("bash", [
    "-c",
    'source "$1"; pin_for windows',
    "_",
    "tests/e2e/native/docker-desktop.sh",
  ], { cwd: repo, encoding: "utf8", env: { ...process.env, PATH: `${fakeBin}${delimiter}${process.env.PATH}`, FAKE_UNAME_M: "arm64", PROCESSOR_ARCHITECTURE: "RISCV64" } });
  assert.equal(unsupportedWindowsPin.status, 1);
  assert.match(unsupportedWindowsPin.stderr, /unsupported Windows architecture RISCV64/);

  const verifyLocal = (extra = {}) => spawnSync("bash", [
    "-c",
    'source "$1"; verify_local_context',
    "_",
    "tests/e2e/native/docker-desktop.sh",
  ], { cwd: repo, encoding: "utf8", env: { ...process.env, PATH: `${fakeBin}${delimiter}${process.env.PATH}`, RUNNER_TEMP: dir, DOCKER_CONTEXT: "desktop-linux", ...extra } });
  const local = verifyLocal();
  assert.equal(local.status, 0, local.stderr);
  assert.match(local.stdout, /DOCKER DESKTOP ENDPOINT: context desktop-linux, endpoint unix:\/\/\/run\/user\/1000\/docker\.sock/);
  const remote = verifyLocal({ FAKE_ENDPOINT: "tcp://remote.example:2376" });
  assert.equal(remote.status, 1);
  assert.match(remote.stderr, /not a local Unix socket or named pipe/);
  const changedLocalEndpoint = verifyLocal({ FAKE_ENDPOINT: "unix:///tmp/another-docker.sock" });
  assert.equal(changedLocalEndpoint.status, 1);
  assert.match(changedLocalEndpoint.stderr, /context\/endpoint changed after installation/);
  const alternateContext = verifyLocal({ FAKE_CONTEXT: "remote-context" });
  assert.equal(alternateContext.status, 1);
  assert.match(alternateContext.stderr, /not the local Docker Desktop context/);
  const hostOverride = verifyLocal({ DOCKER_HOST: "tcp://remote.example:2376" });
  assert.equal(hostOverride.status, 1);
  assert.match(hostOverride.stderr, /DOCKER_HOST overrides/);
  const tlsOverride = verifyLocal({ DOCKER_TLS_VERIFY: "1" });
  assert.equal(tlsOverride.status, 1);
  assert.match(tlsOverride.stderr, /DOCKER_TLS_VERIFY overrides/);
  const certOverride = verifyLocal({ DOCKER_CERT_PATH: "/tmp/docker-certs" });
  assert.equal(certOverride.status, 1);
  assert.match(certOverride.stderr, /DOCKER_CERT_PATH overrides/);
  const contextOverride = verifyLocal({ DOCKER_CONTEXT: "remote-context" });
  assert.equal(contextOverride.status, 1);
  assert.match(contextOverride.stderr, /DOCKER_CONTEXT must select desktop-linux/);
  const noContext = verifyLocal({ DOCKER_CONTEXT: "" });
  assert.equal(noContext.status, 1);
  assert.match(noContext.stderr, /DOCKER_CONTEXT must select desktop-linux/);

  const backendLogDir = join(dir, "local-appdata", "Docker", "log", "host");
  mkdirSync(backendLogDir, { recursive: true });
  writeFileSync(join(backendLogDir, "backend.log"), ["[E] HCS_E_HYPERV_NOT_INSTALLED", ...Array.from({ length: 49 }, (_, i) => `routine WSL log line ${i + 1}`)].join("\n"));
  writeFileSync(join(backendLogDir, "com.docker.backend.exe.log.0"), ["[E] ROLLED_BACKEND_ERROR_MARKER", ...Array.from({ length: 49 }, (_, i) => `routine rolled log line ${i + 1}`)].join("\n"));
  const vmLogDir = join(dir, "local-appdata", "Docker", "log", "vm");
  mkdirSync(vmLogDir, { recursive: true });
  writeFileSync(join(vmLogDir, "init.log"), "VM_INIT_LOG_MARKER\nbounded VM init evidence\n");
  const diagnostic = spawnSync("bash", ["-c", 'source "$1"; diagnose windows', "_", "tests/e2e/native/docker-desktop.sh"], {
    cwd: repo,
    encoding: "utf8",
    env: { ...process.env, PATH: `${fakeBin}${delimiter}${process.env.PATH}`, LOCALAPPDATA: join(dir, "local-appdata") },
  });
  assert.equal(diagnostic.status, 0, diagnostic.stderr);
  assert.match(diagnostic.stdout, /First matching backend error records[\s\S]*HCS_E_HYPERV_NOT_INSTALLED/);
  assert.match(diagnostic.stdout, /First matching backend error records[\s\S]*ROLLED_BACKEND_ERROR_MARKER/);
  assert.match(diagnostic.stdout, /Recent backend log tail[\s\S]*routine WSL log line 49/);
  assert.match(diagnostic.stdout, /VM init log[\s\S]*VM_INIT_LOG_MARKER/);

  const shell = readFileSync(join(repo, "tests/e2e/native/docker-desktop.sh"), "utf8");
  const probeStart = shell.indexOf("# BEGIN Invoke-WSL2UtilityVmProbe");
  const probeEnd = shell.indexOf("# END Invoke-WSL2UtilityVmProbe", probeStart);
  assert.ok(probeStart >= 0 && probeEnd > probeStart, "bounded WSL VM probe has an extraction boundary");
  const probe = shell.slice(probeStart, probeEnd);
  assert.match(probe, /resources\/wsl/);
  assert.match(probe, /wsl-data\.tar/);
  assert.match(probe, /System32\/tar\.exe/);
  assert.match(probe, /-tf/);
  assert.match(probe, /TimeoutMilliseconds 30000/);
  assert.match(probe, /--version 2/);
  assert.match(probe, /TimeoutMilliseconds 120000/);
  assert.match(probe, /\$null -eq \$importResult\.ExitCode/);
  assert.match(probe, /\$null -ne \$importResult\.ExitCode -and -not \$importResult\.TimedOut/);
  assert.doesNotMatch(probe, /Remove-Item|--terminate/);
  assert.match(shell, /DOCKER_DESKTOP_FAILURE_CONTEXT="\$\{2:-\}" powershell\.exe/);
  assert.match(shell, /DOCKER_DESKTOP_FAILURE_CONTEXT -eq 'startup-timeout'/);
  const probeHelpers = ["function Read-DiagnosticText {", "function Write-BoundedDiagnosticStreams {", "function Get-NormalizedWSLPath {"].map((start) => {
    const at = shell.indexOf(start);
    if (at < 0) throw new Error(`missing production PowerShell helper ${start}`);
    const next = shell.indexOf("\nfunction ", at + 10);
    return shell.slice(at, next < 0 ? undefined : next);
  }).join("\n");
  const probeModelPath = join(dir, "wsl-vm-probe-model.ps1");
  const powershell = platform() === "win32" ? "powershell.exe" : "pwsh";
  const psQuote = (value) => `'${value.replaceAll("'", "''")}'`;
  const probeModel = [
    "$ErrorActionPreference = 'Stop'",
    `$env:RUNNER_TEMP = ${psQuote(join(dir, "runner temp with spaces"))}`,
    `$env:ProgramFiles = ${psQuote(join(dir, "Program Files"))}`,
    `$env:SystemRoot = ${psQuote(join(dir, "Windows"))}`,
    "$diagnosticDir = $env:RUNNER_TEMP",
    "$script:case = ''",
    "$script:snapshotCount = 0",
    "$script:unregisterCount = 0",
    "$script:importCount = 0",
    "$script:tarListCount = 0",
    "$script:importArguments = ''",
    "$script:importTimeout = 0",
    "$script:tarArguments = ''",
    "$script:tarTimeout = 0",
    "$script:callOrder = @()",
    "$script:realGetItem = Get-Command Get-Item -CommandType Cmdlet",
    "function Get-Item {",
    "  param([string]$LiteralPath, [string]$ErrorAction)",
    "  if ($script:case -eq 'outside-resources' -and $LiteralPath -like '*wsl-data.tar') { return [pscustomobject]@{ FullName = (Join-Path $env:RUNNER_TEMP 'outside/wsl-data.tar'); Length = 19; PSIsContainer = $false; Attributes = [IO.FileAttributes]::Normal } }",
    "  return & $script:realGetItem -LiteralPath $LiteralPath -ErrorAction $ErrorAction",
    "}",
    "function Get-Command { param($Name, $ErrorAction); if ($Name -eq 'wsl.exe') { return [pscustomobject]@{ Source = 'mock-wsl.exe' } }; return $null }",
    "function Write-WSLRegistrationSnapshot { param($Label, $Snapshot) }",
    "function Get-WSLRegistrationSnapshot {",
    "  $script:snapshotCount++",
    "  if ($script:case -eq 'registry-unreadable' -and $script:snapshotCount -eq 1) { throw 'fixture registry read failure' }",
    "  $rows = @()",
    "  if ($script:snapshotCount -eq 1 -and $script:case -eq 'foreign-path-before') { $rows = @([pscustomobject]@{ DistributionName = 'foreign-before'; BasePath = $probeDirectory }) }",
    "  if ($script:snapshotCount -ge 2) {",
    "    if ($script:case -in @('owned-failure', 'success', 'foreign-shared-path', 'unexpected-path')) {",
    "      $path = if ($script:case -eq 'unexpected-path') { Join-Path $env:RUNNER_TEMP 'foreign-base' } else { $probeDirectory }",
    "      $rows += [pscustomobject]@{ DistributionName = $probeName; BasePath = $path }",
    "      if ($script:case -eq 'foreign-shared-path') { $rows += [pscustomobject]@{ DistributionName = 'foreign-after'; BasePath = $probeDirectory } }",
    "    }",
    "  }",
    "  return [pscustomobject]@{ RootExists = $true; DefaultExists = $false; DefaultDistribution = $null; Rows = @($rows) }",
    "}",
    "function Invoke-BoundedDockerDiagnostic {",
    "  param([string]$Label, [string]$Arguments, [string]$Executable, [int]$TimeoutMilliseconds, [int]$KillWaitMilliseconds)",
    "  $stdout = Join-Path $diagnosticDir ($Label + '.out')",
    "  $stderr = Join-Path $diagnosticDir ($Label + '.err')",
    "  [IO.Directory]::CreateDirectory($diagnosticDir) | Out-Null",
    "  $exit = 0; $timedOut = $false; $stopped = $true",
    "  if ($Label -like '*wsl-version') { [IO.File]::WriteAllBytes($stdout, [Text.Encoding]::Unicode.GetBytes('WSL version: 2.6.3.0')) }",
    "  elseif ($Label -like '*tar-list') {",
    "    $script:tarListCount++; $script:callOrder += 'tar-list'; $script:tarArguments = $Arguments; $script:tarTimeout = $TimeoutMilliseconds",
    "    if ($script:case -eq 'tar-list-failure') { $exit = 2; [IO.File]::WriteAllText($stderr, 'tar rejected archive') }",
    "    elseif ($script:case -eq 'tar-list-timeout') { $exit = $null; $timedOut = $true; $stopped = $false }",
    "    elseif ($script:case -eq 'tar-list-null-exit') { $exit = $null }",
    "    elseif ($script:case -eq 'tar-list-empty') { [IO.File]::WriteAllText($stdout, '') }",
    "    elseif ($script:case -eq 'tar-list-stderr-only') { [IO.File]::WriteAllText($stdout, ''); [IO.File]::WriteAllText($stderr, 'tar warning but no member names') }",
    "    else { [IO.File]::WriteAllText($stdout, 'etc/os-release`nusr/bin/sh') }",
    "  }",
    "  elseif ($Label -like '*wsl-import') {",
    "    $script:importCount++",
    "    $script:callOrder += 'import'",
    "    $script:importArguments = $Arguments; $script:importTimeout = $TimeoutMilliseconds",
    "    if ($script:case -eq 'owned-failure') { $exit = 1; [IO.File]::WriteAllText($stderr, 'HCS_E_HYPERV_FAILURE') }",
    "    elseif ($script:case -eq 'timeout') { $exit = $null; $timedOut = $true; $stopped = $false }",
    "    elseif ($script:case -eq 'null-exit') { $exit = $null }",
    "  } elseif ($Label -like '*wsl-unregister') { $script:unregisterCount++ }",
    "  return [pscustomobject]@{ ExitCode = $exit; TimedOut = $timedOut; ProcessStopped = $stopped; Stdout = $stdout; Stderr = $stderr }",
    "}",
    probeHelpers,
    probe,
    "function Assert-Case {",
    "  param([string]$Name, [string]$ExpectedOutcome, [int]$ExpectedImports, [int]$ExpectedUnregisters, [string]$ExpectedEvidence = '')",
    "  $script:case = $Name; $script:snapshotCount = 0; $script:unregisterCount = 0; $script:importCount = 0; $script:tarListCount = 0; $script:importArguments = ''; $script:importTimeout = 0; $script:tarArguments = ''; $script:tarTimeout = 0; $script:callOrder = @()",
    "  $tar = Join-Path $env:ProgramFiles 'Docker/Docker/resources/wsl/wsl-data.tar'",
    "  $tarExe = Join-Path $env:SystemRoot 'System32/tar.exe'; [IO.Directory]::CreateDirectory((Split-Path -Parent $tarExe)) | Out-Null; [IO.File]::WriteAllText($tarExe, 'test tar')",
    "  [IO.Directory]::CreateDirectory((Split-Path -Parent $tar)) | Out-Null",
    "  if ($Name -eq 'missing-tar') { if (Test-Path $tar) { Remove-Item -LiteralPath $tar -Force } } else { [IO.File]::WriteAllText($tar, 'fixture tar bytes') }",
    "  if ($Name -eq 'outside-resources') { $outside = Join-Path $env:RUNNER_TEMP 'outside/wsl-data.tar'; [IO.Directory]::CreateDirectory((Split-Path -Parent $outside)) | Out-Null; [IO.File]::WriteAllText($outside, 'outside fixture archive') }",
    "  $result = Invoke-WSL2UtilityVmProbe",
    "  if ($result.Outcome -ne $ExpectedOutcome) { throw \"$Name outcome '$($result.Outcome)' != '$ExpectedOutcome'\" }",
    "  if ($script:importCount -ne $ExpectedImports) { throw \"$Name imports=$script:importCount expected=$ExpectedImports\" }",
    "  if ($script:unregisterCount -ne $ExpectedUnregisters) { throw \"$Name unregisters=$script:unregisterCount expected=$ExpectedUnregisters\" }",
    "  if ($Name -eq 'outside-resources' -and $script:tarListCount -ne 0) { throw 'outside archive reached tar.exe validation' }",
    "  if ($script:case -in @('tar-list-failure', 'tar-list-timeout', 'tar-list-null-exit', 'tar-list-empty', 'tar-list-stderr-only') -and $script:importCount -ne 0) { throw \"$Name imported after invalid tar listing\" }",
    "  if ($script:importCount -gt 0 -and ($script:tarListCount -ne 1 -or $script:tarTimeout -ne 30000 -or $script:callOrder[0] -ne 'tar-list' -or $script:callOrder[1] -ne 'import' -or $script:tarArguments -notmatch '^-tf \\\".+wsl-data\\.tar\\\"$')) { throw \"$Name did not validate quoted wsl-data.tar before the bounded import\" }",
    "  if ($script:importCount -gt 0 -and ($script:importTimeout -ne 120000 -or $script:importArguments -notmatch '^--import probation-wsl2-probe-[0-9a-f]{32} \\\".+\\\" \\\".+\\\" --version 2$')) { throw \"$Name import arguments/timeout were not the bounded version-2 tar import: $script:importArguments ($script:importTimeout)\" }",
    "  if ($ExpectedEvidence) { $evidenceFile = Get-ChildItem -LiteralPath $diagnosticDir -Filter '*-wsl-import.err' | Select-Object -Last 1; if ($null -eq $evidenceFile -or -not (Get-Content -LiteralPath $evidenceFile.FullName -Raw | Select-String -SimpleMatch $ExpectedEvidence)) { throw \"$Name raw diagnostic evidence missing\" } }",
    "  if ($Name -eq 'owned-failure' -and -not (Test-Path -LiteralPath $tar)) { throw 'probe modified the vendor tar' }",
    "  Write-Output (\"CASE_OK:{0}:{1}:{2}\" -f $Name, $result.Outcome, $result.Cleanup)",
    "}",
    "Assert-Case 'missing-tar' 'archive-artifact-missing' 0 0",
    "Assert-Case 'outside-resources' 'probe-precondition-failed' 0 0",
    "Assert-Case 'tar-list-failure' 'archive-listing-failed' 0 0",
    "Assert-Case 'tar-list-timeout' 'archive-listing-timeout' 0 0",
    "Assert-Case 'tar-list-null-exit' 'archive-listing-exit-code-unavailable' 0 0",
    "Assert-Case 'tar-list-empty' 'archive-listing-empty' 0 0",
    "Assert-Case 'tar-list-stderr-only' 'archive-listing-empty' 0 0",
    "Assert-Case 'owned-failure' 'import-failed' 1 1 'HCS_E_HYPERV_FAILURE'",
    "Assert-Case 'success' 'utility-vm-started' 1 1",
    "Assert-Case 'timeout' 'import-timeout-unresolved' 1 0",
    "Assert-Case 'null-exit' 'import-exit-code-unavailable' 1 0",
    "Assert-Case 'foreign-shared-path' 'utility-vm-started' 1 0",
    "Assert-Case 'unexpected-path' 'utility-vm-started' 1 0",
    "Assert-Case 'foreign-path-before' 'probe-precondition-failed' 0 0",
    "Assert-Case 'registry-unreadable' 'probe-precondition-failed' 0 0",
    "Write-Output 'WSL_PROBE_MODEL_OK'",
  ].join("\n");
  writeFileSync(probeModelPath, probeModel);
  const probeModeled = spawnSync(powershell, ["-NoProfile", "-File", probeModelPath], { encoding: "utf8", timeout: 30000 });
  if (probeModeled.error?.code === "ENOENT") throw new Error(`${powershell} is required to run the WSL probe scenario model`);
  if (probeModeled.status !== 0 || !probeModeled.stdout.includes("WSL_PROBE_MODEL_OK")) {
    throw new Error(`WSL probe scenario model failed (${probeModeled.status}): ${probeModeled.stderr}\n${probeModeled.stdout}`);
  }
  const boundedStart = shell.indexOf("function Invoke-BoundedDockerDiagnostic {");
  const boundedEnd = shell.indexOf("\nfunction Write-DockerDiagnosticExcerpt", boundedStart);
  if (boundedStart < 0 || boundedEnd < 0) throw new Error("could not extract the existing bounded Docker diagnostic process function");
  const boundedFunction = shell.slice(boundedStart, boundedEnd);
  // Model the Windows PowerShell process-handle quirk; PowerShell 7 here does not reproduce native Windows PowerShell 5.1 behavior.
  const processModel = [
    "$ErrorActionPreference = 'Stop'",
    "$diagnosticDir = '.'",
    "$dockerExe = 'mock-docker.exe'",
    "$script:handleWasRead = $false",
    "$script:waitMillis = 0",
    "$script:mockExitCode = 0",
    "$mockProcess = [pscustomobject]@{}",
    "$mockProcess | Add-Member -MemberType ScriptProperty -Name Handle -Value { $script:handleWasRead = $true; 1 }",
    "$mockProcess | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($milliseconds); if (-not $script:handleWasRead) { throw 'waited before process handle was opened' }; $script:waitMillis = $milliseconds; $true }",
    "$mockProcess | Add-Member -MemberType ScriptProperty -Name ExitCode -Value { if ($script:handleWasRead) { $script:mockExitCode } else { $null } }",
    "function Start-Process { [CmdletBinding()] param([string]$FilePath, [string[]]$ArgumentList, [switch]$PassThru, [switch]$NoNewWindow, [string]$RedirectStandardOutput, [string]$RedirectStandardError); $script:mockProcess }",
    boundedFunction,
    "$result = Invoke-BoundedDockerDiagnostic -Label 'handle-model' -Arguments @('desktop', 'logs', '--help')",
    "if (-not $script:handleWasRead) { throw 'process handle was not acquired before waiting' }",
    "if ($script:waitMillis -ne 30000) { throw \"wrong process timeout: $script:waitMillis\" }",
    "if ($result.ExitCode -ne 0) { throw \"mock process ExitCode was not available after handle acquisition: '$($result.ExitCode)'\" }",
    "$script:mockExitCode = $null",
    "$script:handleWasRead = $false",
    "$unknownExit = Invoke-BoundedDockerDiagnostic -Label 'handle-model-null-exit' -Arguments 'desktop logs --help'",
    "if (-not $script:handleWasRead -or $script:waitMillis -ne 30000) { throw 'null-exit model did not wait with a process handle' }",
    "if ($null -ne $unknownExit.ExitCode) { throw \"null process ExitCode was converted to '$($unknownExit.ExitCode)'\" }",
    "Write-Output 'HANDLE_MODEL_OK'",
  ].join("\n");
  const modelPath = join(dir, "bounded-diagnostic-handle-model.ps1");
  writeFileSync(modelPath, processModel);
  const modeled = spawnSync(powershell, ["-NoProfile", "-File", modelPath], { encoding: "utf8", timeout: 10000 });
  if (modeled.error?.code === "ENOENT") throw new Error(`${powershell} is required to run the bounded diagnostic handle model`);
  if (modeled.status !== 0 || !modeled.stdout.includes("HANDLE_MODEL_OK")) {
    throw new Error(`bounded diagnostic handle model failed (${modeled.status}): ${modeled.stderr}\n${modeled.stdout}`);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log("docker-desktop.test: ok");
