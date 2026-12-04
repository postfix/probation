#!/usr/bin/env bash
# The Docker Desktop lanes (native-service.yml jobs docker-desktop-macos on macos-26-intel and docker-desktop-windows on windows-11-arm,
# WSL 2 backend). Both run on GitHub-hosted runners; a runner that cannot start Docker Desktop FAILS the job with the reason, never skips.
#   install   download the official installer of the PINNED build (Docker Desktop 4.97.0, build 244584; macOS architecture-specific .dmg, Windows architecture-specific .exe),
#             refuse it unless its sha256 is the published one, install it non-interactively (licence accepted, no sign-in), start it, and wait
#             for `docker info` for at most DESKTOP_START_TIMEOUT seconds (default 600); on failure print what the runner reports about
#             virtualization, WSL and Docker Desktop's own logs, then exit 1
#   witness   print the installer hash and the bundled CLI and server versions, and the judged witness line (docker_desktop_facts.py)
# The installer is vendor software under its own agreement (docs.docker.com/subscription-billing/desktop-license): it is downloaded on the
# disposable runner and is never committed or redistributed. Checksums: desktop.docker.com/{mac/main/{arm64,amd64},win/main/{arm64,amd64}}/244584/checksums.txt.
#   tests/e2e/native/docker-desktop.sh install|witness|verify-local
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIN="4.97.0 (244584)"
BASE=https://desktop.docker.com
MAC_ARM_URL="$BASE/mac/main/arm64/244584/Docker.dmg"
MAC_ARM_SHA256=94e4ccec4a035b7dcdf67cfff0520d4b46ee873ae04b155abc0d22b333cc90ad
MAC_AMD64_URL="$BASE/mac/main/amd64/244584/Docker.dmg"
MAC_AMD64_SHA256=98da1a82dac734ba6a14c3e0379f5655ce0bd52a04cf8bb47f4e4642c914f695
WIN_URL="$BASE/win/main/amd64/244584/Docker%20Desktop%20Installer.exe"
WIN_SHA256=2668273f82b342a058a28f9ab53ea7bddde10bb6d51307ce2ec54c2d36459744
WIN_ARM_URL="$BASE/win/main/arm64/244584/Docker%20Desktop%20Installer.exe"
WIN_ARM_SHA256=91d18626e6c297bebc9fadb73451844b7cb3300b38161aabba1aa44d87e8c40e
WSL_ARM_URL=https://github.com/microsoft/WSL/releases/download/2.6.3/wsl.2.6.3.0.arm64.msi
WSL_ARM_SHA256=0f0d05de80e6fff17c160bb5f1aee19776ff1350f518067b0b06c0bb105e27cd
STATE_DIR="${RUNNER_TEMP:-${TMPDIR:-.}}/docker-desktop"

fail() { echo "docker-desktop.sh: $*" >&2; exit 1; }

host_os() {
  case "$(uname -s)" in
    Darwin) echo mac ;;
    MINGW*|MSYS*|CYGWIN*) echo windows ;;
    *) fail "Docker Desktop is installed on macOS and Windows runners only; this is $(uname -s)" ;;
  esac
}

native_windows_arch() { echo "${RUNNER_ARCH:-${PROCESSOR_ARCHITEW6432:-${PROCESSOR_ARCHITECTURE:-$(uname -m)}}}"; }

# Sets INSTALLER_URL and INSTALLER_SHA256 for "mac" or "windows".
pin_for() {
  case "$1" in
    mac)
      case "$(uname -m)" in
        arm64|aarch64) INSTALLER_URL="$MAC_ARM_URL"; INSTALLER_SHA256="$MAC_ARM_SHA256" ;;
        x86_64) INSTALLER_URL="$MAC_AMD64_URL"; INSTALLER_SHA256="$MAC_AMD64_SHA256" ;;
        *) fail "unsupported macOS architecture $(uname -m)" ;;
      esac
      ;;
    windows)
      local arch
      arch="$(native_windows_arch)"
      case "$arch" in
        x86_64|AMD64) INSTALLER_URL="$WIN_URL"; INSTALLER_SHA256="$WIN_SHA256" ;;
        x64|X64) INSTALLER_URL="$WIN_URL"; INSTALLER_SHA256="$WIN_SHA256" ;;
        arm64|ARM64|aarch64|AARCH64) INSTALLER_URL="$WIN_ARM_URL"; INSTALLER_SHA256="$WIN_ARM_SHA256" ;;
        *) fail "unsupported Windows architecture $arch" ;;
      esac
      ;;
    *) fail "no pin for $1" ;;
  esac
}

sha256_of() { if command -v sha256sum >/dev/null; then sha256sum < "$1" | cut -d' ' -f1; else shasum -a 256 < "$1" | cut -d' ' -f1; fi; }

verify_installer() {
  local got
  got="$(sha256_of "$1")"
  [ "$got" = "$INSTALLER_SHA256" ] || fail "the installer's sha256 is $got, not the published $INSTALLER_SHA256: refusing to run it"
  echo "installer sha256 $got (the published checksum)"
}

verify_local_context() {
  local context endpoint previous identity
  [ -z "${DOCKER_HOST:-}" ] || fail "DOCKER_HOST overrides the selected local Docker Desktop endpoint"
  [ -z "${DOCKER_TLS_VERIFY:-}" ] || fail "DOCKER_TLS_VERIFY overrides the selected local Docker Desktop endpoint"
  [ -z "${DOCKER_CERT_PATH:-}" ] || fail "DOCKER_CERT_PATH overrides the selected local Docker Desktop endpoint"
  [ "${DOCKER_CONTEXT:-}" = desktop-linux ] || fail "DOCKER_CONTEXT must select desktop-linux"
  context="$(docker context show)" || fail "could not identify the Docker context"
  [ "$context" = desktop-linux ] || fail "Docker context is $context, not the local Docker Desktop context desktop-linux"
  endpoint="$(docker context inspect desktop-linux --format '{{.Endpoints.docker.Host}}')" || fail "could not inspect the Docker Desktop endpoint"
  case "$endpoint" in
    unix:///*|npipe:////./pipe/docker_engine|npipe:////./pipe/dockerDesktopLinuxEngine) ;;
    *) fail "Docker Desktop endpoint is not a local Unix socket or named pipe: $endpoint" ;;
  esac
  identity="$context $endpoint"
  mkdir -p "$STATE_DIR"
  if [ -f "$STATE_DIR/daemon-identity" ]; then
    previous="$(cat "$STATE_DIR/daemon-identity")"
    [ "$identity" = "$previous" ] || fail "Docker Desktop context/endpoint changed after installation"
  else
    printf '%s\n' "$identity" > "$STATE_DIR/daemon-identity"
  fi
  echo "DOCKER DESKTOP ENDPOINT: context $context, endpoint $endpoint"
}

# What the runner says about why Docker Desktop cannot start: the evidence the job log must hold.
diagnose() {
  echo "::group::Docker Desktop did not start: runner evidence"
  uname -a || true
  if [ "$1" = mac ]; then
    sw_vers || true
    sysctl kern.hv_support kern.hv_vmm_present hw.model hw.memsize || true
    for log in "$HOME"/Library/Containers/com.docker.docker/Data/log/host/*.log; do [ -f "$log" ] && { echo "--- $log"; tail -n 40 "$log"; }; done || true
  else
    cmd //c ver || true
    powershell.exe -NoProfile -Command "systeminfo | Select-String -Pattern 'Hyper-V|Virtualization|OS Name|OS Version'; wsl.exe --status; wsl.exe -l -v" || true
    local ps_script
    read -r -d '' ps_script <<'POWERSHELL' || true
$ErrorActionPreference = 'Continue'
$logRoot = Join-Path $env:LOCALAPPDATA 'Docker\log'
Write-Output "Docker log file inventory (first 200 *.log* files under Docker\log):"
try {
  $inventory = @(Get-ChildItem -LiteralPath $logRoot -Recurse -File -ErrorAction Stop | Where-Object { $_.Name -like '*.log*' } | Select-Object -First 200)
  foreach ($file in $inventory) {
    $relative = $file.FullName.Substring($logRoot.Length).TrimStart('\')
    Write-Output ("{0} | {1} bytes | {2:u}" -f $relative, $file.Length, $file.LastWriteTimeUtc)
  }
  if ($inventory.Count -eq 200) { Write-Output 'Docker log inventory may be truncated at 200 files.' }
} catch { Write-Output "Docker log inventory failed: $($_.Exception.Message)" }

$diagnosticDir = $env:RUNNER_TEMP
if (-not $diagnosticDir) { $diagnosticDir = $env:TEMP }
if (-not $diagnosticDir) { $diagnosticDir = $env:LOCALAPPDATA }
$dockerExe = Join-Path $env:ProgramFiles 'Docker\Docker\resources\bin\docker.exe'
if (-not (Test-Path -LiteralPath $dockerExe)) {
  $dockerCommand = Get-Command docker.exe -ErrorAction SilentlyContinue
  if ($dockerCommand) { $dockerExe = $dockerCommand.Source }
}
function Invoke-BoundedDockerDiagnostic {
  param([string]$Label, [string]$Arguments, [string]$Executable = $dockerExe, [int]$TimeoutMilliseconds = 30000, [int]$KillWaitMilliseconds = 5000)
  $stdout = Join-Path $diagnosticDir "docker-desktop-$Label.stdout.txt"
  $stderr = Join-Path $diagnosticDir "docker-desktop-$Label.stderr.txt"
  try {
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments -PassThru -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr -ErrorAction Stop
    $null = $process.Handle # Windows PowerShell 5.1 needs the process handle opened before ExitCode is read.
    if (-not $process.WaitForExit($TimeoutMilliseconds)) {
      $stopped = $false
      try { $process.Kill(); $stopped = $process.WaitForExit($KillWaitMilliseconds) } catch {}
      Write-Host "diagnostic process $Label timed out after $TimeoutMilliseconds ms; killed only that process; stopped=$stopped. Output retained at $stdout and $stderr"
      return [pscustomobject]@{ ExitCode = $null; TimedOut = $true; ProcessStopped = $stopped; Stdout = $stdout; Stderr = $stderr }
    }
    $exitCode = $process.ExitCode
    if ($null -eq $exitCode) {
      Write-Host "diagnostic process $Label exited but its numeric exit code is unavailable; output retained at $stdout and $stderr"
    } else {
      Write-Host "diagnostic process $Label exit code: $exitCode; output retained at $stdout and $stderr"
    }
    return [pscustomobject]@{ ExitCode = $exitCode; TimedOut = $false; ProcessStopped = $true; Stdout = $stdout; Stderr = $stderr }
  } catch {
    Write-Host "diagnostic process $Label could not run: $($_.Exception.Message)"
    return $null
  }
}
function Write-DockerDiagnosticExcerpt {
  param([string]$Path, [int]$First, [int]$Last)
  if (-not (Test-Path -LiteralPath $Path)) { return }
  Get-Content -LiteralPath $Path -TotalCount $First -ErrorAction SilentlyContinue
  if ($Last -gt 0) { Get-Content -LiteralPath $Path -Tail $Last -ErrorAction SilentlyContinue }
}
function Read-DiagnosticText {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path)) { return '' }
  $bytes = [IO.File]::ReadAllBytes($Path)
  if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
    $text = [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2)
  } elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
    $text = [Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2)
  } elseif ($bytes.Length -ge 2 -and ($bytes[1] -eq 0 -or $bytes[0] -eq 0)) {
    $encoding = if ($bytes[1] -eq 0) { [Text.Encoding]::Unicode } else { [Text.Encoding]::BigEndianUnicode }
    $text = $encoding.GetString($bytes)
  } else {
    $text = [Text.Encoding]::UTF8.GetString($bytes)
  }
  return $text.Replace([string][char]0, '').TrimStart([char]0xFEFF)
}
function Write-BoundedDiagnosticStreams {
  param([string]$Label, $Result)
  foreach ($stream in @(@('stdout', $Result.Stdout), @('stderr', $Result.Stderr))) {
    $text = Read-DiagnosticText -Path $stream[1]
    if (-not $text) { continue }
    $lines = $text -split "`r?`n"
    Write-Host "--- $Label $($stream[0]) ($($lines.Count) normalized lines; full raw stream retained at $($stream[1]))"
    if ($text.Length -le 65536) {
      foreach ($line in $lines) { Write-Host $line }
    } else {
      foreach ($line in ($lines | Select-Object -First 120)) { Write-Host $line.Substring(0, [Math]::Min(2000, $line.Length)) }
      Write-Host '... stream excerpt truncated; see retained raw stream ...'
      foreach ($line in ($lines | Select-Object -Last 40)) { Write-Host $line.Substring(0, [Math]::Min(2000, $line.Length)) }
    }
  }
}
function Get-WSLRegistrationSnapshot {
  $lxssKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
  try {
    $root = Get-ItemProperty -LiteralPath $lxssKey -ErrorAction Stop
  } catch {
    if ($_.CategoryInfo.Category -eq 'ObjectNotFound') {
      return [pscustomobject]@{ RootExists = $false; DefaultExists = $false; DefaultDistribution = $null; Rows = @() }
    }
    throw
  }
  $defaultProperty = $root.PSObject.Properties['DefaultDistribution']
  $defaultValue = if ($null -ne $defaultProperty) { [string]$defaultProperty.Value } else { $null }
  $defaultExists = -not [string]::IsNullOrWhiteSpace($defaultValue)
  $rows = @()
  foreach ($key in @(Get-ChildItem -LiteralPath $lxssKey -ErrorAction Stop)) {
    $entry = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
    $nameProperty = $entry.PSObject.Properties['DistributionName']
    $baseProperty = $entry.PSObject.Properties['BasePath']
    if ($null -eq $nameProperty -or $null -eq $baseProperty -or [string]::IsNullOrWhiteSpace([string]$nameProperty.Value) -or [string]::IsNullOrWhiteSpace([string]$baseProperty.Value)) {
      throw 'WSL registration is missing DistributionName or BasePath; refusing probe ownership decisions.'
    }
    $rows += [pscustomobject]@{ DistributionName = [string]$nameProperty.Value; BasePath = [string]$baseProperty.Value }
  }
  return [pscustomobject]@{ RootExists = $true; DefaultExists = $defaultExists; DefaultDistribution = $defaultValue; Rows = @($rows) }
}
function Write-WSLRegistrationSnapshot {
  param([string]$Label, $Snapshot)
  $default = if ($Snapshot.DefaultExists) { $Snapshot.DefaultDistribution } else { '(absent)' }
  Write-Host "WSL registration snapshot $Label; Lxss key exists=$($Snapshot.RootExists); default=$default"
  foreach ($row in $Snapshot.Rows) { Write-Host "WSL registered distro $($row.DistributionName); BasePath=$($row.BasePath)" }
}
function Get-NormalizedWSLPath {
  param([string]$Path)
  if ($Path.StartsWith('\\?\')) { $Path = $Path.Substring(4) }
  return [IO.Path]::GetFullPath($Path).TrimEnd('\')
}
# BEGIN Invoke-WSL2UtilityVmProbe
function Invoke-WSL2UtilityVmProbe {
  $probeName = "probation-wsl2-probe-$([guid]::NewGuid().ToString('N'))"
  $probeDirectory = Join-Path $env:RUNNER_TEMP $probeName
  $probeResult = [ordered]@{ Outcome = 'not-run'; ProbeName = $probeName; ProbeDirectory = $probeDirectory; ImportExitCode = $null; TimedOut = $false; Cleanup = 'not-needed' }
  $before = $null
  $afterImport = $null
  $afterCleanup = $null
  $wslExe = $null
  $directoryCreated = $false
  $importAttempted = $false
  $importProcessStopped = $true
  $importResult = $null
  $registrationReadable = $false
  try {
    $wslCommand = Get-Command wsl.exe -ErrorAction SilentlyContinue
    if ($null -eq $wslCommand) { throw 'wsl.exe is unavailable; direct utility-VM probe not run.' }
    $wslExe = $wslCommand.Source
    Write-Host "WSL VM probe executable: $wslExe"
    if ([string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) { throw 'RUNNER_TEMP is unavailable; refusing to create a probe directory outside the runner temp root.' }
    $runnerTemp = [IO.Path]::GetFullPath($env:RUNNER_TEMP).TrimEnd('\')
    $probeDirectory = Join-Path $runnerTemp $probeName
    $probeResult.ProbeDirectory = $probeDirectory
    if (Test-Path -LiteralPath $probeDirectory) { throw 'GUID probe directory already exists; refusing to reuse it.' }

    $version = Invoke-BoundedDockerDiagnostic -Label "$probeName-wsl-version" -Executable $wslExe -Arguments '--version' -TimeoutMilliseconds 30000
    if ($null -eq $version) { throw 'wsl.exe --version could not be started.' }
    Write-BoundedDiagnosticStreams -Label 'wsl --version' -Result $version
    $versionText = (Read-DiagnosticText $version.Stdout) + (Read-DiagnosticText $version.Stderr)
    if ($version.TimedOut -or $version.ExitCode -ne 0 -or $versionText -notmatch '(?im)^\s*WSL version:\s*2\.6\.3(?:\.0)?\s*$') {
      throw "Pinned WSL version check failed; expected 2.6.3. Exit=$($version.ExitCode); timeout=$($version.TimedOut)."
    }

    $before = Get-WSLRegistrationSnapshot
    $registrationReadable = $true
    Write-WSLRegistrationSnapshot -Label 'before probe' -Snapshot $before
    if (@($before.Rows | Where-Object { $_.DistributionName -ceq $probeName }).Count -gt 0) { throw 'Generated probe name is already registered; refusing import.' }
    $existingPathOwners = @($before.Rows | Where-Object {
      try { [StringComparer]::OrdinalIgnoreCase.Equals((Get-NormalizedWSLPath $_.BasePath), (Get-NormalizedWSLPath $probeDirectory)) } catch { $false }
    })
    if ($existingPathOwners.Count -gt 0) { throw 'Generated probe path is already registered; refusing import.' }
    $desktopRoot = [IO.Path]::GetFullPath((Join-Path $env:ProgramFiles 'Docker/Docker')).TrimEnd('\')
    $resourcesRoot = Join-Path $desktopRoot 'resources/wsl'
    $archive = Join-Path $resourcesRoot 'wsl-data.tar'
    if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
      Write-Host "Desktop WSL archive gap: expected regular file $archive"
      if (Test-Path -LiteralPath $resourcesRoot) {
        foreach ($entry in @(Get-ChildItem -LiteralPath $resourcesRoot -File -ErrorAction SilentlyContinue | Select-Object -First 50)) {
          Write-Host "resources/wsl entry: $($entry.Name) | $($entry.Length) bytes"
        }
      } else { Write-Host "Bootstrap resource directory missing: $resourcesRoot" }
      $probeResult.Outcome = 'archive-artifact-missing'
    } else {
      $archiveItem = Get-Item -LiteralPath $archive -ErrorAction Stop
      $archiveFullPath = [IO.Path]::GetFullPath($archiveItem.FullName)
      $resourcesPrefix = [IO.Path]::GetFullPath($resourcesRoot) + [IO.Path]::DirectorySeparatorChar
      if ($archiveItem.PSIsContainer -or $archiveItem.Length -le 0 -or ($archiveItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or -not $archiveFullPath.StartsWith($resourcesPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Desktop WSL archive is empty, not regular, a reparse point, or outside the installed resources/wsl directory.'
      }
      $archiveHash = (Get-FileHash -LiteralPath $archiveFullPath -Algorithm SHA256 -ErrorAction Stop).Hash
      Write-Host "Verified existing Desktop WSL archive: $archiveFullPath; size=$($archiveItem.Length); SHA256=$archiveHash"
      $tarExe = Join-Path $env:SystemRoot 'System32/tar.exe'
      if (-not (Test-Path -LiteralPath $tarExe -PathType Leaf)) {
        $probeResult.Outcome = 'archive-listing-tool-unavailable'
        throw "Read-only archive validation requires the built-in system tar.exe at $tarExe."
      }
      $tarArguments = '-tf "' + $archiveFullPath + '"'
      Write-Host "Validating installed WSL archive members with `"$tarExe`" $tarArguments (timeout 30000 ms)"
      $listing = Invoke-BoundedDockerDiagnostic -Label "$probeName-tar-list" -Executable $tarExe -Arguments $tarArguments -TimeoutMilliseconds 30000
      if ($null -eq $listing) {
        $probeResult.Outcome = 'archive-listing-process-start-failed'
        throw 'Built-in tar.exe could not list the installed WSL archive.'
      }
      Write-BoundedDiagnosticStreams -Label 'Desktop WSL archive listing' -Result $listing
      $listingText = Read-DiagnosticText $listing.Stdout
      $members = @($listingText -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
      if ($listing.TimedOut) {
        $probeResult.Outcome = 'archive-listing-timeout'
        throw 'Built-in tar.exe did not list the installed WSL archive within 30 seconds.'
      } elseif ($null -eq $listing.ExitCode) {
        $probeResult.Outcome = 'archive-listing-exit-code-unavailable'
        throw 'Built-in tar.exe finished without a numeric exit code; refusing WSL import.'
      } elseif ($listing.ExitCode -ne 0) {
        $probeResult.Outcome = 'archive-listing-failed'
        throw "Built-in tar.exe rejected the installed WSL archive (exit $($listing.ExitCode)); refusing WSL import."
      } elseif ($members.Count -eq 0) {
        $probeResult.Outcome = 'archive-listing-empty'
        throw 'Built-in tar.exe returned no archive members; refusing WSL import.'
      }
      Write-Host "Read-only archive listing accepted $($members.Count) member names; first 20 follow."
      foreach ($member in ($members | Select-Object -First 20)) { Write-Host $member.Substring(0, [Math]::Min(1000, $member.Length)) }

      if (Test-Path -LiteralPath $probeDirectory) { throw 'GUID probe directory appeared before creation; refusing to use it.' }
      New-Item -ItemType Directory -Path $probeDirectory -ErrorAction Stop | Out-Null
      $directoryCreated = $true
      $quotedDirectory = '"' + $probeDirectory + '"'
      $quotedArchive = '"' + $archiveFullPath + '"'
      $importArguments = '--import {0} {1} {2} --version 2' -f $probeName, $quotedDirectory, $quotedArchive
      Write-Host "WSL VM probe command: `"$wslExe`" $importArguments (timeout 120000 ms)"
      $importAttempted = $true
      $importResult = Invoke-BoundedDockerDiagnostic -Label "$probeName-wsl-import" -Executable $wslExe -Arguments $importArguments -TimeoutMilliseconds 120000 -KillWaitMilliseconds 5000
      if ($null -eq $importResult) {
        $probeResult.Outcome = 'import-process-start-failed'
        $importProcessStopped = $false
      } else {
        $probeResult.ImportExitCode = $importResult.ExitCode
        $probeResult.TimedOut = $importResult.TimedOut
        $importProcessStopped = $importResult.ProcessStopped
        Write-BoundedDiagnosticStreams -Label 'WSL version-2 tar import' -Result $importResult
        if ($importResult.TimedOut) { $probeResult.Outcome = 'import-timeout-unresolved' }
        elseif ($null -eq $importResult.ExitCode) { $probeResult.Outcome = 'import-exit-code-unavailable' }
        elseif ($importResult.ExitCode -eq 0) { $probeResult.Outcome = 'utility-vm-started' }
        else { $probeResult.Outcome = 'import-failed' }
      }
    }
  } catch {
    Write-Host "WSL VM probe diagnostic error: $($_.Exception.Message)"
    if ($probeResult.Outcome -eq 'not-run') { $probeResult.Outcome = 'probe-precondition-failed' }
  } finally {
    if ($importAttempted -and $registrationReadable -and $null -ne $importResult -and $null -ne $importResult.ExitCode -and -not $importResult.TimedOut) {
      try {
        $afterImport = Get-WSLRegistrationSnapshot
        Write-WSLRegistrationSnapshot -Label 'after import attempt' -Snapshot $afterImport
        $matching = @($afterImport.Rows | Where-Object { $_.DistributionName -ceq $probeName })
        $matchingPathRows = @($afterImport.Rows | Where-Object {
          try { [StringComparer]::OrdinalIgnoreCase.Equals((Get-NormalizedWSLPath $_.BasePath), (Get-NormalizedWSLPath $probeDirectory)) } catch { $false }
        })
        if (-not $importProcessStopped) {
          $probeResult.Cleanup = 'retained-import-process-stop-unconfirmed'
          Write-Host "Probe cleanup refused: import process stop not confirmed; retaining $probeDirectory"
        } elseif ($matching.Count -gt 1) {
          $probeResult.Cleanup = 'retained-ambiguous-registration'
          Write-Host 'Probe cleanup refused: multiple registrations use the GUID name.'
        } elseif ($matching.Count -eq 1) {
          $registeredPath = Get-NormalizedWSLPath ([string]$matching[0].BasePath)
          $expectedPath = Get-NormalizedWSLPath $probeDirectory
          if (-not [StringComparer]::OrdinalIgnoreCase.Equals($registeredPath, $expectedPath)) {
            $probeResult.Cleanup = 'retained-unexpected-basepath'
            Write-Host "Probe cleanup refused: exact GUID registration has unexpected BasePath '$registeredPath'; expected '$expectedPath'."
          } elseif ($matchingPathRows.Count -ne 1) {
            $probeResult.Cleanup = 'retained-ambiguous-basepath-ownership'
            Write-Host "Probe cleanup refused: $($matchingPathRows.Count) registrations use the generated BasePath."
          } else {
            $unregister = Invoke-BoundedDockerDiagnostic -Label "$probeName-wsl-unregister" -Executable $wslExe -Arguments "--unregister $probeName" -TimeoutMilliseconds 30000 -KillWaitMilliseconds 5000
            if ($null -ne $unregister) { Write-BoundedDiagnosticStreams -Label 'WSL probe unregister' -Result $unregister }
            if ($null -eq $unregister -or $unregister.TimedOut -or $unregister.ExitCode -ne 0) { $probeResult.Cleanup = 'retained-unregister-failed' }
            else { $probeResult.Cleanup = 'unregistered-owned-probe' }
          }
        } elseif ($matchingPathRows.Count -gt 0) {
          $probeResult.Cleanup = 'retained-basepath-owned-by-other-registration'
          Write-Host 'Probe cleanup refused: another WSL registration uses the probe directory.'
        } else {
          $probeResult.Cleanup = 'no-probe-registration'
          Write-Host 'WSL probe registration absent after import; no foreign registration owns the probe path.'
        }
      } catch {
        $probeResult.Cleanup = 'retained-registry-query-failed'
        Write-Host "Probe cleanup refused because ownership could not be verified: $($_.Exception.Message)"
      }
    }
    if ($directoryCreated) { Write-Host "Probe directory retained for disposable runner teardown: $probeDirectory" }
    if ($registrationReadable) {
      try {
        $afterCleanup = Get-WSLRegistrationSnapshot
        Write-WSLRegistrationSnapshot -Label 'after cleanup' -Snapshot $afterCleanup
        $defaultsMatch = ($before.DefaultExists -eq $afterCleanup.DefaultExists) -and [StringComparer]::OrdinalIgnoreCase.Equals([string]$before.DefaultDistribution, [string]$afterCleanup.DefaultDistribution)
        if (-not $defaultsMatch) {
          $probeResult.Cleanup = 'default-distribution-changed'
          Write-Host "WSL default distribution changed during probe; before='$($before.DefaultDistribution)' after='$($afterCleanup.DefaultDistribution)'. No unrelated registry value was modified."
        }
      } catch {
        $probeResult.Cleanup = 'final-registry-query-failed'
        Write-Host "Final WSL registration/default comparison unavailable: $($_.Exception.Message)"
      }
    }
  }
  Write-Host "WSL utility VM probe outcome: $($probeResult.Outcome); cleanup: $($probeResult.Cleanup); diagnostic only, no Desktop/OCI admission."
  return [pscustomobject]$probeResult
}
# END Invoke-WSL2UtilityVmProbe
if (-not (Test-Path -LiteralPath $dockerExe)) {
  Write-Output 'Docker CLI unavailable for native Desktop log query.'
} else {
  $help = Invoke-BoundedDockerDiagnostic -Label 'logs-help' -Arguments 'desktop logs --help'
  if ($null -ne $help) {
    $helpText = (Get-Content -LiteralPath $help.Stdout -Raw -ErrorAction SilentlyContinue) + (Get-Content -LiteralPath $help.Stderr -Raw -ErrorAction SilentlyContinue)
    Write-Output 'docker desktop logs --help excerpt (first 40 lines):'
    Write-DockerDiagnosticExcerpt -Path $help.Stdout -First 40 -Last 0
    Write-DockerDiagnosticExcerpt -Path $help.Stderr -First 40 -Last 0
    if ($help.ExitCode -eq 0 -and $helpText -match '--boot' -and $helpText -match '--priority') {
      Write-Output 'Pinned Docker CLI help supports --boot and --priority; collecting the current boot logs.'
      $logs = Invoke-BoundedDockerDiagnostic -Label 'logs' -Arguments 'desktop logs --boot 0 --priority 0'
      if ($null -ne $logs) {
        Write-Output 'docker desktop logs output (first 80 and last 40 lines; full output retained locally):'
        Write-DockerDiagnosticExcerpt -Path $logs.Stdout -First 80 -Last 40
        Write-DockerDiagnosticExcerpt -Path $logs.Stderr -First 80 -Last 40
      }
    } else {
      Write-Output 'Pinned Docker CLI help does not confirm both required flags; native log query skipped.'
    }
  }
}
if ($env:DOCKER_DESKTOP_FAILURE_CONTEXT -eq 'startup-timeout') {
  try { Invoke-WSL2UtilityVmProbe | Out-Null } catch { Write-Host "WSL utility VM probe failed nonfatally: $($_.Exception.Message)" }
}
POWERSHELL
    DOCKER_DESKTOP_FAILURE_CONTEXT="${2:-}" powershell.exe -NoProfile -Command "$ps_script" || true
    local log log_count=0 vm_init_log
    for log in "$LOCALAPPDATA"/Docker/log/host/*.log*; do
      [ -f "$log" ] || continue
      if [ "$log_count" -ge 50 ]; then echo 'Backend log output capped at 50 files; see the Windows log inventory for additional files.'; break; fi
      log_count=$((log_count + 1))
      echo "--- $log"
      echo 'First matching backend error records (up to 120 lines):'
      grep -nEi '\[([EF])\]|(^|[^[:alnum:]_])(error|fatal|panic|fail|failed|failure)([^[:alnum:]_]|$)|0x[0-9a-f]+' "$log" | head -n 120 | cut -c1-2000 || true
      echo 'Recent backend log tail (up to 40 lines):'
      tail -n 40 "$log"
    done || true
    vm_init_log="$LOCALAPPDATA/Docker/log/vm/init.log"
    if [ -f "$vm_init_log" ]; then
      echo "--- $vm_init_log"
      echo 'VM init log (first 80 and last 40 lines; lines capped at 2,000 characters):'
      head -n 80 "$vm_init_log" | cut -c1-2000
      tail -n 40 "$vm_init_log" | cut -c1-2000
    fi
  fi
  docker info 2>&1 | tail -n 20 || true
  echo "::endgroup::"
}

write_settings() {
  local dir file
  if [ "$1" = mac ]; then dir="$HOME/Library/Group Containers/group.com.docker"; else dir="$APPDATA/Docker"; fi
  mkdir -p "$dir"
  file="$dir/settings-store.json"
  # Licence accepted, onboarding and the UI window off, no telemetry; the classic image store, the one tests/oci_native.rs is calibrated on.
  printf '%s\n' '{"LicenseTermsVersion": 2, "DisplayedOnboarding": true, "OpenUIOnStartupDisabled": true, "AutoStart": false, "UsageStatistics": false, "UseContainerdSnapshotter": false}' > "$file"
  echo "settings written to $file"
}

add_cli_to_path() {
  local bin
  if [ "$1" = mac ]; then bin=/Applications/Docker.app/Contents/Resources/bin; else bin="/c/Program Files/Docker/Docker/resources/bin"; fi
  [ -d "$bin" ] || fail "the Docker Desktop CLI directory $bin is missing after the install"
  export PATH="$bin:$PATH"
  if [ "$1" = windows ]; then bin="$(cygpath -w "$bin")"; fi
  echo "$bin" >> "${GITHUB_PATH:-/dev/null}"
}

install_desktop() {
  local os file timeout deadline
  os="$(host_os)"
  pin_for "$os"
  mkdir -p "$STATE_DIR"
  file="$STATE_DIR/$(basename "${INSTALLER_URL//%20/ }")"
  curl --fail --silent --show-error --location --output "$file" "$INSTALLER_URL"
  verify_installer "$file"
  echo "$INSTALLER_SHA256" > "$STATE_DIR/installer.sha256"
  write_settings "$os"
  if [ "$os" = mac ]; then
    sudo hdiutil attach -nobrowse -mountpoint /Volumes/Docker "$file"
    sudo /Volumes/Docker/Docker.app/Contents/MacOS/install --accept-license --user="$(id -un)" || { diagnose mac; fail "the Docker Desktop installer failed"; }
    sudo hdiutil detach /Volumes/Docker
  else
    if [ "$INSTALLER_URL" = "$WIN_ARM_URL" ]; then
      local wsl_file wsl_exit desktop_hash
      wsl_file="$STATE_DIR/wsl-2.6.3-arm64.msi"
      curl --fail --silent --show-error --location --output "$wsl_file" "$WSL_ARM_URL"
      desktop_hash="$INSTALLER_SHA256"
      INSTALLER_SHA256="$WSL_ARM_SHA256"
      verify_installer "$wsl_file"
      INSTALLER_SHA256="$desktop_hash"
      local wsl_status
      wsl_status="$(powershell.exe -NoProfile -Command "\$p = Start-Process msiexec.exe -ArgumentList @('/i','$(cygpath -w "$wsl_file")','/qn','/norestart') -Wait -PassThru; \$p.ExitCode")" || fail "could not install pinned WSL 2.6.3"
      wsl_exit="$(printf '%s\n' "$wsl_status" | tr -d '\r' | tail -n 1)"
      [ "$wsl_exit" != 3010 ] || fail "pinned WSL 2.6.3 requires a reboot; refusing to continue on this instance"
      [ "$wsl_exit" = 0 ] || fail "pinned WSL 2.6.3 installer returned $wsl_exit"
      wsl.exe --set-default-version 2 || fail "could not pin WSL default version to 2"
    fi
    powershell.exe -NoProfile -Command "\$p = Start-Process -FilePath '$(cygpath -w "$file")' -ArgumentList 'install','--quiet','--accept-license','--backend=wsl-2','--no-windows-containers' -Wait -PassThru; exit \$p.ExitCode" \
      || { diagnose windows; fail "the Docker Desktop installer failed"; }
  fi
  add_cli_to_path "$os"
  (docker desktop start --detach || { [ "$os" = mac ] && open -a /Applications/Docker.app; }) || true
  timeout="${DESKTOP_START_TIMEOUT:-600}"
  deadline=$((SECONDS + timeout))
  until docker info >/dev/null 2>&1; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      diagnose "$os" startup-timeout
      fail "Docker Desktop $PIN did not answer docker info within ${timeout}s on this runner (the evidence is in the log above)"
    fi
    sleep 5
  done
  verify_local_context
  echo "Docker Desktop answers docker info after $SECONDS s"
}

witness() {
  command -v docker >/dev/null || fail "docker is required and missing (run install first)"
  local os py platform
  os="$(host_os)"
  py="$(command -v python3 || command -v python)" || fail "python is required to judge the witness"
  pin_for "$os"
  verify_local_context
  platform="$(docker version --format '{{.Server.Platform.Name}}')"
  docker version
  printf '{"runner_os": "%s", "installer_sha256": "%s", "pinned_sha256": "%s", "pin": "%s", "server_platform": "%s", "server_version": "%s", "client_version": "%s", "server_os_arch": "%s"}\n' \
    "$(if [ "$os" = mac ]; then echo "macOS $(sw_vers -productVersion) $(uname -m)"; else echo "Windows $(cmd //c ver | tr -d '\r' | tr -s '\n' ' ') $(native_windows_arch)"; fi)" \
    "$(cat "$STATE_DIR/installer.sha256")" "$INSTALLER_SHA256" "$PIN" "$platform" \
    "$(docker version --format '{{.Server.Version}}')" "$(docker version --format '{{.Client.Version}}')" "$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')" \
    | "$py" "$here/docker_desktop_facts.py"
}

main() {
  case "${1:-}" in
    install) install_desktop ;;
    witness) witness ;;
    verify-local) command -v docker >/dev/null || fail "docker is required"; verify_local_context ;;
    *) echo "usage: $0 install|witness" >&2; exit 2 ;;
  esac
}

# Sourced by the script test: only the functions are defined.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
