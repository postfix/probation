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
  param([string]$Label, [string[]]$Arguments)
  $stdout = Join-Path $diagnosticDir "docker-desktop-$Label.stdout.txt"
  $stderr = Join-Path $diagnosticDir "docker-desktop-$Label.stderr.txt"
  try {
    $process = Start-Process -FilePath $dockerExe -ArgumentList $Arguments -PassThru -NoNewWindow -RedirectStandardOutput $stdout -RedirectStandardError $stderr -ErrorAction Stop
    $null = $process.Handle # Windows PowerShell 5.1 needs the process handle opened before ExitCode is read.
    if (-not $process.WaitForExit(30000)) {
      try { $process.Kill(); $process.WaitForExit() } catch {}
      Write-Host "docker desktop logs $Label timed out after 30 seconds; killed only the diagnostic CLI process. Output retained at $stdout and $stderr"
      return [pscustomobject]@{ ExitCode = $null; Stdout = $stdout; Stderr = $stderr }
    }
    Write-Host "docker desktop logs $Label exit code: $($process.ExitCode); output retained at $stdout and $stderr"
    return [pscustomobject]@{ ExitCode = $process.ExitCode; Stdout = $stdout; Stderr = $stderr }
  } catch {
    Write-Host "docker desktop logs $Label could not run: $($_.Exception.Message)"
    return $null
  }
}
function Write-DockerDiagnosticExcerpt {
  param([string]$Path, [int]$First, [int]$Last)
  if (-not (Test-Path -LiteralPath $Path)) { return }
  Get-Content -LiteralPath $Path -TotalCount $First -ErrorAction SilentlyContinue
  if ($Last -gt 0) { Get-Content -LiteralPath $Path -Tail $Last -ErrorAction SilentlyContinue }
}
if (-not (Test-Path -LiteralPath $dockerExe)) {
  Write-Output 'Docker CLI unavailable for native Desktop log query.'
} else {
  $help = Invoke-BoundedDockerDiagnostic -Label 'logs-help' -Arguments @('desktop', 'logs', '--help')
  if ($null -ne $help) {
    $helpText = (Get-Content -LiteralPath $help.Stdout -Raw -ErrorAction SilentlyContinue) + (Get-Content -LiteralPath $help.Stderr -Raw -ErrorAction SilentlyContinue)
    Write-Output 'docker desktop logs --help excerpt (first 40 lines):'
    Write-DockerDiagnosticExcerpt -Path $help.Stdout -First 40 -Last 0
    Write-DockerDiagnosticExcerpt -Path $help.Stderr -First 40 -Last 0
    if ($help.ExitCode -eq 0 -and $helpText -match '--boot' -and $helpText -match '--priority') {
      Write-Output 'Pinned Docker CLI help supports --boot and --priority; collecting the current boot logs.'
      $logs = Invoke-BoundedDockerDiagnostic -Label 'logs' -Arguments @('desktop', 'logs', '--boot', '0', '--priority', '0')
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
POWERSHELL
    powershell.exe -NoProfile -Command "$ps_script" || true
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
      diagnose "$os"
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
