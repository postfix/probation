#!/usr/bin/env bash
# The Docker Desktop lanes (native-service.yml jobs docker-desktop-macos on macos-26-intel and docker-desktop-windows on the hosted Windows image,
# WSL 2 backend). Both run on GitHub-hosted runners; a runner that cannot start Docker Desktop FAILS the job with the reason, never skips.
#   install   download the official installer of the PINNED build (Docker Desktop 4.97.0, build 244584; macOS architecture-specific .dmg, Windows x64 .exe),
#             refuse it unless its sha256 is the published one, install it non-interactively (licence accepted, no sign-in), start it, and wait
#             for `docker info` for at most DESKTOP_START_TIMEOUT seconds (default 600); on failure print what the runner reports about
#             virtualization, WSL and Docker Desktop's own logs, then exit 1
#   witness   print the installer hash and the bundled CLI and server versions, and the judged witness line (docker_desktop_facts.py)
# The installer is vendor software under its own agreement (docs.docker.com/subscription-billing/desktop-license): it is downloaded on the
# disposable runner and is never committed or redistributed. Checksums: desktop.docker.com/{mac/main/arm64,win/main/amd64}/244584/checksums.txt.
#   tests/e2e/native/docker-desktop.sh install|witness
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
STATE_DIR="${RUNNER_TEMP:-${TMPDIR:-.}}/docker-desktop"

fail() { echo "docker-desktop.sh: $*" >&2; exit 1; }

host_os() {
  case "$(uname -s)" in
    Darwin) echo mac ;;
    MINGW*|MSYS*|CYGWIN*) echo windows ;;
    *) fail "Docker Desktop is installed on macOS and Windows runners only; this is $(uname -s)" ;;
  esac
}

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
      case "$(uname -m)" in
        x86_64|AMD64) INSTALLER_URL="$WIN_URL"; INSTALLER_SHA256="$WIN_SHA256" ;;
        *) fail "unsupported Windows architecture $(uname -m)" ;;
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
    for log in "$LOCALAPPDATA"/Docker/log/host/*.log; do [ -f "$log" ] && { echo "--- $log"; tail -n 40 "$log"; }; done || true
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
  echo "Docker Desktop answers docker info after $SECONDS s"
}

witness() {
  command -v docker >/dev/null || fail "docker is required and missing (run install first)"
  local os py platform
  os="$(host_os)"
  py="$(command -v python3 || command -v python)" || fail "python is required to judge the witness"
  pin_for "$os"
  platform="$(docker version --format '{{.Server.Platform.Name}}')"
  docker version
  printf '{"runner_os": "%s", "installer_sha256": "%s", "pinned_sha256": "%s", "pin": "%s", "server_platform": "%s", "server_version": "%s", "client_version": "%s", "server_os_arch": "%s"}\n' \
    "$(if [ "$os" = mac ]; then echo "macOS $(sw_vers -productVersion) $(uname -m)"; else echo "Windows $(cmd //c ver | tr -d '\r' | tr -s '\n' ' ') $(uname -m)"; fi)" \
    "$(cat "$STATE_DIR/installer.sha256")" "$INSTALLER_SHA256" "$PIN" "$platform" \
    "$(docker version --format '{{.Server.Version}}')" "$(docker version --format '{{.Client.Version}}')" "$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')" \
    | "$py" "$here/docker_desktop_facts.py"
}

main() {
  case "${1:-}" in
    install) install_desktop ;;
    witness) witness ;;
    *) echo "usage: $0 install|witness" >&2; exit 2 ;;
  esac
}

# Sourced by the script test: only the functions are defined.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
