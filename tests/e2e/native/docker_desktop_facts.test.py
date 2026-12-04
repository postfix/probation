#!/usr/bin/env python3
"""The witness check of the Docker Desktop lanes (native-service.yml jobs docker-desktop-macos and docker-desktop-windows). Given the facts the lane
collects (the runner's OS, the SHA-256 of the installer it ran and the pinned one, `docker version` server platform name and engine version, the
client version, the server's OS/arch), docker_desktop_facts.py prints one witness line, or exits 1 naming the wrong fact: an installer that is not the
pinned file, a daemon that is not Docker Desktop at the pinned version and build, or a server that is not a Linux VM.
python3 tests/e2e/native/docker_desktop_facts.test.py"""
import json, os, pathlib, shutil, subprocess, sys, tempfile
for _stream in (sys.stdout, sys.stderr):
    _stream.reconfigure(errors="backslashreplace")

here = pathlib.Path(__file__).resolve().parent
checks = 0
SHA = "94e4ccec4a035b7dcdf67cfff0520d4b46ee873ae04b155abc0d22b333cc90ad"
ARM_SHA = "91d18626e6c297bebc9fadb73451844b7cb3300b38161aabba1aa44d87e8c40e"
GOOD = {
    "runner_os": "macOS 26.1 arm64",
    "installer_sha256": SHA,
    "pinned_sha256": SHA,
    "pin": "4.97.0 (244584)",
    "server_platform": "Docker Desktop 4.97.0 (244584)",
    "server_version": "29.9.4",
    "client_version": "29.9.4",
    "server_os_arch": "linux/arm64",
}


def run(facts, raw=None):
    global checks
    checks += 1
    return subprocess.run([sys.executable, str(here / "docker_desktop_facts.py")], input=raw if raw is not None else json.dumps(facts),
                          capture_output=True, encoding="utf-8", errors="replace")


def mutated(**changes):
    facts = dict(GOOD)
    facts.update(changes)
    return facts


def refuses(facts, needle, raw=None):
    global checks
    r = run(facts, raw)
    checks += 3
    assert r.returncode == 1, f"expected exit 1 for {needle!r}, got {r.returncode}: {r.stdout}{r.stderr}"
    assert needle in r.stderr, f"stderr must name {needle!r}: {r.stderr!r}"
    assert "WITNESS" not in r.stdout, f"a refused run must print no witness: {r.stdout!r}"


r = run(GOOD)
assert r.returncode == 0, r.stderr
assert r.stdout.strip() == f"DOCKER DESKTOP WITNESS: Docker Desktop 4.97.0 (244584), runner macOS 26.1 arm64, installer sha256 {SHA}, engine 29.9.4 (client 29.9.4), server linux/arm64", r.stdout
checks += 2
arm = mutated(runner_os="Windows 11 ARM64", installer_sha256=ARM_SHA, pinned_sha256=ARM_SHA, server_os_arch="linux/arm64")
r = run(arm)
assert r.returncode == 0, r.stderr
assert r.stdout.strip() == f"DOCKER DESKTOP WITNESS: Docker Desktop 4.97.0 (244584), runner Windows 11 ARM64, installer sha256 {ARM_SHA}, engine 29.9.4 (client 29.9.4), server linux/arm64", r.stdout
checks += 2
refuses(mutated(installer_sha256="0" * 64), "installer")
refuses(mutated(installer_sha256=""), "installer")
refuses(mutated(pinned_sha256=""), "installer")
refuses(mutated(server_platform="Docker Engine - Community"), "Docker Desktop")
refuses(mutated(server_platform="Docker Desktop 4.96.1 (240000)"), "4.97.0 (244584)")
refuses(mutated(server_platform="Docker Desktop 4.97.0 (244585)"), "4.97.0 (244584)")
refuses(mutated(server_os_arch="windows/amd64"), "Linux VM")
refuses(mutated(server_version=""), "engine version")
refuses(mutated(runner_os=""), "runner")
refuses({k: v for k, v in GOOD.items() if k != "server_platform"}, "Docker Desktop")
refuses({}, "not JSON", raw="not json")

# The lane script (docker-desktop.sh): its pins are the published checksums, a wrong installer is refused, and a runner that is neither macOS nor
# Windows, or has no docker on PATH, fails instead of skipping. Sourced, so its functions run without installing anything.
import hashlib
script = pathlib.Path(os.environ.get("DOCKER_DESKTOP_SCRIPT", here / "docker-desktop.sh"))
bash = shutil.which("bash")

with tempfile.TemporaryDirectory(dir=os.environ.get("NATIVE_TEST_SCRATCH")) as d:
    platform_bin = pathlib.Path(d) / "platform-bin"
    platform_bin.mkdir()
    fake_uname = platform_bin / "uname"
    fake_uname.write_text('#!/bin/sh\ncase "${1:-}" in -s) echo Linux;; -m) echo "${FAKE_UNAME_ARCH:-x86_64}";; *) echo Linux;; esac\n', encoding="utf-8", newline="\n")
    fake_uname.chmod(0o755)
    linux_path = os.pathsep.join((str(platform_bin), os.environ["PATH"]))

    def sh(code, *args, path=None, arch="x86_64"):
        global checks
        checks += 1
        env = {**os.environ, "PATH": path if path is not None else linux_path, "FAKE_UNAME_ARCH": arch}
        return subprocess.run([bash, "-c", 'set -euo pipefail; . "$1"; eval "$2"', "test", str(script), code, *map(str, args)],
                              capture_output=True, encoding="utf-8", errors="replace", env=env)

    def cli(*args, path=None):
        global checks
        checks += 1
        return subprocess.run([bash, str(script), *args], capture_output=True, encoding="utf-8", errors="replace",
                              env={**os.environ, "PATH": path if path is not None else os.environ["PATH"]})

    r = cli()
    assert r.returncode == 2 and "usage" in r.stderr, (r.returncode, r.stderr)
    r = cli("install", path=linux_path)
    assert r.returncode == 1 and "macOS and Windows" in r.stderr, (r.returncode, r.stderr)
    r = sh('pin_for mac; echo "$INSTALLER_URL $INSTALLER_SHA256"', arch="arm64")
    assert r.stdout.strip() == "https://desktop.docker.com/mac/main/arm64/244584/Docker.dmg 94e4ccec4a035b7dcdf67cfff0520d4b46ee873ae04b155abc0d22b333cc90ad", r.stdout + r.stderr
    r = sh('pin_for mac; echo "$INSTALLER_URL $INSTALLER_SHA256"', arch="x86_64")
    assert r.stdout.strip() == "https://desktop.docker.com/mac/main/amd64/244584/Docker.dmg 98da1a82dac734ba6a14c3e0379f5655ce0bd52a04cf8bb47f4e4642c914f695", r.stdout + r.stderr
    r = sh('pin_for windows; echo "$INSTALLER_URL $INSTALLER_SHA256"', arch="x86_64")
    assert r.stdout.strip() == "https://desktop.docker.com/win/main/amd64/244584/Docker%20Desktop%20Installer.exe 2668273f82b342a058a28f9ab53ea7bddde10bb6d51307ce2ec54c2d36459744", r.stdout + r.stderr
    installer = pathlib.Path(d) / "installer"
    installer.write_bytes(b"not the vendor installer")
    r = sh(f'INSTALLER_SHA256={"0" * 64}; verify_installer "$3"', installer)
    assert r.returncode == 1 and "sha256" in r.stderr and "refusing" in r.stderr, (r.returncode, r.stderr)
    r = sh(f'INSTALLER_SHA256={hashlib.sha256(installer.read_bytes()).hexdigest()}; verify_installer "$3"', installer)
    assert r.returncode == 0, r.stderr
    bare = pathlib.Path(d) / "bin"
    bare.mkdir()
    fixture_env = {**os.environ, "PATH": str(bare)}
    original_tools = {}
    for tool in ("dirname", "uname", "cat"):
        original = shutil.which(tool)
        if not original:
            raise RuntimeError(f"native test prerequisite is missing: {tool}")
        original_tools[tool] = pathlib.Path(original).as_posix()
        variable = f"NATIVE_TEST_ORIGINAL_{tool.upper()}"
        fixture_env[variable] = original_tools[tool]
        wrapper = bare / tool
        wrapper.write_text(f'#!/bin/sh\nexec "${variable}" "$@"\n', encoding="utf-8", newline="\n")
        wrapper.chmod(0o755)
    r = subprocess.run([bash, str(script), "witness"], capture_output=True, encoding="utf-8", errors="replace", env=fixture_env)
    if r.returncode != 1 or "docker is required" not in r.stderr:
        path_arg = str(script)
        wrapper = subprocess.run([bash, "-c", 'dirname "$1"', "probe", path_arg], capture_output=True, encoding="utf-8", errors="replace", env=fixture_env)
        original = subprocess.run([original_tools["dirname"], path_arg], capture_output=True, encoding="utf-8", errors="replace", env=fixture_env)
        diagnostic = (f"dirname wrapper exit={wrapper.returncode} stdout={wrapper.stdout!r} stderr={wrapper.stderr!r}; "
                      f"original exit={original.returncode} stdout={original.stdout!r} stderr={original.stderr!r}")
        raise AssertionError((r.returncode, r.stderr, diagnostic))
    checks += 7
print(f"docker_desktop_facts.test: {checks} checks")
