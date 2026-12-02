#!/usr/bin/env python3
"""The witness check of the systemd-in-container Docker Engine lane (native-service.yml job docker-engine-systemd). Given the facts the lane
collects (systemd's version line, the name of PID 1, `docker info` as JSON, the network namespaces of the container and of the runner),
systemd_engine_facts.py prints one witness line, or exits 1 naming the fact that is wrong: PID 1 not systemd, an engine that is not the pinned
version, a storage driver other than overlay2 (a vfs daemon is the userns witness the design says is not enough), a rootless daemon, or a
daemon whose network namespace is not the runner's (then the firewall on the runner's loopback is not its route).
python3 tests/e2e/native/systemd_engine_facts.test.py"""
import json, os, pathlib, shutil, subprocess, sys, tempfile
for _stream in (sys.stdout, sys.stderr):
    _stream.reconfigure(errors="backslashreplace")

here = pathlib.Path(__file__).resolve().parent
checks = 0
GOOD = {
    "pin": "29.9.2",
    "systemd": "systemd 255 (255.4-1ubuntu8.6)",
    "pid1": "systemd",
    "docker_info": {"ServerVersion": "29.9.2", "Driver": "overlay2", "SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"]},
    "host_netns": "net:[4026531840]",
    "container_netns": "net:[4026531840]",
}


def run(facts, raw=None):
    global checks
    checks += 1
    return subprocess.run([sys.executable, str(here / "systemd_engine_facts.py")], input=raw if raw is not None else json.dumps(facts),
                          capture_output=True, encoding="utf-8", errors="replace")


def mutated(**changes):
    facts = json.loads(json.dumps(GOOD))
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(facts.get(key), dict):
            facts[key].update(value)
        else:
            facts[key] = value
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
assert r.stdout.strip() == "SYSTEMD ENGINE WITNESS: systemd 255, pid1 systemd, engine 29.9.2, storage overlay2, rootless false, route host-network loopback", r.stdout
checks += 2
refuses(mutated(pid1="bash"), "PID 1")
refuses(mutated(docker_info={"Driver": "vfs"}), "overlay2")
refuses(mutated(docker_info={"Driver": "overlayfs"}), "overlay2")
refuses(mutated(docker_info={"SecurityOptions": ["name=seccomp,profile=builtin", "name=rootless"]}), "rootless")
refuses(mutated(docker_info={"ServerVersion": "29.9.1"}), "29.9.2")
refuses(mutated(container_netns="net:[4026532999]"), "network namespace")
refuses(mutated(container_netns=""), "network namespace")
refuses(mutated(systemd="not a version"), "systemd version")
refuses(mutated(systemd=""), "systemd version")
refuses({k: v for k, v in GOOD.items() if k != "docker_info"}, "docker_info")
refuses(mutated(docker_info={"Driver": None}), "overlay2")
refuses({}, "not JSON", raw="not json")
refuses({}, "docker_info")

# The lane script refuses before it touches anything: no usage, no runner directory, no podman.
script = pathlib.Path(os.environ.get("SYSTEMD_ENGINE_SCRIPT", here / "systemd-engine.sh"))
with tempfile.TemporaryDirectory(dir=os.environ.get("NATIVE_TEST_SCRATCH")) as d:
    bin_dir = pathlib.Path(d) / "bin"
    bin_dir.mkdir()
    original_tools = {}
    tool_env = {}
    for tool in ("dirname", "uname", "true", "sudo"):  # everything `up` needs before it looks for podman, except podman
        if tool == "uname":
            fake = bin_dir / tool
            fake.write_text('#!/bin/sh\ncase "${1:-}" in -s) echo Linux;; -m) echo x86_64;; *) echo Linux;; esac\n', encoding="utf-8", newline="\n")
            fake.chmod(0o755)
            continue
        found = shutil.which(tool)
        if found and tool != "sudo":
            original_tools[tool] = pathlib.Path(found).as_posix()
            variable = f"NATIVE_TEST_ORIGINAL_{tool.upper()}"
            tool_env[variable] = original_tools[tool]
            wrapper = bin_dir / tool
            wrapper.write_text(f'#!/bin/sh\nexec "${variable}" "$@"\n', encoding="utf-8", newline="\n")
            wrapper.chmod(0o755)
    env = {**os.environ, **tool_env, "PATH": str(bin_dir), "RUNNER_TEMP": d}

    def dirname_diagnostic(fixture_env):
        path_arg = str(script)
        wrapper = subprocess.run([shutil.which("bash"), "-c", 'dirname "$1"', "probe", path_arg],
                                 capture_output=True, encoding="utf-8", errors="replace", env=fixture_env)
        original = subprocess.run([original_tools["dirname"], path_arg], capture_output=True, encoding="utf-8", errors="replace", env=fixture_env)
        return (f"dirname wrapper exit={wrapper.returncode} stdout={wrapper.stdout!r} stderr={wrapper.stderr!r}; "
                f"original exit={original.returncode} stdout={original.stdout!r} stderr={original.stderr!r}")

    def lane(*args, env=env):
        global checks
        checks += 1
        return subprocess.run([shutil.which("bash"), str(script), *args], capture_output=True, encoding="utf-8", errors="replace", env=env)

    r = lane()
    if r.returncode != 2 or "usage" not in r.stderr:
        raise AssertionError((r.returncode, r.stderr, dirname_diagnostic(env)))
    missing_runner_temp = dict(env)
    missing_runner_temp.pop("RUNNER_TEMP", None)
    r = lane("up", env=missing_runner_temp)
    if r.returncode != 1 or "RUNNER_TEMP" not in r.stderr:
        raise AssertionError((r.returncode, r.stderr, dirname_diagnostic(missing_runner_temp)))
    r = lane("up")
    if r.returncode != 1 or "podman is required and missing" not in r.stderr:
        raise AssertionError((r.returncode, r.stderr, dirname_diagnostic(env)))
    assert not (pathlib.Path(d) / "systemd-engine").exists(), "a refused run creates nothing"
    checks += 6
print(f"systemd_engine_facts.test: {checks} checks")
