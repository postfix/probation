#!/usr/bin/env python3
"""Exercise the real up CLI with a deterministic, isolated Podman startup fixture."""
import os, pathlib, shutil, subprocess, sys, tempfile

here = pathlib.Path(__file__).resolve().parent
checks = 0
if sys.platform == "win32":
    raise RuntimeError("the systemd bootstrap fixture requires POSIX; run_tests.py skips it on Windows")
if sys.platform != "win32":
    with tempfile.TemporaryDirectory(dir=os.environ.get("NATIVE_TEST_SCRATCH")) as directory:
        root = pathlib.Path(directory)
        binary = root / "bin"
        binary.mkdir()
        # Only the external container runtime, privilege boundary and clock are substituted.
        fake = binary / "fixture"
        fake.write_text(f"#!{sys.executable}\n" + '''import os, pathlib, sys, time
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
root = pathlib.Path(os.environ["RUNNER_TEMP"])
scenario = os.environ["BOOT_SCENARIO"]
if name == "uname":
    print("Linux" if args == ["-s"] else "x86_64")
elif name == "sudo":
    if args == ["-n", "true"]: sys.exit(0)
    os.execvp(args[0], args)
elif name == "timeout":
    # Run a real timeout with a shortened budget; a hung command must actually be killed.
    os.execv(os.environ["REAL_TIMEOUT"], ["timeout", "1", *args[1:]])
elif name == "sleep":
    time.sleep(0.01)
elif name == "podman":
    with (root / "calls").open("a") as log: log.write(" ".join(args) + "\\n")
    if args[0] == "build": pass
    elif args[0] == "run": print("fixture-container-id")
    elif args[0] == "inspect":
        print("false" if scenario == "dead" else "true")
    elif args[0] == "logs": print("container boot diagnostic", file=sys.stderr)
    elif "journalctl" in args: print("PID1 journal diagnostic", file=sys.stderr)
    elif "is-system-running" in args:
        counter = root / "polls"
        n = int(counter.read_text()) + 1 if counter.exists() else 1
        counter.write_text(str(n))
        if scenario == "hung": time.sleep(20)
        if n == 1 or scenario == "bus-missing":
            print("Failed to connect to bus: No such file or directory", file=sys.stderr)
            sys.exit(1)
        state = ("initializing" if scenario == "initializing" else "starting") if n == 2 else ("running" if scenario == "initializing" else scenario)
        print(state)
        sys.exit(0 if state == "running" else 1)
    elif "/usr/local/bin/docker-engine.sh" in args:
        (root / "installed").touch()
        sys.exit(42)  # Sentinel: readiness handed off to installation; never install a daemon here.
    else: sys.exit("unexpected fixture command: " + repr(args))
else: sys.exit("unexpected fixture tool: " + name)
''', encoding="utf-8")
        fake.chmod(0o755)
        for tool in ("uname", "sudo", "timeout", "sleep", "podman"):
            (binary / tool).symlink_to(fake)
        for tool in ("bash", "dirname", "mkdir", "id"):
            (binary / tool).symlink_to(shutil.which(tool))

        def run(scenario):
            work = root / scenario
            work.mkdir()
            env = {**os.environ, "PATH": str(binary), "RUNNER_TEMP": str(work),
                   "BOOT_SCENARIO": scenario, "REAL_TIMEOUT": shutil.which("timeout"),
                   "GITHUB_ENV": str(work / "github-env")}
            script = pathlib.Path(os.environ.get("SYSTEMD_ENGINE_SCRIPT", here / "systemd-engine.sh"))
            result = subprocess.run([shutil.which("bash"), str(script), "up"],
                                    env=env, capture_output=True, text=True, timeout=10)
            return result, work

        for scenario in ("running", "degraded", "initializing"):
            result, work = run(scenario)
            assert result.returncode == 42, (result.stdout, result.stderr)
            assert (work / "installed").exists(), "installation must follow readiness"
            assert int((work / "polls").read_text()) == 3, "missing bus, starting/initializing, then ready"
            assert not (work / "github-env").exists(), "the installer sentinel must not publish a socket"
            checks += 4

        for scenario in ("dead", "hung", "bus-missing", "maintenance", "offline", "stopping", "unknown"):
            result, work = run(scenario)
            assert result.returncode == 1, (scenario, result.stdout, result.stderr)
            assert not (work / "installed").exists(), "failed boot must not install Docker"
            assert not (work / "github-env").exists(), "failed boot must not publish Docker's socket"
            assert "systemd did not finish booting" in result.stderr, result.stderr
            assert "container boot diagnostic" in result.stderr, result.stderr
            assert "PID1 journal diagnostic" in result.stderr, result.stderr
            checks += 6
            if scenario == "dead":
                assert not (work / "polls").exists(), "do not wait on an exited container"
                checks += 1

print(f"systemd-engine.test: {checks} checks")
