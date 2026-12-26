#!/usr/bin/env python3
"""Structure check for .github/workflows/native-clients.yml (publishing-proxy Slice 5).

The workflow is compared with a canonical description, not searched for substrings: the
native matrix is exactly the three pinned runners, every step of both jobs is exactly the
expected one (so no `if`, `|| true`, `; exit 0`, echo or comment can stand in for a
command), and every PIN_* is tied to what the steps install. Anything else fails.
  python3 tests/e2e/native/check_workflow.py [--file PATH]
Mutation tests: check_workflow.test.py.

Known limit (not a bug): "Re-run failed jobs" on a run where only the native jobs fail re-runs only
those jobs. The real-server job is not re-run, so no new handshake appears and the re-run native jobs
wait for it until their timeout. Re-run ALL jobs of the run instead. The workflow is not changed for this.
"""
import ast, json, os, pathlib, re, sys
for _stream in (sys.stdout, sys.stderr):
    _stream.reconfigure(errors="backslashreplace")  # a console that cannot show a character (cp1252) must not crash the script
import yaml


class StrictLoader(yaml.SafeLoader):
    """SafeLoader that refuses what makes a workflow read differently from how it parses:
    duplicate keys (the last silently wins), anchors, aliases and merge keys."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.YAMLError(f"merge key `<<` at line {key_node.start_mark.line + 1}")
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise yaml.YAMLError(f"duplicate key {key!r} at line {key_node.start_mark.line + 1}")
            seen.add(key)
        return super().construct_mapping(node, deep)


def load_strict(text):
    for event in yaml.parse(text, Loader=StrictLoader):
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
            raise yaml.YAMLError("anchors and aliases are not allowed")
    return yaml.load(text, Loader=StrictLoader)

def option(flag, default):
    return pathlib.Path(sys.argv[sys.argv.index(flag) + 1]) if flag in sys.argv else default


root = pathlib.Path(__file__).resolve().parents[3]
pins_path = root / "tests/e2e/native/pins.json"
if "--pins" in sys.argv:
    pins_path = pathlib.Path(sys.argv[sys.argv.index("--pins") + 1])
pins = json.loads(pins_path.read_text(encoding="utf-8"))
path = root / ".github/workflows/native-clients.yml"
if "--file" in sys.argv:
    path = pathlib.Path(sys.argv[sys.argv.index("--file") + 1])
release_path = root / ".github/workflows/release.yml"
probe_path = option("--probe", root / ".github/workflows/native-call-probe.yml")
if "--release" in sys.argv:
    release_path = pathlib.Path(sys.argv[sys.argv.index("--release") + 1])
raw = path.read_bytes()
text = path.read_text(encoding="utf-8")
bad = []
# C5: printable ASCII and line breaks only (no look-alike letters, zero-width or bidi characters),
# and no explicit YAML tags.
for label, content in (("native-clients.yml", raw), ("release.yml", release_path.read_bytes())):
    odd = sorted({chr(b) if b < 128 else f"0x{b:02x}" for b in content if not (0x20 <= b <= 0x7E or b in (0x0A, 0x0D))})
    if odd:
        bad.append(f"{label} holds characters outside printable ASCII: {odd[:6]}")
    if re.search(rb"(^|[\s:\[,{])!!?[A-Za-z]", content, re.M):
        bad.append(f"{label} uses an explicit YAML tag (!tag or !!tag)")
try:
    wf = load_strict(text)
    release_wf = load_strict(release_path.read_text(encoding="utf-8"))
except yaml.YAMLError as error:
    print(f"FAIL workflow is not plain YAML: {error}")
    sys.exit(1)

CHECKOUT = {"uses": "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with": {"persist-credentials": False}}
SETUP_NODE = {"uses": "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020", "with": {"node-version": "${{ env.PIN_NODE }}"}}
SETUP_PYTHON = {"uses": "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065", "with": {"python-version": "${{ env.PIN_PYTHON }}"}}
UPLOAD = {"uses": "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", "if": "always()",
          "with": {"name": "native-linux-managed", "path": "target/e2e/out", "if-no-files-found": "ignore"}}

EXPECTED_ENV = {
    "PIN_NODE": pins["node"], "PIN_NPM": pins["npm"], "PIN_PYTHON": pins["python"], "PIN_PIP": pins["pip"],
    "PIN_TWINE": pins["twine"], "PIN_UV": pins["uv"], "NATIVE_PLATFORM": "${{ matrix.platform }}", "CARGO_TERM_COLOR": "always",
    "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8",
}
UNIT_TESTS = '''export NATIVE_TEST_SCRATCH="$RUNNER_TEMP/native-tests"
mkdir -p "$NATIVE_TEST_SCRATCH"
"$CHECK_PYTHON" tests/e2e/native/run_tests.py'''
UPLOAD_SHA = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
CHECK_ENV = {"CHECK_PYTHON": "${{ steps.checker_python.outputs.python-path }}"}
# D33: the named tunnel. The token is a repository secret that only the real-server job's two steps below read, into the environment; the hostname is a
# repository variable (not secret) that those steps and the native jobs' handshake wait read. Both, or neither (the scenario refuses one alone).
TOKEN_SECRET = "${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}"
HOST_VAR = "${{ vars.NATIVE_TUNNEL_HOSTNAME }}"
CONCURRENCY_GROUP = "${{ vars.NATIVE_TUNNEL_HOSTNAME != '' && 'native-real-server-tunnel' || format('native-quick-tunnel-{0}', github.run_id) }}"
NATIVE_STEPS = [
    CHECKOUT,
    {"name": "Install the pinned Rust toolchain", "shell": "bash", "run": "rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\ncargo --version\n"},
    SETUP_NODE, SETUP_PYTHON,
    {"name": "Python for the workflow checker", "id": "checker_python", "uses": "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065",
     "with": {"python-version": "3.13", "update-environment": False}},
    {"name": "Install the workflow checker's parser", "shell": "bash", "env": CHECK_ENV,
     "run": '"$CHECK_PYTHON" -m pip install --only-binary=:all: --require-hashes -r tests/e2e/native/checker-requirements.txt'},
    {"name": "Install pinned clients", "shell": "bash", "run": 'npm install --global "npm@$PIN_NPM"\npython -m pip install --only-binary=:all: --require-hashes -r tests/e2e/native/ci-requirements.txt\n'},
    {"name": "Verify this workflow's structure", "shell": "bash", "env": CHECK_ENV, "run": '"$CHECK_PYTHON" tests/e2e/native/check_workflow.py'},
    {"name": "Install the harness dependencies", "run": "npm ci --prefix tests/e2e --no-audit --no-fund"},
    {"name": "Run the native harness unit tests", "shell": "bash", "env": CHECK_ENV, "run": UNIT_TESTS},
    {"name": "Verify exact client versions", "run": "node tests/e2e/native/clients.mjs"},
    {"name": "Provide OpenSSL's libcrypto for the OCSP code", "shell": "bash", "run": "node tests/e2e/native/openssl-setup.mjs apply"},
    {"name": "Build the native service", "env": {"AWS_LC_SYS_USE_SYSTEM": "0"}, "run": "cargo build --locked --bin probation"},
    {"name": "Allow the low loopback port", "shell": "bash", "run": 'if [ "$RUNNER_OS" = Linux ]; then sudo sysctl -w net.ipv4.ip_unprivileged_port_start=0; fi\n'},
    {"name": "Wait for the real server's handshake", "shell": "bash", "env": {"GH_TOKEN": "${{ github.token }}", "NATIVE_TUNNEL_HOSTNAME": HOST_VAR},
     "run": 'node tests/e2e/native/rendezvous.mjs client-wait --repo "$GITHUB_REPOSITORY" --run-id "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --label "$NATIVE_PLATFORM" --out "$RUNNER_TEMP/handshake" --timeout-min 50'},
    {"name": "Probe the tunnel as this job", "shell": "bash", "run": 'node tests/e2e/native/rendezvous.mjs client-probe --label "$NATIVE_PLATFORM"'},
    {"name": "Native npm and Python publishing", "run": "node tests/e2e/native/publishing.mjs"},
    {"name": "Record this job's completion", "if": "always()", "shell": "bash",
     "run": 'node tests/e2e/native/rendezvous.mjs done --label "$NATIVE_PLATFORM" --status "${{ job.status }}" --out "$RUNNER_TEMP/done"'},
    {"name": "Upload the completion record", "if": "always()", "uses": UPLOAD_SHA,
     "with": {"name": "native-done-${{ matrix.platform }}-${{ github.run_attempt }}", "path": "${{ runner.temp }}/done/done.json", "retention-days": 1}},
]
RV = "node tests/e2e/native/rendezvous.mjs"
REAL_SERVER_STEPS = [
    CHECKOUT,
    {"run": "npm ci --prefix tests/e2e --no-audit --no-fund"},
    {"name": "Fetch cloudflared (pinned, checksum-verified)", "run": 'node tests/e2e/native/cloudflared.mjs fetch "$RUNNER_TEMP/cloudflared"'},
    {"name": "Mask the tunnel token", "shell": "bash", "env": {"CLOUDFLARE_TUNNEL_TOKEN": TOKEN_SECRET},
     "run": 'if [ -n "$CLOUDFLARE_TUNNEL_TOKEN" ]; then echo "::add-mask::$CLOUDFLARE_TUNNEL_TOKEN"; fi'},
    {"name": "Start the real stack and its tunnel", "shell": "bash", "env": {"CLOUDFLARE_TUNNEL_TOKEN": TOKEN_SECRET, "NATIVE_TUNNEL_HOSTNAME": HOST_VAR},
     "run": 'mkdir -p "$RUNNER_TEMP/remote"\nexport E2E_REMOTE_DIR="$RUNNER_TEMP/remote"\nnohup node tests/e2e/harness/run.mjs --only E2E-publishing-native-remote > "$E2E_REMOTE_DIR/harness.log" 2>&1 &\necho $! > "$E2E_REMOTE_DIR/harness.pid"\n'},
    {"name": "Wait for the tunnel and mask it", "env": {"NATIVE_TUNNEL_HOSTNAME": HOST_VAR}, "run": f'{RV} server-wait-ready --dir "$RUNNER_TEMP/remote" --timeout-min 45'},
    {"name": "Make sure a handshake exists", "if": "always()", "run": f'{RV} server-ensure-handshake --dir "$RUNNER_TEMP/remote"'},
    {"name": "Publish the handshake", "if": "always()", "uses": UPLOAD_SHA,
     "with": {"name": "native-handshake-${{ github.run_attempt }}", "path": "${{ runner.temp }}/remote/handshake.json", "retention-days": 1, "if-no-files-found": "error"}},
    {"name": "Wait for the native jobs", "if": "always()", "shell": "bash", "env": {"GH_TOKEN": "${{ github.token }}"},
     "run": f'{RV} server-wait-done --dir "$RUNNER_TEMP/remote" --expect linux-x64,darwin-arm64,win32-x64 --repo "$GITHUB_REPOSITORY" --run-id "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --timeout-min 55'},
    {"name": "Release the scenario and check what the native jobs did", "if": "always()", "run": f'{RV} server-release --dir "$RUNNER_TEMP/remote" --timeout-min 10'},
    {"name": "Tear down the tunnel and the stack", "if": "always()", "run": f'{RV} server-teardown --dir "$RUNNER_TEMP/remote"'},
    {"name": "Keep the logs", "if": "always()", "uses": UPLOAD_SHA,
     "with": {"name": "native-real-server-logs-${{ github.run_attempt }}", "path": "${{ runner.temp }}/remote/harness.log\ntarget/e2e/out\n", "retention-days": 3, "if-no-files-found": "ignore"}},
]
LINUX_SCENARIOS = ["E2E-service-policy", "E2E-publishing-npm-read", "E2E-publishing-npm-actions", "E2E-publishing-python-service",
                   "E2E-publishing-full-matrix", "E2E-publishing-native-linux"]
LINUX_STEPS = [
    CHECKOUT,
    {"run": "npm ci --prefix tests/e2e --no-audit --no-fund"},
    {"run": "npx --prefix tests/e2e playwright install --with-deps chromium"},
    {"run": "node tests/e2e/native/run-ids.test.mjs"},
    {"run": "node tests/e2e/harness/run.mjs " + " ".join(f"--only {s}" for s in LINUX_SCENARIOS)},
    UPLOAD,
]


# pins.json: exact versions, never a range, `latest` or a wildcard; the runners are the three known.
for tool in ("node", "npm", "python", "pip", "twine", "uv"):
    if not re.fullmatch(r"\d+\.\d+\.\d+", str(pins.get(tool, ""))):
        bad.append(f"pins.json: {tool} must be an exact x.y.z version, got {pins.get(tool)!r}")


def need(ok, msg):
    if not ok:
        bad.append(msg)


def norm_run(step):
    return dict(step)


def same(a, b):
    """Equality that does not read 0 as false or 1 as true."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def same_steps(actual, expected, label):
    need(isinstance(actual, list) and len(actual) == len(expected), f"{label}: expected {len(expected)} steps, found {len(actual) if isinstance(actual, list) else actual!r}")
    if not isinstance(actual, list):
        return
    for i, (a, e) in enumerate(zip(actual, expected)):
        a, e = norm_run(a), norm_run(e)
        # Exact text: a run split over lines is several commands in most shells, so no
        # whitespace is normalised; only the final newline of a block scalar is ignored.
        if isinstance(a.get("run"), str) and isinstance(e.get("run"), str):
            a["run"], e["run"] = a["run"].strip(), e["run"].strip()
        need(same(a, e), f"{label} step {i + 1} is not the expected step: found {json.dumps(a)[:200]}, expected {json.dumps(e)[:200]}")


# Top level.
need(set(wf) == {"name", True, "permissions", "concurrency", "jobs"}, f"unexpected top-level keys {sorted(map(str, wf))}")
need(wf.get("permissions") == {"contents": "read", "actions": "read"}, "top-level permissions must be exactly contents: read and actions: read (the handshake is read from this run's artifacts)")
on = wf.get(True, {})
BASE_TRIGGERS = {"workflow_call", "workflow_dispatch"}
need(set(on) == BASE_TRIGGERS, f"unexpected triggers {sorted(on)} (no push trigger of any form)")
need(same(on.get("workflow_call"), {"secrets": {"CLOUDFLARE_TUNNEL_TOKEN": {"required": False}}}), f"workflow_call must declare exactly the optional secret CLOUDFLARE_TUNNEL_TOKEN and no inputs: {on.get('workflow_call')!r}")
# D33: two connectors on one named tunnel split its traffic, so the runs that use it queue (never cancel one another, never replace the pending one);
# a run with no tunnel configured has a group of its own, so it neither waits nor is waited for. A group at the run level also holds the native
# jobs of a queued run back until its turn, so their handshake wait does not run while they are queued.
need(same(wf.get("concurrency"), {"group": CONCURRENCY_GROUP, "cancel-in-progress": False, "queue": "max"}), f"the workflow needs exactly the run-level concurrency group of the named tunnel, queued with cancel-in-progress: false: {wf.get('concurrency')!r}")
# The secret: one `secrets:` key (workflow_call) and two reads (the real-server job's mask and start steps, whose text is pinned above); nothing
# else may mention `secrets` (a job env, `secrets: inherit`, toJSON(secrets), an interpolation into a run script). The variable is read only
# as NATIVE_TUNNEL_HOSTNAME, in the pinned places.
need(len(re.findall(r"\bsecrets\b", text)) == 3 and text.count("secrets.CLOUDFLARE_TUNNEL_TOKEN") == 2, f"native-clients.yml may mention `secrets` only in workflow_call and the real-server job's two steps (found {len(re.findall(chr(92) + 'bsecrets' + chr(92) + 'b', text))})")
need(sorted(re.findall(r"\bvars\b\S*", text)) == ["vars.NATIVE_TUNNEL_HOSTNAME"] * 4 + [], "native-clients.yml may read only vars.NATIVE_TUNNEL_HOSTNAME, in the concurrency group and three steps")
need(not re.search(r"\$\{\{[^}]*\bsecrets\b[^}]*\}\}", "\n".join(str(st.get("run", "")) for j in (wf.get("jobs") or {}).values() for st in (j.get("steps") or []))), "a secret must reach a step through env:, never interpolated into a run script (it would be in argv)")
need("--token" not in text, "the tunnel token must not be passed as a --token argument")
need(on.get("workflow_dispatch") in ({}, None), "workflow_dispatch must declare no inputs")
jobs = wf.get("jobs", {})
need(set(jobs) == {"native-clients", "linux-managed", "real-server"}, f"unexpected jobs {sorted(jobs)}")

# Native matrix job.
native = jobs.get("native-clients", {})
need(set(native) == {"name", "strategy", "runs-on", "timeout-minutes", "env", "steps"}, f"native-clients has unexpected keys {sorted(native)}")
need(native.get("name") == "native ${{ matrix.platform }}", "unexpected job name")
need(native.get("runs-on") == "${{ matrix.runner }}", "native job must run on matrix.runner")
need(native.get("timeout-minutes") == 100, "unexpected timeout")
strategy = native.get("strategy", {})
need(set(strategy) == {"fail-fast", "matrix"}, f"unexpected strategy keys {sorted(strategy)}")
need(strategy.get("fail-fast") is False, "native matrix must set fail-fast: false so every OS reports")
matrix = strategy.get("matrix", {})
need(set(matrix) == {"include"}, f"matrix may only have include (found {sorted(matrix)})")
include = matrix.get("include", [])
want = [{"runner": r["runner"], "platform": r["platform"]} for r in pins["runners"]]
need(include == want, f"matrix.include {include} != pinned {want}")
need(same(native.get("env"), EXPECTED_ENV), f"job env differs from the pinned environment: {native.get('env')}")
same_steps(native.get("steps"), NATIVE_STEPS, "native-clients")

# Linux managed job.
linux = jobs.get("linux-managed", {})
need(set(linux) == {"runs-on", "timeout-minutes", "steps"}, f"linux-managed has unexpected keys {sorted(linux)}")
need(linux.get("runs-on") == "ubuntu-24.04", "linux-managed must run on ubuntu-24.04")
need(linux.get("timeout-minutes") == 120, "unexpected timeout")
same_steps(linux.get("steps"), LINUX_STEPS, "linux-managed")
for name in ("native-clients", "linux-managed"):
    need("secrets" not in json.dumps(jobs.get(name, {})), f"job {name} must not read a secret (the tunnel token belongs to real-server only)")

# The real-server job: a hard timeout that covers its bounded waits (45 + 55 + 10 minutes: the ready wait covers stack-up, about 14 minutes, plus the quick-tunnel retries, 25 minutes of waits and 8 launches), nothing conditional
# but the always() steps, no `needs` (a job cannot need one that is still running: the jobs rendezvous
# through artifacts), and exactly the canonical steps.
real = jobs.get("real-server", {})
need(set(real) == {"runs-on", "timeout-minutes", "steps"}, f"real-server has unexpected keys {sorted(real)}")
need(real.get("runs-on") == "ubuntu-24.04", "real-server must run on ubuntu-24.04")
need(real.get("timeout-minutes") == 120, "real-server must have the hard timeout of 120 minutes (its waits are 45 + 55 + 10, leaving 10 for set-up)")
same_steps(real.get("steps"), REAL_SERVER_STEPS, "real-server")

# The tunnel binary is pinned in tunnel.json: an exact release, the official asset, a SHA-256; and the rendezvous
# commands print their masks before they write or export anything.
tunnel_path = option("--tunnel", root / "tests/e2e/native/tunnel.json")
tunnel = json.loads(tunnel_path.read_text(encoding="utf-8")).get("cloudflared", {})
need(re.fullmatch(r"\d{4}\.\d+\.\d+", str(tunnel.get("version", ""))), f"tunnel.json: cloudflared version must be an exact release, got {tunnel.get('version')!r}")
need(re.fullmatch(r"[0-9a-f]{64}", str(tunnel.get("sha256", ""))), "tunnel.json: cloudflared sha256 must be a 64-digit hex digest")
need(tunnel.get("asset") == "cloudflared-linux-amd64", f"tunnel.json: cloudflared asset must be cloudflared-linux-amd64, got {tunnel.get('asset')!r}")
rendezvous = option("--rendezvous", root / "tests/e2e/native/rendezvous.mjs").read_text(encoding="utf-8")
client_wait = rendezvous[rendezvous.index('command === "client-wait"'):rendezvous.index('command === "client-probe"')]
need(client_wait.index("maskLines(handshake)") < client_wait.index("writeFileSync(keyFile") < client_wait.index("appendFileSync(process.env.GITHUB_ENV"),
     "rendezvous.mjs client-wait must print the masks before it writes the key file or the environment")
need("maskLines(handshake)" in rendezvous[rendezvous.index('command === "server-wait-ready"'):rendezvous.index('command === "server-ensure-handshake"')], "rendezvous.mjs server-wait-ready must print the masks")
need("parseHandshake(" in client_wait, "rendezvous.mjs client-wait must validate the handshake before using it")
need("jobKey(handshake.key, label)" in client_wait and "writeFileSync(keyFile, `${derived}" in client_wait, "rendezvous.mjs client-wait must give the probation the job's derived key, not the throwaway key")
scenario = option("--remote-scenario", root / "tests/e2e/scenarios/publishing-native-remote.mjs").read_text(encoding="utf-8")
need("env: { ...inherited, TUNNEL_TOKEN: named.token }" in scenario and "CLOUDFLARE_TUNNEL_TOKEN: _token, ...inherited" in scenario, "publishing-native-remote.mjs must give cloudflared the tunnel token only as TUNNEL_TOKEN in its environment")
need("--token" not in scenario and "named.token" not in scenario.replace("TUNNEL_TOKEN: named.token", "").replace("named.token).join", ""), "publishing-native-remote.mjs must not put the tunnel token in argv or anywhere but TUNNEL_TOKEN and the tail redaction")
need('tail.split(named.token).join("***")' in scenario, "publishing-native-remote.mjs must redact the tunnel token from the output tail")
need("const NAMED_TUNNEL_PORT" in scenario.replace("export ", ""), "publishing-native-remote.mjs must keep the named tunnel's fixed port")
# security-10-6: the token is read once and leaves the harness environment before the stack is built (no docker compose or other child inherits it),
# then goes to openTunnel as an argument.
need("delete env.CLOUDFLARE_TUNNEL_TOKEN;" in scenario and "takeNamedTunnel()" in scenario and scenario.index("takeNamedTunnel()") < scenario.index("setupRealCatalog(h"), "publishing-native-remote.mjs must delete CLOUDFLARE_TUNNEL_TOKEN from the environment (takeNamedTunnel) before it builds the stack")
need("{ log: h.log, named })" in scenario and "named = namedTunnel() } = {}" in scenario, "publishing-native-remote.mjs must hand the already-read tunnel settings to openTunnel")
fetcher = option("--cloudflared-js", root / "tests/e2e/native/cloudflared.mjs").read_text(encoding="utf-8")
need("expected: pin.sha256" in fetcher and "downloadUrl(pin)" in fetcher, "cloudflared.mjs must download the pinned version and verify the pinned checksum")

# release.yml: the gate. `native` calls this workflow with nothing conditional, and both
# `release` and `publish` wait for it.
release = release_wf["jobs"]
NATIVE_CALL_SECRETS = {"CLOUDFLARE_TUNNEL_TOKEN": TOKEN_SECRET}
need(release_path.read_text(encoding="utf-8").count("secrets.CLOUDFLARE_TUNNEL_TOKEN") == 1, "release.yml may read secrets.CLOUDFLARE_TUNNEL_TOKEN once, in the native call")
need(release.get("native") == {"needs": "test", "permissions": {"contents": "read", "actions": "read"}, "uses": "./.github/workflows/native-clients.yml", "secrets": NATIVE_CALL_SECRETS},
     f"release.yml's native job must be exactly a call of native-clients.yml after test that passes only CLOUDFLARE_TUNNEL_TOKEN by name (no if, with, secrets: inherit or other secret): {release.get('native')}")
for gated in ("release", "publish"):
    needs = release.get(gated, {}).get("needs")
    needs = [needs] if isinstance(needs, str) else (needs or [])
    need("native" in needs, f"release.yml's {gated} job must need native (needs: {needs})")
need("e2e" in (release.get("release", {}).get("needs") or []), "release.yml's release job must need e2e directly")
# Slice 27: the release test job runs the workspace tests (which hold tests/cross_plan_acceptance.rs and the rated-load test) and the
# transport hot-path bench with its bounds asserted; neither may be dropped or made advisory.
test_runs = [str(step.get("run", "")) for step in release.get("test", {}).get("steps", [])]
# Exact command lines: a substring match would accept `cargo test --workspace --locked --no-run` or `... -- --assert --list`.
test_lines = [line.strip() for run in test_runs for line in run.splitlines()]
need("cargo test --workspace --locked" in test_lines, "release.yml's test job must run exactly the line `cargo test --workspace --locked` (no --no-run, --list or other flag)")
need("cargo bench --locked --bench transport_hot_paths -- --assert" in test_lines, "release.yml's test job must run exactly the line `cargo bench --locked --bench transport_hot_paths -- --assert` (no --list or other flag)")

# The hosted-run call probe was temporary scaffolding: the permanent shape is that it does not exist.
need(not probe_path.exists(), "native-call-probe.yml must be absent (it was temporary; remove it)")

# The Actions token (GH_TOKEN) belongs only to the `gh` rendezvous steps that read this run's artifacts: never in a workflow- or
# job-level env, never in a build or test step, so no cargo build script or client process can see it.
TOKEN_STEPS = ("rendezvous.mjs client-wait", "rendezvous.mjs server-wait-done")
need("GH_TOKEN" not in json.dumps(wf.get("env", {})), "GH_TOKEN must not be set at workflow level")
for job_name, job in jobs.items():
    need("GH_TOKEN" not in json.dumps(job.get("env", {})), f"GH_TOKEN must not be set in the env of job {job_name}")
    for step in job.get("steps", []):
        if "GH_TOKEN" in json.dumps(step.get("env", {})):
            need(any(s in str(step.get("run", "")) for s in TOKEN_STEPS), f"GH_TOKEN reaches a step other than the rendezvous waits: {step.get('name', step.get('run', ''))[:60]}")
need(text.count("GH_TOKEN") == 2, f"GH_TOKEN must appear exactly twice (the two rendezvous waits), found {text.count('GH_TOKEN')}")

# H1: every job. No continue-on-error anywhere, no `|| true`, no `if` except the upload-artifact
# `always()` steps; and any job that writes, uses an environment or secrets, or runs a publishing
# command must transitively need both native and e2e.
def needed(job_name, seen=None):
    seen = set() if seen is None else seen
    needs = release.get(job_name, {}).get("needs") or []
    for dep in ([needs] if isinstance(needs, str) else needs):
        if dep not in seen:
            seen.add(dep)
            needed(dep, seen)
    return seen


# Slice 25: the native service lifecycle lanes gate everything that publishes: `release` needs the call, and publish-release, publish and
# images wait for release, so it is in each publishing job's transitive needs.
need(release.get("native-service", {}).get("uses") == "./.github/workflows/native-service.yml", "release.yml's native-service job must call native-service.yml")
for gated in ("release", "publish", "images"):
    need("native-service" in needed(gated), f"release.yml's {gated} job must transitively need native-service (needs: {sorted(needed(gated))})")

# User decision 2026-12-26: every test and check runs on release, and nothing runs on a timer. The cluster lanes, the property-based portal
# tests and the live-registry canary are calls with nothing conditional, and everything that publishes waits for them.
RELEASE_CALLS = {"cluster": {"needs": "test", "uses": "./.github/workflows/cluster.yml"},
                 "e2e-extra": {"needs": "test", "uses": "./.github/workflows/e2e.yml", "with": {"suite": "release-checks"}}}
for call_name, call in RELEASE_CALLS.items():
    need(same(release.get(call_name), call), f"release.yml's {call_name} job must be exactly {call} (no if, secrets or permissions), found {release.get(call_name)}")
    need(call_name in (release.get("release", {}).get("needs") or []), f"release.yml's release job must need {call_name} directly")
    for gated in ("publish", "images", "publish-release"):
        need(call_name in needed(gated), f"release.yml's {gated} job must transitively need {call_name}")

# D30: release.yml and rust.yml can be dispatched by hand, and a dispatch publishes and attests nothing. `tag-guard` fails on any ref that is not a
# v*.*.* tag and on a workflow_dispatch of any ref, a tag included (its script is run below with a branch and a tag), and every job that writes outside the run, holds id-token or attestations, uses an
# environment or a secret, or calls the attesting native-service workflow needs it directly. The jobs that publish nothing must not need it.
need(set(release_wf.get(True) or {}) == {"push", "workflow_dispatch"} and (release_wf.get(True) or {}).get("push") == {"tags": ["v*.*.*"]}, f"release.yml triggers must be exactly a v*.*.* tag push and workflow_dispatch (D30), found {release_wf.get(True)!r}")
TAG_GUARD_FREE = ("test", "build-images", "e2e", "cluster", "e2e-extra", "native", "codeql", "build", "build-windows")
guard = release.get("tag-guard") or {}
guard_steps = guard.get("steps") or []
need(bool(guard) and set(guard) == {"runs-on", "steps"} and len(guard_steps) == 1 and "run" in guard_steps[0] and guard_steps[0].get("shell") == "bash", "release.yml must have a job tag-guard of one bash run step (no needs, if or permissions) (D30)")
if guard_steps and "run" in guard_steps[0]:
    import shutil, subprocess
    bash = shutil.which("bash")
    need(bash is not None, "bash is required to run release.yml's tag-guard script")
    for event, ref_type, ref, passes in (("push", "branch", "refs/heads/main", False), ("push", "branch", "refs/heads/v1.2.3", False), ("push", "tag", "refs/heads/main", False),
                                         ("push", "tag", "refs/tags/nightly", False), ("push", "tag", "refs/tags/v1.2", False), ("push", "tag", "refs/tags/v1.2.3", True), ("push", "tag", "refs/tags/v0.2.3-ci.1", True),
                                         # code-review-2-4: a dispatch on an existing release tag must publish nothing either
                                         ("workflow_dispatch", "tag", "refs/tags/v1.2.3", False), ("workflow_dispatch", "tag", "refs/tags/v0.2.3-ci.1", False), ("workflow_dispatch", "branch", "refs/heads/main", False)):
        if bash:
            ran = subprocess.run([bash, "-eo", "pipefail", "-c", str(guard_steps[0]["run"])], env={"PATH": os.environ.get("PATH", ""), "GITHUB_EVENT_NAME": event, "GITHUB_REF_TYPE": ref_type, "GITHUB_REF": ref}, capture_output=True)
            need((ran.returncode == 0) == passes, f"release.yml tag-guard must {'pass' if passes else 'fail'} for {event} {ref_type} {ref} (exit {ran.returncode})")
for job_name, job in release.items():
    needs_ = job.get("needs") or []
    needs_ = [needs_] if isinstance(needs_, str) else needs_
    if job_name in TAG_GUARD_FREE:
        need("tag-guard" not in needed(job_name) | set(needs_), f"release.yml job {job_name} publishes nothing and must run on a dispatch: it must not need tag-guard")
PUBLISHING = re.compile(r"cargo\s+(publish|release)|gh\s+(release|api|workflow)|docker\s+(push|login)|npm\s+(run\s+)?publish|uv\s+publish|twine\s+upload|ghcr\.io|git\s+push"
                        r"|crane\s+(push|copy)|skopeo\s+(copy|sync)|build-push-action|docker/login-action|action-gh-release|gh-action-pypi-publish|--push\b")
HIDES_FAILURE = re.compile(r"\|\||\bset\s+\+e|\bset\s+\+o\s+errexit|;\s*(true|:)(\s|;|$)|;\s*exit\s+0|\bexit\s+0\b", re.M)
need(release_wf.get("permissions") == {"contents": "read"}, f"release.yml's top-level permissions must be exactly contents: read, found {release_wf.get('permissions')!r}")
# Failure hidden by shell structure: a pipe without pipefail, a command in an `if`/`while` condition, or a background `&`.
# ("shell: bash" runs with -eo pipefail.)
PIPE = re.compile(r"(?<!\|)\|(?!\|)")
ATTEST_PERMS = {"contents": "read", "id-token": "write", "attestations": "write"}
ATTESTING_JOBS = ("attest-macos", "attest-windows")  # the only native-service.yml jobs that hold id-token and attestations (security-1-1)
service_path = option("--native-service", root / ".github/workflows/native-service.yml")
service_text = service_path.read_text(encoding="utf-8")
try:
    service = load_strict(service_text)
except yaml.YAMLError as error:
    need(False, f"native-service.yml is not plain YAML: {error}")
    service = {}


def token_holder(job):
    """A job that can hold id-token or attestations: they let any of its steps mint an OIDC identity (the request variables reach every step)."""
    perms = job.get("permissions")
    if isinstance(perms, str):
        return perms not in ("read-all", "none")
    return isinstance(perms, dict) and any(str(perms.get(k)) == "write" for k in ("id-token", "attestations"))


def uses_values(workflow):
    """Every `uses` the runner reads (job-level reusable workflows and step actions), from the parsed file: a text regex misses `"uses":` and `uses :` (security-7-4)."""
    for job in ((workflow or {}).get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        if "uses" in job:
            yield str(job["uses"])
        for step in job.get("steps") or []:
            if isinstance(step, dict) and "uses" in step:
                yield str(step["uses"])


def steps_only(job):
    """Compiles nothing: a job of `uses` steps with no `run`, and not a call of another workflow."""
    return "uses" not in job and bool(job.get("steps")) and all("run" not in step and "uses" in step for step in job["steps"])


# security-1-1: every holder of id-token or attestations in native-service.yml compiles nothing. release.yml's native-service call may
# grant those permissions (a called workflow cannot hold more than its caller grants) only while that holds.
token_holders = {name: job for name, job in (service.get("jobs") or {}).items() if token_holder(job)}
attesters_compile_nothing = bool(token_holders) and all(steps_only(job) for job in token_holders.values())
CONDITIONAL = re.compile(r"(^|[;&|({]|\bthen|\bdo|\belse)\s*(if|elif|while|until)\b", re.M)
BACKGROUND = re.compile(r"(?<![&>|<])&(?![&>])")
# security-6-1, security-6-3: release.yml is exactly these jobs, each with exactly these permissions (None: inherits the top-level contents: read).
RELEASE_JOB_PERMS = {"tag-guard": None, "test": None, "build-images": {"contents": "read"}, "e2e": None, "cluster": None, "e2e-extra": None, "native": {"contents": "read", "actions": "read"},
                     "native-service": ATTEST_PERMS, "codeql": {"contents": "read", "security-events": "write"}, "build": None, "build-windows": None,
                     "release": {"contents": "write", "id-token": "write"}, "attest": ATTEST_PERMS, "publish-release": {"contents": "write"}, "publish": None,
                     "install-published": {"contents": "read", "attestations": "read"}, "images": {"contents": "read", "packages": "write"}}
need(set(release) == set(RELEASE_JOB_PERMS), f"release.yml must have exactly the jobs {sorted(RELEASE_JOB_PERMS)}, found {sorted(release)}: a new job could build and push what e2e never tested (security-6-1)")
for job_name, perms_ in RELEASE_JOB_PERMS.items():
    need(same((release.get(job_name) or {}).get("permissions"), perms_), f"release.yml job {job_name} must have permissions exactly {perms_!r} (security-6-3)")
for job_name, job in release.items():
    need("continue-on-error" not in job, f"release.yml job {job_name} must not continue-on-error")
    need("if" not in job, f"release.yml job {job_name} must have no `if` (found {job.get('if')!r}): `always()` or `!cancelled()` would run it past a failed gate")
    perms = job.get("permissions") or {}
    # security-events: write only uploads code-scanning results (codeql); everything else that writes publishes.
    # Allowlist: nothing above `read` outside a job that needs native and e2e (the codeql upload is the one exception).
    writes = isinstance(perms, str) and perms != "read-all" or isinstance(perms, dict) and any(str(v) != "read" for k, v in perms.items() if k != "security-events")
    # The native call's one allowed secret (D33) is the named-tunnel token, handed to a workflow whose real-server job alone reads it; it
    # publishes nothing, so it does not make the call a publishing job.
    job_text = json.dumps({k: v for k, v in job.items() if not (job_name == "native" and k == "secrets" and v == NATIVE_CALL_SECRETS)})
    sensitive = writes or "environment" in job or "secrets" in job_text or bool(PUBLISHING.search(job_text))
    # native-service only lets its called workflow's attest jobs (which compile nothing, see above) attest the throwaway CI package its
    # lifecycle jobs install (nothing is published or released from it): exactly those permissions, no environment, no secrets.
    if job_name == "native-service" and perms == ATTEST_PERMS and attesters_compile_nothing and "environment" not in job and "secrets" not in job_text and not PUBLISHING.search(job_text):
        sensitive = False
    for step in job.get("steps", []) or []:
        need("continue-on-error" not in step, f"release.yml job {job_name} has a step with continue-on-error")
        if "if" in step:
            exempt = str(step.get("if")) == "always()" and str(step.get("uses", "")).startswith("actions/upload-artifact@")
            need(exempt, f"release.yml job {job_name} has a step `if: {step['if']}` (only upload-artifact steps may use always())")
        # release.yml has no `||` at all, so any of them is a hidden failure (`|| echo`, `|| /bin/true`, `|| :`); likewise `set +e`, `; true`, `; :`, `exit 0`
        run = str(step.get("run", ""))
        need(not HIDES_FAILURE.search(run), f"release.yml job {job_name} hides a failure (`||`, `set +e`, `; true` or `exit 0`)")
        need(not PIPE.search(run) or "pipefail" in run or step.get("shell") == "bash", f"release.yml job {job_name} pipes a command without pipefail (`shell: bash` or `set -o pipefail`)")
        need(not CONDITIONAL.search(run), f"release.yml job {job_name} runs a command as an if/while condition, which swallows its failure")
        need(not BACKGROUND.search(run), f"release.yml job {job_name} backgrounds a command with `&`")
        # Attacker-chosen text (a tag or branch name, an event payload) must reach a shell through `env:`, never interpolated into the script.
        need(not re.search(r"\$\{\{[^}]*\bgithub\.(event|ref_name|ref|head_ref|base_ref)\b", run), f"release.yml job {job_name} interpolates github.event or a ref name into a run script: pass it through env:")
    if sensitive or token_holder(job) or job_name == "native-service":
        need("tag-guard" in ([job.get("needs")] if isinstance(job.get("needs"), str) else (job.get("needs") or [])), f"release.yml job {job_name} publishes, attests, writes or uses an environment or a secret, so it must need tag-guard directly (D30)")
    if sensitive:
        chain = needed(job_name)
        need({"native", "e2e"} <= chain, f"release.yml job {job_name} writes, publishes or uses secrets or an environment, so it must transitively need native and e2e (it needs {sorted(chain)})")

# Finish sweep, item 4 (D25, D30): install-published installs the PUBLISHED package on each OS with the full verification, refuses one flipped byte,
# and runs only after a real tag published the release. Its hosted run is authored, not executed, until a real v*.*.* tag.
published_install_path = option("--published-install", root / "tests/e2e/native/published-install.py")
ip = release.get("install-published") or {}
ip_needs = [ip.get("needs")] if isinstance(ip.get("needs"), str) else (ip.get("needs") or [])
need({"tag-guard", "publish-release"} <= set(ip_needs), f"release.yml job install-published must need tag-guard and publish-release (it runs only after a real tag published the release; D25, D30), found {ip_needs}")
ip_matrix = ((ip.get("strategy") or {}).get("matrix") or {}).get("include") or []
need(sorted(str(m.get("os")) for m in ip_matrix) == ["macos-latest", "ubuntu-latest", "windows-latest"] and ip.get("runs-on") == "${{ matrix.os }}", f"release.yml job install-published must run on exactly ubuntu-latest, macos-latest and windows-latest, found {ip_matrix}")
ip_text = json.dumps(ip)
need(not re.search(r"--dev-package|-DevPackage|-NoVerify|--no-verify|--allow-unverified", ip_text, re.I), "release.yml job install-published must not pass --dev-package, -DevPackage, -NoVerify, --no-verify or --allow-unverified: the full verification must run")
need(not re.search(r"gh\s+release\s+(create|upload|edit|delete)|gh\s+api|cosign\s+sign|attest-build-provenance|git\s+push|docker\s+push|cargo\s+publish|id-token|secrets\.", ip_text), "release.yml job install-published must publish, sign, attest and push nothing")
ip_runs = [str(st.get("run", "")) for st in ip.get("steps") or []]
need(any(re.search(r"gh release download\b", r) for r in ip_runs) and any("tests/e2e/native/published-install.py" in r for r in ip_runs), "release.yml job install-published must download the published release (gh release download) and run tests/e2e/native/published-install.py")
need(any(str(st.get("uses", "")).startswith("sigstore/cosign-installer@") for st in ip.get("steps") or []), "release.yml job install-published must install cosign (a release package refuses without it)")
# The flipped-byte refusal and the proof that the verification ran live in the script the job runs.
ip_script = published_install_path.read_text(encoding="utf-8") if published_install_path.is_file() else ""
for fragment_, why_ in (("flip_one_byte(flipped)", "flips one byte of the copy"), ("bad = run(flipped, refused_root)", "installs the flipped copy"), ("assert bad.returncode != 0", "requires the flipped copy to be refused"),
                        ('"does not verify" in bad.stdout', "requires the refusal to come from the attestation or signature check"), ("assert not any(refused_root.iterdir())", "requires that the refused copy wrote nothing"),
                        ("assert good.returncode == 0", "requires the genuine package to install"), ('"Verified the attestation", "Verified the cosign signature"', "requires both verifications to have run"),
                        ('FORBIDDEN = ("--dev-package", "-DevPackage", "-NoVerify", "--no-verify", "--allow-unverified")', "refuses to run an installer given a verification bypass")):
    need(fragment_ in ip_script, f"tests/e2e/native/published-install.py must contain `{fragment_}` ({why_})")

# Slice 25: native-service.yml gates the release (release.yml's native-service job calls it), so it is held to the same rules as the
# workflows above: SHA-pinned actions, read-only token, callable only by release.yml or by hand, and no step whose failure can be
# hidden. A `cargo test | tee` without pipefail reports tee's status, so a failing Docker Engine or tool lane would pass.
need(set(service.get(True, {})) == {"workflow_call", "workflow_dispatch"}, f"native-service.yml triggers must be exactly workflow_call and workflow_dispatch, found {sorted(map(str, service.get(True, {})))}")
need("pull_request_target" not in service_text, "native-service.yml must not use pull_request_target")
need(service.get("permissions") == {"contents": "read"}, f"native-service.yml top-level permissions must be exactly contents: read, found {service.get('permissions')!r}")
need("secrets:" not in service_text and "secrets." not in service_text, "native-service.yml must not use secrets")
service_shell = (service.get("defaults") or {}).get("run", {}).get("shell")
CREDENTIAL_STEP = "Windows and macOS credential-reads folder checks"
SERVICE_HIDES = re.compile(r"\|\|\s*(true|:|/bin/true)\b|\bset\s+\+e|;\s*(true|:)(\s|;|$)|;\s*exit\s+0|\bexit\s+0\b", re.M)
for job_name, job in (service.get("jobs") or {}).items():
    need("continue-on-error" not in job, f"native-service.yml job {job_name} must not continue-on-error")
    need("if" not in job, f"native-service.yml job {job_name} must have no job-level if")
    # Only the attest jobs (which compile nothing) hold id-token and attestations; every other job holds contents: read or nothing.
    need("permissions" not in job or job["permissions"] == {"contents": "read"} or (job_name in ATTESTING_JOBS and job["permissions"] == ATTEST_PERMS), f"native-service.yml job {job_name} may only hold contents: read (only {' and '.join(ATTESTING_JOBS)} hold {ATTEST_PERMS})")
    for step in job.get("steps", []) or []:
        need("continue-on-error" not in step, f"native-service.yml job {job_name} has a step with continue-on-error")
        if "if" in step:
            # Two steps may run past a failed one: an upload-artifact with always(), and the credential-reads checks with !cancelled()
            # (the step below still fails the job when its own tests fail; it only stops an earlier failure from hiding its result).
            upload = str(step.get("if")) == "always()" and str(step.get("uses", "")).startswith("actions/upload-artifact@")
            credential = job_name == "tools" and step.get("name") == CREDENTIAL_STEP and str(step.get("if")) == "${{ !cancelled() }}" and "uses" not in step
            need(upload or credential, f"native-service.yml job {job_name} has a step `if: {step['if']}` (only upload-artifact may use always(), and the tools job's `{CREDENTIAL_STEP}` step !cancelled())")
        if "uses" in step:
            need(re.search(r"@[0-9a-f]{40}$", str(step["uses"])) is not None, f"native-service.yml action not pinned to a commit SHA: {step['uses']}")
        run = str(step.get("run", ""))
        need(not SERVICE_HIDES.search(run), f"native-service.yml job {job_name} hides a failure (`|| true`, `set +e`, `; true`, `exit 0`)")
        shell = step.get("shell", ((job.get("defaults") or {}).get("run") or {}).get("shell", service_shell))
        if PIPE.search(run) and "pipefail" not in run and shell not in ("powershell", "pwsh"):
            need(shell == "bash", f"native-service.yml job {job_name} pipes a command without pipefail (set `defaults.run.shell: bash`): {run.strip().splitlines()[0][:70]}")
        need(shell in ("powershell", "pwsh") or not BACKGROUND.search(run.replace("2>&1", "")), f"native-service.yml job {job_name} backgrounds a command with `&`")
# Every job that runs cargo installs rust-toolchain.toml's toolchain explicitly first: rustup's auto-install on the first cargo or rustup
# call left a hosted macOS runner without cargo (run 45840170035). Held for native-clients.yml, native-service.yml, release.yml,
# rust.yml and cluster.yml (called with the cluster.yml checks below) alike. The install step runs under bash (security-1-1): pwsh lets a failed install fall through to cargo's auto-install.
channel = re.search(r'channel\s*=\s*"([^"]+)"', option("--rust-toolchain", root / "rust-toolchain.toml").read_text(encoding="utf-8")).group(1)
rust_wf = load_strict(option("--rust", root / ".github/workflows/rust.yml").read_text(encoding="utf-8"))


def explicit_toolchain(label, workflow):
    # security-3-1: rustup picks `cargo +<toolchain>`, then RUSTUP_TOOLCHAIN, then a `rustup override`, before rust-toolchain.toml, and
    # RUSTUP_DIST_SERVER moves the install's source; any of them makes the pinned install not the toolchain cargo runs. Not covered:
    # a $GITHUB_PATH entry that shadows cargo, CARGO_HOME, RUSTC, RUSTC_WRAPPER and a .cargo/config.toml `build.rustc`.
    switch = re.search(r"RUSTUP_|cargo\s+\+|rustup\s+override\b", json.dumps(workflow))
    need(switch is None, f"{label} must not move cargo off rust-toolchain.toml's toolchain or the install off its source: found {switch.group(0) if switch else ''!r} (RUSTUP_* variables, `cargo +<toolchain>`, `rustup override`)")
    for job_name, job in (workflow.get("jobs") or {}).items():
        job_steps = job.get("steps", []) or []
        first_use = next((i for i, st in enumerate(job_steps) if re.search(r"\b(cargo|rustup)\b", str(st.get("run", "")))), None)
        if first_use is None:
            continue
        installs = [i for i, st in enumerate(job_steps) if str(st.get("run", "")) == f"rustup toolchain install {channel} --profile minimal --component clippy,rustfmt\ncargo --version\n"]
        need(bool(installs) and installs[0] <= first_use, f"{label} job {job_name} must run `rustup toolchain install {channel} ...` and `cargo --version` in a step before its first cargo or rustup step")
        if installs:
            need(set(job_steps[installs[0]]) <= {"name", "shell", "run"}, f"{label} job {job_name}: the Rust toolchain install step may hold only name, shell and run (an `if` skips it, `continue-on-error` hides its failure)")
            default_shell = ((job.get("defaults") or {}).get("run") or {}).get("shell", ((workflow.get("defaults") or {}).get("run") or {}).get("shell"))
            need(job_steps[installs[0]].get("shell", default_shell) == "bash", f"{label} job {job_name} must run its Rust toolchain install under `shell: bash`: under pwsh a failed `rustup toolchain install` passes when `cargo --version` then succeeds")


explicit_toolchain("native-clients.yml", wf)
explicit_toolchain("native-service.yml", service)
explicit_toolchain("release.yml", release_wf)
explicit_toolchain("rust.yml", rust_wf)
need("workflow_dispatch" in (rust_wf.get(True) or {}), "rust.yml must have a workflow_dispatch trigger (D30)")
# Job 140995520151 ran out of disk linking every test target with full debuginfo and incremental state. The jobs that build all test
# targets keep line tables only (file:line backtraces) and no incremental state, and no step of theirs sets either back.
DISK_ENV = {"CARGO_PROFILE_DEV_DEBUG": "line-tables-only", "CARGO_INCREMENTAL": "0"}
FREE_DISK = "sudo rm -rf /usr/local/lib/android /opt/ghc /usr/local/.ghcup /usr/share/swift /opt/hostedtoolcache/CodeQL\ndf -h /\n"
for label, workflow, job_name in (("rust.yml", rust_wf, "build"), ("rust.yml", rust_wf, "coverage"), ("release.yml", release_wf, "test")):
    job = (workflow.get("jobs") or {}).get(job_name) or {}
    need(all((job.get("env") or {}).get(k) == v for k, v in DISK_ENV.items()), f"{label} job {job_name} builds every test target, so its env must set {DISK_ENV} (job 140995520151 ran out of disk)")
    need(not any(set(step.get("env") or {}) & set(DISK_ENV) for step in job.get("steps") or []), f"{label} job {job_name}: no step may override {sorted(DISK_ENV)}")
    job_steps = job.get("steps") or []
    frees = [i for i, st in enumerate(job_steps) if st == {"name": "Free the runner's disk", "run": FREE_DISK}]
    first_cargo = next((i for i, st in enumerate(job_steps) if re.search(r"\bcargo\b", str(st.get("run", "")))), len(job_steps))
    need(bool(frees) and frees[0] < first_cargo, f"{label} job {job_name} must run the step `Free the runner's disk` (exactly name and run: {FREE_DISK!r}) before its first cargo step")
# The e2e harness's own unit tests (the fake-Docker teardown test caught `docker rm -t`) run in the rust.yml e2e job: exactly one step, the
# whole file list (the harness glob and harness-engine), no condition and no failure hiding. Deleting it or narrowing the list fails.
HARNESS_TESTS_RUN = "node --test tests/e2e/harness/*.test.mjs tests/e2e/native/harness-engine.test.mjs"
e2e_steps = ((rust_wf.get("jobs") or {}).get("e2e") or {}).get("steps") or []
harness_steps = [st for st in e2e_steps if str(st.get("run", "")).startswith("node --test")]
need(len(harness_steps) == 1 and harness_steps[0].get("run", "").strip() == HARNESS_TESTS_RUN and set(harness_steps[0]) <= {"name", "run"},
     f"rust.yml job e2e must have exactly one `node --test` step, with only name and run, running exactly: {HARNESS_TESTS_RUN}")
# The credential-reads step is the only Windows and macOS run of the credential_temp / key_acl tests: it must exist exactly once, in tools.
tools_steps = ((service.get("jobs") or {}).get("tools") or {}).get("steps") or []
need(sum(1 for step in tools_steps if step.get("name") == CREDENTIAL_STEP) == 1, f"native-service.yml job tools must have exactly one `{CREDENTIAL_STEP}` step (the Windows and macOS credential-reads evidence)")
# Its body is pinned whole: a gutted body, a lowered pass count, a dropped key_acl filter or a flipped OS guard would keep the job green.
CREDENTIAL_RUN = '''if [ "$RUNNER_OS" = Linux ]; then
  echo "Linux runs these tests in rust.yml"
else
  cargo test --locked --lib --test credential_temp -- credential_temp key_acl --nocapture --test-threads=1 2>&1 | tee "$RUNNER_TEMP/credential-temp.log"
  if [ "$RUNNER_OS" = Windows ]; then
    n=$(awk '/^test credential_temp_windows_.* ok$/ {c++} END {print c+0}' "$RUNNER_TEMP/credential-temp.log")
    [ "$n" -ge 6 ] || { echo "want 6 Windows credential-reads tests to pass, got $n"; exit 1; }
  else
    n=$(awk '/^test credential_temp_.* ok$/ {c++} END {print c+0}' "$RUNNER_TEMP/credential-temp.log")
    [ "$n" -ge 16 ] || { echo "want 16 credential-reads tests to pass on $RUNNER_OS, got $n"; exit 1; }
  fi
fi
'''
credential_runs = [str(step.get("run", "")) for step in tools_steps if step.get("name") == CREDENTIAL_STEP]
need(credential_runs == [CREDENTIAL_RUN], f"native-service.yml `{CREDENTIAL_STEP}` must run exactly the credential_temp/key_acl tests with their pass counts (Windows 6, macOS 16)")

# Missing-test sweep (W1): four lanes that run only on a hosted runner. Each step is pinned whole (name, shell, env, body), once, in its job:
# a gutted body, a dropped SKIPPED gate, a lowered pass count or a second copy elsewhere keeps the job green, so each fails here.
def lane_steps(job_name):
    return ((service.get("jobs") or {}).get(job_name) or {}).get("steps") or []


def pin_lane(job_name, step_name, run, *, extra=None, after=None, why):
    """Exactly one step called `step_name` in `job_name`, with exactly `run` and no keys besides name, run and `extra` (its shell and env);
    with `after`, directly after the step of that name."""
    steps = lane_steps(job_name)
    at = [i for i, st in enumerate(steps) if st.get("name") == step_name]
    anywhere = sum(1 for other in (service.get("jobs") or {}) for st in lane_steps(other) if st.get("name") == step_name)
    need(len(at) == 1 and anywhere == 1, f"native-service.yml must have exactly one `{step_name}` step, in job {job_name} ({why})")
    if len(at) != 1:
        return
    step = steps[at[0]]
    need(str(step.get("run", "")) == run, f"native-service.yml `{step_name}` must run exactly its pinned body ({why})")
    need({k: v for k, v in step.items() if k not in ("name", "run")} == (extra or {}), f"native-service.yml `{step_name}` may carry only {sorted(extra or {})} besides name and run: no `if`, no continue-on-error ({why})")
    if after:
        need(at[0] > 0 and steps[at[0] - 1].get("name") == after, f"native-service.yml `{step_name}` must come directly after `{after}` ({why})")


LIVE_GO_STEP = "Live Go checksum database through the firewall (linux-x64)"
LIVE_GO_RUN = """if [ "$RUNNER_OS" = Linux ]; then
  cargo test --locked --test go_native -- --ignored live_go_verifies_the_real_checksum_database_through_the_firewall --nocapture --test-threads=1 2>&1 | tee "$RUNNER_TEMP/go-live.log"
  if grep -q "SKIPPED" "$RUNNER_TEMP/go-live.log"; then echo "the live Go lane did NOT run"; grep "SKIPPED" "$RUNNER_TEMP/go-live.log"; exit 1; fi
  grep -q "^test result: ok. 1 passed" "$RUNNER_TEMP/go-live.log"
else
  echo "the live Go checksum database lane runs on linux-x64 only"
fi
"""
pin_lane("tools", LIVE_GO_STEP, LIVE_GO_RUN, extra={"shell": "bash", "env": {"TMPDIR": "${{ runner.temp }}", "TEMP": "${{ runner.temp }}", "TMP": "${{ runner.temp }}"}},
         why="the real checksum database is an ignored test that only this step runs")
need(any(st.get("name") == LIVE_GO_STEP for st in lane_steps("tools")) and [i for i, st in enumerate(lane_steps("tools")) if st.get("name") == LIVE_GO_STEP][0] > [i for i, st in enumerate(lane_steps("tools")) if st.get("name") == "Native Cargo, Go, NuGet and RubyGems clients against the firewall"][0],
     "native-service.yml `" + LIVE_GO_STEP + "` must come after the native clients step")

INSTALL_LOCAL_STEP = "install-local.sh systemd branch as root (legacy unit adopted, foreign unit untouched)"
INSTALL_LOCAL_RUN = """exe=$(cargo test --locked --test install_local --no-run --message-format=json | jq -r 'select(.reason == "compiler-artifact" and .target.name == "install_local" and .executable != null) | .executable')
sudo -E env "PATH=$PATH" "$exe" systemd_branch --nocapture --test-threads=1 2>&1 | tee "$RUNNER_TEMP/install-local.log"
if grep -q "SKIPPED" "$RUNNER_TEMP/install-local.log"; then echo "the install-local.sh systemd branch did NOT run"; grep "SKIPPED" "$RUNNER_TEMP/install-local.log"; exit 1; fi
grep -q "^test result: ok. 2 passed" "$RUNNER_TEMP/install-local.log"
"""
pin_lane("service-linux", INSTALL_LOCAL_STEP, INSTALL_LOCAL_RUN, after="Native lifecycle and native package tools (system scope, systemd)",
         why="the legacy-unit adoption and the foreign-unit refusal of scripts/install-local.sh run as root only here")

USER_MANAGER_STEP = "systemd user manager for the upgrade rollback tests"
USER_MANAGER_RUN = """sudo loginctl enable-linger "$USER"
echo "XDG_RUNTIME_DIR=/run/user/$(id -u)" >> "$GITHUB_ENV"
timeout 60 bash -c 'until XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user is-active default.target; do sleep 1; done'
"""
pin_lane("service-linux", USER_MANAGER_STEP, USER_MANAGER_RUN, after=INSTALL_LOCAL_STEP, why="a hosted runner has no systemd --user manager until lingering starts one")
ROLLBACK_STEP = "Upgrade rollback against the real user manager (validates, then dies at start)"
ROLLBACK_RUN = """cargo test --locked --test service_scripts -- an_upgrade_to_a_binary_that_validates_but_does_not_start_is_rolled_back --nocapture --test-threads=1 2>&1 | tee "$RUNNER_TEMP/rollback.log"
if grep -q "SKIPPED" "$RUNNER_TEMP/rollback.log"; then echo "the rollback test did NOT run"; grep "SKIPPED" "$RUNNER_TEMP/rollback.log"; exit 1; fi
grep -q "^test result: ok. 1 passed" "$RUNNER_TEMP/rollback.log"
"""
pin_lane("service-linux", ROLLBACK_STEP, ROLLBACK_RUN, after=USER_MANAGER_STEP, why="the test prints SKIPPED without a user manager, which would pass a plain `cargo test`")
LIFECYCLE_STEP = "Native lifecycle tests with no skipped lane"
LIFECYCLE_RUN = """cargo test --locked --test native_lifecycle -- --nocapture --test-threads=1 2>&1 | tee "$RUNNER_TEMP/native-lifecycle.log"
if grep -q "SKIPPED" "$RUNNER_TEMP/native-lifecycle.log"; then echo "a native lifecycle test did NOT run"; grep "SKIPPED" "$RUNNER_TEMP/native-lifecycle.log"; exit 1; fi
grep -q "^test result: ok. " "$RUNNER_TEMP/native-lifecycle.log"
"""
pin_lane("service-linux", LIFECYCLE_STEP, LIFECYCLE_RUN, after=ROLLBACK_STEP, why="tests/native_lifecycle.rs prints SKIPPED where it cannot run")
# Drift D12 / decision D35: the systemd-in-container Docker Engine lane. Each of its steps is pinned whole, in order, in the one job
# docker-engine-systemd on ubuntu-24.04: a gutted witness, a dropped overlay2/rootless/route condition, a lowered pass count or a dropped SKIPPED gate
# keeps the job green while the lane proves nothing.
SYSTEMD_JOB = "docker-engine-systemd"
need(((service.get("jobs") or {}).get(SYSTEMD_JOB) or {}).get("runs-on") == "ubuntu-24.04", f"native-service.yml job {SYSTEMD_JOB} must exist and run on ubuntu-24.04")
SYSTEMD_UP_STEP = "Boot the systemd container and install the pinned Docker Engine in it"
SYSTEMD_WITNESS_STEP = "Witness the systemd container's daemon (systemd version, overlay2, root, route)"
SYSTEMD_WITNESS_RUN = """tests/e2e/native/systemd-engine.sh witness 2>&1 | tee "$RUNNER_TEMP/systemd-engine-witness.log"
grep -q "^SYSTEMD ENGINE WITNESS: systemd [0-9]*, pid1 systemd, engine $PIN_DOCKER_ENGINE, storage overlay2, rootless false, route host-network loopback$" "$RUNNER_TEMP/systemd-engine-witness.log"
"""
SYSTEMD_OCI_STEP = "Docker Engine daemon pull through the firewall (systemd container daemon)"
SYSTEMD_OCI_RUN = """cargo test --locked --test oci_native -- --nocapture --test-threads=1 2>&1 | tee "$RUNNER_TEMP/systemd-engine-oci.log"
if grep -q "SKIPPED" "$RUNNER_TEMP/systemd-engine-oci.log"; then echo "the systemd Docker lane did NOT run"; exit 1; fi
grep -q "DOCKER ENGINE WITNESS: version $PIN_DOCKER_ENGINE" "$RUNNER_TEMP/systemd-engine-oci.log"
grep -q "^test result: ok. 6 passed" "$RUNNER_TEMP/systemd-engine-oci.log"
echo "SYSTEMD ENGINE ADMISSION: the daemon of the systemd container pulled through the firewall, 6 oci_native tests passed"
"""
pin_lane(SYSTEMD_JOB, SYSTEMD_UP_STEP, "tests/e2e/native/systemd-engine.sh up", why="the container, its systemd boot and the root overlay2 engine are built only here")
pin_lane(SYSTEMD_JOB, SYSTEMD_WITNESS_STEP, SYSTEMD_WITNESS_RUN, after=SYSTEMD_UP_STEP, why="the witness line is the logged proof of the systemd version, overlay2, root daemon and route")
pin_lane(SYSTEMD_JOB, SYSTEMD_OCI_STEP, SYSTEMD_OCI_RUN, extra={"env": {"PROBATION_OCI_ENGINE": "docker"}}, after=SYSTEMD_WITNESS_STEP,
         why="the admission result: the container's daemon pulls through the firewall, and a SKIPPED lane or a lowered pass count must fail")

# Drift D12 (Docker Desktop half) / decision D39: the Docker Desktop lanes on GitHub-hosted runners. Both jobs have exactly these steps, pinned whole
# and in order; the installer, its checksum and the forwarder image are pinned in the workflow env and in docker-desktop.sh (checked below).
DESKTOP_JOBS = {"docker-desktop-macos": ("macos-26-intel", "macOS"), "docker-desktop-windows": ("windows-11-arm", "Windows")}
for desktop_job, (desktop_runner, desktop_label) in DESKTOP_JOBS.items():
    need(((service.get("jobs") or {}).get(desktop_job) or {}).get("runs-on") == desktop_runner, f"native-service.yml job {desktop_job} must exist and run on the hosted {desktop_runner} (no self-hosted runner)")
    up_step = f"Install and start Docker Desktop ({desktop_label})"
    witness_step = f"Witness Docker Desktop ({desktop_label})"
    oci_step = f"Docker Desktop daemon pull through the firewall ({desktop_label})"
    witness_run = f"""tests/e2e/native/docker-desktop.sh witness 2>&1 | tee "$RUNNER_TEMP/docker-desktop-witness.log"
grep -q "^DOCKER DESKTOP WITNESS: $PIN_DOCKER_DESKTOP, runner {desktop_label} " "$RUNNER_TEMP/docker-desktop-witness.log"
"""
    if desktop_job == "docker-desktop-windows":
        witness_run = """tests/e2e/native/docker-desktop.sh witness 2>&1 | tee "$RUNNER_TEMP/docker-desktop-witness.log"
grep -q "^DOCKER DESKTOP WITNESS: $PIN_DOCKER_DESKTOP, runner Windows .* ARM64 " "$RUNNER_TEMP/docker-desktop-witness.log"
"""
    route_grep = 'grep -q "DOCKER DESKTOP ROUTE: daemon 127.0.0.1:[0-9]* -> forwarder .* -> host.docker.internal:[0-9]* -> {what}$" "$RUNNER_TEMP/docker-desktop-oci.log"\n'
    oci_run = """cargo test --locked --test oci_native -- --nocapture --test-threads=1 2>&1 | tee "$RUNNER_TEMP/docker-desktop-oci.log"
if grep -q "SKIPPED" "$RUNNER_TEMP/docker-desktop-oci.log"; then echo "the Docker Desktop lane did NOT run"; exit 1; fi
grep -q "DOCKER DESKTOP WITNESS: platform $PIN_DOCKER_DESKTOP," "$RUNNER_TEMP/docker-desktop-oci.log"
""" + "".join(route_grep.format(what=what) for what in ("the firewall", "the registry origin", "the storage host")) + """grep -q "^test result: ok. 6 passed" "$RUNNER_TEMP/docker-desktop-oci.log"
echo "DOCKER DESKTOP ADMISSION: the daemon of $PIN_DOCKER_DESKTOP pulled through the firewall, 6 oci_native tests passed"
"""
    oci_run = 'tests/e2e/native/docker-desktop.sh verify-local 2>&1 | tee "$RUNNER_TEMP/docker-desktop-endpoint.log"\n' + oci_run
    oci_env = {"DOCKER_CONTEXT": "desktop-linux", "PROBATION_OCI_ENGINE": "desktop", "PROBATION_OCI_DESKTOP_FORWARDER": "${{ env.PIN_DESKTOP_FORWARDER }}"}
    pin_lane(desktop_job, up_step, "tests/e2e/native/docker-desktop.sh install", extra={"env": {"DOCKER_CONTEXT": "desktop-linux"}}, why="the pinned installer, its checksum check, the start and the bounded wait for docker info run only here")
    pin_lane(desktop_job, witness_step, witness_run, extra={"env": {"DOCKER_CONTEXT": "desktop-linux"}}, after=up_step, why="the witness line is the logged proof of the Desktop version and build, the installer hash and the bundled versions")
    pin_lane(desktop_job, oci_step, oci_run, extra={"env": oci_env}, after=witness_step,
             why="the route and the admission result: the Desktop daemon pulls through the firewall, and a SKIPPED lane or a lowered pass count must fail")

mac_desktop_steps = lane_steps("docker-desktop-macos")
node_setup_at = [i for i, step in enumerate(mac_desktop_steps) if same(step, SETUP_NODE)]
openssl_step = {"name": "Provide OpenSSL's libcrypto for the OCSP code", "shell": "bash", "run": "node tests/e2e/native/openssl-setup.mjs apply"}
openssl_at = [i for i, step in enumerate(mac_desktop_steps) if same(step, openssl_step)]
oci_at = [i for i, step in enumerate(mac_desktop_steps) if step.get("name") == "Docker Desktop daemon pull through the firewall (macOS)"]
need(len(node_setup_at) == 1, "native-service.yml docker-desktop-macos must set up the pinned Node version exactly once before the OpenSSL helper")
need(len(openssl_at) == 1, "native-service.yml docker-desktop-macos must run the OpenSSL helper exactly once with bash")
need(len(oci_at) == 1 and len(node_setup_at) == 1 and len(openssl_at) == 1 and node_setup_at[0] < openssl_at[0] < oci_at[0],
     "native-service.yml docker-desktop-macos must run pinned Node, then the OpenSSL helper, before compiling oci_native")
need((service.get("env") or {}).get("PIN_DOCKER_DESKTOP") == "Docker Desktop 4.97.0 (244584)", "native-service.yml env PIN_DOCKER_DESKTOP must be exactly `Docker Desktop 4.97.0 (244584)`")
need(re.fullmatch(r"alpine/socat@sha256:[0-9a-f]{64}", str((service.get("env") or {}).get("PIN_DESKTOP_FORWARDER", ""))) is not None, "native-service.yml env PIN_DESKTOP_FORWARDER must be an alpine/socat image pinned by sha256 digest")
desktop_script = option("--docker-desktop-script", root / "tests/e2e/native/docker-desktop.sh").read_text(encoding="utf-8")
for pinned in ("94e4ccec4a035b7dcdf67cfff0520d4b46ee873ae04b155abc0d22b333cc90ad", "98da1a82dac734ba6a14c3e0379f5655ce0bd52a04cf8bb47f4e4642c914f695", "2668273f82b342a058a28f9ab53ea7bddde10bb6d51307ce2ec54c2d36459744", "91d18626e6c297bebc9fadb73451844b7cb3300b38161aabba1aa44d87e8c40e", "0f0d05de80e6fff17c160bb5f1aee19776ff1350f518067b0b06c0bb105e27cd", "/244584/", 'PIN="4.97.0 (244584)"'):
    need(pinned in desktop_script, f"docker-desktop.sh must pin {pinned}")
for diagnostic_contract in (
    '"$LOCALAPPDATA"/Docker/log/host/*.log*',
    "Get-ChildItem -LiteralPath $logRoot -Recurse -File",
    "Select-Object -First 200",
    "WaitForExit($TimeoutMilliseconds)",
    "process.Kill()",
    "-Arguments 'desktop logs --help'",
    "-Arguments 'desktop logs --boot 0 --priority 0'",
    "First matching backend error records (up to 120 lines)",
    "Recent backend log tail (up to 40 lines)",
):
    need(diagnostic_contract in desktop_script, f"docker-desktop.sh Windows diagnostics must retain bounded evidence contract {diagnostic_contract}")
bounded_process = re.search(r"function Invoke-BoundedDockerDiagnostic\s*\{(?P<body>.*?)\n\}", desktop_script, re.S)
need(bounded_process is not None, "docker-desktop.sh must keep the bounded Windows diagnostic process helper")
if bounded_process:
    bounded_body = bounded_process.group("body")
    for contract, pattern in (
        ("30-second default process bound", r"\[int\]\$TimeoutMilliseconds\s*=\s*30000(?![0-9])"),
        ("5-second bounded process-stop wait", r"\[int\]\$KillWaitMilliseconds\s*=\s*5000(?![0-9])"),
        ("bounded wait uses the selected timeout", r"\$process\.WaitForExit\(\$TimeoutMilliseconds\)"),
        ("kill waits only for the bounded cleanup interval", r"\$process\.Kill\(\);\s*\$stopped\s*=\s*\$process\.WaitForExit\(\$KillWaitMilliseconds\)"),
    ):
        need(re.search(pattern, bounded_body) is not None, f"docker-desktop.sh diagnostic process helper must retain {contract}")
    need(re.search(r"\$process\.WaitForExit\(\s*\)", bounded_body) is None, "docker-desktop.sh diagnostic process helper must not use an unbounded process wait")

probe_match = re.search(r"# BEGIN Invoke-WSL2UtilityVmProbe\s*(?P<body>.*?)\s*# END Invoke-WSL2UtilityVmProbe", desktop_script, re.S)
need(probe_match is not None, "docker-desktop.sh must retain the bounded Windows WSL utility-VM diagnostic probe")
if probe_match:
    probe_body = probe_match.group("body")
    for contract, pattern in (
        ("pinned WSL version", r"2\.6\.3"),
        ("version-2 import of the existing Desktop bootstrap", r"--import\s+\{0\}\s+\{1\}\s+\{2\}\s+--version 2"),
        ("bounded 120-second import", r"TimeoutMilliseconds 120000(?![0-9])"),
        ("bounded cleanup unregister", r"--unregister \$probeName.*?TimeoutMilliseconds 30000(?![0-9])"),
        ("nullable import exit refusal", r"\$null -eq \$importResult\.ExitCode"),
        ("exact generated distro ownership", r"\$_.DistributionName -ceq \$probeName"),
        ("normalized generated BasePath ownership", r"Get-NormalizedWSLPath \$probeDirectory"),
        ("unique generated BasePath owner", r"\$matchingPathRows\.Count -ne 1"),
        ("refuse pre-existing generated path owners", r"\$existingPathOwners\.Count -gt 0"),
    ):
        need(re.search(pattern, probe_body, re.S) is not None, f"docker-desktop.sh WSL probe must retain {contract}")
    need("diagnostic only, no Desktop/OCI admission" in probe_body, "docker-desktop.sh WSL probe must remain diagnostic-only")
need("$env:DOCKER_DESKTOP_FAILURE_CONTEXT -eq 'startup-timeout'" in desktop_script, "docker-desktop.sh must gate the WSL probe to a startup timeout")
need('diagnose "$os" startup-timeout' in desktop_script, "docker-desktop.sh must label only the bounded startup wait failure for the WSL probe")
need("if ($help.ExitCode -eq 0 -and $helpText -match '--boot' -and $helpText -match '--priority')" in desktop_script,
     "docker-desktop.sh must verify native Docker log query flags before collecting logs")
need("desktop-intel-capability" not in (service.get("jobs") or {}), "native-service.yml must remove the completed temporary desktop-intel-capability job")

# The Windows 11 ARM prerequisite observation is on the same runner instance as Desktop acceptance,
# before pinned WSL/Desktop installation; missing feature, boot or pending-restart facts fail closed.
windows_job = (service.get("jobs") or {}).get("docker-desktop-windows") or {}
need(windows_job.get("runs-on") == "windows-11-arm", "native-service.yml docker-desktop-windows must run on hosted windows-11-arm")
windows_steps = windows_job.get("steps") or []
preflight_name = "Record same-instance Windows 11 ARM WSL and boot prerequisites"
preflight_at = [i for i, st in enumerate(windows_steps) if st.get("name") == preflight_name]
install_at = [i for i, st in enumerate(windows_steps) if st.get("name") == "Install and start Docker Desktop (Windows)"]
need(len(preflight_at) == 1 and len(install_at) == 1 and preflight_at[0] < install_at[0], "Windows 11 ARM prerequisite facts must run exactly once before Desktop installation in the same job")
if len(preflight_at) == 1:
    preflight = windows_steps[preflight_at[0]]
    preflight_run = str(preflight.get("run", ""))
    need(preflight.get("shell") == "pwsh" and preflight.get("timeout-minutes") == 5, "Windows 11 ARM prerequisite observation must use bounded pwsh")
    for fact in ("Get-WindowsOptionalFeature", "VirtualMachinePlatform", "Microsoft-Windows-Subsystem-Linux", "RestartRequired", "bcdedit.exe /enum", "hypervisorlaunchtype", "RebootPending", "RebootRequired", "PendingFileRenameOperations", "wsl.exe exit code"):
        need(fact in preflight_run, f"same-instance Windows prerequisite step must record {fact}")
    need("Refusing non-native ARM64 runner process" in preflight_run and "refusing to claim same-attempt activation" in preflight_run,
         "same-instance Windows prerequisite step must reject emulation and pending restart")
need("desktop-windows11-capability" not in (service.get("jobs") or {}) and "desktop-windows11-startup-diagnostic" not in (service.get("jobs") or {}),
     "native-service.yml must not use separate-job observations as the Windows Desktop acceptance prerequisite")
rust_install_at = [i for i, st in enumerate(windows_steps) if st.get("name") == "Install the pinned Rust toolchain"]
rust_host_name = "Verify the ARM64 MSVC Rust host before OpenSSL setup"
rust_host_at = [i for i, st in enumerate(windows_steps) if st.get("name") == rust_host_name]
windows_node_at = [i for i, st in enumerate(windows_steps) if same(st, SETUP_NODE)]
arm_openssl_step = {"name": "Provide ARM64 OpenSSL's libcrypto for the OCSP code", "shell": "bash", "run": "node tests/e2e/native/openssl-setup.mjs apply"}
arm_openssl_at = [i for i, st in enumerate(windows_steps) if same(st, arm_openssl_step)]
arm_compile_step = {"name": "Compile the Windows ARM OCI tests before Desktop startup", "run": "cargo test --locked --test oci_native --no-run"}
arm_compile_at = [i for i, st in enumerate(windows_steps) if same(st, arm_compile_step)]
windows_oci_at = [i for i, st in enumerate(windows_steps) if st.get("name") == "Docker Desktop daemon pull through the firewall (Windows)"]
need(len(rust_install_at) == len(rust_host_at) == len(windows_node_at) == len(arm_openssl_at) == len(arm_compile_at) == len(install_at) == len(windows_oci_at) == 1,
     "Windows ARM must install Rust, verify its host ABI, set up pinned Node/OpenSSL, compile OCI tests, install Desktop and run OCI exactly once")
if len(rust_install_at) == len(rust_host_at) == len(windows_node_at) == len(arm_openssl_at) == len(arm_compile_at) == len(install_at) == len(windows_oci_at) == 1:
    need(rust_install_at[0] < rust_host_at[0] < windows_node_at[0] < arm_openssl_at[0] < arm_compile_at[0] < install_at[0] < windows_oci_at[0],
         "Windows ARM must verify its Rust ABI, provide matching OpenSSL, compile OCI tests before Desktop startup, and run the daemon tests last")
    rust_host_step = windows_steps[rust_host_at[0]]
    need(rust_host_step.get("shell") == "pwsh" and "rustc -vV" in str(rust_host_step.get("run", "")) and "host: aarch64-pc-windows-msvc" in str(rust_host_step.get("run", "")),
         "Windows ARM must fail closed unless the installed Rust host is aarch64-pc-windows-msvc")

# The Windows lifecycle step is the only run of the real SCM exit-75 case (a managed firewall pushed settings by a stand-in policy server, restarted
# by the SCM) and of the ps1 upgrade rollback (a binary that validates and dies at start): it must run service-lifecycle-run.mjs once, system scope and
# system directories (a real Probation service), with the scratch directory the certificate and the stand-in program are written under.
win_runs = [st for st in lane_steps("service-windows") if "service-lifecycle-run.mjs" in str(st.get("run", ""))]
need(len(win_runs) == 1 and all((win_runs[0].get("env") or {}).get(k) == v for k, v in (("E2E_SERVICE_SCOPE", "system"), ("E2E_SERVICE_DIRS", "system"), ("NATIVE_TEST_SCRATCH", "${{ runner.temp }}"))),
     "native-service.yml job service-windows must run service-lifecycle-run.mjs once with E2E_SERVICE_SCOPE and E2E_SERVICE_DIRS system and NATIVE_TEST_SCRATCH ${{ runner.temp }} (the SCM exit-75 and upgrade-rollback cases write there)")
need(len(win_runs) == 1 and "E2E_SERVICE_PACKAGE" in str(win_runs[0].get("run", "")) and (service.get("jobs") or {}).get("service-windows", {}).get("runs-on") == "windows-2025",
     "native-service.yml job service-windows must run the lifecycle from the package on windows-2025")

# Slice 30 review: the seeded Maven plugin repository is compared with the committed manifest right after the seed step, on a cache hit and a
# miss alike (no `if`), so a poisoned cache or a changed mirror fails the job instead of feeding the Maven lane.
host_steps = ((service.get("jobs") or {}).get("tools-host") or {}).get("steps") or []
SEED_STEP, VERIFY_STEP = "Seed the Maven plugin repository", "Verify the Maven plugin seed against its committed manifest"
PRE_SEED_STEP = "Verify a restored Maven plugin seed before Maven runs"
seed_at = [i for i, st in enumerate(host_steps) if st.get("name") == SEED_STEP]
verify_at = [i for i, st in enumerate(host_steps) if st.get("name") == VERIFY_STEP]
need(len(seed_at) == 1 and len(verify_at) == 1 and verify_at[0] == seed_at[0] + 1, f"native-service.yml job tools-host must have exactly one `{VERIFY_STEP}` step directly after the `{SEED_STEP}` step")
if len(verify_at) == 1:
    verify_step = host_steps[verify_at[0]]
    need("if" not in verify_step, f"native-service.yml `{VERIFY_STEP}` must run on a cache hit too: no `if`")
    verify_run = str(verify_step.get("run", ""))
    need(re.search(r"seed-m2", verify_run) is not None and re.search(r"\|\s*diff - tests/e2e/compose/clients/maven-seed\.sha256\s*$", verify_run.strip()) is not None, f"native-service.yml `{VERIFY_STEP}` must diff the seed's checksums against tests/e2e/compose/clients/maven-seed.sha256")
    # Hosted run 46132783086: Git for Windows' sha256sum prints `<hash> *<path>` (binary-mode marker) where the manifest has two spaces, so every
    # line differed on Windows. The sums are normalised to the two-space form before the diff; hashing itself stays binary.
    need("xargs $sum | sed -E 's/^([0-9a-f]{64}) \\*/\\1  /')" in verify_run, f"native-service.yml `{VERIFY_STEP}` must rewrite the `<hash> *<path>` binary-mode marker of sha256sum to two spaces (sed -E 's/^([0-9a-f]{{64}}) \\*/\\1  /') before the diff, so Windows enforces the same manifest")
# security-2-2: a RESTORED seed is checked before Maven runs any of it: one step directly before the seed step, no `if`, the same manifest diff.
pre_at = [i for i, st in enumerate(host_steps) if st.get("name") == PRE_SEED_STEP]
need(len(pre_at) == 1 and len(seed_at) == 1 and pre_at[0] == seed_at[0] - 1, f"native-service.yml job tools-host must have exactly one `{PRE_SEED_STEP}` step directly before the `{SEED_STEP}` step")
if len(pre_at) == 1:
    pre_step = host_steps[pre_at[0]]
    pre_run = str(pre_step.get("run", ""))
    need("if" not in pre_step and "continue-on-error" not in pre_step, f"native-service.yml `{PRE_SEED_STEP}` must have no `if` or continue-on-error")
    need(re.search(r"\|\s*diff - tests/e2e/compose/clients/maven-seed\.sha256\s*$", pre_run, re.M) is not None and "seed-m2" in pre_run and "mvn" not in pre_run, f"native-service.yml `{PRE_SEED_STEP}` must diff the restored seed's checksums against tests/e2e/compose/clients/maven-seed.sha256 and run no mvn")
    need("xargs $sum | sed -E 's/^([0-9a-f]{64}) \\*/\\1  /')" in pre_run, f"native-service.yml `{PRE_SEED_STEP}` must normalise the binary-mode marker like the post-seed check")
# Recheck 1 (RC1-2): the static OpenSSL of the Windows release is vcpkg's x64-windows-static-md (static libraries, dynamic CRT = rustc's
# default /MD). The plain x64-windows-static triplet links the static CRT, which the Rust binary does not use. Every Windows and macOS
# release or gate build turns the feature on, so the default dev build is the only one without it.
setup_text = option("--openssl-setup", root / "tests/e2e/native/openssl-setup.mjs").read_text(encoding="utf-8")
need("x64-windows-static-md" in setup_text and not re.search(r"x64-windows-static(?!-md)", setup_text), "openssl-setup.mjs must use the x64-windows-static-md vcpkg triplet only (static libraries, /MD runtime)")
for label, text_ in (("release.yml", release_path.read_text(encoding="utf-8")), ("native-service.yml", service_text)):
    for build in re.findall(r"cargo build --release[^\n]*", text_):
        if "windows" in build or "apple" in build or "matrix.target" in build:
            need("static-openssl" in build or "matrix.features" in build, f"{label}: a release build for Windows or macOS must pass --features static-openssl: {build.strip()[:90]}")
# One naming scheme for the sigstore bundles (RC2-9), and the release is a DRAFT until it is attested.
release_text_ = release_path.read_text(encoding="utf-8")
need('--bundle "$name.sigstore.json"' in release_text_ and "probation-*.sigstore.json" in release_text_, "release.yml must sign <package>.sigstore.json and publish probation-*.sigstore.json")
for label_, path_ in (("install-service.sh", root / "scripts/install-service.sh"), ("operations.md", root / "docs/operations.md"), ("release.yml", release_path)):
    need("probation-<version>-<target>.sigstore.json" in path_.read_text(encoding="utf-8"), f"{label_} must name the bundle probation-<version>-<target>.sigstore.json")
need("--draft --generate-notes" in release_text_, "release.yml must create the release as a draft")
need("publish-release" in release and "attest" in (release.get("publish-release", {}).get("needs") or []), "release.yml must publish the draft only after attest")
# security-2-1: `release` and `attest` download the five build artifacts by id (immutable: a re-upload under the same name gets a new one), taken from the
# build jobs' outputs, after a step that fails unless all five are present. No name or pattern, so an artifact another job of the run uploaded or replaced
# is never signed, attested or published.
BUILD_TARGETS = ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-apple-darwin"]
BUILD_IDS = ",".join(["${{ needs.build.outputs." + t + " }}" for t in BUILD_TARGETS] + ["${{ needs.build-windows.outputs.x86_64-pc-windows-msvc }}"])
ID_GUARD = '[[ "$IDS" =~ ^[0-9]+(,[0-9]+){4}$ ]]'
build_matrix_targets = [entry.get("target") for entry in ((((release.get("build") or {}).get("strategy") or {}).get("matrix") or {}).get("include") or [])]
need(build_matrix_targets == BUILD_TARGETS and set((release.get("build") or {}).get("outputs") or {}) == set(BUILD_TARGETS) and all((release["build"]["outputs"]).get(t) == "${{ steps.ids.outputs." + t + " }}" for t in BUILD_TARGETS), "release.yml job build: outputs must be exactly the matrix targets, each `${{ steps.ids.outputs.<target> }}`")
need((release.get("build-windows") or {}).get("outputs") == {"x86_64-pc-windows-msvc": "${{ steps.upload.outputs.artifact-id }}"}, "release.yml job build-windows: outputs must be exactly x86_64-pc-windows-msvc: ${{ steps.upload.outputs.artifact-id }}")
for build_job_, id_step_ in (("build", "ids"), ("build-windows", None)):
    uploads = [st for st in (release.get(build_job_) or {}).get("steps", []) if str(st.get("uses", "")).startswith("actions/upload-artifact@")]
    need(len(uploads) == 1 and uploads[0].get("id") == "upload", f"release.yml job {build_job_} must have one upload-artifact step with id upload (its artifact-id output is what release and attest download)")
ids_steps = [st for st in (release.get("build") or {}).get("steps", []) if st.get("id") == "ids"]
need(len(ids_steps) == 1 and ids_steps[0].get("run") == 'echo "$TARGET=$ID" >> "$GITHUB_OUTPUT"' and ids_steps[0].get("env") == {"TARGET": "${{ matrix.target }}", "ID": "${{ steps.upload.outputs.artifact-id }}"} and ids_steps[0].get("shell") == "bash", "release.yml job build must have one step with id ids that writes $TARGET=$ID (the upload's artifact-id) to $GITHUB_OUTPUT")
for dl_job in ("release", "attest"):
    dl_job_ = release.get(dl_job) or {}
    dl_needs = dl_job_.get("needs") or []
    need("build" in dl_needs and "build-windows" in dl_needs, f"release.yml job {dl_job} must need build and build-windows (a job sees only the outputs of its direct needs)")
    dl_steps = dl_job_.get("steps") or []
    downloads = [i for i, st in enumerate(dl_steps) if str(st.get("uses", "")).startswith("actions/download-artifact@")]
    need(len(downloads) == 1 and set(dl_steps[downloads[0]]) == {"uses", "with"} and dl_steps[downloads[0]]["with"] == {"artifact-ids": BUILD_IDS, "merge-multiple": True}, f"release.yml job {dl_job} must download the build artifacts by artifact-ids {BUILD_IDS} with merge-multiple only (no name, no pattern)")
    if len(downloads) == 1 and downloads[0] > 0:
        guard_ = dl_steps[downloads[0] - 1]
        need(guard_.get("name") == "Require the five build artifact ids" and guard_.get("shell") == "bash" and guard_.get("env") == {"IDS": BUILD_IDS} and guard_.get("run") == ID_GUARD and "if" not in guard_, f"release.yml job {dl_job}: the step directly before the download must be `Require the five build artifact ids` (IDS env = the five ids, run `{ID_GUARD}`, no `if`)")
    else:
        need(False, f"release.yml job {dl_job}: the download must be directly preceded by the `Require the five build artifact ids` step")
# security-3-1 and security-3-2: the images `images` pushes are built in `build-images`, a job with no test tooling (no node, npm, npx or Playwright,
# no Actions cache, no persisted credentials), which records their ids and uploads the saved archive. `e2e` and `images` download that one
# artifact by id (immutable) behind a numeric guard, load it, and check the loaded image ids against the recorded ones before running the suite
# or tagging; so the pushed bytes are the tested bytes, and neither the e2e tooling nor another job of the run can replace them.
IMG_ID = "${{ needs.build-images.outputs.images }}"
IMG_GUARD = '[[ "$IDS" =~ ^[0-9]+$ ]]'
IMG_LOAD = "gunzip -c images.tar.gz | docker load"
IMG_CHECK_ENV = {"FIREWALL_ID": "${{ needs.build-images.outputs.firewall-id }}", "SERVER_ID": "${{ needs.build-images.outputs.server-id }}"}
IMG_FORM = '[[ "$FIREWALL_ID" =~ ^sha256:[0-9a-f]{64}$ && "$SERVER_ID" =~ ^sha256:[0-9a-f]{64}$ ]]'
IMG_CHECK = "set -euo pipefail\n" + IMG_FORM + "\n[ \"$(docker image inspect -f '{{.Id}}' localhost/probation:e2e)\" = \"$FIREWALL_ID\" ]\n[ \"$(docker image inspect -f '{{.Id}}' localhost/probation-server:e2e)\" = \"$SERVER_ID\" ]\n"
# security-4-1: `images` tags and pushes by the recorded ids, so nothing between the id check and the push can change what is pushed.
IMG_PUSH = 'set -euo pipefail\necho "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin\nversion="${GITHUB_REF_NAME#v}"\nfor pair in "probation=$FIREWALL_ID" "probation-server=$SERVER_ID"; do\n  image="${pair%%=*}" id="${pair#*=}"\n  for tag in "$version" "$GITHUB_SHA"; do\n    docker tag "$id" "ghcr.io/postfix/$image:$tag"\n    docker push "ghcr.io/postfix/$image:$tag"\n  done\ndone\n'
# security-4-1 / security-4-2: build-images is exactly these four steps (an allowlist: no other action or tool can run in the job that builds what is published).
BI_BUILD = "docker build -t localhost/probation:e2e .\ndocker build -t localhost/probation-server:e2e -f crates/probation-server/Dockerfile .\n"
BI_SAVE = "docker save localhost/probation:e2e localhost/probation-server:e2e | gzip > images.tar.gz\nfirewall_id=\"$(docker image inspect -f '{{.Id}}' localhost/probation:e2e)\"\nserver_id=\"$(docker image inspect -f '{{.Id}}' localhost/probation-server:e2e)\"\n[[ \"$firewall_id\" =~ ^sha256:[0-9a-f]{64}$ && \"$server_id\" =~ ^sha256:[0-9a-f]{64}$ ]]\necho \"firewall-id=$firewall_id\" >> \"$GITHUB_OUTPUT\"\necho \"server-id=$server_id\" >> \"$GITHUB_OUTPUT\"\n"
BI_STEPS = [
    CHECKOUT,
    {"name": "Build the two images", "run": BI_BUILD},
    {"name": "Save the images and record their ids", "id": "save", "shell": "bash", "run": BI_SAVE},
    {"uses": UPLOAD_SHA, "id": "upload", "with": {"name": "images", "path": "images.tar.gz"}},
]
# security-5-6, -5-7, cr-5-6: e2e is an allowlist too (the same one round 4 gave build-images and `images`), so a second load, a deletion
# (rmi, prune), a commit, an indirection (`D=docker; $D build`), a loader action or a skopeo copy cannot follow the id check. The ids are
# checked again after the suite, so a rebuild during the run (compose after a deletion) fails the gate.
DOWNLOAD_SHA = "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093"
E2E_STEPS = [
    {"uses": CHECKOUT["uses"], "with": {**CHECKOUT["with"], "fetch-depth": 0}},
    {"name": "Require the built images artifact id", "shell": "bash", "env": {"IDS": IMG_ID}, "run": IMG_GUARD},
    {"uses": DOWNLOAD_SHA, "with": {"artifact-ids": IMG_ID, "merge-multiple": True}},
    {"name": "Load the images", "shell": "bash", "run": IMG_LOAD},
    {"name": "Check the loaded image ids", "shell": "bash", "env": IMG_CHECK_ENV, "run": IMG_CHECK},
    {"run": "npm ci --prefix tests/e2e --no-audit --no-fund"},
    {"run": "npx --prefix tests/e2e playwright install --with-deps chromium"},
    {"run": "node tests/e2e/harness/run.mjs --suite release", "env": {"E2E_PREBUILT": "1"}},
    {"name": "Check the tested image ids", "shell": "bash", "env": IMG_CHECK_ENV, "run": IMG_CHECK},
    {"uses": UPLOAD_SHA, "if": "always()", "with": {"name": "e2e-release", "path": "target/e2e/out", "if-no-files-found": "ignore"}},
]
DOCKER_IMAGE_CHANGE = re.compile(r"\bdocker\s+((image|container|system|builder)\s+)?(load|import|build|tag|pull|commit|rmi|rm|prune)\b|\bskopeo\b|\w=docker\b|\bbuildx\b|\bcompose\b.*\bbuild\b|\bpodman\b")
bi = release.get("build-images") or {}
bi_steps = bi.get("steps") or []
need(bool(bi), "release.yml must have the job build-images (it builds the images `images` pushes, in a job without test tooling: security-3-2)")
need(bi.get("needs") in ("test", ["test"]) and bi.get("permissions") == {"contents": "read"}, "release.yml job build-images must need test and have permissions exactly contents: read (security-3-2)")
need(bi.get("outputs") == {"images": "${{ steps.upload.outputs.artifact-id }}", "firewall-id": "${{ steps.save.outputs.firewall-id }}", "server-id": "${{ steps.save.outputs.server-id }}"}, "release.yml job build-images: outputs must be exactly images (the upload's artifact-id), firewall-id and server-id (the save step's image ids)")
bi_checkouts = [st for st in bi_steps if str(st.get("uses", "")).startswith("actions/checkout@")]
need(len(bi_checkouts) == 1 and (bi_checkouts[0].get("with") or {}).get("persist-credentials") is False, "release.yml job build-images must have one checkout with persist-credentials: false")
need(not re.search(r"(?<![\w.-])(npm|npx|node|playwright|pnpm|yarn)(?![\w-])|setup-node|actions/cache|cache-from|cache-to|type=gha|build-push-action|setup-buildx", json.dumps(bi), re.I), "release.yml job build-images must run no node, npm, npx or Playwright and use no Actions cache or build action (security-3-2): the published images are built without test tooling or branch-written cache")
bi_uploads = [st for st in bi_steps if str(st.get("uses", "")).startswith("actions/upload-artifact@")]
need(len(bi_uploads) == 1 and bi_uploads[0].get("id") == "upload" and (bi_uploads[0].get("with") or {}).get("name") == "images" and "if" not in bi_uploads[0], "release.yml job build-images must have one upload-artifact step with id upload and name images, with no `if`")
bi_save = [st for st in bi_steps if st.get("id") == "save"]
need(len(bi_save) == 1 and "docker save" in str(bi_save[0].get("run", "")) and "firewall-id=" in str(bi_save[0].get("run", "")) and "server-id=" in str(bi_save[0].get("run", "")) and "docker image inspect" in str(bi_save[0].get("run", "")) and bi_save[0].get("shell") == "bash", "release.yml job build-images must have one bash step with id save that runs docker save and writes firewall-id= and server-id= (docker image inspect) to $GITHUB_OUTPUT")
need("docker build" in " ".join(str(st.get("run", "")) for st in bi_steps), "release.yml job build-images must build the images with docker build")
need(bi_steps == BI_STEPS, "release.yml job build-images must be exactly four steps: the pinned checkout (persist-credentials: false), `Build the two images`, `Save the images and record their ids` (id save, the ids checked as sha256:<64 hex>) and the pinned upload-artifact (id upload), with no other step, action or `if` (security-4-1, security-4-2)")
for img_job in ("e2e", "images"):
    ij = release.get(img_job) or {}
    ij_needs = ij.get("needs") or []
    need("build-images" in ([ij_needs] if isinstance(ij_needs, str) else ij_needs), f"release.yml job {img_job} must need build-images (a job sees only the outputs of its direct needs)")
    ij_steps = ij.get("steps") or []
    dls = [i for i, st in enumerate(ij_steps) if str(st.get("uses", "")).startswith("actions/download-artifact@")]
    need(len(dls) == 1 and set(ij_steps[dls[0]]) == {"uses", "with"} and ij_steps[dls[0]]["with"] == {"artifact-ids": IMG_ID, "merge-multiple": True}, f"release.yml job {img_job} must download the images by artifact-ids {IMG_ID} with merge-multiple only (no name, no pattern) (security-3-1)")
    if len(dls) == 1 and dls[0] > 0:
        g_ = ij_steps[dls[0] - 1]
        need(g_.get("name") == "Require the built images artifact id" and g_.get("shell") == "bash" and g_.get("env") == {"IDS": IMG_ID} and g_.get("run") == IMG_GUARD and "if" not in g_, f"release.yml job {img_job}: the step directly before the download must be `Require the built images artifact id` (IDS env = {IMG_ID}, run `{IMG_GUARD}`, no `if`)")
    else:
        need(False, f"release.yml job {img_job}: the download must be directly preceded by the `Require the built images artifact id` step")
    if len(dls) == 1:
        d_ = dls[0]
        after = ij_steps[d_ + 1:d_ + 3]
        need(len(after) == 2 and after[0].get("name") == "Load the images" and after[0].get("shell") == "bash" and after[0].get("run") == IMG_LOAD and "if" not in after[0], f"release.yml job {img_job}: the step after the download must be `Load the images` (shell bash, run `{IMG_LOAD}`, no `if`)")
        need(len(after) == 2 and after[1].get("name") == "Check the loaded image ids" and after[1].get("shell") == "bash" and after[1].get("env") == IMG_CHECK_ENV and after[1].get("run") == IMG_CHECK and "if" not in after[1], f"release.yml job {img_job}: the second step after the download must be `Check the loaded image ids` (the loaded images' ids equal build-images' firewall-id and server-id, no `if`)")
        later = {"e2e": [i for i, st in enumerate(ij_steps) if "run.mjs --suite release" in str(st.get("run", ""))], "images": [i for i, st in enumerate(ij_steps) if "docker push" in str(st.get("run", "")) or "docker tag" in str(st.get("run", ""))]}[img_job]
        need(len(later) == 1 and later[0] > d_ + 2, f"release.yml job {img_job}: the {'release suite run' if img_job == 'e2e' else 'tag and push'} must be one step after the image id check")
    need("docker load" not in " ".join(str(st.get("run", "")) for i, st in enumerate(ij_steps) if st.get("name") != "Load the images"), f"release.yml job {img_job} must load the images only in its `Load the images` step")
# security-4-1: `images` is exactly guard, download, load, check, push; the push is by the recorded ids. `e2e` changes no image outside `Load the images`.
img_steps_ = (release.get("images") or {}).get("steps") or []
need([st.get("name") or str(st.get("uses", "")).split("@")[0] for st in img_steps_] == ["Require the built images artifact id", "actions/download-artifact", "Load the images", "Check the loaded image ids", "Push"], "release.yml job images must be exactly the steps Require the built images artifact id, download-artifact, Load the images, Check the loaded image ids, Push, in that order (security-4-1)")
need(img_steps_[-1:] == [{"name": "Push", "run": IMG_PUSH, "env": {"GH_TOKEN": "${{ github.token }}", **IMG_CHECK_ENV}}], "release.yml job images: the Push step must tag and push by the recorded ids $FIREWALL_ID and $SERVER_ID (run exactly the reviewed text, env GH_TOKEN and the two ids, no `if`) (security-4-1)")
need(not any(DOCKER_IMAGE_CHANGE.search(str(st.get("run", ""))) for st in (release.get("e2e") or {}).get("steps") or [] if st.get("name") != "Load the images"), "release.yml job e2e must not load, import, build, tag, pull or commit an image outside its `Load the images` step (security-4-1)")
e2e_job_ = release.get("e2e") or {}
e2e_run_ = [st for st in e2e_job_.get("steps") or [] if "run.mjs --suite release" in str(st.get("run", ""))]
need(len(e2e_run_) == 1 and e2e_run_[0].get("env") == {"E2E_PREBUILT": "1"} and e2e_run_[0].get("run") == "node tests/e2e/harness/run.mjs --suite release", "release.yml job e2e must run the release suite once, with exactly E2E_PREBUILT: \"1\" (the harness builds no image: security-3-2)")
# Exact job contexts (security-5-8, cr-5-6): no `container`, `services`, `defaults`, `env` or other key, and a GitHub-hosted runner, for the job that builds what
# is published, the one that tests it and the one that pushes it; no workflow-level env or defaults reaches them; `images` downloads with a full-SHA action.
for job_key, job_keys in (("build-images", {"needs", "runs-on", "timeout-minutes", "permissions", "outputs", "steps"}), ("e2e", {"needs", "runs-on", "timeout-minutes", "steps"}), ("images", {"needs", "runs-on", "permissions", "steps"})):
    jk = release.get(job_key) or {}
    need(set(jk) == job_keys and jk.get("runs-on") == "ubuntu-latest", f"release.yml job {job_key} must have exactly the keys {sorted(job_keys)} and runs-on: ubuntu-latest (no container, services, defaults, env or self-hosted runner) (security-5-8, code-review-5-6)")
need(same(release_wf.get("env"), {"CARGO_TERM_COLOR": "always"}) and "defaults" not in release_wf, "release.yml workflow env must be exactly CARGO_TERM_COLOR: always and it must have no defaults: neither may reach the image jobs (code-review-5-6)")
need(same(e2e_job_.get("steps"), E2E_STEPS), "release.yml job e2e must be exactly: the pinned checkout (fetch-depth 0), the artifact id guard, the pinned download, `Load the images`, `Check the loaded image ids`, npm ci, the Playwright install, the release suite (E2E_PREBUILT 1), `Check the tested image ids` and the pinned upload, with no other step, action or `if` (security-5-6, security-5-7, code-review-5-6)")
need(img_steps_[1:2] and img_steps_[1].get("uses") == DOWNLOAD_SHA, "release.yml job images must download with actions/download-artifact pinned to its full commit SHA (security-5-8)")
need("docker save" not in json.dumps(e2e_job_) and not any((st.get("with") or {}).get("name") == "images" for st in e2e_job_.get("steps") or []), "release.yml job e2e must not save or upload the images: build-images does (security-3-2)")
# id-token: write exists only on the jobs that sign or attest (RC1-5).
for job_name, job in release.items():
    perms = job.get("permissions") or {}
    if token_holder(job) or (isinstance(perms, dict) and perms.get("id-token") == "write"):
        need(job_name in ("release", "attest") or (job_name == "native-service" and perms == ATTEST_PERMS and attesters_compile_nothing), f"release.yml: id-token: write is allowed only on the release and attest jobs (and on native-service with exactly {ATTEST_PERMS} while every holder in native-service.yml compiles nothing), found on {job_name}")
service_jobs = service.get("jobs") or {}
# security-1-1: a holder of id-token or attestations compiles nothing: it is one of the attest jobs, and those are exactly a download of the
# built binary and its attestation, with no `run` (so no build input, tool install or script runs where the OIDC variables are set).
for job_name, job in service_jobs.items():
    if token_holder(job):
        need(job_name in ATTESTING_JOBS, f"native-service.yml job {job_name} must not hold id-token or attestations (only {' and '.join(ATTESTING_JOBS)})")
        need(steps_only(job), f"native-service.yml job {job_name} holds id-token or attestations, so it must compile nothing: `uses` steps only, no `run`")
# The attest jobs only get their token if the caller grants it (a called workflow cannot hold more than its caller gives it).
need((release.get("native-service") or {}).get("permissions") == ATTEST_PERMS, f"release.yml's native-service call must grant exactly {ATTEST_PERMS}: native-service.yml's attest jobs hold id-token and attestations and a called workflow cannot hold more than its caller grants")
for attest, build, lifecycle, digest in (("attest-macos", "service-macos-build", "service-macos", "sha256:${{ needs.service-macos-build.outputs[matrix.target] }}"), ("attest-windows", "service-windows-build", "service-windows", "sha256:${{ needs.service-windows-build.outputs.sha256 }}")):
    job = service_jobs.get(attest) or {}
    need(bool(job), f"native-service.yml must have the job {attest} (it attests the binary {build} built, D28)")
    need(job.get("permissions") == ATTEST_PERMS, f"native-service.yml job {attest} must attest its CI package: permissions exactly {ATTEST_PERMS}")
    need(job.get("needs") == build, f"native-service.yml job {attest} must need exactly {build}")
    # security-2-1: one `uses` step, no download: the subject is the sha256 the build job computed from the binary it packaged, so an artifact another
    # job of the run uploaded or replaced cannot become the subject.
    steps = job.get("steps") or []
    need(len(steps) == 1 and set(steps[0]) == {"uses", "with"}, f"native-service.yml job {attest} must have exactly one step (attest-build-provenance), only `uses` and `with`: no download")
    if len(steps) == 1:
        with_ = steps[0].get("with") or {}
        need(steps[0].get("uses") == "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8", f"native-service.yml job {attest}: the step must be actions/attest-build-provenance with the release.yml action pin")
        need(set(with_) == {"subject-name", "subject-digest"}, f"native-service.yml job {attest}: `with` must be exactly subject-name and subject-digest (no subject-path), found {sorted(with_)}")
        need(with_.get("subject-digest") == digest, f"native-service.yml job {attest}: subject-digest must be {digest}, found {with_.get('subject-digest')!r}")
    build_job = service_jobs.get(build) or {}
    build_matrix = [entry.get("target") for entry in (((build_job.get("strategy") or {}).get("matrix") or {}).get("include") or [])]
    if attest == "attest-macos":
        need((((job.get("strategy") or {}).get("matrix") or {}).get("target")) is not None and sorted((((job.get("strategy") or {}).get("matrix") or {}).get("target")) or []) == sorted(build_matrix) and len(build_matrix) == 2, f"native-service.yml job {attest}: strategy.matrix.target must be exactly the targets of {build} ({build_matrix})")
        need(set(job.get("strategy") or {}) <= {"fail-fast", "matrix"} and set((job.get("strategy") or {}).get("matrix") or {}) == {"target"}, f"native-service.yml job {attest}: strategy may hold only fail-fast and a matrix of `target`")
        output_keys = set(build_matrix)
    else:
        need("strategy" not in job, f"native-service.yml job {attest} must not have a matrix")
        output_keys = {"sha256"}
    need(set(build_job.get("outputs") or {}) == output_keys and all((build_job.get("outputs") or {}).get(k) == "${{ steps.pkg.outputs." + k + " }}" for k in output_keys), f"native-service.yml job {build}: outputs must be exactly {sorted(output_keys)}, each `${{{{ steps.pkg.outputs.<key> }}}}`")
    need((service_jobs.get(lifecycle) or {}).get("needs") == attest, f"native-service.yml job {lifecycle} must need exactly {attest}: the lifecycle installs only what was attested")
    # security-1-2: the lane pins the commit it was built from, so an attestation of another branch's run is refused by the installer.
    signing = [step for step in (service_jobs.get(lifecycle) or {}).get("steps", []) if "E2E_SERVICE_SIGNER_WORKFLOW" in (step.get("env") or {})]
    need(len(signing) == 1 and signing[0]["env"].get("E2E_SERVICE_SOURCE_DIGEST") == "${{ github.sha }}", f"native-service.yml job {lifecycle} must run the lifecycle once with E2E_SERVICE_SIGNER_WORKFLOW and E2E_SERVICE_SOURCE_DIGEST: ${{{{ github.sha }}}}")
# Hosted run 46132783086: attest-macos found no subject because the build job uploaded the binary by glob (the artifact then keeps the package
# directory). Each build job names the binary's exact path in the output `binary` of its step `pkg` and uploads that one file as ci-binary-*,
# which the artifact stores at its root: the attest job's subject (ci-binary-*/probation[.exe]) is the file the installer verifies.
for build, binary_name in (("service-macos-build", "probation"), ("service-windows-build", "probation.exe")):
    build_steps = (service_jobs.get(build) or {}).get("steps") or []
    pkg_steps = [st for st in build_steps if st.get("id") == "pkg"]
    need(len(pkg_steps) == 1 and re.search(r'echo "binary=[^"\n]*' + re.escape(binary_name) + r'" >> "\$GITHUB_OUTPUT"', str(pkg_steps[0].get("run", ""))) is not None, f"native-service.yml job {build} must have one step with id pkg that writes binary=<path of {binary_name}> to $GITHUB_OUTPUT")
    # Hosted run 46252298127: Git Bash's sha256sum prefixes its line with `\` when the file NAME holds a backslash ($pkg does), and the attest job
    # rejected `sha256:\<hex>`. The digest line must hash stdin (`< file`), whose output is `<hex>  -` with no escape.
    # security-2-1: the same step writes the sha256 of that binary under the key the attest job reads (`<target>` on macOS, `sha256` on Windows).
    digest_line = r'echo "(\$\{\{ matrix\.target \}\})=\$\(shasum -a 256 < "\$pkg/probation" \| cut -d\' \' -f1\)" >> "\$GITHUB_OUTPUT"' if build == "service-macos-build" else r'echo "sha256=\$\(sha256sum < "\$pkg/probation\.exe" \| cut -d\' \' -f1\)" >> "\$GITHUB_OUTPUT"'
    need(len(pkg_steps) == 1 and re.search(digest_line, str(pkg_steps[0].get("run", ""))) is not None, f"native-service.yml job {build}: the pkg step must write the sha256 of {binary_name} to $GITHUB_OUTPUT (`<target>=` on macOS, `sha256=` on Windows)")
    binary_uploads = [st for st in build_steps if str(st.get("uses", "")).startswith("actions/upload-artifact@") and str((st.get("with") or {}).get("name", "")).startswith("ci-binary-")]
    need(len(binary_uploads) == 1 and (binary_uploads[0].get("with") or {}).get("path") == "${{ steps.pkg.outputs.binary }}", f"native-service.yml job {build} must upload its ci-binary-* artifact from `${{{{ steps.pkg.outputs.binary }}}}` (one named file, no glob), so the artifact root holds {binary_name}")
need("UNATTESTED" not in service_text and "--no-verify" not in service_text and "-NoVerify" not in service_text and "allow-unverified" not in service_text, "native-service.yml must not switch the installer's verification off (D28)")

# Every scenario ID the workflow names exists: in the scenario files, and (where the harness
# dependencies are installed) as `run.mjs --list --only <id>` says.
def scenario_ids():
    """IDs declared by a real `export const meta` at the start of a line, comments removed
    first (a meta inside a block comment declares nothing)."""
    folder = root / "tests/e2e/scenarios"
    if "--scenarios-dir" in sys.argv:
        folder = pathlib.Path(sys.argv[sys.argv.index("--scenarios-dir") + 1])
    ids = set()
    for scenario in folder.glob("*.mjs"):
        code = re.sub(r"/\*.*?\*/", "", scenario.read_text(encoding="utf-8"), flags=re.S)
        code = re.sub(r"^[ \t]*//.*$", "", code, flags=re.M)
        ids.update(re.findall(r'^export const meta = \{[^}]*?\bid: "([^"]+)"', code, re.M | re.S))
    return ids


def verify_ids(wanted):
    known = scenario_ids()
    problems = [f"scenario ID {w} exists in no tests/e2e/scenarios file" for w in wanted if w not in known]
    if not problems and "--scenarios-dir" not in sys.argv and (root / "tests/e2e/node_modules").exists():
        import subprocess
        for w in wanted:
            r = subprocess.run(["node", str(root / "tests/e2e/harness/run.mjs"), "--list", "--only", w], capture_output=True, encoding="utf-8", errors="replace")
            if r.returncode != 0 or w not in r.stdout:
                problems.append(f"run.mjs --list --only {w} failed: {r.stderr.strip()[:200]}")
    return problems


if "--verify-ids" in sys.argv:
    problems = verify_ids(sys.argv[sys.argv.index("--verify-ids") + 1:])
    print("\n".join(f"FAIL {p}" for p in problems) or "scenario IDs exist")
    sys.exit(1 if problems else 0)
named = re.findall(r"--only (\S+)", " ".join(str(step.get("run", "")) for step in linux.get("steps", [])))
need(len(named) >= 1, "linux-managed names no scenario")
for problem in verify_ids(named):
    need(False, problem)

# The hash-pinned requirements the workflow installs from hold exactly the pinned versions, every
# requirement pinned with ==, with a sha256 hash, and nothing else.
def requirement_findings(requirements_text, label, want_extra=(), tools=True):
    findings = []
    logical = re.sub(r"\\\n", " ", requirements_text)
    names = {}
    for line in logical.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.!+-]+)(?:\s*;[^-]*?)?((?:\s+--hash=sha256:[0-9a-f]{64})+)", line)
        if not match:
            findings.append(f"{label}: not an exact, hashed requirement: {line[:80]}")
            continue
        names[match.group(1).lower()] = match.group(2)
    for tool in (("pip", "twine", "uv") if tools else ()):
        if names.get(tool) != pins[tool]:
            findings.append(f"{label}: {tool} is {names.get(tool)!r}, PIN is {pins[tool]}")
    for extra in want_extra:
        if names.get(extra) is None:
            findings.append(f"{label}: {extra} is not pinned")
    return findings


for problem in requirement_findings(option("--ci-requirements", root / "tests/e2e/native/ci-requirements.txt").read_text(encoding="utf-8"), "ci-requirements.txt"):
    need(False, problem)
for problem in requirement_findings(option("--checker-requirements", root / "tests/e2e/native/checker-requirements.txt").read_text(encoding="utf-8"), "checker-requirements.txt", want_extra=("pyyaml",), tools=False):
    need(False, problem)
for problem in requirement_findings(option("--conan-requirements", root / "tests/e2e/native/conan-requirements.txt").read_text(encoding="utf-8"), "conan-requirements.txt", want_extra=("conan",), tools=False):
    need(False, problem)
need("--require-hashes -r tests/e2e/native/conan-requirements.txt" in service_text, "native-service.yml must install Conan from the hash-locked conan-requirements.txt")
for problem in requirement_findings(option("--native-requirements", root / "tests/e2e/compose/clients/native-requirements.txt").read_text(encoding="utf-8"), "native-requirements.txt"):
    need(False, problem)

# Every *.test.* file is run by the one wrapper step (the canonical "Run the native harness unit
# tests" step): the wrapper must discover them all, and judge them by behaviour.
wrapper = option("--run-tests", root / "tests/e2e/native/run_tests.py").read_text(encoding="utf-8")
# Floors the registry may not go below (F9): raise them with the tests, never lower them or drop an entry.
MIN_FLOORS = {"assertions.test.mjs": 201, "ca-script.test.mjs": 3, "check_workflow.test.py": 604, "clients.test.mjs": 513, "cloudflared.test.mjs": 52, "crlf.test.py": 9, "docker-desktop.test.mjs": 45, "docker_desktop_facts.test.py": 64, "dockerfile.test.mjs": 5, "encoding.test.py": 2, "harness-engine.test.mjs": 3, "linux-exec.test.mjs": 3, "lockfile.test.mjs": 11, "openssl-setup.test.mjs": 48, "pf.test.mjs": 35, "rendezvous-cli.test.mjs": 102, "rendezvous.test.mjs": 100, "run-ids.test.mjs": 6, "run_tests.test.py": 11, "scope.test.mjs": 3, "service-lifecycle.test.mjs": 69, "snapshot-proxy.test.mjs": 74, "spawn-args.test.mjs": 38, "stack.test.mjs": 24, "systemd-engine.test.py": 55, "systemd_engine_facts.test.py": 64}
SKIP_ON_LITERAL = '{"win32": {"clients.test.mjs", "rendezvous-cli.test.mjs", "systemd-engine.test.py"}, "darwin": {"systemd-engine.test.py"}}'
expected_path = option("--expected", root / "tests/e2e/native/expected-asserts.json")
registry = json.loads(expected_path.read_text(encoding="utf-8"))
for test_name, floor in MIN_FLOORS.items():
    need(isinstance(registry.get(test_name), int) and registry[test_name] >= floor, f"expected-asserts.json: {test_name} is {registry.get(test_name)!r}, must be at least {floor}")


def wrapper_findings(source):
    """run_tests.py judged by its syntax tree, never by substring: a comment or a string cannot satisfy any of these."""
    try:
        tree = ast.parse(source)
    except SyntaxError as error:
        return [f"run_tests.py does not parse: {error}"]
    expr = lambda code: ast.dump(ast.parse(code, mode="eval").body)
    main_def = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"), None)
    if main_def is None:
        return ["run_tests.py has no main()"]
    body = main_def.body
    returns = lambda stmts, value: bool(stmts) and isinstance(stmts[-1], ast.Return) and isinstance(stmts[-1].value, ast.Constant) and stmts[-1].value.value == value
    guard = lambda test_dump: any(isinstance(n, ast.If) and ast.dump(n.test) == test_dump and returns(n.body, 1) and not n.orelse for n in body)
    assign = lambda name, value_dump: any(isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name and ast.dump(n.value) == value_dump for n in body)
    findings = []
    skip = [n for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "SKIP_ON" for t in n.targets)]
    if len(skip) != 1 or ast.dump(skip[0].value) != expr(SKIP_ON_LITERAL):
        findings.append(f"run_tests.py SKIP_ON must be exactly {SKIP_ON_LITERAL}")
    stores = [n for n in ast.walk(main_def) if isinstance(n, ast.Name) and n.id == "findings" and isinstance(n.ctx, ast.Store)]
    runs = [n for n in ast.walk(main_def) if isinstance(n, ast.Assign) and [getattr(t, "id", None) for t in n.targets] == ["findings"] and isinstance(n.value, ast.Call) and ast.dump(n.value.func) == expr("run_one")]
    if len(stores) != 1 or len(runs) != 1:
        findings.append("run_tests.py main() must bind `findings` exactly once, to run_one(...), before it is added to failures")
    if not guard(expr("not stub_checker_canary()")):
        findings.append("run_tests.py main() must return 1 when the stub-checker canary fails (a top-level `if not stub_checker_canary(): ... return 1`)")
    if not assign("missed", expr("judge_canary()")) or not guard(expr("missed")):
        findings.append("run_tests.py main() must run judge_canary() into `missed` and return 1 if it is non-empty")
    if not assign("tests", expr('sorted(directory.glob("*.test.*"))')):
        findings.append('run_tests.py main() must discover every test with `tests = sorted(directory.glob("*.test.*"))`')
    if not assign("failures", expr("[]")) or not guard(expr("failures")):
        findings.append("run_tests.py main() must start `failures = []` and return 1 if it is non-empty")
    collected = [n for n in ast.walk(main_def) if isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name) and n.target.id == "failures" and isinstance(n.op, ast.Add)]
    if not any(isinstance(f.value, ast.Name) and f.value.id == "findings" for f in collected) or not any(isinstance(n, ast.Call) and ast.dump(n.func) == expr("run_one") for n in ast.walk(main_def)):
        findings.append("run_tests.py main() must add run_one's findings to failures")
    if not (isinstance(body[-1], ast.Return) and returns(body, 0)):
        findings.append("run_tests.py main() must end with `return 0` after the failure guard")
    if not any(isinstance(n, ast.If) and ast.dump(n.test) == expr('__name__ == "__main__"') and [ast.dump(x) for x in n.body] == [ast.dump(ast.parse("sys.exit(main())").body[0])] for n in tree.body):
        findings.append("run_tests.py must end with `if __name__ == \"__main__\": sys.exit(main())`")
    docs = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}  # docstrings are prose, not use
    strings = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs}
    for needed_string in ("--import", "count-asserts.mjs", "expected-asserts.json"):
        if needed_string not in strings:
            findings.append(f"run_tests.py must use {needed_string} (assertion counting)")
    return findings


for problem in wrapper_findings(wrapper):
    need(False, problem)

# Whole-file rules (comments and strings included).
for line in re.findall(r"uses:\s*(\S+)", text):
    need(re.search(r"@[0-9a-f]{40}$", line) is not None, f"action not pinned to a commit SHA: {line}")
for u in uses_values(wf):
    need(re.search(r"@[0-9a-f]{40}$", u) is not None, f"action not pinned to a commit SHA: {u}")
# security-6-2: release.yml's actions are SHA-pinned in every job (the two local workflow calls are exempt).
for line in re.findall(r"uses:\s*(\S+)", release_text_):
    need(line.startswith("./.github/workflows/") or re.search(r"@[0-9a-f]{40}$", line) is not None, f"release.yml: action not pinned to a commit SHA: {line} (security-6-2)")
for u in uses_values(release_wf):
    need(u.startswith("./.github/workflows/") or re.search(r"@[0-9a-f]{40}$", u) is not None, f"release.yml: action not pinned to a commit SHA: {u} (security-6-2)")
# security-8-4: the local-workflow exemption is for job-level calls only; a step's `uses: ./.github/workflows/...` loads a local action nothing here checks.
for job in ((release_wf or {}).get("jobs") or {}).values():
    for step in (job.get("steps") or []) if isinstance(job, dict) else []:
        if isinstance(step, dict) and "uses" in step:
            need(re.search(r"@[0-9a-f]{40}$", str(step["uses"])) is not None, f"release.yml: step action not pinned to a commit SHA: {step['uses']} (security-8-4)")
for forbidden in ["continue-on-error", "client_cert", "TWINE_CERT", "TWINE_CLIENT_CERT", "--cert", "NPM_TOKEN", "PYPI_TOKEN", "TWINE_PASSWORD",
                  "NODE_TLS_REJECT_UNAUTHORIZED", "NATIVE_PINS_FILE", "curl ", "wget ", "Invoke-WebRequest", "releases/latest", "E2E_TUNNEL", "NATIVE_RENDEZVOUS", "NATIVE_E2E"]:
    need(forbidden not in text, f"workflow must not contain {forbidden}")

# ---- No timers (user decision 2026-12-26): no workflow runs nightly, weekly or on any other schedule ----
for wf_path in sorted(p_ for p_ in option("--workflows-dir", root / ".github/workflows").iterdir() if p_.suffix in (".yml", ".yaml")):
    try:
        any_wf = load_strict(wf_path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as error:
        any_wf = {}
        need(False, f"{wf_path.name} is not plain YAML: {error}")
    any_on = any_wf.get(True, any_wf.get("on"))
    need("schedule" not in ([any_on] if isinstance(any_on, str) else (any_on or [])), f"{wf_path.name} must have no schedule trigger: tests run on pull requests, on release and by hand")

# ---- e2e.yml: release.yml's e2e-extra job calls it with suite release-checks, which must run canary and pbt, neither skippable ----
ewf = load_strict(option("--e2e", root / ".github/workflows/e2e.yml").read_text(encoding="utf-8"))
etriggers = ewf.get(True) or {}
need(set(etriggers) == {"pull_request", "workflow_call", "workflow_dispatch"}, f"e2e.yml triggers must be exactly pull_request, workflow_call and workflow_dispatch, found {sorted(map(str, etriggers))}")
need(same(etriggers.get("workflow_call"), {"inputs": {"suite": {"type": "string", "required": True}}}), "e2e.yml workflow_call must declare exactly the required string input suite")
need(ewf.get("permissions") == {"contents": "read"}, "e2e.yml: top-level permissions must be exactly contents: read")
ejobs = ewf.get("jobs") or {}
E2E_IFS = {"pr": "github.event_name == 'pull_request' || inputs.suite == 'pr'",
           "canary": "inputs.suite == 'canary' || inputs.suite == 'release-checks'",
           "pbt": "startsWith(inputs.suite, 'pbt') || inputs.suite == 'release-checks'"}
need(set(ejobs) == set(E2E_IFS), f"e2e.yml jobs must be exactly {sorted(E2E_IFS)}, found {sorted(ejobs)}")
for ename, econdition in E2E_IFS.items():
    ejob = ejobs.get(ename) or {}
    need(ejob.get("if") == econdition, f"e2e.yml job {ename}: if must be exactly {econdition!r}, found {ejob.get('if')!r}")
    need("continue-on-error" not in json.dumps(ejob) and "permissions" not in ejob, f"e2e.yml job {ename}: no continue-on-error and no job-level permissions")
    for st in ejob.get("steps") or []:
        need("if" not in st or (st["if"] == "always()" and str(st.get("uses", "")).startswith("actions/upload-artifact@")), f"e2e.yml job {ename}: only the upload step may have an if")
        need(not HIDES_FAILURE.search(str(st.get("run", ""))), f"e2e.yml job {ename}: a step hides a failure")
    eruns = [str(st.get("run", "")).strip() for st in ejob.get("steps") or []]
    esuite = '"$SUITE"' if ename == "pbt" else ename
    need(f"node tests/e2e/harness/run.mjs --suite {esuite}" in eruns, f"e2e.yml job {ename}: must run exactly `node tests/e2e/harness/run.mjs --suite {esuite}`")
need((ejobs.get("pbt") or {}).get("env") == {"SUITE": "${{ inputs.suite == 'pbt' && 'pbt' || 'pbt-weekly' }}"}, "e2e.yml job pbt: SUITE must be the large pbt-weekly budget except for a hand-run pbt")
for u in uses_values(ewf):
    need(re.search(r"@[0-9a-f]{40}$", u) is not None, f"e2e.yml: action not pinned to a commit SHA: {u}")

# ---- cluster.yml (slice 26): a workflow of its own, held to the same rules as the pinned ones ----
cluster_path = option("--cluster", root / ".github/workflows/cluster.yml")
cluster_raw = cluster_path.read_bytes()
cluster_text = cluster_raw.decode("utf-8", "replace")
odd = sorted({chr(b) if b < 128 else f"0x{b:02x}" for b in cluster_raw if not (0x20 <= b <= 0x7E or b in (0x0A, 0x0D))})
need(not odd, f"cluster.yml holds characters outside printable ASCII: {odd[:6]}")
need(re.search(rb"(^|[\s:\[,{])!!?[A-Za-z]", cluster_raw, re.M) is None, "cluster.yml uses an explicit YAML tag")
try:
    cwf = load_strict(cluster_text)
except yaml.YAMLError as error:
    cwf = {}
    need(False, f"cluster.yml is not plain YAML: {error}")
ctriggers = cwf.get(True, cwf.get("on", {})) or {}
need(set(ctriggers) == {"pull_request", "workflow_call", "workflow_dispatch"} and not ctriggers.get("workflow_call"), f"cluster.yml triggers must be exactly pull_request, workflow_call (no inputs or secrets) and workflow_dispatch, found {sorted(map(str, ctriggers))}")
need(bool((ctriggers.get("pull_request") or {}).get("paths")), "cluster.yml: the pull_request trigger must be path-filtered")
need(cwf.get("permissions") == {"contents": "read"}, "cluster.yml: top-level permissions must be exactly contents: read")
need("pipefail" in str(((cwf.get("defaults") or {}).get("run") or {}).get("shell", "")), "cluster.yml: defaults.run.shell must set pipefail")
cjobs = cwf.get("jobs") or {}
need(set(cjobs) == {"static", "netns", "e2e-service-cluster", "kind", "cri-node"}, f"cluster.yml jobs must be exactly static, netns, e2e-service-cluster, kind and cri-node, found {sorted(cjobs)}")
for cname, cjob in cjobs.items():
    need("permissions" not in cjob, f"cluster.yml job {cname}: no job-level permissions")
    need("if" not in cjob and "continue-on-error" not in cjob, f"cluster.yml job {cname}: no job-level if or continue-on-error")
    need(isinstance(cjob.get("timeout-minutes"), int), f"cluster.yml job {cname}: needs a timeout-minutes")
    csteps = cjob.get("steps") or []
    checkouts = [st for st in csteps if str(st.get("uses", "")).startswith("actions/checkout@")]
    need(len(checkouts) == 1 and (checkouts[0].get("with") or {}).get("persist-credentials") is False, f"cluster.yml job {cname}: one checkout with persist-credentials: false")
    job_shell = ((cjob.get("defaults") or {}).get("run") or {}).get("shell")
    for st in csteps:
        run = str(st.get("run", ""))
        if re.search(r"\bcurl\b", run):
            need(len(re.findall(r"\bcurl\b", run)) <= run.count("sha256sum --check"), f"cluster.yml job {cname}: every download needs its own sha256sum --check: {run[:60]!r}")
        need(not re.search(r"\|\s*(sudo\s+)?(ba)?sh\b", run) or "curl" not in run, f"cluster.yml job {cname}: nothing is piped from the network into a shell")
        need(not re.search(r"\bset\s+\+e|\|\|\s*true|;\s*exit\s+0", run), f"cluster.yml job {cname}: a step hides a failure")
        need("secrets." not in run and "continue-on-error" not in st, f"cluster.yml job {cname}: no secrets and no step continue-on-error")
        need("if" not in st or st.get("if") == "always()", f"cluster.yml job {cname}: a step condition other than always() can skip a check")
        shell = st.get("shell", job_shell or ((cwf.get("defaults") or {}).get("run") or {}).get("shell", ""))
        if PIPE.search(run) and shell not in ("powershell", "pwsh"):
            need(shell == "bash" or "pipefail" in str(shell), f"cluster.yml job {cname}: piped step must use bash with pipefail, resolved shell is {shell!r}")
def cjob_text(name):
    return "\n".join(str(st.get("run", "")) for st in (cjobs.get(name) or {}).get("steps", []))
need("check_kubernetes.py" in cjob_text("static") and "kubeconform -strict" in cjob_text("static") and "kubectl kustomize" in cjob_text("static"), "cluster.yml static: check_kubernetes.py, kubectl kustomize and kubeconform -strict are required")
need("kernel.apparmor_restrict_unprivileged_userns=0" in cjob_text("netns") and "cargo test --locked --test cluster_peer -- --include-ignored" in cjob_text("netns"), "cluster.yml netns: the sysctl step and the ignored cluster_peer test are required")
explicit_toolchain("cluster.yml", cwf)
# Finish sweep, item 6: the two userns tests of tests/service_scripts.rs are #[ignore]d, so no scheduled run executed them. netns runs them
# right after the sysctl step that lets an unprivileged user namespace exist, by exact name.
USERNS_TESTS = "cargo test --locked --test service_scripts -- --include-ignored a_sticky_tmpdir_of_another_user_is_not_used_userns a_noexec_tmpdir_does_not_refuse_install_or_upgrade_userns"
netns_runs = [str(st.get("run", "")) for st in (cjobs.get("netns") or {}).get("steps", [])]
need(USERNS_TESTS in netns_runs and netns_runs.index(USERNS_TESTS) > min([i for i, r_ in enumerate(netns_runs) if "kernel.apparmor_restrict_unprivileged_userns=0" in r_] or [len(netns_runs)]), f"cluster.yml netns: a step after the sysctl step must run exactly `{USERNS_TESTS}`")
need(all(f"fn {name_}()" in (root / "tests/service_scripts.rs").read_text(encoding="utf-8") for name_ in USERNS_TESTS.split()[-2:]), "cluster.yml netns: both userns test names must exist in tests/service_scripts.rs")
need("run.mjs --only E2E-service-cluster-probe --only E2E-service-cluster" in cjob_text("e2e-service-cluster"), "cluster.yml e2e-service-cluster: both scenarios are required")
need("run-kind-lane.sh" in cjob_text("kind") and "run-kind-lane.sh" in cjob_text("cri-node"), "cluster.yml kind and cri-node: both run tests/e2e/cluster/run-kind-lane.sh")
# Slice 30 review: the kind job runs both CNIs, and the Cilium CLI it installs is checked against a pinned sha256 before it is extracted.
need(((cjobs.get("kind") or {}).get("strategy") or {}).get("matrix") == {"cni": ["calico", "cilium"]}, "cluster.yml kind: the matrix must be exactly cni: [calico, cilium]")
cilium_steps = [str(st.get("run", "")) for st in (cjobs.get("kind") or {}).get("steps", []) if "cilium-cli" in str(st.get("run", ""))]
need(len(cilium_steps) == 1, "cluster.yml kind: exactly one step downloads the Cilium CLI")
for cilium_run in cilium_steps:
    verify_at = cilium_run.find('echo "$CILIUM_CLI_SHA256  $RUNNER_TEMP/cilium.tgz" | sha256sum --check')
    need(0 <= cilium_run.find("curl ") < verify_at < cilium_run.find("tar "), "cluster.yml kind: the Cilium CLI download must be checked with `sha256sum --check` against $CILIUM_CLI_SHA256 before tar extracts it")
need(re.fullmatch(r"[0-9a-f]{64}", str((cwf.get("env") or {}).get("CILIUM_CLI_SHA256", ""))) is not None, "cluster.yml: env CILIUM_CLI_SHA256 must be a pinned 64-hex sha256")
for line in re.findall(r"uses:\s*(\S+)", cluster_text):
    need(re.search(r"@[0-9a-f]{40}$", line) is not None, f"cluster.yml: action not pinned to a commit SHA: {line}")
for u in uses_values(cwf):
    need(re.search(r"@[0-9a-f]{40}$", u) is not None, f"cluster.yml: action not pinned to a commit SHA: {u}")
for forbidden in ("pull_request_target", "workflow_run", "secrets.", "vars.", "continue-on-error", "NODE_TLS_REJECT_UNAUTHORIZED", "releases/latest", "wget ", "curl -k", "--insecure"):
    need(forbidden not in cluster_text, f"cluster.yml must not contain {forbidden}")

if bad:
    print("\n".join(f"FAIL {b}" for b in bad))
    sys.exit(1)
print("native-clients.yml structure OK")
