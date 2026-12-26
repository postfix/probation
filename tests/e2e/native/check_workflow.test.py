#!/usr/bin/env python3
"""Mutation tests for check_workflow.py: every bypass the review listed must fail the
checker, and the unmutated workflow must pass.  python3 tests/e2e/native/check_workflow.test.py
"""
import json, os, pathlib, subprocess, sys, tempfile
for _stream in (sys.stdout, sys.stderr):
    _stream.reconfigure(errors="backslashreplace")  # a console that cannot show a character (cp1252) must not crash the script

here = pathlib.Path(__file__).resolve().parent
root = here.parents[2]
good = (root / ".github/workflows/native-clients.yml").read_text(encoding="utf-8")
PUSH = "  workflow_dispatch:\n  push:\n"
checker = pathlib.Path(os.environ.get("NATIVE_CHECKER", here / "check_workflow.py"))  # a stub makes the canary in run_tests.py trip
scratch = os.environ.get("NATIVE_TEST_SCRATCH")  # small text files only; unset uses the system temp dir



# Speed (Release run 46397082958: this file hit run_tests.py's 900 s timeout on Windows, where every process start is slow). Each vector still
# runs the real checker, from a fresh runpy namespace with its own argv and captured output, and is judged by the exit code and message it
# produces; the checker holds no module-level state that outlives a run (it only reads files and prints). Only the checker's own child
# processes (the tag-guard script under bash, `node run.mjs --list`) are memoised by command line and environment: a vector that changes the
# tag-guard script has another command line and runs it for real.
_child_cache = {}
_real_run = subprocess.run


def _memo_run(args, **kw):
    key = (tuple(args) if isinstance(args, (list, tuple)) else args, json.dumps(kw.get("env"), sort_keys=True, default=str), str(kw.get("cwd")))
    if key not in _child_cache:
        _child_cache[key] = _real_run(args, **kw)
    return _child_cache[key]


def run_checker_in_process(argv):
    """Run `python <checker> <args>` in this process: the exit code, stdout and stderr it would have produced (a Traceback counts as exit 1)."""
    import contextlib, io, runpy, traceback, types
    stream = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="backslashreplace", write_through=True)  # has .reconfigure, like a real stdout
    code = 0
    old_argv = sys.argv
    sys.argv = list(argv)
    subprocess.run = _memo_run
    try:
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            try:
                runpy.run_path(argv[0], run_name="__main__")
            except SystemExit as stop:
                code = stop.code if isinstance(stop.code, int) else (0 if stop.code is None else 1)
                if isinstance(stop.code, str):
                    print(stop.code, file=sys.stderr)
            except BaseException:
                traceback.print_exc()
                code = 1
    finally:
        sys.argv = old_argv
        subprocess.run = _real_run
    stream.flush()
    return types.SimpleNamespace(returncode=code, stdout=stream.buffer.getvalue().decode("utf-8", "replace"), stderr="")


good_release = (root / ".github/workflows/release.yml").read_text(encoding="utf-8")
IDS5 = "${{ needs.build.outputs.x86_64-unknown-linux-gnu }},${{ needs.build.outputs.aarch64-unknown-linux-gnu }},${{ needs.build.outputs.aarch64-apple-darwin }},${{ needs.build.outputs.x86_64-apple-darwin }},${{ needs.build-windows.outputs.x86_64-pc-windows-msvc }}"
GUARD_RUN = "        run: '[[ \"$IDS\" =~ ^[0-9]+(,[0-9]+){4}$ ]]'\n"
GUARD_STEP = "      - name: Require the five build artifact ids\n        shell: bash\n        env:\n          IDS: " + IDS5 + "\n" + GUARD_RUN
DL_NEW = "      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0\n        with:\n          artifact-ids: " + IDS5 + "\n          merge-multiple: true\n"
DL_OLD = "      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0\n        with:\n          pattern: probation-*\n          merge-multiple: true\n"
assert good_release.count(GUARD_STEP + DL_NEW) == 2, "release.yml must hold the guard and download twice"


# Round 5, card 7: e2e's post-suite check and its upload step, as release.yml spells them.
POST_CHECK = "      - name: Check the tested image ids\n        shell: bash\n        env:\n          FIREWALL_ID: ${{ needs.build-images.outputs.firewall-id }}\n          SERVER_ID: ${{ needs.build-images.outputs.server-id }}\n        run: |\n          set -euo pipefail\n          [[ \"$FIREWALL_ID\" =~ ^sha256:[0-9a-f]{64}$ && \"$SERVER_ID\" =~ ^sha256:[0-9a-f]{64}$ ]]\n          [ \"$(docker image inspect -f '{{.Id}}' localhost/probation:e2e)\" = \"$FIREWALL_ID\" ]\n          [ \"$(docker image inspect -f '{{.Id}}' localhost/probation-server:e2e)\" = \"$SERVER_ID\" ]\n"
UPLOAD_E2E = "      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2\n        if: always()\n        with:\n          name: e2e-release\n          path: target/e2e/out\n          if-no-files-found: ignore\n"
assert good_release.count(POST_CHECK + UPLOAD_E2E) == 1, "release.yml e2e must hold the post-suite check directly before its upload"

def rel_edit(job, old, new):
    """good_release with the first `old` at or after the header of `job` replaced (release and attest hold the same download text)."""
    at = good_release.index(f"\n  {job}:\n")
    assert old in good_release[at:], f"mutation anchor missing in {job}: {old!r}"
    return good_release[:at] + good_release[at:].replace(old, new, 1)


good_rust = (root / ".github/workflows/rust.yml").read_text(encoding="utf-8")


def check(text, release=None, rust=None, script=None):
    with tempfile.TemporaryDirectory(dir=scratch) as d:
        path = pathlib.Path(d) / "wf.yml"
        path.write_text(text, encoding="utf-8")
        command = [str(checker), "--file", str(path)]
        if release is not None:
            rel = pathlib.Path(d) / "release.yml"
            rel.write_text(release, encoding="utf-8")
            command += ["--release", str(rel)]
        if rust is not None:
            rs = pathlib.Path(d) / "rust.yml"
            rs.write_text(rust, encoding="utf-8")
            command += ["--rust", str(rs)]
        if script is not None:
            sc = pathlib.Path(d) / "published-install.py"
            sc.write_text(script, encoding="utf-8")
            command += ["--published-install", str(sc)]
        r = run_checker_in_process(command)
        return r.returncode, r.stdout + r.stderr


def sub(old, new, count=1):
    assert old in good, f"mutation anchor missing: {old!r}"
    return good.replace(old, new, count)


mutations = {
    "matrix.exclude": sub("    runs-on: ${{ matrix.runner }}\n", "", 1).replace("            platform: win32-x64\n", "            platform: win32-x64\n        exclude:\n          - runner: windows-2025\n    runs-on: ${{ matrix.runner }}\n", 1),
    "native-clients: the job without the explicit Rust toolchain install (run 45840170035)": sub("      - name: Install the pinned Rust toolchain\n        shell: bash\n        run: |\n          rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\n          cargo --version\n", "", 1),
    "native-clients: the toolchain install after the first cargo step (run 45840170035)": sub("      - name: Install the pinned Rust toolchain\n        shell: bash\n        run: |\n          rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\n          cargo --version\n", "", 1).replace("      - name: Allow the low loopback port\n", "      - name: Install the pinned Rust toolchain\n        shell: bash\n        run: |\n          rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\n          cargo --version\n      - name: Allow the low loopback port\n", 1),
    "job-level if": sub("    name: native ${{ matrix.platform }}\n", "    name: native ${{ matrix.platform }}\n    if: false\n"),
    "job-level permissions": sub("    timeout-minutes: 100\n", "    timeout-minutes: 100\n    permissions:\n      contents: write\n"),
    "|| true": sub("run: node tests/e2e/native/publishing.mjs", "run: node tests/e2e/native/publishing.mjs || true"),
    "; exit 0": sub("run: node tests/e2e/native/publishing.mjs", "run: node tests/e2e/native/publishing.mjs; exit 0"),
    "echo satisfying a substring": sub("run: node tests/e2e/native/clients.mjs", "run: echo node tests/e2e/native/clients.mjs"),
    "comment satisfying a substring": sub("run: cargo build --locked --bin probation", "run: true # cargo build --locked --bin probation"),
    "extra include entry": sub("          - runner: windows-2025\n            platform: win32-x64\n", "          - runner: windows-2025\n            platform: win32-x64\n          - runner: ubuntu-22.04\n            platform: linux-x64\n"),
    "duplicate include entry": sub("          - runner: macos-26\n            platform: darwin-arm64\n", "          - runner: macos-26\n            platform: darwin-arm64\n          - runner: macos-26\n            platform: darwin-arm64\n"),
    "linux-managed step if false": sub("      - run: >\n          node tests/e2e/harness/run.mjs", "      - if: false\n        run: >\n          node tests/e2e/harness/run.mjs"),
    "step continue-on-error": sub("        run: node tests/e2e/native/clients.mjs", "        run: node tests/e2e/native/clients.mjs\n        continue-on-error: true"),
    "step-level env override": sub("      - name: Verify exact client versions\n", "      - name: Verify exact client versions\n        env:\n          NATIVE_PLATFORM: linux-x64\n"),
    "job env pin changed": sub('PIN_UV: "0.13.5"', 'PIN_UV: "0.13.4"'),
    "tools installed without --require-hashes (SEC3)": sub("python -m pip install --only-binary=:all: --require-hashes -r tests/e2e/native/ci-requirements.txt", "python -m pip install twine==7.0.0 uv==0.13.5 pip==26.2.2"),
    "tools installed from another file (SEC3)": sub("-r tests/e2e/native/ci-requirements.txt", "-r tests/e2e/native/other.txt"),
    "an extra unhashed install (SEC3)": sub('-r tests/e2e/native/ci-requirements.txt\n', '-r tests/e2e/native/ci-requirements.txt\n          python -m pip install requests\n'),
    "structure step installs pyyaml unhashed (SEC3)": sub('"$CHECK_PYTHON" tests/e2e/native/check_workflow.py', 'python -m pip install "pyyaml==6.0.2" && python tests/e2e/native/check_workflow.py', 1),
    "npm installed at another version": sub('"npm@$PIN_NPM"', '"npm@10.0.0"'),
    "node-version not tied to the pin": sub("node-version: ${{ env.PIN_NODE }}", 'node-version: "20"'),
    "python-version not tied to the pin": sub("python-version: ${{ env.PIN_PYTHON }}", 'python-version: "3.13"'),
    "preflight step removed": sub("      - name: Verify exact client versions\n        run: node tests/e2e/native/clients.mjs\n", ""),
    "publishing before preflight": sub("      - name: Verify exact client versions\n        run: node tests/e2e/native/clients.mjs\n", "").replace("      - name: Native npm and Python publishing\n        run: node tests/e2e/native/publishing.mjs\n", "      - name: Native npm and Python publishing\n        run: node tests/e2e/native/publishing.mjs\n      - name: Verify exact client versions\n        run: node tests/e2e/native/clients.mjs\n"),
    "unpinned action": sub("actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0", "actions/setup-node@v4"),
    "workflow-level permission widened": sub("permissions:\n  contents: read\n", "permissions:\n  contents: write\n"),
    "linux-managed scenario dropped": sub("          --only E2E-publishing-native-linux\n", ""),
    "extra job": good + "\n  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n",
    "fail-fast true": sub("fail-fast: false", "fail-fast: true"),
    "unit-test step removed (C7)": sub(good[good.index("      - name: Run the native harness unit tests"):good.index("      - name: Verify exact client versions")], ""),
    "unit-test step swallows failures (H2)": sub("run_tests.py\n", "run_tests.py || true\n"),
    "unit-test step runs another script (H2)": sub("run_tests.py", "run_tests.py.bak"),
    "unit-test scratch outside the job temp dir (C7)": sub('"$RUNNER_TEMP/native-tests"', '"/tmp/native-tests"', 2),
    "ID-check step removed (C1)": sub("      - run: node tests/e2e/native/run-ids.test.mjs\n", ""),
    "duplicate key, bad run then good run (G10)": sub("        run: cargo build --locked --bin probation\n".replace("        run", "        run") if False else "run: cargo build --locked --bin probation", "run: exit 0\n        run: cargo build --locked --bin probation"),
    "anchor on a step value (G10)": sub("CARGO_TERM_COLOR: always", "CARGO_TERM_COLOR: &c always"),
    "alias in the workflow (G10)": sub("      CARGO_TERM_COLOR: always\n", "      CARGO_TERM_COLOR: always\n      OTHER: *c\n").replace("CARGO_TERM_COLOR: always\n    steps", "CARGO_TERM_COLOR: &c always\n    steps", 1),
    "merge key on a step (G10)": sub("      - name: Build the native service\n", "      - name: Build the native service\n        <<: {if: false}\n"),
    "newline-split run on a default shell (G10)": sub("run: node tests/e2e/native/clients.mjs", "run: |\n          node\n          tests/e2e/native/clients.mjs"),
    "non-ASCII character in the workflow (C5)": sub("name: Build the native service", "name: Build the nativе service"),
    "zero where a boolean is expected (C5)": sub("persist-credentials: false", "persist-credentials: 0", 1),
    "explicit !! tag (C5)": sub("persist-credentials: false", "persist-credentials: !!bool false", 1),
    "zero-width space in a run (C5)": sub("run: cargo build --locked --bin probation", "run: cargo build --locked --bin probation\u200b"),
    "checker python step removed (PYYAML)": sub(good[good.index("      - name: Python for the workflow checker"):good.index("      - name: Install the workflow checker's parser")], ""),
    "checker installs PyYAML with wheels optional (PYYAML)": sub("--only-binary=:all: --require-hashes -r tests/e2e/native/checker-requirements.txt", "--require-hashes -r tests/e2e/native/checker-requirements.txt"),
    "client tools without --only-binary (PYYAML)": sub("python -m pip install --only-binary=:all: --require-hashes -r tests/e2e/native/ci-requirements.txt", "python -m pip install --require-hashes -r tests/e2e/native/ci-requirements.txt"),
    # --- the real-server handshake (tunnel) shape
    "teardown without always()": sub("      - name: Tear down the tunnel and the stack\n        if: always()\n", "      - name: Tear down the tunnel and the stack\n"),
    "release without always()": sub("      - name: Release the scenario and check what the native jobs did\n        if: always()\n", "      - name: Release the scenario and check what the native jobs did\n"),
    "wait-done without always()": sub("      - name: Wait for the native jobs\n        if: always()\n", "      - name: Wait for the native jobs\n"),
    "handshake upload without always()": sub("      - name: Publish the handshake\n        if: always()\n", "      - name: Publish the handshake\n"),
    "handshake upload ignores a missing file": sub("          if-no-files-found: error\n", "          if-no-files-found: ignore\n"),
    "ensure-handshake step removed": sub("      - name: Make sure a handshake exists\n        if: always()\n        run: node tests/e2e/native/rendezvous.mjs server-ensure-handshake --dir \"$RUNNER_TEMP/remote\"\n", ""),
    "completion record without always()": sub("      - name: Record this job's completion\n        if: always()\n", "      - name: Record this job's completion\n"),
    "completion upload without always()": sub("      - name: Upload the completion record\n        if: always()\n", "      - name: Upload the completion record\n"),
    "real-server without the hard timeout": sub("  real-server:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n", "  real-server:\n    runs-on: ubuntu-24.04\n"),
    "real-server with a longer timeout": sub("  real-server:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n", "  real-server:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 360\n"),
    "unbounded wait for the native jobs": sub("--expect linux-x64,darwin-arm64,win32-x64 --repo \"$GITHUB_REPOSITORY\" --run-id \"$GITHUB_RUN_ID\" --attempt \"$GITHUB_RUN_ATTEMPT\" --timeout-min 55", "--expect linux-x64,darwin-arm64,win32-x64 --repo \"$GITHUB_REPOSITORY\" --run-id \"$GITHUB_RUN_ID\" --attempt \"$GITHUB_RUN_ATTEMPT\" --timeout-min 5000"),
    "client waits for the handshake forever": sub("--out \"$RUNNER_TEMP/handshake\" --timeout-min 50", "--out \"$RUNNER_TEMP/handshake\" --timeout-min 5000"),
    "cloudflared fetched with curl": sub("run: node tests/e2e/native/cloudflared.mjs fetch \"$RUNNER_TEMP/cloudflared\"", "run: curl -L -o \"$RUNNER_TEMP/cloudflared\" https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 && chmod +x \"$RUNNER_TEMP/cloudflared\""),
    "cloudflared fetch step removed": sub("      - name: Fetch cloudflared (pinned, checksum-verified)\n        run: node tests/e2e/native/cloudflared.mjs fetch \"$RUNNER_TEMP/cloudflared\"\n", ""),
    "masking step replaced": sub("run: node tests/e2e/native/rendezvous.mjs server-wait-ready --dir \"$RUNNER_TEMP/remote\" --timeout-min 45", "run: sleep 60"),
    "server-wait-ready budget below stack-up plus the tunnel retries": sub("server-wait-ready --dir \"$RUNNER_TEMP/remote\" --timeout-min 35".replace("35","45"), "server-wait-ready --dir \"$RUNNER_TEMP/remote\" --timeout-min 35"),
    "real-server timeout below its waits plus build slack": sub("  real-server:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n", "  real-server:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 110\n"),
    "needs added to the real-server job": sub("  real-server:\n    runs-on: ubuntu-24.04\n", "  real-server:\n    needs: native-clients\n    runs-on: ubuntu-24.04\n"),
    "needs added to the native job": sub("    runs-on: ${{ matrix.runner }}\n", "    needs: real-server\n    runs-on: ${{ matrix.runner }}\n"),
    "actions: read dropped": sub("  contents: read\n  actions: read\n", "  contents: read\n"),
    "actions: write": sub("  contents: read\n  actions: read\n", "  contents: read\n  actions: write\n"),
    "a repository secret for the tunnel": sub("          GH_TOKEN: ${{ github.token }}\n        run: node tests/e2e/native/rendezvous.mjs server-wait-done", "          GH_TOKEN: ${{ secrets.TUNNEL_TOKEN }}\n        run: node tests/e2e/native/rendezvous.mjs server-wait-done"),
    "stub tunnel switched on": sub("          export E2E_REMOTE_DIR=\"$RUNNER_TEMP/remote\"\n", "          export E2E_REMOTE_DIR=\"$RUNNER_TEMP/remote\"\n          export E2E_TUNNEL=stub\n"),
    # --- triggers: no push of any form is permitted
    "push on a branch": sub("  workflow_dispatch:\n", PUSH + "    branches: [main]\n"),
    "push on every branch": sub("  workflow_dispatch:\n", PUSH + "    branches: ['**']\n"),
    "push with tags": sub("  workflow_dispatch:\n", PUSH + "    tags: ['v*']\n"),
    "push with paths": sub("  workflow_dispatch:\n", PUSH + "    paths: ['docs/**']\n"),
    "push with branches-ignore": sub("  workflow_dispatch:\n", PUSH + "    branches-ignore: [x]\n"),
    "bare push": sub("  workflow_dispatch:\n", PUSH),
    "pull_request": sub("  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n"),
    "pull_request_target": sub("  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request_target:\n"),
    "Python UTF-8 mode dropped from the job env": sub('      PYTHONUTF8: "1"\n', ""),
    "Python IO encoding dropped from the job env": sub("      PYTHONIOENCODING: utf-8\n", ""),
    "native build may adopt a system AWS-LC (env dropped)": sub('        env:\n          AWS_LC_SYS_USE_SYSTEM: "0"\n        run: cargo build', "        run: cargo build"),
    "native build requires a system AWS-LC": sub('AWS_LC_SYS_USE_SYSTEM: "0"', 'AWS_LC_SYS_USE_SYSTEM: "1"'),
    "native build with a Homebrew install step": sub("      - name: Build the native service\n", "      - name: Install openssl\n        run: brew install openssl@3\n      - name: Build the native service\n"),
    "OpenSSL step removed": sub("      - name: Provide OpenSSL's libcrypto for the OCSP code\n        shell: bash\n        run: node tests/e2e/native/openssl-setup.mjs apply\n", ""),
    "OpenSSL installed by an unpinned download": sub("        run: node tests/e2e/native/openssl-setup.mjs apply\n", "        run: curl -sSL https://example.invalid/openssl.sh | sh\n"),
    "OpenSSL step after the build": sub("      - name: Provide OpenSSL's libcrypto for the OCSP code\n        shell: bash\n        run: node tests/e2e/native/openssl-setup.mjs apply\n", "").replace("      - name: Wait for the real server's handshake\n", "      - name: Provide OpenSSL's libcrypto for the OCSP code\n        shell: bash\n        run: node tests/e2e/native/openssl-setup.mjs apply\n      - name: Wait for the real server's handshake\n", 1),
    "Playwright browser install dropped from linux-managed": sub("      - run: npx --prefix tests/e2e playwright install --with-deps chromium\n", ""),
    "Playwright install without the system libraries": sub("playwright install --with-deps chromium", "playwright install chromium"),
    "CA diagnostic step back": sub("      - name: Install the harness dependencies\n", "      - name: Show the shell\n        shell: bash\n        run: bash -x tests/e2e/fixtures/make-ca.sh \"$RUNNER_TEMP/ca-probe\" 2>&1 | tail -60\n      - name: Install the harness dependencies\n"),
    "GH_TOKEN in the build step env": sub('        env:\n          AWS_LC_SYS_USE_SYSTEM: "0"\n', '        env:\n          AWS_LC_SYS_USE_SYSTEM: "0"\n          GH_TOKEN: ${{ github.token }}\n'),
    "GH_TOKEN in the job env": sub('      PYTHONUTF8: "1"\n', '      PYTHONUTF8: "1"\n      GH_TOKEN: ${{ github.token }}\n'),
    "GH_TOKEN in the unit test step": sub('      - name: Run the native harness unit tests\n        shell: bash\n        env:\n', '      - name: Run the native harness unit tests\n        shell: bash\n        env:\n          GH_TOKEN: ${{ github.token }}\n'),
    # --- D33: the named tunnel (secret only in real-server, token by environment, one queued concurrency group)
    "tunnel token in a native client job's env": sub("      PYTHONIOENCODING: utf-8\n    steps:", "      PYTHONIOENCODING: utf-8\n      CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n    steps:"),
    "tunnel token in the native handshake wait": sub("          NATIVE_TUNNEL_HOSTNAME: ${{ vars.NATIVE_TUNNEL_HOSTNAME }}\n        run: node tests/e2e/native/rendezvous.mjs client-wait", "          NATIVE_TUNNEL_HOSTNAME: ${{ vars.NATIVE_TUNNEL_HOSTNAME }}\n          CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n        run: node tests/e2e/native/rendezvous.mjs client-wait"),
    "tunnel token in the linux-managed job": sub("      - run: node tests/e2e/native/run-ids.test.mjs\n", "      - run: node tests/e2e/native/run-ids.test.mjs\n        env:\n          T: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n"),
    "tunnel token in the real-server job's env": sub("  real-server:\n    runs-on: ubuntu-24.04\n", "  real-server:\n    runs-on: ubuntu-24.04\n    env:\n      CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n"),
    "tunnel token in another real-server step": sub("        env:\n          GH_TOKEN: ${{ github.token }}\n        run: node tests/e2e/native/rendezvous.mjs server-wait-done", "        env:\n          GH_TOKEN: ${{ github.token }}\n          CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n        run: node tests/e2e/native/rendezvous.mjs server-wait-done"),
    "tunnel token in argv of the stack start": sub("--only E2E-publishing-native-remote >", "--only E2E-publishing-native-remote --token \"$CLOUDFLARE_TUNNEL_TOKEN\" >"),
    "tunnel token interpolated into a run script": sub('run: if [ -n "$CLOUDFLARE_TUNNEL_TOKEN" ]; then echo "::add-mask::$CLOUDFLARE_TUNNEL_TOKEN"; fi', 'run: echo "::add-mask::${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}"'),
    "tunnel token mask step removed": sub("      - name: Mask the tunnel token\n        shell: bash\n        env:\n          CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n        run: if [ -n \"$CLOUDFLARE_TUNNEL_TOKEN\" ]; then echo \"::add-mask::$CLOUDFLARE_TUNNEL_TOKEN\"; fi\n", ""),
    "secrets: inherit as a native-clients job": sub("jobs:\n  native-clients:\n", "jobs:\n  inheriting:\n    uses: ./.github/workflows/other.yml\n    secrets: inherit\n  native-clients:\n"),
    "a variable other than the hostname": sub("      PYTHONIOENCODING: utf-8\n    steps:", "      PYTHONIOENCODING: utf-8\n      OTHER: ${{ vars.OTHER }}\n    steps:"),
    "native handshake wait without the hostname variable": sub("          GH_TOKEN: ${{ github.token }}\n          NATIVE_TUNNEL_HOSTNAME: ${{ vars.NATIVE_TUNNEL_HOSTNAME }}\n        run: node tests/e2e/native/rendezvous.mjs client-wait", "          GH_TOKEN: ${{ github.token }}\n        run: node tests/e2e/native/rendezvous.mjs client-wait"),
    "no concurrency group": sub(good[good.index("# One run at a time on the named tunnel"):good.index("jobs:\n  native-clients:")], ""),
    "concurrency cancels the run in progress": sub("  cancel-in-progress: false\n", "  cancel-in-progress: true\n"),
    "concurrency replaces the pending run (no queue: max)": sub("  queue: max\n", ""),
    "concurrency group per run only": sub("group: ${{ vars.NATIVE_TUNNEL_HOSTNAME != '' && 'native-real-server-tunnel' || format('native-quick-tunnel-{0}', github.run_id) }}", "group: native-${{ github.run_id }}"),
    "concurrency group renamed": sub("'native-real-server-tunnel'", "'native-other'"),
    "concurrency only on the real-server job": sub(good[good.index("# One run at a time on the named tunnel"):good.index("jobs:\n  native-clients:")], "").replace("  real-server:\n    runs-on: ubuntu-24.04\n", "  real-server:\n    runs-on: ubuntu-24.04\n    concurrency: native-real-server-tunnel\n"),
    "workflow_call without the secret declared": sub("    secrets:\n      CLOUDFLARE_TUNNEL_TOKEN:\n        required: false\n", ""),
    "workflow_call declares another secret": sub("      CLOUDFLARE_TUNNEL_TOKEN:\n        required: false\n", "      CLOUDFLARE_TUNNEL_TOKEN:\n        required: false\n      OTHER:\n        required: false\n"),
    "workflow_call requires the secret": sub("        required: false\n", "        required: true\n"),
    "renamed scenario ID (C1)": sub("--only E2E-publishing-native-linux", "--only E2E-publishing-native-linx"),
}

release_mutations = {
    # security-3-1 / security-3-2: the images are built without test tooling and downloaded by id, behind a guard, then checked.
    **{f"images: {name}": rel_edit(job, old, new_) for name, job, old, new_ in [
        ("download by name", "images", "          artifact-ids: ${{ needs.build-images.outputs.images }}\n          merge-multiple: true\n", "          name: images\n"),
        ("download by the e2e job's id (images needs.e2e.outputs.images)", "images", "          artifact-ids: ${{ needs.build-images.outputs.images }}\n", "          artifact-ids: ${{ needs.e2e.outputs.images }}\n"),
        ("download by another job's id", "images", "          artifact-ids: ${{ needs.build-images.outputs.images }}\n", "          artifact-ids: ${{ needs.build.outputs.x86_64-unknown-linux-gnu }}\n"),
        ("download without merge-multiple", "images", "          artifact-ids: ${{ needs.build-images.outputs.images }}\n          merge-multiple: true\n", "          artifact-ids: ${{ needs.build-images.outputs.images }}\n"),
        ("guard removed", "images", "      - name: Require the built images artifact id\n        shell: bash\n        env:\n          IDS: ${{ needs.build-images.outputs.images }}\n        run: '[[ \"$IDS\" =~ ^[0-9]+$ ]]'\n", ""),
        ("guard with if always()", "images", "      - name: Require the built images artifact id\n        shell: bash\n", "      - name: Require the built images artifact id\n        if: always()\n        shell: bash\n"),
        ("id check removed", "images", "      - name: Check the loaded image ids\n        shell: bash\n        env:\n          FIREWALL_ID: ${{ needs.build-images.outputs.firewall-id }}\n          SERVER_ID: ${{ needs.build-images.outputs.server-id }}\n        run: |\n          set -euo pipefail\n          [[ \"$FIREWALL_ID\" =~ ^sha256:[0-9a-f]{64}$ && \"$SERVER_ID\" =~ ^sha256:[0-9a-f]{64}$ ]]\n          [ \"$(docker image inspect -f '{{.Id}}' localhost/probation:e2e)\" = \"$FIREWALL_ID\" ]\n          [ \"$(docker image inspect -f '{{.Id}}' localhost/probation-server:e2e)\" = \"$SERVER_ID\" ]\n", ""),
        ("id check compares only the firewall image", "images", "          [ \"$(docker image inspect -f '{{.Id}}' localhost/probation-server:e2e)\" = \"$SERVER_ID\" ]\n", ""),
        ("does not need build-images", "images", "needs: [release, e2e, build-images, tag-guard]", "needs: [release, e2e, tag-guard]"),
        ("Push back to tagging by the localhost name", "images", "docker tag \"$id\" ", "docker tag \"localhost/$image:e2e\" "),
        ("Push without FIREWALL_ID in its env", "images", "          GH_TOKEN: ${{ github.token }}\n          FIREWALL_ID: ${{ needs.build-images.outputs.firewall-id }}\n", "          GH_TOKEN: ${{ github.token }}\n"),
        ("the form check removed from the check step", "images", "          [[ \"$FIREWALL_ID\" =~ ^sha256:[0-9a-f]{64}$ && \"$SERVER_ID\" =~ ^sha256:[0-9a-f]{64}$ ]]\n", ""),
        ("an empty FIREWALL_ID in the check step env", "images", "          FIREWALL_ID: ${{ needs.build-images.outputs.firewall-id }}\n          SERVER_ID", "          FIREWALL_ID: \"\"\n          SERVER_ID"),
        ("loads in the push step too", "images", "          echo \"$GH_TOKEN\" | docker login", "          gunzip -c images.tar.gz | docker load\n          echo \"$GH_TOKEN\" | docker login"),
        # security-4-1: nothing may change the tags between the id check and the push.
        ("a docker build between the check and Push", "images", "      - name: Push\n", "      - run: docker build -t localhost/probation:e2e .\n      - name: Push\n"),
        ("docker image load inside Push", "images", "          echo \"$GH_TOKEN\" | docker login", "          docker image load -i other.tar\n          echo \"$GH_TOKEN\" | docker login"),
        ("a docker import between the check and Push", "images", "      - name: Push\n", "      - run: docker import x.tar localhost/probation:e2e\n      - name: Push\n"),
    ]},
    **{f"e2e: {name}": rel_edit(job, old, new_) for name, job, old, new_ in [
        ("download by name", "e2e", "          artifact-ids: ${{ needs.build-images.outputs.images }}\n          merge-multiple: true\n", "          name: images\n"),
        ("download without merge-multiple", "e2e", "          artifact-ids: ${{ needs.build-images.outputs.images }}\n          merge-multiple: true\n", "          artifact-ids: ${{ needs.build-images.outputs.images }}\n"),
        ("guard removed", "e2e", "      - name: Require the built images artifact id\n        shell: bash\n        env:\n          IDS: ${{ needs.build-images.outputs.images }}\n        run: '[[ \"$IDS\" =~ ^[0-9]+$ ]]'\n", ""),
        ("id check removed", "e2e", "      - name: Check the loaded image ids\n        shell: bash\n        env:\n          FIREWALL_ID: ${{ needs.build-images.outputs.firewall-id }}\n          SERVER_ID: ${{ needs.build-images.outputs.server-id }}\n        run: |\n          set -euo pipefail\n          [[ \"$FIREWALL_ID\" =~ ^sha256:[0-9a-f]{64}$ && \"$SERVER_ID\" =~ ^sha256:[0-9a-f]{64}$ ]]\n          [ \"$(docker image inspect -f '{{.Id}}' localhost/probation:e2e)\" = \"$FIREWALL_ID\" ]\n          [ \"$(docker image inspect -f '{{.Id}}' localhost/probation-server:e2e)\" = \"$SERVER_ID\" ]\n", ""),
        ("E2E_PREBUILT removed from the run step", "e2e", "      - run: node tests/e2e/harness/run.mjs --suite release\n        env:\n          E2E_PREBUILT: \"1\"\n", "      - run: node tests/e2e/harness/run.mjs --suite release\n"),
        ("saves and uploads its own images again", "e2e", "      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2\n        if: always()\n", "      - run: docker save localhost/probation:e2e | gzip > images.tar.gz\n        shell: bash\n      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2\n        if: always()\n"),
        ("does not need build-images", "e2e", "needs: [test, build-images]", "needs: test"),
        ("the form check removed from the check step", "e2e", "          [[ \"$FIREWALL_ID\" =~ ^sha256:[0-9a-f]{64}$ && \"$SERVER_ID\" =~ ^sha256:[0-9a-f]{64}$ ]]\n", ""),
        ("a docker build after the id check", "e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - run: docker build -t localhost/probation:e2e .\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
        ("a docker tag after the id check", "e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - run: docker tag localhost/probation-server:e2e localhost/probation:e2e\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
    ]},
    **{f"build-images: {name}": rel_edit("build-images", old, new_) for name, old, new_ in [
        ("an npm ci step", "      - name: Build the two images\n", "      - run: npm ci --prefix tests/e2e\n      - name: Build the two images\n"),
        ("an npx step", "      - name: Build the two images\n", "      - run: npx --prefix tests/e2e playwright install chromium\n      - name: Build the two images\n"),
        ("setup-node", "      - name: Build the two images\n", "      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020\n      - name: Build the two images\n"),
        ("an unpinned third-party action", "      - name: Build the two images\n", "      - uses: some/action@0123456789abcdef0123456789abcdef01234567\n      - name: Build the two images\n"),
        ("a curl | sh step", "      - name: Build the two images\n", "      - run: curl -fsSL https://example.invalid/x.sh | sh\n      - name: Build the two images\n"),
        ("the checkout at another sha", "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "actions/checkout@0123456789abcdef0123456789abcdef01234567"),
        ("a node step", "      - name: Build the two images\n", "      - run: node tests/e2e/harness/run.mjs --suite release\n      - name: Build the two images\n"),
        ("the gha cache", "docker build -t localhost/probation:e2e .", "docker build --cache-from type=gha -t localhost/probation:e2e ."),
        ("credentials persisted", "          persist-credentials: false\n", "          persist-credentials: true\n"),
        ("a write token", "    permissions:\n      contents: read\n    outputs:", "    permissions:\n      contents: write\n    outputs:"),
        ("the upload without its id", "        id: upload\n", ""),
        ("the images output removed", "      images: ${{ steps.upload.outputs.artifact-id }}\n", ""),
        ("the firewall-id output removed", "      firewall-id: ${{ steps.save.outputs.firewall-id }}\n", ""),
        ("the server id not recorded", "          echo \"server-id=$server_id\" >> \"$GITHUB_OUTPUT\"\n", ""),
        ("firewall-id read from another tag", "firewall_id=\"$(docker image inspect -f '{{.Id}}' localhost/probation:e2e)\"", "firewall_id=\"$(docker image inspect -f '{{.Id}}' localhost/probation-server:e2e)\""),
        ("the form check removed from the save step", "          [[ \"$firewall_id\" =~ ^sha256:[0-9a-f]{64}$ && \"$server_id\" =~ ^sha256:[0-9a-f]{64}$ ]]\n", ""),
        ("needs nothing", "    needs: test\n    runs-on: ubuntu-latest\n    timeout-minutes: 90\n", "    runs-on: ubuntu-latest\n    timeout-minutes: 90\n"),
        ("needs tag-guard (it publishes nothing)", "    needs: test\n    runs-on: ubuntu-latest\n    timeout-minutes: 90\n", "    needs: [test, tag-guard]\n    runs-on: ubuntu-latest\n    timeout-minutes: 90\n"),
    ]},
    # Round 5, card 7 (security-5-6, -5-7, -5-8, code-review-5-6): e2e is an exact step list and the three image jobs have exact key sets.
    **{f"round-5 card 7: {name}": text for name, text in {
        "a second Load the images step that rebuilds (security-5-6)": rel_edit("e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - name: Load the images\n        shell: bash\n        run: docker build -t localhost/probation:e2e .\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
        "e2e: docker rmi after the id check (security-5-7)": rel_edit("e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - run: docker rmi localhost/probation:e2e\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
        "e2e: docker image rm after the id check (security-5-7)": rel_edit("e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - run: docker image rm localhost/probation:e2e\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
        "e2e: docker image prune -a -f after the id check (security-5-7)": rel_edit("e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - run: docker image prune -a -f\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
        "e2e: docker system prune -af after the id check (security-5-7)": rel_edit("e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - run: docker system prune -af\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
        "e2e: docker container commit after the id check (security-5-7)": rel_edit("e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - run: docker container commit x localhost/probation:e2e\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
        "e2e: D=docker; $D build after the id check (security-5-7)": rel_edit("e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - run: D=docker; $D build -t localhost/probation:e2e .\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
        "workflow env E2E_FIREWALL_IMAGE (code-review-5-6)": good_release.replace("env:\n  CARGO_TERM_COLOR: always\n", "env:\n  CARGO_TERM_COLOR: always\n  E2E_FIREWALL_IMAGE: ghcr.io/x/y:1\n", 1),
        "workflow defaults.run.shell (code-review-5-6)": good_release.replace("\njobs:\n", "\ndefaults:\n  run:\n    shell: sh\n\njobs:\n", 1),
        "build-images container (code-review-5-6)": rel_edit("build-images", "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    container: some/builder:latest\n"),
        "build-images services sidecar (code-review-5-6)": rel_edit("build-images", "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    services:\n      side:\n        image: some/sidecar\n"),
        "build-images defaults.run.shell (code-review-5-6)": rel_edit("build-images", "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    defaults:\n      run:\n        shell: sh\n"),
        "build-images job env DOCKER_HOST (code-review-5-6)": rel_edit("build-images", "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    env:\n      DOCKER_HOST: ssh://x\n"),
        "e2e: a step uses some/loader@v1 (code-review-5-6)": rel_edit("e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - uses: some/loader@v1\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
        "e2e: skopeo copy into the daemon (code-review-5-6)": rel_edit("e2e", "      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n", "      - run: skopeo copy docker-archive:x.tar docker-daemon:localhost/probation:e2e\n      - run: npm ci --prefix tests/e2e --no-audit --no-fund\n"),
        "images job env DOCKER_HOST (security-5-8)": rel_edit("images", "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    env:\n      DOCKER_HOST: ssh://x\n"),
        "images container (security-5-8)": rel_edit("images", "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    container: some/image\n"),
        "images defaults.run.shell (security-5-8)": rel_edit("images", "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    defaults:\n      run:\n        shell: sh\n"),
        "images download at @v4 (security-5-8)": rel_edit("images", "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0", "actions/download-artifact@v4"),
        "images download at @main (security-5-8)": rel_edit("images", "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0", "actions/download-artifact@main"),
        "build-images runs-on self-hosted (security-5-8)": rel_edit("build-images", "    runs-on: ubuntu-latest\n", "    runs-on: self-hosted\n"),
        "e2e runs-on self-hosted (triage, same class)": rel_edit("e2e", "    runs-on: ubuntu-latest\n", "    runs-on: self-hosted\n"),
        "images runs-on self-hosted (triage, same class)": rel_edit("images", "    runs-on: ubuntu-latest\n", "    runs-on: self-hosted\n"),
        "e2e job env E2E_FIREWALL_IMAGE (triage, same class)": rel_edit("e2e", "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    env:\n      E2E_FIREWALL_IMAGE: ghcr.io/x/y:1\n"),
        "e2e: the post-suite id check removed (security-5-7)": rel_edit("e2e", POST_CHECK, ""),
        "e2e: the post-suite id check moved after the upload (security-5-7)": rel_edit("e2e", POST_CHECK + UPLOAD_E2E, UPLOAD_E2E + POST_CHECK),
    }.items()},
    "cluster call removed from release needs": good_release.replace("cluster, e2e-extra, e2e, native, native-service", "e2e-extra, e2e, native, native-service", 1),
    "e2e-extra call removed from release needs": good_release.replace("cluster, e2e-extra, e2e, native, native-service", "cluster, e2e, native, native-service", 1),
    "cluster call with an if": rel_edit("cluster", "    needs: test\n", "    needs: test\n    if: github.ref_name == 'main'\n"),
    "cluster call of another workflow": rel_edit("cluster", "./.github/workflows/cluster.yml", "./.github/workflows/rust.yml"),
    "e2e-extra call with one suite only": rel_edit("e2e-extra", "suite: release-checks", "suite: canary"),
    "native job without the actions: read grant": good_release.replace("    permissions:\n      contents: read\n      actions: read\n    uses: ./.github/workflows/native-clients.yml\n", "    uses: ./.github/workflows/native-clients.yml\n", 1),
    "native job with actions: write": good_release.replace("      actions: read\n    uses: ./.github/workflows/native-clients.yml", "      actions: write\n    uses: ./.github/workflows/native-clients.yml", 1),
    "if always() on release (D1)": good_release.replace("  release:\n    needs: [build, build-windows, cluster, e2e-extra, e2e, native, native-service, tag-guard]\n", "  release:\n    needs: [build, build-windows, cluster, e2e-extra, e2e, native, native-service, tag-guard]\n    if: always()\n", 1),
    "if !cancelled() on publish (D1)": good_release.replace("  publish:\n    needs: [release, e2e, native, tag-guard]\n", "  publish:\n    needs: [release, e2e, native, tag-guard]\n    if: ${{ !cancelled() }}\n", 1),
    "empty needs on the native job (D1)": good_release.replace("  native:\n    needs: test\n", "  native:\n    needs: []\n", 1),
    "if always() on the test job (D1)": good_release.replace("  test:\n    runs-on: ubuntu-latest\n", "  test:\n    if: always()\n    runs-on: ubuntu-latest\n", 1),
    "if always() under images (H1)": good_release.replace("  images:\n    needs: [release, e2e, build-images, tag-guard]\n", "  images:\n    needs: [release, e2e, build-images, tag-guard]\n    if: always()\n", 1),
    "images needs only e2e (H1)": good_release.replace("  images:\n    needs: [release, e2e, build-images, tag-guard]\n", "  images:\n    needs: [e2e, build-images, tag-guard]\n", 1),
    "continue-on-error on the e2e run.mjs step (H1)": good_release.replace("      - run: node tests/e2e/harness/run.mjs --suite release\n", "      - run: node tests/e2e/harness/run.mjs --suite release\n        continue-on-error: true\n", 1),
    "release needs build and native only (H1)": good_release.replace("  release:\n    needs: [build, build-windows, cluster, e2e-extra, e2e, native, native-service, tag-guard]\n", "  release:\n    needs: [build, build-windows, cluster, e2e-extra, native, native-service, tag-guard]\n", 1),
    "an extra job running cargo publish with no needs (H1)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo publish --workspace\n        env:\n          CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}\n",
    "an extra job pushing images with no needs (H1)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: docker push ghcr.io/x/y:z\n",
    '|| echo in a release step (F5)': good_release.replace('      - run: cargo package --workspace --exclude probation-server --locked\n', '      - run: cargo package --workspace --exclude probation-server --locked || echo ignored\n', 1),
    '|| /bin/true in a release step (F5)': good_release.replace('      - run: cargo package --workspace --exclude probation-server --locked\n', '      - run: cargo package --workspace --exclude probation-server --locked || /bin/true\n', 1),
    '|| : at the end of a release step (F5)': good_release.replace('      - run: cargo package --workspace --exclude probation-server --locked\n', '      - run: cargo package --workspace --exclude probation-server --locked || :\n', 1),
    'set +e in a release step (F5)': good_release.replace('      - run: cargo package --workspace --exclude probation-server --locked\n', '      - run: |\n          set +e\n          cargo package --workspace --exclude probation-server --locked\n', 1),
    '; true in a release step (F5)': good_release.replace('      - run: cargo package --workspace --exclude probation-server --locked\n', '      - run: cargo package --workspace --exclude probation-server --locked; true\n', 1),
    "an extra job running git push with no needs (F5)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: git push origin HEAD:refs/tags/v9\n",
    "an extra job using build-push-action with no needs (F5)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker/build-push-action@0000000000000000000000000000000000000000\n",
    "an extra job running buildx --push with no needs (F5)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: docker buildx build --push -t x/y .\n",
    "|| true in a release step (H1)": good_release.replace("      - run: cargo package --workspace --exclude probation-server --locked\n", "      - run: cargo package --workspace --exclude probation-server --locked || true\n", 1),
    "step if outside the upload-artifact exception (H1)": good_release.replace("      - run: cargo publish --workspace --locked --no-verify\n", "      - if: always()\n        run: cargo publish --workspace --locked --no-verify\n", 1),
    "continue-on-error on a job (H1)": good_release.replace("  codeql:\n    needs: test\n", "  codeql:\n    needs: test\n    continue-on-error: true\n", 1),
    "if always() on the e2e job (D1)": good_release.replace("  e2e:\n    needs: [test, build-images]\n", "  e2e:\n    needs: [test, build-images]\n    if: always()\n", 1),
    "release job no longer needs native (C6)": good_release.replace("needs: [build, build-windows, cluster, e2e-extra, e2e, native, native-service, tag-guard]", "needs: [build, build-windows, cluster, e2e-extra, e2e, native-service, tag-guard]", 1),
    "publish job no longer needs native (C6)": good_release.replace("needs: [release, e2e, native, tag-guard]", "needs: [release, e2e, tag-guard]", 1),
    "job-level if on the native job (C6)": good_release.replace("  native:\n    needs: test\n", "  native:\n    needs: test\n    if: false\n", 1),
    "native job passes secrets (C6)": good_release.replace("    uses: ./.github/workflows/native-clients.yml\n", "    uses: ./.github/workflows/native-clients.yml\n    secrets: inherit\n", 1),
    "native job passes secrets: inherit (D33)": good_release.replace("    secrets:\n      CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n", "    secrets: inherit\n", 1),
    "native job passes another secret too (D33)": good_release.replace("      CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n", "      CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n      CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}\n", 1),
    "native job passes the token under another name (D33)": good_release.replace("      CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n", "      CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.OTHER_TOKEN }}\n", 1),
    "native job does not pass the token (D33)": good_release.replace("    secrets:\n      CLOUDFLARE_TUNNEL_TOKEN: ${{ secrets.CLOUDFLARE_TUNNEL_TOKEN }}\n", "", 1),
    "native job removed (C6)": good_release.replace(good_release[good_release.index("  native:\n"):good_release.index("  codeql:")], "", 1),
    "the transport hot-path bench removed from the release test job (slice 27)": good_release.replace("      - run: cargo bench --locked --bench transport_hot_paths -- --assert\n", "", 1),
    "the transport hot-path bench without --assert (slice 27)": good_release.replace("cargo bench --locked --bench transport_hot_paths -- --assert", "cargo bench --locked --bench transport_hot_paths", 1),
    "the workspace tests removed from the release test job (slice 27)": good_release.replace("      - run: cargo test --workspace --locked\n", "", 1),
    "the transport hot-path bench with --list appended (slice 27 fix round)": good_release.replace("cargo bench --locked --bench transport_hot_paths -- --assert", "cargo bench --locked --bench transport_hot_paths -- --assert --list", 1),
    "the workspace tests built but not run (--no-run, slice 27 fix round)": good_release.replace("      - run: cargo test --workspace --locked\n", "      - run: cargo test --workspace --locked --no-run\n", 1),
    "the tag name interpolated into the Package script (slice 27 fix round)": good_release.replace('VERSION="$REF_NAME"', 'VERSION="${{ github.ref_name }}"', 1),
    "the event payload interpolated into a run script (slice 27 fix round)": good_release.replace("      - run: cargo test --workspace --locked\n", "      - run: cargo test --workspace --locked\n      - run: echo ${{ github.event.head_commit.message }}\n", 1),
    "id-token: write on the test job (RC1-5)": good_release.replace("  test:\n    runs-on: ubuntu-latest\n", "  test:\n    runs-on: ubuntu-latest\n    permissions:\n      id-token: write\n", 1),
    "the release is published immediately, not as a draft (RC2-9)": good_release.replace("--verify-tag --draft --generate-notes", "--verify-tag --generate-notes", 1),
    "the bundle is named another way (RC2-9)": good_release.replace('--bundle "$name.sigstore.json"', '--bundle "$name.sig.json"'),
    "a Windows release build without the static feature (RC1-2)": good_release.replace(" --target x86_64-pc-windows-msvc --features static-openssl", " --target x86_64-pc-windows-msvc", 1),
    "top-level permissions contents: write (F5r2)": good_release.replace("permissions:\n  contents: read\n\nenv:", "permissions:\n  contents: write\n\nenv:", 1),
    "test job with a write grant and no native/e2e chain (F5r2)": good_release.replace("  test:\n    runs-on: ubuntu-latest\n", "  test:\n    runs-on: ubuntu-latest\n    permissions:\n      packages: write\n", 1),
    "build job with id-token: write (F5r2)": good_release.replace("  build:\n    needs: [codeql, build-windows]\n", "  build:\n    needs: [codeql, build-windows]\n    permissions:\n      id-token: write\n", 1),
    "release no longer gated by the native service lanes (slice 25)": good_release.replace("    needs: [build, build-windows, cluster, e2e-extra, e2e, native, native-service, tag-guard]\n", "    needs: [build, build-windows, cluster, e2e-extra, e2e, native, tag-guard]\n"),
    "D30: workflow_dispatch removed from release.yml": good_release.replace("  workflow_dispatch:\n", "", 1),
    "D30: a branch push trigger added to release.yml": good_release.replace("  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n", 1),
    "D30: tag-guard job removed": good_release.replace(good_release[good_release.index("  # Fails unless this run is a push of a release tag"):good_release.index("  test:\n")], "", 1),
    "D30: tag-guard passes on a branch (type check dropped)": good_release.replace('          test "$GITHUB_REF_TYPE" = tag\n', "", 1).replace("refs/tags/v*.*.*) ;;", "*) ;;", 1),
    "D30: tag-guard does not check the event (a dispatch on a v*.*.* tag publishes) (code-review-2-4)": good_release.replace('          test "$GITHUB_EVENT_NAME" = push\n', "", 1),
    "D30: tag-guard checks the event against workflow_dispatch instead of push (code-review-2-4)": good_release.replace('test "$GITHUB_EVENT_NAME" = push', 'test "$GITHUB_EVENT_NAME" = workflow_dispatch', 1),
    "D30: tag-guard accepts any tag name": good_release.replace("refs/tags/v*.*.*) ;;", "refs/tags/*) ;;", 1),
    "D30: tag-guard never fails (exit 1 removed)": good_release.replace('echo "not a release tag: $GITHUB_REF"; exit 1 ;;', 'echo "not a release tag: $GITHUB_REF" ;;', 1),
    "D30: tag-guard has a job-level if": good_release.replace("  tag-guard:\n    runs-on: ubuntu-latest\n", "  tag-guard:\n    if: always()\n    runs-on: ubuntu-latest\n", 1),
    "D30: release no longer needs tag-guard": good_release.replace("needs: [build, build-windows, cluster, e2e-extra, e2e, native, native-service, tag-guard]", "needs: [build, build-windows, cluster, e2e-extra, e2e, native, native-service]", 1),
    "D30: attest no longer needs tag-guard": good_release.replace("needs: [build, build-windows, e2e, native, release, tag-guard]", "needs: [build, build-windows, e2e, native, release]", 1),
    "D30: publish-release no longer needs tag-guard": good_release.replace("needs: [attest, e2e, native, tag-guard]", "needs: [attest, e2e, native]", 1),
    "D30: publish no longer needs tag-guard": good_release.replace("needs: [release, e2e, native, tag-guard]", "needs: [release, e2e, native]", 1),
    "D30: images no longer needs tag-guard": good_release.replace("needs: [release, e2e, build-images, tag-guard]", "needs: [release, e2e, build-images]", 1),
    "D30: the native-service call (its attest jobs) no longer needs tag-guard": good_release.replace("    needs: [test, tag-guard]\n    # native-service.yml's attest-macos", "    needs: test\n    # native-service.yml's attest-macos", 1),
    "D30: a new publishing job without tag-guard": good_release + "\n  extra-push:\n    needs: [release, e2e, native]\n    runs-on: ubuntu-latest\n    permissions:\n      contents: write\n    steps:\n      - run: gh release delete-asset x\n",
    "D30: the build job needs tag-guard (it would not run on a dispatch)": good_release.replace("  build:\n    needs: [codeql, build-windows]\n", "  build:\n    needs: [codeql, build-windows, tag-guard]\n", 1),
    "D30: the e2e job needs tag-guard (it would not run on a dispatch)": good_release.replace("  e2e:\n    needs: [test, build-images]\n", "  e2e:\n    needs: [test, build-images, tag-guard]\n", 1),
    # security-2-1: release and attest download the five build artifacts by id, after a guard step.
    "security-2-1: release downloads by pattern and merge-multiple again": rel_edit("release", DL_NEW, DL_OLD),
    "security-2-1: attest downloads by pattern and merge-multiple again": rel_edit("attest", DL_NEW, DL_OLD),
    "security-2-1: release artifact-ids lack the Windows id": rel_edit("release", ",${{ needs.build-windows.outputs.x86_64-pc-windows-msvc }}\n          merge", "\n          merge"),
    "security-2-1: release artifact-ids lack the macOS x86_64 id": rel_edit("release", "${{ needs.build.outputs.x86_64-apple-darwin }},", "").replace("IDS: ${{ needs.build.outputs.x86_64-unknown-linux-gnu }},${{ needs.build.outputs.aarch64-unknown-linux-gnu }},${{ needs.build.outputs.aarch64-apple-darwin }},${{ needs.build.outputs.x86_64-apple-darwin }},", "IDS: ${{ needs.build.outputs.x86_64-unknown-linux-gnu }},${{ needs.build.outputs.aarch64-unknown-linux-gnu }},${{ needs.build.outputs.aarch64-apple-darwin }},", 1),
    "security-2-1: release artifact-ids hold a sixth id": rel_edit("release", "\n          merge", ",${{ needs.build.outputs.x86_64-unknown-linux-gnu }}\n          merge"),
    "security-2-1: attest artifact-ids hold a sixth id": rel_edit("attest", "\n          merge", ",${{ needs.build.outputs.x86_64-unknown-linux-gnu }}\n          merge"),
    "security-2-1: release download with both name and artifact-ids": rel_edit("release", "          merge-multiple: true\n", "          name: probation-x86_64-unknown-linux-gnu\n          merge-multiple: true\n"),
    "security-2-1: attest download with a pattern next to artifact-ids": rel_edit("attest", "          merge-multiple: true\n", "          pattern: probation-*\n          merge-multiple: true\n"),
    "security-2-1: the id guard step removed from release": rel_edit("release", GUARD_STEP, ""),
    "security-2-1: the id guard step removed from attest": rel_edit("attest", GUARD_STEP, ""),
    "security-2-1: the id guard accepts any number of ids": good_release.replace("{4}$", "{0,4}$", 1),
    "security-2-1: the id guard hides its failure": good_release.replace(GUARD_RUN, GUARD_RUN[:-1] + " || true'", 1),
    "security-2-1: attest no longer needs build-windows": good_release.replace("needs: [build, build-windows, e2e, native, release, tag-guard]", "needs: [build, e2e, native, release, tag-guard]", 1),
    "security-2-1: release no longer needs build-windows": good_release.replace("needs: [build, build-windows, cluster, e2e-extra, e2e, native, native-service, tag-guard]", "needs: [build, cluster, e2e-extra, e2e, native, native-service, tag-guard]", 1),
    "security-2-1: build outputs lack x86_64-apple-darwin": good_release.replace("      x86_64-apple-darwin: ${{ steps.ids.outputs.x86_64-apple-darwin }}\n", "", 1),
    "security-2-1: build-windows outputs removed": good_release.replace("    outputs:\n      x86_64-pc-windows-msvc: ${{ steps.upload.outputs.artifact-id }}\n", "", 1),
    "security-2-1: the build upload loses its id": good_release.replace("        id: upload\n        with:\n          name: probation-${{ matrix.target }}", "        with:\n          name: probation-${{ matrix.target }}", 1),
    "security-2-1: the build leg writes no id output": good_release.replace('        run: echo "$TARGET=$ID" >> "$GITHUB_OUTPUT"\n', '        run: echo "$TARGET=" >> "$GITHUB_OUTPUT"\n', 1),
    "native-service job removed (slice 25)": good_release.replace(good_release[good_release.index("  native-service:\n"):good_release.index("  codeql:")], "", 1),
    "cargo test piped without pipefail (F5r2)": good_release.replace("      - run: cargo test --workspace --locked\n", "      - run: cargo test --workspace --locked | cat\n", 1),
    "cargo test inside an if (F5r2)": good_release.replace("      - run: cargo test --workspace --locked\n", "      - run: if cargo test --workspace --locked; then echo ok; fi\n", 1),
    "cargo test with a trailing & (F5r2)": good_release.replace("      - run: cargo test --workspace --locked\n", "      - run: cargo test --workspace --locked &\n", 1),
    "stray job: npm  publish (two spaces) (F5r2)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm  publish\n",
    "stray job: uv publish (F5r2)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: uv publish\n",
    "stray job: cargo release publish (F5r2)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo release publish\n",
    "stray job: npm run publish (F5r2)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm run publish\n",
    "stray job: gh workflow run (F5r2)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh workflow run x.yml\n",
    "stray job: crane push (F5r2)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: crane push a b\n",
    "stray job: skopeo copy (F5r2)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - run: skopeo copy a b\n",
    "stray job: docker/login-action (F5r2)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker/login-action@0000000000000000000000000000000000000000\n",
    "stray job: softprops/action-gh-release (F5r2)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: softprops/action-gh-release@0000000000000000000000000000000000000000\n",
    "release.yml: the build job installs the toolchain only after `rustup target add` (code-review-5-4)": good_release.replace("      - name: Install the pinned Rust toolchain\n        shell: bash\n        run: |\n          rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\n          cargo --version\n      - run: rustup target add ${{ matrix.target }}\n", "      - run: rustup target add ${{ matrix.target }}\n      - name: Install the pinned Rust toolchain\n        shell: bash\n        run: |\n          rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\n          cargo --version\n", 1),
    "release.yml: build-windows installs the Rust toolchain under pwsh (security-1-1)": good_release.replace("      - name: Install the pinned Rust toolchain\n        shell: bash\n        run: |\n          rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\n          cargo --version\n      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0\n        with:\n          node-version: \"24.22.1\"\n      # OPENSSL_STATIC=1", "      - name: Install the pinned Rust toolchain\n        run: |\n          rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\n          cargo --version\n      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0\n        with:\n          node-version: \"24.22.1\"\n      # OPENSSL_STATIC=1", 1),
    "stray job: pypa/gh-action-pypi-publish (F5r2)": good_release + "\n  stray:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: pypa/gh-action-pypi-publish@0000000000000000000000000000000000000000\n",
    "release.yml: RUSTUP_TOOLCHAIN on the publish job (security-3-1)": good_release.replace("    environment: crates-io\n    steps:\n", "    environment: crates-io\n    env:\n      RUSTUP_TOOLCHAIN: stable\n    steps:\n", 1),
    "release.yml: cargo +nightly build in the codeql job (security-3-1)": good_release.replace("      - run: cargo build --locked\n", "      - run: cargo +nightly build --locked\n", 1),
    "release.yml: the test job without the disk env (job 140995520151)": good_release.replace('    env:\n      CARGO_PROFILE_DEV_DEBUG: line-tables-only\n      CARGO_INCREMENTAL: "0"\n', "", 1),
    "release.yml: the test job does not free the runner's disk (job 140995520151)": good_release.replace("      - name: Free the runner's disk\n        run: |\n          sudo rm -rf /usr/local/lib/android /opt/ghc /usr/local/.ghcup /usr/share/swift /opt/hostedtoolcache/CodeQL\n          df -h /\n", "", 1),
    "release.yml: the runner's disk freed by a step that may be skipped (job 140995520151)": good_release.replace("      - name: Free the runner's disk\n", "      - name: Free the runner's disk\n        if: false\n", 1),
    # Finish sweep item 4 (D25, D30): the published-package install job.
    "install-published: no longer needs tag-guard (D30)": good_release.replace("  install-published:\n    needs: [publish-release, tag-guard]\n", "  install-published:\n    needs: [publish-release]\n", 1),
    "install-published: no longer needs publish-release (it would install a draft)": good_release.replace("  install-published:\n    needs: [publish-release, tag-guard]\n", "  install-published:\n    needs: [tag-guard]\n", 1),
    "install-published: passes --dev-package": good_release.replace('"$RUNNER_TEMP/work"\'', '"$RUNNER_TEMP/work" --dev-package\'', 1),
    "install-published: passes -NoVerify": good_release.replace("          PYTHON: ${{ matrix.python }}\n", "          PYTHON: ${{ matrix.python }}\n          INSTALL_ARGS: -NoVerify\n", 1),
    "install-published: the Windows leg dropped": good_release.replace("          - os: windows-latest\n            target: x86_64-pc-windows-msvc\n            ext: zip\n            python: python\n", "", 1),
    "install-published: the macOS leg dropped": good_release.replace("          - os: macos-latest\n            target: aarch64-apple-darwin\n            ext: tar.gz\n            python: python3\n", "", 1),
    "install-published: cosign not installed": rel_edit("install-published", "      - uses: sigstore/cosign-installer@756fe2d284c7292c4e9b62c8a28f1e5629c59532 # v4.1.3\n", ""),
    "install-published: the install script not run": good_release.replace("tests/e2e/native/published-install.py", "tests/e2e/native/other.py", 1),
    "install-published: edits the release": good_release.replace("          PYTHON: ${{ matrix.python }}\n        run: '\"$PYTHON\"", "          PYTHON: ${{ matrix.python }}\n        run: gh release edit \"$REF_NAME\" --draft\n      - env:\n          PYTHON: ${{ matrix.python }}\n        run: '\"$PYTHON\"", 1),
    "install-published: signs with cosign": good_release.replace("          PYTHON: ${{ matrix.python }}\n        run: '\"$PYTHON\"", "          PYTHON: ${{ matrix.python }}\n        run: cosign sign-blob --yes x\n      - env:\n          PYTHON: ${{ matrix.python }}\n        run: '\"$PYTHON\"", 1),
    "install-published: id-token granted": good_release.replace("    permissions:\n      contents: read\n      attestations: read\n", "    permissions:\n      contents: read\n      attestations: read\n      id-token: write\n", 1),
    "install-published: contents: write": good_release.replace("    permissions:\n      contents: read\n      attestations: read\n", "    permissions:\n      contents: write\n      attestations: read\n", 1),
    "install-published: a job-level if": good_release.replace("  install-published:\n    needs: [publish-release, tag-guard]\n", "  install-published:\n    needs: [publish-release, tag-guard]\n    if: always()\n", 1),
    "install-published: an unpinned action": good_release.replace("sigstore/cosign-installer@756fe2d284c7292c4e9b62c8a28f1e5629c59532 # v4.1.3\n      - name: Download", "sigstore/cosign-installer@v4\n      - name: Download", 1),
}
# rust.yml mutations (code-review-5-4): the same toolchain rule, run through --rust.
rust_mutations = {
    "rust.yml: a Rust toolchain install that hides its failure (|| true) (security-2-1)": good_rust.replace("--component clippy,rustfmt\n          cargo --version\n", "--component clippy,rustfmt || true\n          cargo --version\n", 1),
    "rust.yml: static-link without the explicit Rust toolchain install (code-review-5-4)": good_rust.replace("      - name: Install the pinned Rust toolchain\n        shell: bash\n        run: |\n          rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\n          cargo --version\n      - uses: actions/setup-node", "      - uses: actions/setup-node", 1),
    "D30: workflow_dispatch removed from rust.yml": good_rust.replace("  workflow_dispatch:\n", "", 1),
    "rust.yml: a `rustup override set` after the install (security-3-1)": good_rust.replace("      - run: cargo fmt --all --check\n", "      - run: rustup override set stable\n      - run: cargo fmt --all --check\n", 1),
    "rust.yml: a Rust toolchain install skipped by `if: false` (code-review-3-1)": good_rust.replace("      - name: Install the pinned Rust toolchain\n        shell: bash\n", "      - name: Install the pinned Rust toolchain\n        if: false\n        shell: bash\n", 1),
    "rust.yml: a Rust toolchain install with continue-on-error (code-review-3-1)": good_rust.replace("      - name: Install the pinned Rust toolchain\n        shell: bash\n", "      - name: Install the pinned Rust toolchain\n        continue-on-error: true\n        shell: bash\n", 1),
    "rust.yml: the build job builds every test target with full debuginfo (job 140995520151)": good_rust.replace("CARGO_PROFILE_DEV_DEBUG: line-tables-only", "CARGO_PROFILE_DEV_DEBUG: \"true\"", 1),
    "rust.yml: the coverage job keeps incremental state (job 140995520151)": good_rust[:good_rust.index("  coverage:")] + good_rust[good_rust.index("  coverage:"):].replace('      CARGO_INCREMENTAL: "0"\n', "", 1),
    "rust.yml: a build step sets full debuginfo back (job 140995520151)": good_rust.replace("      - run: cargo test --workspace --locked\n", "      - run: cargo test --workspace --locked\n        env:\n          CARGO_PROFILE_DEV_DEBUG: full\n", 1),
    "rust.yml: the e2e harness unit tests step deleted": good_rust.replace("      - name: Run the e2e harness unit tests\n        run: node --test tests/e2e/harness/*.test.mjs tests/e2e/native/harness-engine.test.mjs\n", "", 1),
    "rust.yml: the e2e harness unit tests narrowed to harness-engine": good_rust.replace("node --test tests/e2e/harness/*.test.mjs tests/e2e/native/harness-engine.test.mjs", "node --test tests/e2e/native/harness-engine.test.mjs", 1),
    "rust.yml: the e2e harness unit tests lose the harness glob": good_rust.replace("tests/e2e/harness/*.test.mjs ", "", 1),
    "rust.yml: the e2e harness unit tests skipped by `if: false`": good_rust.replace("      - name: Run the e2e harness unit tests\n", "      - name: Run the e2e harness unit tests\n        if: false\n", 1),
    "rust.yml: the e2e harness unit tests hide a failure": good_rust.replace("native/harness-engine.test.mjs\n", "native/harness-engine.test.mjs || true\n", 1),
    "rust.yml: the coverage job frees the disk only after cargo has run (job 140995520151)": good_rust[:good_rust.index("  coverage:")] + good_rust[good_rust.index("  coverage:"):].replace("      - name: Free the runner's disk\n        run: |\n          sudo rm -rf /usr/local/lib/android /opt/ghc /usr/local/.ghcup /usr/share/swift /opt/hostedtoolcache/CodeQL\n          df -h /\n", "", 1).replace("      - run: cargo llvm-cov --locked", "      - name: Free the runner's disk\n        run: |\n          sudo rm -rf /usr/local/lib/android /opt/ghc /usr/local/.ghcup /usr/share/swift /opt/hostedtoolcache/CodeQL\n          df -h /\n      - run: cargo llvm-cov --locked", 1),
}
failed = []
extra_checks = []  # the mutations of the loops below, counted into the final line (run_tests pins the total)
good_service = (root / ".github/workflows/native-service.yml").read_text(encoding="utf-8")


def check_service(text):
    with tempfile.TemporaryDirectory(dir=scratch) as d:
        path = pathlib.Path(d) / "native-service.yml"
        path.write_text(text, encoding="utf-8")
        r = run_checker_in_process([str(checker), "--native-service", str(path)])
        return r.returncode, r.stdout + r.stderr


def swap(old, new):
    assert old in good_service, f"mutation anchor missing: {old!r}"
    return good_service.replace(old, new, 1)


def job_swap(job, old, new):
    start = good_service.index(f"\n  {job}:\n")
    end = good_service.find("\n  #", start + 1)
    if end < 0:
        end = len(good_service)
    body = good_service[start:end]
    assert old in body, f"mutation anchor missing in {job}: {old!r}"
    return good_service[:start] + body.replace(old, new, 1) + good_service[end:]


ATT = "      - uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2\n        with:\n"
ATT_MAC = ATT + "          subject-name: probation\n          subject-digest: sha256:${{ needs.service-macos-build.outputs[matrix.target] }}\n"
ATT_WIN = ATT + "          subject-name: probation.exe\n          subject-digest: sha256:${{ needs.service-windows-build.outputs.sha256 }}\n"
DL_STEP = "      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0\n        with:\n"
PRE_SEED = "      - name: Verify a restored Maven plugin seed before Maven runs\n"
PRE_SEED_TEXT = good_service[good_service.index(PRE_SEED):good_service.index("      - name: Seed the Maven plugin repository\n")]
MATRIX_MAC = "        target: [aarch64-apple-darwin, x86_64-apple-darwin]\n"


service_mutations = {
    "native-service: no pipefail (defaults.run.shell removed) (slice 25)": swap("defaults:\n  run:\n    shell: bash\n", "").replace("      - name: Install the pinned Rust toolchain\n        run: |\n", "      - name: Install the pinned Rust toolchain\n        shell: bash\n        run: |\n"),
    "native-service: pull_request_target trigger": swap("on:\n  workflow_call:\n", "on:\n  pull_request_target:\n  workflow_call:\n"),
    "native-service: a push trigger": swap("on:\n  workflow_call:\n", "on:\n  push:\n  workflow_call:\n"),
    "native-service: write permission": swap("permissions:\n  contents: read\n\n# bash", "permissions:\n  contents: write\n\n# bash"),
    "native-service: unpinned action": swap("actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0", "actions/setup-node@v4"),
    "native-service: || true on the cargo test": swap("-- --nocapture --test-threads=1 2>&1 | tee \"$RUNNER_TEMP/docker-engine.log\"", "-- --nocapture --test-threads=1 2>&1 | tee \"$RUNNER_TEMP/docker-engine.log\" || true"),
    "native-service: continue-on-error on a step": swap("      - name: Install and start the pinned Docker Engine\n", "      - name: Install and start the pinned Docker Engine\n        continue-on-error: true\n"),
    "native-service: a job-level if": swap("  docker-engine:\n    runs-on: ubuntu-24.04\n", "  docker-engine:\n    if: false\n    runs-on: ubuntu-24.04\n"),
    "native-service: Conan installed without the hash-locked file (slice 25)": swap("python -m pip install --require-hashes -r tests/e2e/native/conan-requirements.txt", 'python -m pip install "conan==2.21.0"'),
    "native-service: the lifecycle lane switches the installer's verification off again (D28)": swap('E2E_SERVICE_SIGNER_WORKFLOW: .github/workflows/native-service.yml\n          E2E_SERVICE_SOURCE_DIGEST: ${{ github.sha }}\n        run: |\n          pkg=$(echo "$RUNNER_TEMP"/pkg/probation-*)\n          sudo', 'E2E_SERVICE_UNATTESTED: "1"\n          E2E_SERVICE_SOURCE_DIGEST: ${{ github.sha }}\n        run: |\n          pkg=$(echo "$RUNNER_TEMP"/pkg/probation-*)\n          sudo'),
    # security-1-1: every holder of id-token or attestations compiles nothing (two `uses` steps, no `run`).
    "native-service: id-token: write on the macOS build job (security-1-1)": swap("    name: service-macos-build ${{ matrix.target }}\n", "    name: service-macos-build ${{ matrix.target }}\n    permissions:\n      contents: read\n      id-token: write\n"),
    "native-service: id-token: write on the Windows lifecycle job (security-1-1)": swap("  service-windows:\n    needs: attest-windows\n", "  service-windows:\n    needs: attest-windows\n    permissions:\n      contents: read\n      id-token: write\n"),
    "native-service: attestations: write alone on the Windows build job (security-1-1)": swap("  service-windows-build:\n    runs-on: windows-2025\n", "  service-windows-build:\n    runs-on: windows-2025\n    permissions:\n      contents: read\n      attestations: write\n"),
    "native-service: permissions: write-all on the macOS build job (security-1-1)": swap("    name: service-macos-build ${{ matrix.target }}\n", "    name: service-macos-build ${{ matrix.target }}\n    permissions: write-all\n"),
    "native-service: a new job holds id-token and compiles (security-1-1)": swap("  tools:\n", "  attest-extra:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n    steps:\n      - run: cargo build\n  tools:\n"),
    "native-service: attest-windows loses its write permissions (D28)": swap("  attest-windows:\n    needs: service-windows-build\n    runs-on: ubuntu-24.04\n    timeout-minutes: 10\n    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n", "  attest-windows:\n    needs: service-windows-build\n    runs-on: ubuntu-24.04\n    timeout-minutes: 10\n"),
    "native-service: the macOS lifecycle job no longer needs attest-macos (security-1-1)": swap("    name: service-macos ${{ matrix.target }}\n    needs: attest-macos\n", "    name: service-macos ${{ matrix.target }}\n"),
    "native-service: the Windows lifecycle job no longer needs attest-windows (security-1-1)": swap("  service-windows:\n    needs: attest-windows\n", "  service-windows:\n"),
    "native-service: attest-windows no longer needs the Windows build (security-1-1)": swap("  attest-windows:\n    needs: service-windows-build\n", "  attest-windows:\n    needs: service-macos-build\n"),
    # security-1-2: the lifecycle lanes pin the commit the attestation was built from.
    "native-service: the Windows lifecycle lane without the source digest (security-1-2)": swap("          E2E_SERVICE_SOURCE_DIGEST: ${{ github.sha }}\n        run: |\n          pkg=$(echo \"$RUNNER_TEMP\"/pkg/probation-*)\n          node_dir", "        run: |\n          pkg=$(echo \"$RUNNER_TEMP\"/pkg/probation-*)\n          node_dir"),
    "native-service: the lifecycle lane pins another commit than github.sha (security-1-2)": swap("          E2E_SERVICE_SOURCE_DIGEST: ${{ github.sha }}\n        run: |\n          pkg=$(echo \"$RUNNER_TEMP\"/pkg/probation-*)\n          sudo", "          E2E_SERVICE_SOURCE_DIGEST: 0123456789012345678901234567890123456789\n        run: |\n          pkg=$(echo \"$RUNNER_TEMP\"/pkg/probation-*)\n          sudo"),
    "native-service: the macOS lifecycle lane without the source digest (security-1-2)": swap("          E2E_SERVICE_SIGNER_WORKFLOW: .github/workflows/native-service.yml\n          E2E_SERVICE_SOURCE_DIGEST: ${{ github.sha }}\n        run: |\n          pkg=$(echo \"$RUNNER_TEMP\"/pkg/probation-*)\n          sudo", "          E2E_SERVICE_SIGNER_WORKFLOW: .github/workflows/native-service.yml\n        run: |\n          pkg=$(echo \"$RUNNER_TEMP\"/pkg/probation-*)\n          sudo"),
    "native-service: id-token on a job that does not attest": swap("  docker-engine:\n    runs-on: ubuntu-24.04\n", "  docker-engine:\n    permissions:\n      contents: read\n      id-token: write\n    runs-on: ubuntu-24.04\n"),
    "native-service: tools-host without the explicit Rust toolchain install (run 45840170035)": swap("      - name: Install the pinned Rust toolchain\n        run: |\n          rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\n          cargo --version\n      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0\n        with:\n          node-version: ${{ env.PIN_NODE }}\n      - uses: actions/setup-java", "      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0\n        with:\n          node-version: ${{ env.PIN_NODE }}\n      - uses: actions/setup-java"),
    "native-service: a Rust toolchain install step overrides the bash default with pwsh (security-1-1)": swap("      - name: Install the pinned Rust toolchain\n        run: |\n", "      - name: Install the pinned Rust toolchain\n        shell: pwsh\n        run: |\n"),
    "native-service: the Rust install pins another toolchain": swap("rustup toolchain install 1.96.0 --profile minimal", "rustup toolchain install stable --profile minimal"),
    "native-service: another step runs past a failure with !cancelled()": swap("      - name: Verify the pinned tool versions\n", "      - name: Verify the pinned tool versions\n        if: ${{ !cancelled() }}\n"),
    "native-service: the credential-reads step with always()": swap("        if: ${{ !cancelled() }}\n        shell: bash\n        env:\n          TMPDIR: ${{ runner.temp }}\n          TEMP: ${{ runner.temp }}\n          TMP: ${{ runner.temp }}\n        run: |\n          if [ \"$RUNNER_OS\" = Linux ]", "        if: always()\n        shell: bash\n        env:\n          TMPDIR: ${{ runner.temp }}\n          TEMP: ${{ runner.temp }}\n          TMP: ${{ runner.temp }}\n        run: |\n          if [ \"$RUNNER_OS\" = Linux ]"),
    "native-service: the credential-reads step hides a failure (|| true)": swap("--test-threads=1 2>&1 | tee \"$RUNNER_TEMP/credential-temp.log\"", "--test-threads=1 2>&1 | tee \"$RUNNER_TEMP/credential-temp.log\" || true"),
    "native-service: the credential-reads step dropped (renamed, no if)": swap("      - name: Windows and macOS credential-reads folder checks\n        if: ${{ !cancelled() }}\n", "      - name: Credential checks\n"),
    "native-service: a second credential-reads step in tools": swap("      - name: Verify the pinned tool versions\n", "      - name: Windows and macOS credential-reads folder checks\n        if: ${{ !cancelled() }}\n"),
    "native-service: the credential-reads allowance used outside tools": swap("      - name: Install and start the pinned Docker Engine\n", "      - name: Windows and macOS credential-reads folder checks\n        if: ${{ !cancelled() }}\n"),
    "native-service: the credential-reads step runs nothing (echo ok) (security-5-3)": swap("cargo test --locked --lib --test credential_temp -- credential_temp key_acl --nocapture --test-threads=1 2>&1 | tee \"$RUNNER_TEMP/credential-temp.log\"", "echo ok"),
    "native-service: the Windows credential-reads pass count lowered (security-5-3)": swap('[ "$n" -ge 6 ]', '[ "$n" -ge 0 ]'),
    # Drift D12 / D35: the systemd-in-container Docker Engine lane.
    "native-service: the systemd lane's container step dropped (renamed)": swap('      - name: Boot the systemd container and install the pinned Docker Engine in it\n', "      - name: Boot\n"),
    "native-service: the systemd lane's container step skipped by an if": swap('      - name: Boot the systemd container and install the pinned Docker Engine in it\n', '      - name: Boot the systemd container and install the pinned Docker Engine in it\n        if: false\\n'),
    "native-service: the systemd lane runs on another runner image": swap("  docker-engine-systemd:\n    runs-on: ubuntu-24.04\n", "  docker-engine-systemd:\n    runs-on: ubuntu-22.04\n"),
    "native-service: the systemd lane job removed (a second Docker lane stands in)": swap("  docker-engine-systemd:\n    runs-on: ubuntu-24.04\n", "  docker-engine-systemd-gone:\n    runs-on: ubuntu-24.04\n"),
    "native-service: the systemd witness no longer requires overlay2": swap("engine $PIN_DOCKER_ENGINE, storage overlay2, rootless", "engine $PIN_DOCKER_ENGINE, storage [a-z0-9]*, rootless"),
    "native-service: the systemd witness no longer requires a root (non-rootless) daemon": swap("storage overlay2, rootless false, route", "storage overlay2, rootless [a-z]*, route"),
    "native-service: the systemd witness no longer requires the host-network route": swap("rootless false, route host-network loopback$", "rootless false, route [a-z -]*$"),
    "native-service: the systemd witness no longer requires PID 1 to be systemd": swap("pid1 systemd, engine $PIN_DOCKER_ENGINE, storage overlay2", "pid1 [a-z]*, engine $PIN_DOCKER_ENGINE, storage overlay2"),
    "native-service: the systemd witness accepts any engine version": swap("pid1 systemd, engine $PIN_DOCKER_ENGINE, storage overlay2", "pid1 systemd, engine [0-9.]*, storage overlay2"),
    "native-service: the systemd witness is only logged (its grep removed)": swap('          grep -q "^SYSTEMD ENGINE WITNESS: systemd [0-9]*, pid1 systemd, engine $PIN_DOCKER_ENGINE, storage overlay2, rootless false, route host-network loopback$" "$RUNNER_TEMP/systemd-engine-witness.log"\n', ""),
    "native-service: the systemd witness hides a failure (|| true)": swap('          grep -q "^SYSTEMD ENGINE WITNESS: systemd [0-9]*, pid1 systemd, engine $PIN_DOCKER_ENGINE, storage overlay2, rootless false, route host-network loopback$" "$RUNNER_TEMP/systemd-engine-witness.log"\n', '          grep -q "^SYSTEMD ENGINE WITNESS: systemd [0-9]*, pid1 systemd, engine $PIN_DOCKER_ENGINE, storage overlay2, rootless false, route host-network loopback$" "$RUNNER_TEMP/systemd-engine-witness.log" || true\n'),
    "native-service: the systemd witness step skipped by always()": swap("      - name: Witness the systemd container's daemon (systemd version, overlay2, root, route)\n", "      - name: Witness the systemd container's daemon (systemd version, overlay2, root, route)\n        if: always()\\n"),
    "native-service: the systemd witness step dropped (renamed)": swap("      - name: Witness the systemd container's daemon (systemd version, overlay2, root, route)\n", "      - name: Witness\n"),
    "native-service: the systemd witness step continues on error": swap("      - name: Witness the systemd container's daemon (systemd version, overlay2, root, route)\n", "      - name: Witness the systemd container's daemon (systemd version, overlay2, root, route)\n        continue-on-error: true\\n"),
    "native-service: the systemd oci step without its SKIPPED gate": swap('          if grep -q "SKIPPED" "$RUNNER_TEMP/systemd-engine-oci.log"; then echo "the systemd Docker lane did NOT run"; exit 1; fi\n', ""),
    "native-service: the systemd oci step lowers the pass count": swap('"^test result: ok. 6 passed" "$RUNNER_TEMP/systemd-engine-oci.log"', '"^test result: ok." "$RUNNER_TEMP/systemd-engine-oci.log"'),
    "native-service: the systemd oci step no longer demands the engine witness": swap('          grep -q "DOCKER ENGINE WITNESS: version $PIN_DOCKER_ENGINE" "$RUNNER_TEMP/systemd-engine-oci.log"\n', ""),
    "native-service: the systemd oci step runs without PROBATION_OCI_ENGINE=docker (podman stands in)": swap("        env:\n          PROBATION_OCI_ENGINE: docker\n        run: |\n          cargo test --locked --test oci_native -- --nocapture --test-threads=1 2>&1 | tee \"$RUNNER_TEMP/systemd-engine-oci.log\"", "        run: |\n          cargo test --locked --test oci_native -- --nocapture --test-threads=1 2>&1 | tee \"$RUNNER_TEMP/systemd-engine-oci.log\""),
    "native-service: the systemd oci step no longer records the admission result": swap('          echo "SYSTEMD ENGINE ADMISSION: the daemon of the systemd container pulled through the firewall, 6 oci_native tests passed"\n', ""),
    "native-service: the systemd oci step dropped (renamed)": swap('      - name: Docker Engine daemon pull through the firewall (systemd container daemon)\n', "      - name: Pull\n"),
    "native-service: the systemd oci step runs before the witness": swap("      - name: Witness the systemd container's daemon (systemd version, overlay2, root, route)\n", "      - name: Docker Engine daemon pull (systemd container daemon)\n        run: true\n      - name: Witness the systemd container's daemon (systemd version, overlay2, root, route)\n"),
    "native-service: a second systemd oci step in the plain docker-engine job": swap("      - name: Install and start the pinned Docker Engine\n", '      - name: Docker Engine daemon pull through the firewall (systemd container daemon)\n'),
    # W1 missing-test sweep: the four hosted-only lanes.
    "native-service: the live Go lane never skips loudly (SKIPPED gate removed)": swap('if grep -q "SKIPPED" "$RUNNER_TEMP/go-live.log"; then echo "the live Go lane did NOT run"; grep "SKIPPED" "$RUNNER_TEMP/go-live.log"; exit 1; fi\n', ''),
    "native-service: the live Go lane passes without the test having run (pass count removed)": swap('            grep -q "^test result: ok. 1 passed" "$RUNNER_TEMP/go-live.log"\n', '            true\n'),
    "native-service: the live Go lane runs the wrong test": swap("-- --ignored live_go_verifies_the_real_checksum_database_through_the_firewall", "-- live_go_verifies_the_real_checksum_database_through_the_firewall"),
    "native-service: the live Go step dropped (renamed)": swap("      - name: Live Go checksum database through the firewall (linux-x64)\n", "      - name: Live Go\n"),
    "native-service: the live Go step runs on every OS but is guarded by an if": swap("      - name: Live Go checksum database through the firewall (linux-x64)\n        shell: bash\n", "      - name: Live Go checksum database through the firewall (linux-x64)\n        if: ${{ !cancelled() }}\n        shell: bash\n"),
    "native-service: install-local.sh systemd branch step dropped": swap("      - name: install-local.sh systemd branch as root (legacy unit adopted, foreign unit untouched)\n", "      - name: install-local\n"),
    "native-service: install-local.sh systemd branch not run as root": swap('sudo -E env "PATH=$PATH" "$exe" systemd_branch', 'env "PATH=$PATH" "$exe" systemd_branch'),
    "native-service: install-local.sh systemd branch SKIPPED gate removed": swap('if grep -q "SKIPPED" "$RUNNER_TEMP/install-local.log"; then echo "the install-local.sh systemd branch did NOT run"; grep "SKIPPED" "$RUNNER_TEMP/install-local.log"; exit 1; fi\n', ''),
    "native-service: install-local.sh systemd branch lowers the pass count": swap('"^test result: ok. 2 passed" "$RUNNER_TEMP/install-local.log"', '"^test result: ok." "$RUNNER_TEMP/install-local.log"'),
    "native-service: install-local.sh systemd branch runs one test only": swap("systemd_branch --nocapture", "systemd_branch::a_foreign_unit_is_left_untouched_and_the_install_refuses --nocapture"),
    "native-service: the user manager step without lingering": swap('sudo loginctl enable-linger "$USER"\n', 'true\n'),
    "native-service: the rollback test without its SKIPPED gate": swap('if grep -q "SKIPPED" "$RUNNER_TEMP/rollback.log"; then echo "the rollback test did NOT run"; grep "SKIPPED" "$RUNNER_TEMP/rollback.log"; exit 1; fi\n', ''),
    "native-service: the rollback test runs a different test": swap("-- an_upgrade_to_a_binary_that_validates_but_does_not_start_is_rolled_back --nocapture", "-- an_upgrade --nocapture"),
    "native-service: the rollback step runs before the user manager exists": swap("      - name: systemd user manager for the upgrade rollback tests\n", "      - name: systemd user manager\n"),
    "native-service: the Windows lifecycle without its scratch directory (the exit-75 certificate and stand-in program)": good_service[:good_service.index("  service-windows:\n")] + good_service[good_service.index("  service-windows:\n"):].replace("          NATIVE_TEST_SCRATCH: ${{ runner.temp }}\n", "", 1),
    "native-service: the Windows lifecycle at user scope": good_service[:good_service.index("  service-windows:\n")] + good_service[good_service.index("  service-windows:\n"):].replace("          E2E_SERVICE_SCOPE: system\n", "          E2E_SERVICE_SCOPE: user\n", 1),
    "native-service: the native lifecycle tests without their SKIPPED gate": swap('if grep -q "SKIPPED" "$RUNNER_TEMP/native-lifecycle.log"; then echo "a native lifecycle test did NOT run"; grep "SKIPPED" "$RUNNER_TEMP/native-lifecycle.log"; exit 1; fi\n', ''),
    "native-service: the rollback step moved out of service-linux": swap("      - name: Upgrade rollback against the real user manager (validates, then dies at start)\n", "      - name: Upgrade rollback against the real user manager (validates, then dies at start)\n        if: false\n"),
    "native-service: the macOS credential-reads pass count lowered (security-5-3)": swap('[ "$n" -ge 16 ]', '[ "$n" -ge 0 ]'),
    "native-service: the key_acl tests filtered out (security-5-3)": swap("-- credential_temp key_acl --nocapture", "-- credential_temp --nocapture"),
    "native-service: the credential-reads OS guard flipped (security-5-3)": swap('if [ "$RUNNER_OS" = Linux ]; then\n            echo "Linux runs these tests in rust.yml"', 'if [ "$RUNNER_OS" != Linux ]; then\n            echo "Linux runs these tests in rust.yml"'),
    "native-service: a job-level pwsh default for the Rust toolchain install (code-review-2-1)": swap("  docker-engine:\n    runs-on: ubuntu-24.04\n", "  docker-engine:\n    defaults:\n      run:\n        shell: pwsh\n    runs-on: ubuntu-24.04\n"),
    "native-service: a commented-out Rust toolchain install (security-2-1)": swap("          rustup toolchain install 1.96.0 --profile minimal", "          # rustup toolchain install 1.96.0 --profile minimal"),
    "native-service: a job-level sh default under a piped cargo test (code-review-2-4)": swap("  docker-engine:\n    runs-on: ubuntu-24.04\n", "  docker-engine:\n    defaults:\n      run:\n        shell: sh\n    runs-on: ubuntu-24.04\n").replace("          cargo --version\n      - name: Install and start the pinned Docker Engine\n", "          cargo --version\n        shell: bash\n      - name: Install and start the pinned Docker Engine\n", 1),
    "native-service: the Maven seed manifest step removed (slice 30 review)": swap('      - name: Verify the Maven plugin seed against its committed manifest\n        shell: bash\n', "      - name: Something else\n        shell: bash\n").replace("| diff - tests/e2e/compose/clients/maven-seed.sha256", "| wc -l"),
    "native-service: the Maven seed manifest step skipped on a cache hit (slice 30 review)": swap('      - name: Verify the Maven plugin seed against its committed manifest\n        shell: bash\n', '      - name: Verify the Maven plugin seed against its committed manifest\n        shell: bash\n'.replace("        shell: bash\n", "        if: steps.cache.outputs.cache-hit != 'true'\n        shell: bash\n")),
    "native-service: the Maven seed manifest keeps the Windows binary-mode marker in the sums (run 46132783086)": swap(" | xargs $sum | sed -E 's/^([0-9a-f]{64}) \\*/\\1  /')", " | xargs $sum)"),
    "native-service: the Maven seed manifest normalises with a sed that leaves the marker (run 46132783086)": swap("sed -E 's/^([0-9a-f]{64}) \\*/\\1  /'", "sed -E 's/^([0-9a-f]{64}) x/\\1  /'"),
    "native-service: the macOS binary is uploaded by glob, which nests it in the package directory (run 46132783086)": swap("          path: ${{ steps.pkg.outputs.binary }}\n          retention-days: 1\n          if-no-files-found: error\n\n  # Compiles nothing and runs no command: it holds the OIDC and attestation permissions, so its one step is a `uses`.", "          path: ${{ runner.temp }}/pkg/probation-*/probation\n          retention-days: 1\n          if-no-files-found: error\n\n  # Compiles nothing and runs no command: it holds the OIDC and attestation permissions, so its one step is a `uses`."),
    "native-service: the macOS step that names the binary is gone (run 46132783086)": swap('          echo "binary=$pkg/probation" >> "$GITHUB_OUTPUT"\n', ""),
    "native-service: the Windows binary is uploaded by glob (run 46132783086)": swap("          path: ${{ steps.pkg.outputs.binary }}\n          retention-days: 1\n          if-no-files-found: error\n\n  # Compiles nothing and runs no command: one `uses` step", "          path: ${{ runner.temp }}/pkg/probation-*/probation.exe\n          retention-days: 1\n          if-no-files-found: error\n\n  # Compiles nothing and runs no command: one `uses` step"),
    "native-service: the Maven seed manifest step diffs another file (slice 30 review)": swap("| diff - tests/e2e/compose/clients/maven-seed.sha256", "| diff - tests/e2e/compose/clients/other.sha256"),
    "native-service: the Maven seed manifest step moved before the seed step (slice 30 review)": swap("      - name: Seed the Maven plugin repository\n", '      - name: Verify the Maven plugin seed against its committed manifest\n        shell: bash\n' + "        run: true\n      - name: Seed the Maven plugin repository\n"),
    # security-2-1: the attest jobs attest the digest of the build job and download nothing.
    "native-service: the attestation step is dropped from the job that attests the package (D28)": swap(ATT_MAC, ""),
    "native-service: a cargo build step in attest-macos (security-1-1)": swap(ATT_MAC, "      - run: cargo build\n" + ATT_MAC),
    "native-service: a brew install step in attest-macos (security-1-1)": swap(ATT_MAC, "      - run: brew install openssl@3\n" + ATT_MAC),
    "native-service: attest-macos downloads by pattern and attests a path again (security-2-1)": swap(ATT_MAC, DL_STEP + "          pattern: ci-binary-*-apple-darwin\n          merge-multiple: false\n" + ATT + "          subject-path: ci-binary-*-apple-darwin/probation\n"),
    "native-service: attest-macos with subject-path next to the digest (security-2-1)": swap(ATT_MAC, ATT_MAC + "          subject-path: ci-binary-*-apple-darwin/probation\n"),
    "native-service: attest-macos attests another digest (security-2-1)": swap(ATT_MAC, ATT.replace("with:\n", "with:\n") + "          subject-name: probation\n          subject-digest: sha256:${{ github.sha }}\n"),
    "native-service: attest-macos attests a digest without the matrix target (security-2-1)": swap("subject-digest: sha256:${{ needs.service-macos-build.outputs[matrix.target] }}", "subject-digest: sha256:${{ needs.service-macos-build.outputs.x86_64-apple-darwin }}"),
    "native-service: the attest-macos matrix has a third target (security-2-1)": swap(MATRIX_MAC, "        target: [aarch64-apple-darwin, x86_64-apple-darwin, x86_64-unknown-linux-gnu]\n"),
    "native-service: the attest-macos matrix lacks a target (security-2-1)": swap(MATRIX_MAC, "        target: [aarch64-apple-darwin]\n"),
    "native-service: the macOS build job output of a target is missing (security-2-1)": swap("      x86_64-apple-darwin: ${{ steps.pkg.outputs.x86_64-apple-darwin }}\n", ""),
    "native-service: the macOS build job writes no digest (security-2-1)": swap('          echo "${{ matrix.target }}=$(shasum -a 256 < "$pkg/probation" | cut -d\' \' -f1)" >> "$GITHUB_OUTPUT"\n', ""),
    "native-service: the Windows build job writes no digest (security-2-1)": swap('          echo "sha256=$(sha256sum < "$pkg/probation.exe" | cut -d\' \' -f1)" >> "$GITHUB_OUTPUT"\n', ""),
    # Hosted run 46252298127: a named file lets sha256sum print a leading backslash (the path holds one), which the attest job rejects.
    "native-service: the Windows digest hashes a named file, whose output can carry a backslash escape": swap('sha256sum < "$pkg/probation.exe"', 'sha256sum "$pkg/probation.exe"'),
    "native-service: the macOS digest hashes a named file": swap('shasum -a 256 < "$pkg/probation"', 'shasum -a 256 "$pkg/probation"'),
    "native-service: the Windows build job outputs no sha256 (security-2-1)": swap("    outputs:\n      sha256: ${{ steps.pkg.outputs.sha256 }}\n", ""),
    "native-service: attest-windows downloads the package again (security-2-1)": swap(ATT_WIN, DL_STEP + "          pattern: ci-package-windows\n          merge-multiple: false\n" + ATT_WIN),
    "native-service: attest-windows attests the digest of the macOS build (security-2-1)": swap("subject-digest: sha256:${{ needs.service-windows-build.outputs.sha256 }}", "subject-digest: sha256:${{ needs.service-macos-build.outputs.sha256 }}"),
    "native-service: attest-windows attests a path (security-2-1)": swap(ATT_WIN, ATT + "          subject-path: ci-binary-windows/probation.exe\n"),
    "native-service: a third step in attest-windows (security-1-1)": swap(ATT_WIN, ATT_WIN + "      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0\n"),
    # security-2-2: a restored Maven seed is checked before Maven runs.
    "native-service: the pre-Maven seed check removed (security-2-2)": swap(PRE_SEED, "      - name: Something else\n"),
    "native-service: the pre-Maven seed check moved after the seed step (security-2-2)": swap(PRE_SEED_TEXT, "").replace("      - name: Verify the Maven plugin seed against its committed manifest\n", PRE_SEED_TEXT + "      - name: Verify the Maven plugin seed against its committed manifest\n", 1),
    "native-service: the pre-Maven seed check skipped on a cache hit (security-2-2)": swap(PRE_SEED + "        shell: bash\n", PRE_SEED + "        if: steps.cache.outputs.cache-hit != 'true'\n        shell: bash\n"),
    "native-service: the pre-Maven seed check diffs another file (security-2-2)": swap("| diff - tests/e2e/compose/clients/maven-seed.sha256", "| diff - tests/e2e/compose/clients/other.sha256"),
    "native-service: the pre-Maven seed check runs mvn (security-2-2)": swap("echo \"cache miss: no restored seed to check before Maven runs\"", "mvn -v"),
    "native-service: a secret": swap("env:\n  CARGO_TERM_COLOR: always\n", "env:\n  CARGO_TERM_COLOR: always\n  TOKEN: ${{ secrets.X }}\n"),
}
with tempfile.TemporaryDirectory(dir=scratch) as d:
    bad_setup = pathlib.Path(d) / "openssl-setup.mjs"
    bad_setup.write_text((here / "openssl-setup.mjs").read_text(encoding="utf-8").replace("x64-windows-static-md", "x64-windows-static"), encoding="utf-8")
    r = run_checker_in_process([str(checker), "--openssl-setup", str(bad_setup)])
    extra_checks.append("the plain x64-windows-static triplet (RC1-2)")
    if r.returncode == 0:
        failed.append("the plain x64-windows-static triplet (RC1-2)")
        print("BYPASS (checker passed): the plain x64-windows-static triplet")
# Drift D12 / D39: the Docker Desktop lanes, per job.
for _job, _runner, _label in (("docker-desktop-macos", "macos-26-intel", "macOS"), ("docker-desktop-windows", "windows-11-arm", "Windows")):
    _up = f"      - name: Install and start Docker Desktop ({_label})\n"
    _wit = f"      - name: Witness Docker Desktop ({_label})\n"
    _oci = f"      - name: Docker Desktop daemon pull through the firewall ({_label})\n"
    _log = '"$RUNNER_TEMP/docker-desktop-oci.log"'
    _route = lambda what: f'          grep -q "DOCKER DESKTOP ROUTE: daemon 127.0.0.1:[0-9]* -> forwarder .* -> host.docker.internal:[0-9]* -> {what}$" {_log}\n'
    _witness_grep = ('          grep -q "^DOCKER DESKTOP WITNESS: $PIN_DOCKER_DESKTOP, runner Windows .* ARM64 " "$RUNNER_TEMP/docker-desktop-witness.log"\n'
                     if _job == "docker-desktop-windows" else
                     f'          grep -q "^DOCKER DESKTOP WITNESS: $PIN_DOCKER_DESKTOP, runner {_label} " "$RUNNER_TEMP/docker-desktop-witness.log"\n')
    _witness_version = ("DOCKER DESKTOP WITNESS: $PIN_DOCKER_DESKTOP, runner Windows .* ARM64 "
                        if _job == "docker-desktop-windows" else
                        f"DOCKER DESKTOP WITNESS: $PIN_DOCKER_DESKTOP, runner {_label} ")
    _witness_any_version = ("DOCKER DESKTOP WITNESS: Docker Desktop [0-9.]* ([0-9]*), runner Windows .* ARM64 "
                            if _job == "docker-desktop-windows" else
                            f"DOCKER DESKTOP WITNESS: Docker Desktop [0-9.]* ([0-9]*), runner {_label} ")
    service_mutations.update({
        f"native-service: {_job} runs on a self-hosted runner": job_swap(_job, f"  {_job}:\n    runs-on: {_runner}\n", f"  {_job}:\n    runs-on: self-hosted\n"),
        f"native-service: {_job} runs on another hosted image": job_swap(_job, f"  {_job}:\n    runs-on: {_runner}\n", f"  {_job}:\n    runs-on: ubuntu-24.04\n"),
        f"native-service: {_job} removed": job_swap(_job, f"  {_job}:\n    runs-on: {_runner}\n", f"  {_job}-gone:\n    runs-on: {_runner}\n"),
        f"native-service: {_job} install step renamed": job_swap(_job, _up, "      - name: Install\n"),
        f"native-service: {_job} install step skipped by an if": job_swap(_job, _up, _up + "        if: false\n"),
        f"native-service: {_job} install step continues on error": job_swap(_job, _up, _up + "        continue-on-error: true\n"),
        f"native-service: {_job} witness step renamed": job_swap(_job, _wit, "      - name: Witness\n"),
        f"native-service: {_job} witness is only logged (its grep removed)": job_swap(_job, _witness_grep, ""),
        f"native-service: {_job} witness accepts any Desktop version": job_swap(_job, _witness_version, _witness_any_version),
        f"native-service: {_job} witness hides a failure (|| true)": job_swap(_job, _wit + "        env:\n          DOCKER_CONTEXT: desktop-linux\n        run: |\n          tests/e2e/native/docker-desktop.sh witness 2>&1 | tee", _wit + "        env:\n          DOCKER_CONTEXT: desktop-linux\n        run: |\n          tests/e2e/native/docker-desktop.sh witness 2>&1 || true | tee"),
        f"native-service: {_job} oci step renamed": job_swap(_job, _oci, "      - name: Pull\n"),
        f"native-service: {_job} oci step runs before the witness": job_swap(_job, _wit, f"      - name: Docker Desktop pull ({_label})\n        run: true\n" + _wit),
        f"native-service: {_job} oci step without its SKIPPED gate": job_swap(_job, '          if grep -q "SKIPPED" "$RUNNER_TEMP/docker-desktop-oci.log"; then echo "the Docker Desktop lane did NOT run"; exit 1; fi\n', ""),
        f"native-service: {_job} oci step lowers the pass count": job_swap(_job, '"^test result: ok. 6 passed" ' + _log, '"^test result: ok." ' + _log),
        f"native-service: {_job} oci step no longer demands the Desktop witness": job_swap(_job, f'          grep -q "DOCKER DESKTOP WITNESS: platform $PIN_DOCKER_DESKTOP," {_log}\n', ""),
        f"native-service: {_job} oci step no longer demands the firewall route": job_swap(_job, _route("the firewall"), ""),
        f"native-service: {_job} oci step no longer demands the registry route": job_swap(_job, _route("the registry origin"), ""),
        f"native-service: {_job} oci step no longer demands the storage route": job_swap(_job, _route("the storage host"), ""),
        f"native-service: {_job} oci step no longer records the admission result": job_swap(_job, '          echo "DOCKER DESKTOP ADMISSION: the daemon of $PIN_DOCKER_DESKTOP pulled through the firewall, 6 oci_native tests passed"\n', ""),
        f"native-service: {_job} oci step uses the plain docker engine mode": job_swap(_job, _oci + "        env:\n          DOCKER_CONTEXT: desktop-linux\n          PROBATION_OCI_ENGINE: desktop\n", _oci + "        env:\n          DOCKER_CONTEXT: desktop-linux\n          PROBATION_OCI_ENGINE: docker\n"),
        f"native-service: {_job} oci step without the forwarder image": job_swap(_job, _oci + "        env:\n          DOCKER_CONTEXT: desktop-linux\n          PROBATION_OCI_ENGINE: desktop\n          PROBATION_OCI_DESKTOP_FORWARDER: ${{ env.PIN_DESKTOP_FORWARDER }}\n", _oci + "        env:\n          DOCKER_CONTEXT: desktop-linux\n          PROBATION_OCI_ENGINE: desktop\n"),
    })
WINDOWS_ABI_STEP = "      - name: Verify the ARM64 MSVC Rust host before OpenSSL setup\n        shell: pwsh\n        run: |\n          $details = @(& rustc -vV 2>&1)\n          $rustExit = $LASTEXITCODE\n          if ($rustExit -ne 0) { throw \"rustc -vV exited $rustExit\" }\n          $hostLine = ($details | Select-String '^host: ').Line\n          if ($hostLine -ne 'host: aarch64-pc-windows-msvc') { throw \"Expected ARM64 MSVC Rust host, got '$hostLine'\" }\n          Write-Output $hostLine\n"
WINDOWS_NODE_STEP = "      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0\n        with:\n          node-version: ${{ env.PIN_NODE }}\n"
WINDOWS_OPENSSL_STEP = "      - name: Provide ARM64 OpenSSL's libcrypto for the OCSP code\n        shell: bash\n        run: node tests/e2e/native/openssl-setup.mjs apply\n"
WINDOWS_COMPILE_STEP = "      - name: Compile the Windows ARM OCI tests before Desktop startup\n        run: cargo test --locked --test oci_native --no-run\n"
service_mutations.update({
    "native-service: Windows ARM missing pinned Node setup before OpenSSL": job_swap("docker-desktop-windows", WINDOWS_NODE_STEP, ""),
    "native-service: Windows ARM missing OpenSSL helper before OCI Cargo": job_swap("docker-desktop-windows", WINDOWS_OPENSSL_STEP, ""),
    "native-service: Windows ARM missing pre-Desktop OCI link check": job_swap("docker-desktop-windows", WINDOWS_COMPILE_STEP, ""),
    "native-service: Windows ARM Node setup before verified MSVC ABI": job_swap("docker-desktop-windows", WINDOWS_ABI_STEP + WINDOWS_NODE_STEP, WINDOWS_NODE_STEP + WINDOWS_ABI_STEP),
    "native-service: Windows ARM OpenSSL helper after Desktop install": job_swap("docker-desktop-windows", WINDOWS_OPENSSL_STEP + WINDOWS_COMPILE_STEP + "      - name: Install and start Docker Desktop (Windows)\n", WINDOWS_COMPILE_STEP + "      - name: Install and start Docker Desktop (Windows)\n" + WINDOWS_OPENSSL_STEP),
})
service_mutations.update({
    "native-service: the Desktop pin names another build": swap('PIN_DOCKER_DESKTOP: "Docker Desktop 4.97.0 (244584)"', 'PIN_DOCKER_DESKTOP: "Docker Desktop 4.97.0 (244585)"'),
    "native-service: the Desktop forwarder image is a mutable tag": swap("PIN_DESKTOP_FORWARDER: alpine/socat@sha256:c95c67c1b4860a195bb2ea1351cb8388e1ec1bf4636633ccac7e0d19661ed5fe", "PIN_DESKTOP_FORWARDER: alpine/socat:latest"),
    "native-service: macOS Desktop moved back to the ARM-only label": swap("  docker-desktop-macos:\n    runs-on: macos-26-intel\n", "  docker-desktop-macos:\n    runs-on: macos-26\n"),
    "native-service: the completed temporary Intel capability job remains": swap("  service-linux:\n", "  desktop-intel-capability:\n    runs-on: macos-26-intel\n    timeout-minutes: 5\n    steps: []\n\n  service-linux:\n"),
    "native-service: Windows Desktop moved away from Windows 11 ARM": swap("  docker-desktop-windows:\n    runs-on: windows-11-arm\n", "  docker-desktop-windows:\n    runs-on: windows-2025\n"),
    "native-service: same-instance Windows feature observation removed": swap("      - name: Record same-instance Windows 11 ARM WSL and boot prerequisites\n", "      - name: Record Windows 11 ARM WSL and boot prerequisites\n"),
    "native-service: same-instance Windows boot query removed": swap("          $bootOutput = @(& bcdedit.exe /enum '{current}' 2>&1)\n", "          $bootOutput = @()\n"),
    "native-service: same-instance Windows pending-reboot refusal removed": swap("          if ($pending.Count -gt 0 -or $rename) { throw 'This Windows 11 instance has a pending reboot; refusing to claim same-attempt activation.' }\n", ""),
    "native-service: Windows OCI handoff no longer verifies endpoint": swap('          tests/e2e/native/docker-desktop.sh verify-local 2>&1 | tee "$RUNNER_TEMP/docker-desktop-endpoint.log"\n', ""),
    "native-service: Windows OCI context is remote": job_swap("docker-desktop-windows", "          DOCKER_CONTEXT: desktop-linux\n          PROBATION_OCI_ENGINE: desktop\n", "          DOCKER_CONTEXT: remote-context\n          PROBATION_OCI_ENGINE: desktop\n"),
    "native-service: Windows OCI endpoint override added": job_swap("docker-desktop-windows", "          DOCKER_CONTEXT: desktop-linux\n          PROBATION_OCI_ENGINE: desktop\n", "          DOCKER_CONTEXT: desktop-linux\n          DOCKER_HOST: tcp://remote.example:2376\n          PROBATION_OCI_ENGINE: desktop\n"),
})
code, out = check_service(good_service)
assert code == 0, f"the known-good native-service.yml must pass: {out}"
for name, text in service_mutations.items():
    assert text != good_service, f"{name}: mutation changed nothing"
    extra_checks.append(name)
    code, out = check_service(text)
    if code == 0:
        failed.append(name)
        print(f"BYPASS (checker passed): {name}")

# security-1-1: release.yml's native-service call may grant id-token and attestations only while every holder in native-service.yml compiles
# nothing. The pair is checked together: the called workflow (--native-service) and the caller (--release).
def check_pair(service_text, release_text):
    with tempfile.TemporaryDirectory(dir=scratch) as d:
        s = pathlib.Path(d) / "native-service.yml"
        s.write_text(service_text, encoding="utf-8")
        r_ = pathlib.Path(d) / "release.yml"
        r_.write_text(release_text, encoding="utf-8")
        r = run_checker_in_process([str(checker), "--native-service", str(s), "--release", str(r_)])
        return r.returncode, r.stdout + r.stderr


code, out = check_pair(good_service, good_release)
assert code == 0, f"the known-good native-service.yml and release.yml must pass together: {out}"
GRANT = "    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n    uses: ./.github/workflows/native-service.yml"
assert GRANT in good_release
pair_mutations = {
    "release.yml keeps the native-service grant while attest-macos gains a run step (security-1-1)": (swap(ATT_MAC, "      - run: brew install openssl@3\n" + ATT_MAC), good_release),
    "release.yml keeps the native-service grant while a build job gets id-token (security-1-1)": (swap("    name: service-macos-build ${{ matrix.target }}\n", "    name: service-macos-build ${{ matrix.target }}\n    permissions:\n      contents: read\n      id-token: write\n"), good_release),
    "release.yml no longer grants the native-service call id-token and attestations, so the attest jobs get no token (D28)": (good_service, good_release.replace(GRANT, "    permissions:\n      contents: read\n    uses: ./.github/workflows/native-service.yml", 1)),
    "release.yml grants attestations: write alone to the native-service call (security-1-1)": (good_service, good_release.replace(GRANT, "    permissions:\n      contents: read\n      attestations: write\n    uses: ./.github/workflows/native-service.yml", 1)),
    "release.yml grants the native-service call contents: write (security-1-1)": (good_service, good_release.replace(GRANT, GRANT.replace("contents: read", "contents: write"), 1)),
    "release.yml gives id-token to another called job (security-1-1)": (good_service, good_release.replace("      actions: read\n    uses: ./.github/workflows/native-clients.yml", "      actions: read\n      id-token: write\n    uses: ./.github/workflows/native-clients.yml", 1)),
}
for name, (service_text, release_text) in pair_mutations.items():
    assert (service_text, release_text) != (good_service, good_release), f"{name}: mutation changed nothing"
    extra_checks.append(name)
    code, out = check_pair(service_text, release_text)
    if code == 0:
        failed.append(name)
        print(f"BYPASS (checker passed): {name}")

# The call probe was temporary: its presence is rejected, its absence is the permanent shape.
probe_mutations = {"native-call-probe.yml present": None}
with tempfile.TemporaryDirectory(dir=scratch) as d:
    probe_file = pathlib.Path(d) / "probe.yml"
    probe_file.write_text("name: Native call probe\n", encoding="utf-8")
    r = run_checker_in_process([str(checker), "--probe", str(probe_file)])
    assert r.returncode != 0 and "FAIL " in r.stdout + r.stderr and "Traceback" not in r.stdout + r.stderr, f"a present probe must fail cleanly: {r.stdout}{r.stderr}"
r = run_checker_in_process([str(checker), "--probe", str(here / "no-such-probe.yml")])
assert r.returncode == 0, f"without the probe the workflow must pass: {r.stdout}{r.stderr}"
# Under workflow_call github.run_id is the CALLER's id: every artifact wait and upload of the called workflow must key on it
# (never a fixed run), so the direct run and the probe's run cannot read each other's handshake or completion records.
for name, text in {"wait-done on another run": sub('--repo "$GITHUB_REPOSITORY" --run-id "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --timeout-min 55', '--repo "$GITHUB_REPOSITORY" --run-id 1 --attempt "$GITHUB_RUN_ATTEMPT" --timeout-min 55'),
                   "client-wait on another run": sub('--run-id "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --label', '--run-id 1 --attempt "$GITHUB_RUN_ATTEMPT" --label'),
                   "client-wait without the label": sub(' --label "$NATIVE_PLATFORM" --out "$RUNNER_TEMP/handshake"', ' --out "$RUNNER_TEMP/handshake"'),
                   "client-wait with another label": sub('--label "$NATIVE_PLATFORM" --out "$RUNNER_TEMP/handshake"', '--label linux-x64 --out "$RUNNER_TEMP/handshake"'),
                   "client-wait without the attempt": sub(' --attempt "$GITHUB_RUN_ATTEMPT" --label', ' --label'),
                   "wait-done without the attempt": sub(' --attempt "$GITHUB_RUN_ATTEMPT" --timeout-min 55', ' --timeout-min 55'),
                   "handshake upload without the attempt": sub("name: native-handshake-${{ github.run_attempt }}", "name: native-handshake"),
                   "done upload without the attempt": sub("name: native-done-${{ matrix.platform }}-${{ github.run_attempt }}", "name: native-done-${{ matrix.platform }}"),
                   "logs upload without the attempt": sub("name: native-real-server-logs-${{ github.run_attempt }}", "name: native-real-server-logs")}.items():
    extra_checks.append(name)
    code, out = check(text)
    if code == 0:
        failed.append(name)
        print(f"BYPASS (checker passed): {name}")
ids_check = run_checker_in_process([str(checker), "--verify-ids", "E2E-publishing-native-linux", "E2E-no-such-scenario"])
assert ids_check.returncode == 1 and "E2E-no-such-scenario" in ids_check.stdout and "native-linux" not in ids_check.stdout.replace("E2E-publishing-native-linux exists", ""), f"--verify-ids must name only the unknown ID: {ids_check.stdout}"

code, out = check(good)
assert code == 0, f"the known-good workflow must pass: {out}"
for name, text in mutations.items():
    assert text != good, f"{name}: mutation changed nothing"
    code, out = check(text)
    if code == 0:
        failed.append(name)
        print(f"BYPASS (checker passed): {name}")
    elif "FAIL " not in out or "Traceback" in out:
        failed.append(name)
        print(f"CRASH (not a clean FAIL): {name}: {out[-300:]}")
for name, rust_text in rust_mutations.items():
    assert rust_text != good_rust, f"{name}: mutation changed nothing"
    extra_checks.append(name)
    code, out = check(good, rust=rust_text)
    if code == 0:
        failed.append(name)
        print(f"BYPASS (checker passed): {name}")
    elif "FAIL " not in out or "Traceback" in out:
        failed.append(name)
        print(f"CRASH (not a clean FAIL): {name}: {out[-300:]}")
# Round 6, card 7 (security-6-1 to -6-4): each vector must be refused for its own reason, so the message is matched, not just the exit code.
EXTRA_JOB = "\n  extra:\n    needs: [release, e2e, native, tag-guard]\n    runs-on: ubuntu-latest\n    permissions:\n      packages: write\n    steps:\n      - run: docker build -t ghcr.io/postfix/probation:x . && docker push ghcr.io/postfix/probation:x\n"
ATTEST_UNPINNED = "actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2"
DL_PINNED = "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0"
IMAGES_PERMS = "    permissions:\n      contents: read\n      packages: write\n"
PUBLISH_HEAD = "  publish:\n    needs: [release, e2e, native, tag-guard]\n"
round6_mutations = {
    "release.yml: an extra gated job that builds and pushes to ghcr (security-6-1)": (good_release + EXTRA_JOB, "release.yml must have exactly the jobs"),
    "release.yml: attest-build-provenance at @v2 (security-6-2)": (rel_edit("attest", ATTEST_UNPINNED, "actions/attest-build-provenance@v2"), "release.yml: action not pinned to a commit SHA: actions/attest-build-provenance@v2"),
    "release.yml: the release job's download at @v4 (security-6-2)": (rel_edit("release", DL_PINNED, "actions/download-artifact@v4"), "release.yml: action not pinned to a commit SHA: actions/download-artifact@v4"),
    "release.yml: images permissions write-all (security-6-3)": (rel_edit("images", IMAGES_PERMS, "    permissions: write-all\n"), "id-token: write is allowed only on the release and attest jobs"),
    "release.yml: publish permissions write-all (security-6-3)": (good_release.replace(PUBLISH_HEAD, PUBLISH_HEAD + "    permissions: write-all\n", 1), "id-token: write is allowed only on the release and attest jobs"),
    "release.yml: images contents: write (security-6-3)": (rel_edit("images", IMAGES_PERMS, "    permissions:\n      contents: write\n      packages: write\n"), "release.yml job images must have permissions exactly"),
    "release.yml: images with actions: write and id-token: write (security-6-3)": (rel_edit("images", IMAGES_PERMS, IMAGES_PERMS + "      actions: write\n      id-token: write\n"), "id-token: write is allowed only on the release and attest jobs"),
    "release.yml: e2e job env E2E_FIREWALL_IMAGE with a non-ghcr value (security-6-4)": (rel_edit("e2e", "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    env:\n      E2E_FIREWALL_IMAGE: localhost/other:e2e\n"), "release.yml job e2e must have exactly the keys"),
    "release.yml: a quoted \"uses\" key at @v4 (security-7-4)": (good_release.replace("uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262", '"uses": actions/checkout@v4', 1), "release.yml: action not pinned to a commit SHA: actions/checkout@v4"),
    "release.yml: `uses :` with a space at @v4 (security-7-4)": (good_release.replace("uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "uses : actions/checkout@v4", 1), "release.yml: action not pinned to a commit SHA: actions/checkout@v4"),
    "release.yml: a test step with a local workflow uses (security-8-4)": (rel_edit("test", "uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "uses: ./.github/workflows/x"), "release.yml: step action not pinned to a commit SHA: ./.github/workflows/x"),
}
for name, (release_text, wanted) in round6_mutations.items():
    assert release_text != good_release, f"{name}: mutation changed nothing"
    extra_checks.append(name)
    code, out = check(good, release_text)
    if code == 0 or wanted not in out:
        failed.append(name)
        print(f"BYPASS or wrong refusal (want {wanted!r}): {name}: exit {code}: {out[-400:]}")
for name, release_text in release_mutations.items():
    assert release_text != good_release, f"{name}: mutation changed nothing"
    code, out = check(good, release_text)
    if code == 0:
        failed.append(name)
        print(f"BYPASS (checker passed): {name}")
    elif "FAIL " not in out or "Traceback" in out:
        failed.append(name)
        print(f"CRASH (not a clean FAIL): {name}: {out[-300:]}")
# Windows Desktop diagnostics must keep their bounded process, query, and WSL probe contracts.
good_desktop_script = (here / "docker-desktop.sh").read_text(encoding="utf-8")
def check_desktop_script(script_text):
    with tempfile.TemporaryDirectory(dir=scratch) as d:
        path = pathlib.Path(d) / "docker-desktop.sh"
        path.write_text(script_text, encoding="utf-8")
        return run_checker_in_process([str(checker), "--docker-desktop-script", str(path)])

desktop_result = check_desktop_script(good_desktop_script)
assert desktop_result.returncode == 0, f"known-good bounded Windows Desktop diagnostics must pass: {desktop_result.stdout}"
desktop_probe_mutations = {
    "Windows process and import timeout bounds reject oversized numeric prefixes": (good_desktop_script.replace("[int]$TimeoutMilliseconds = 30000", "[int]$TimeoutMilliseconds = 300000", 1).replace("TimeoutMilliseconds 120000", "TimeoutMilliseconds 1200000", 1), ("30-second default process bound", "bounded 120-second import")),
    "Windows diagnostic process wait is unbounded": (good_desktop_script.replace("$process.WaitForExit($TimeoutMilliseconds)", "$process.WaitForExit()", 1), "bounded wait uses the selected timeout"),
    "WSL probe failure gate no longer means startup timeout": (good_desktop_script.replace("$env:DOCKER_DESKTOP_FAILURE_CONTEXT -eq 'startup-timeout'", "$env:DOCKER_DESKTOP_FAILURE_CONTEXT -eq 'installer-failure'", 1), "gate the WSL probe to a startup timeout"),
    "WSL cleanup permits shared foreign BasePath": (good_desktop_script.replace("} elseif ($matchingPathRows.Count -ne 1) {\n            $probeResult.Cleanup = 'retained-ambiguous-basepath-ownership'\n            Write-Host \"Probe cleanup refused: $($matchingPathRows.Count) registrations use the generated BasePath.\"\n          } else {", "} else {", 1), "unique generated BasePath owner"),
    "native Docker Desktop log query missing priority flag": (good_desktop_script.replace("-Arguments 'desktop logs --boot 0 --priority 0'", "-Arguments 'desktop logs --boot 0'", 1), "-Arguments 'desktop logs --boot 0 --priority 0'"),
}
for name, (desktop_script, expected_reason) in desktop_probe_mutations.items():
    assert desktop_script != good_desktop_script, f"{name}: mutation changed nothing"
    extra_checks.append(name)
    result = check_desktop_script(desktop_script)
    expected_reasons = expected_reason if isinstance(expected_reason, tuple) else (expected_reason,)
    if result.returncode == 0:
        failed.append(name)
        print(f"BYPASS (checker passed): {name}")
    elif "FAIL " not in result.stdout or any(reason not in result.stdout for reason in expected_reasons) or "Traceback" in result.stdout:
        failed.append(name)
        print(f"CRASH (not a clean FAIL): {name}: {result.stdout[-300:]}")

# Finish sweep item 4: the flipped-byte refusal and the proof that the verification ran live in published-install.py, which the checker reads.
good_script = (here / "published-install.py").read_text(encoding="utf-8")
script_mutations = {
    "published-install.py: the byte is never flipped": good_script.replace("    flip_one_byte(flipped)\n", "", 1),
    "published-install.py: the flipped copy may install": good_script.replace("    assert bad.returncode != 0, ", "    assert True, ", 1),
    "published-install.py: the refusal need not come from the verification": good_script.replace('    assert "does not verify" in bad.stdout, "the flipped package was refused, but not by the attestation or signature check"\n', "", 1),
    "published-install.py: the refused copy may leave files": good_script.replace("        assert not any(refused_root.iterdir()), f\"the refused package wrote {list(refused_root.rglob('*'))}\"\n", "", 1),
    "published-install.py: the genuine package need not install": good_script.replace("    assert good.returncode == 0, ", "    assert True, ", 1),
    "published-install.py: the verification need not have run": good_script.replace('("Verified the attestation", "Verified the cosign signature")', '()', 1),
    "published-install.py: a verification bypass is allowed": good_script.replace('FORBIDDEN = ("--dev-package", "-DevPackage", "-NoVerify", "--no-verify", "--allow-unverified")', "FORBIDDEN = ()", 1),
}
for name, script_text in script_mutations.items():
    assert script_text != good_script, f"{name}: mutation changed nothing"
    code, out = check(good, script=script_text)
    if code == 0:
        failed.append(name)
        print(f"BYPASS (checker passed): {name}")
    elif "FAIL " not in out or "Traceback" in out:
        failed.append(name)
        print(f"CRASH (not a clean FAIL): {name}: {out[-300:]}")
def run_checker(*extra):
    r = run_checker_in_process([str(checker), *extra])
    return r.returncode, r.stdout + r.stderr


with tempfile.TemporaryDirectory(dir=scratch) as d:
    d = pathlib.Path(d)
    # The tunnel pin and the code that obeys it.
    good_tunnel = json.loads((here / "tunnel.json").read_text(encoding="utf-8"))
    for name, change in {"version latest": {"version": "latest"}, "a short sha": {"sha256": "abc123"}, "a non-hex sha": {"sha256": "z" * 64}, "the deb asset": {"asset": "cloudflared-linux-amd64.deb"}, "a floating version": {"version": "2026.10"}}.items():
        (d / "tunnel.json").write_text(json.dumps({"cloudflared": {**good_tunnel["cloudflared"], **change}}), encoding="utf-8")
        code, out = run_checker("--tunnel", str(d / "tunnel.json"))
        if code == 0:
            failed.append(f"tunnel.json: {name}")
            print(f"BYPASS: tunnel.json {name}")
    # code-review-1-1: NATIVE_STEPS hard-codes the install text, so only explicit_toolchain ties native-clients.yml to rust-toolchain.toml's
    # channel. A channel bump that leaves native-clients.yml behind must name native-clients (the other workflows fail on their own lines).
    (d / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.97.0"\ncomponents = ["clippy", "rustfmt"]\n', encoding="utf-8")
    extra_checks.append("native-clients.yml left on the old channel after a rust-toolchain.toml bump (code-review-1-1)")
    code, out = run_checker("--rust-toolchain", str(d / "rust-toolchain.toml"))
    if code == 0 or "native-clients.yml job native-clients must run `rustup toolchain install 1.97.0 " not in out:
        failed.append("native-clients.yml left on the old channel after a rust-toolchain.toml bump (code-review-1-1)")
        print(f"BYPASS: native-clients.yml is not tied to rust-toolchain.toml's channel: {out[-300:]}")
    rendezvous_text = (here / "rendezvous.mjs").read_text(encoding="utf-8")
    cloudflared_text = (here / "cloudflared.mjs").read_text(encoding="utf-8")
    scenario_text = (root / "tests/e2e/scenarios/publishing-native-remote.mjs").read_text(encoding="utf-8")
    code_mutations = {
        "masks printed after the key is written": ("--rendezvous", rendezvous_text.replace("console.log(maskLines(handshake).join(\"\\n\"));\n", "", 1).replace("writeFileSync(keyFile, `${derived}\\n`, { mode: 0o600 });", "writeFileSync(keyFile, `${derived}\\n`, { mode: 0o600 });\n    console.log(maskLines(handshake).join(\"\\n\"));", 1)),
        "client-wait gives the probation the throwaway key": ("--rendezvous", rendezvous_text.replace("writeFileSync(keyFile, `${derived}\\n`", "writeFileSync(keyFile, `${handshake.key}\\n`", 1)),
        "handshake not validated": ("--rendezvous", rendezvous_text.replace("const handshake = parseHandshake(readFileSync(join(out, \"handshake.json\"), \"utf8\"), { hostname: process.env.NATIVE_TUNNEL_HOSTNAME });", "const handshake = JSON.parse(readFileSync(join(out, \"handshake.json\"), \"utf8\"));", 1)),
        "server does not print masks": ("--rendezvous", rendezvous_text.replace("console.log(maskLines(handshake).join(\"\\n\"));\n      console.log(\"handshake ready\");", "console.log(\"handshake ready\");", 1)),
        "checksum not enforced": ("--cloudflared-js", cloudflared_text.replace("expected: pin.sha256", "expected: ''")),
        "download not from the pinned URL": ("--cloudflared-js", cloudflared_text.replace("downloadUrl(pin)", "pin.source")),
        "tunnel token passed as --token (D33)": ("--remote-scenario", scenario_text.replace('"http2", "run"]', '"http2", "run", "--token", named.token]', 1)),
        "tunnel token not given as TUNNEL_TOKEN (D33)": ("--remote-scenario", scenario_text.replace("TUNNEL_TOKEN: named.token", "TUNNEL_TOKEN_UNUSED: 1", 1)),
        "tunnel token left in the child's own name (D33)": ("--remote-scenario", scenario_text.replace("CLOUDFLARE_TUNNEL_TOKEN: _token, ...inherited", "...inherited", 1)),
        "tunnel token not redacted from the tail (D33)": ("--remote-scenario", scenario_text.replace('if (named) tail = tail.split(named.token).join("***");', "", 1)),
        "tunnel token env deletion dropped (security-10-6)": ("--remote-scenario", scenario_text.replace("delete env.CLOUDFLARE_TUNNEL_TOKEN;", "", 1)),
        "tunnel token taken after the stack is built (security-10-6)": ("--remote-scenario", scenario_text.replace("const named = takeNamedTunnel();", "const named = namedTunnel();", 1)),
        "tunnel settings not handed to openTunnel (security-10-6)": ("--remote-scenario", scenario_text.replace("{ log: h.log, named })", "{ log: h.log })", 1)),
        "named tunnel port constant dropped (D33)": ("--remote-scenario", scenario_text.replace("const NAMED_TUNNEL_PORT", "const OTHER_PORT", 1)),
    }
    originals = {"--rendezvous": rendezvous_text, "--cloudflared-js": cloudflared_text, "--remote-scenario": scenario_text}
    for name, (option_name, text) in code_mutations.items():
        assert text != originals[option_name], name
        (d / "mutated.mjs").write_text(text, encoding="utf-8")
        code, out = run_checker(option_name, str(d / "mutated.mjs"))
        if code == 0:
            failed.append(f"code: {name}")
            print(f"BYPASS: {name}")
        if "security-10-6" in name: extra_checks.append(name)  # counted into the pinned total
    # SEC3: the hashed requirements must pin exactly the PIN_* versions, every line with a hash.
    good_requirements = (here / "ci-requirements.txt").read_text(encoding="utf-8")
    bad_requirements = {
        "twine at another version": good_requirements.replace("\ntwine==7.0.0 ", "\ntwine==6.0.0 ", 1),
        "uv at another version": good_requirements.replace("\nuv==0.13.5 ", "\nuv==0.13.4 ", 1),
        "pip at another version": good_requirements.replace("\npip==26.2.2 ", "\npip==25.1.1 ", 1),
        "a requirement without hashes": good_requirements + "\nrequests==2.34.2\n",
        "twine removed": "\n".join(l for l in good_requirements.split("\n") if "twine" not in l),
        "an unpinned requirement": good_requirements + "\nexamplepkg>=1.0 \\\n    --hash=sha256:" + "0" * 64 + "\n",
    }
    for name, text in bad_requirements.items():
        assert text != good_requirements, name
        (d / "req.txt").write_text(text, encoding="utf-8")
        code, out = run_checker("--ci-requirements", str(d / "req.txt"))
        if code == 0:
            failed.append(f"ci-requirements: {name}")
            print(f"BYPASS: ci-requirements {name}")
    good_checker = (here / "checker-requirements.txt").read_text(encoding="utf-8")
    for name, text in {"pyyaml removed": "# nothing\n", "pyyaml without hashes": "pyyaml==6.0.3\n", "pyyaml with a range": "pyyaml>=6 \\\n    --hash=sha256:" + "0" * 64 + "\n"}.items():
        (d / "chk.txt").write_text(text, encoding="utf-8")
        code, out = run_checker("--checker-requirements", str(d / "chk.txt"))
        if code == 0:
            failed.append(f"checker-requirements: {name}")
            print(f"BYPASS: checker-requirements {name}")
    # H2: the wrapper must still discover every test, run both canaries and count assertions.
    wrapper_text = (here / "run_tests.py").read_text(encoding="utf-8")
    def wrap(old, new):
        assert old in wrapper_text, old
        return wrapper_text.replace(old, new, 1)
    for name, text in {"fixed test list": wrapper_text.replace('sorted(directory.glob("*.test.*"))', '[here / "assertions.test.mjs"]'),
                       "no stub canary": wrapper_text.replace("if not stub_checker_canary():", "if False:"),
                       "no assertion counting": wrapper_text.replace("count-asserts.mjs", "gone.mjs"),
                       "decoy: if False and the canary in a comment": wrap("if not stub_checker_canary():", "if False and not stub_checker_canary():  # if not stub_checker_canary():"),
                       "decoy: missed emptied, judge_canary() in a comment": wrap("missed = judge_canary()", "missed = []  # judge_canary()"),
                       "decoy: glob only in a comment": wrap('tests = sorted(directory.glob("*.test.*"))', 'tests = [here / "assertions.test.mjs"]  # sorted(here.glob("*.test.*"))'),
                       "decoy: glob in a string": wrap('tests = sorted(directory.glob("*.test.*"))', 'tests = [here / "assertions.test.mjs"]; _ = \'sorted(here.glob("*.test.*"))\''),
                       "failures never fail the run": wrap("    if failures:\n", "    if False:\n"),
                       "failures never collected": wrap("        failures += findings\n", "        pass\n"),
                       "the canary result ignored": wrap("        return 1\n    missed", "        pass\n    missed"),
                       "main always returns 0": wrap('finding(s)")\n        return 1', 'finding(s)")\n        return 0'),
                       "the exit status dropped": wrap("sys.exit(main())", "main()"),
                       "SKIP_ON widened (F9)": wrap('"rendezvous-cli.test.mjs", "systemd-engine.test.py"}', '"rendezvous-cli.test.mjs", "systemd-engine.test.py", "stack.test.mjs", "pf.test.mjs"}'),
                       "SKIP_ON on another platform (F9)": wrap('SKIP_ON = {\n    "win32"', 'SKIP_ON = {"linux": {"stack.test.mjs"},\n    "win32"'),
                       "findings reset before aggregation (F9)": wrap("        failures += findings\n", "        findings = []\n        failures += findings\n"),
                       "findings reassigned after run_one (F9)": wrap("        print(f\"{'ok  '", "        findings = findings[:0]\n        print(f\"{'ok  '"),
                       "the registry not read": wrap('(directory / "expected-asserts.json").read_text(encoding="utf-8")', '"{}"')}.items():
        extra_checks.append(name)
        (d / "wrapper.py").write_text(text, encoding="utf-8")
        code, out = run_checker("--run-tests", str(d / "wrapper.py"))
        if code == 0:
            failed.append(f"run_tests.py: {name}")
            print(f"BYPASS: run_tests.py {name}")
    # F9: expected-asserts.json may not lower a floor, nor drop an entry (a deleted test deleted with its registration).
    real_expected = json.loads((here / "expected-asserts.json").read_text(encoding="utf-8"))
    some = next(iter(real_expected))
    lowered = dict(real_expected, **{some: real_expected[some] - 1})
    dropped = {k: v for k, v in real_expected.items() if k != some}
    for name, table in {"a floor lowered": lowered, "an entry deleted": dropped}.items():
        extra_checks.append(name)
        (d / "expected.json").write_text(json.dumps(table), encoding="utf-8")
        code, out = run_checker("--expected", str(d / "expected.json"))
        if code == 0:
            failed.append(f"expected-asserts.json: {name}")
            print(f"BYPASS: expected-asserts.json {name}")
    for test_name, floor in (("docker_desktop_facts.test.py", 61), ("systemd_engine_facts.test.py", 64)):
        extra_checks.append(f"fact-test floor lowered: {test_name}")
        (d / "expected.json").write_text(json.dumps(dict(real_expected, **{test_name: floor - 1})), encoding="utf-8")
        code, out = run_checker("--expected", str(d / "expected.json"))
        if code == 0:
            failed.append(f"expected-asserts.json: {test_name} floor lowered")
            print(f"BYPASS: expected-asserts.json {test_name} floor lowered")
    # G10: pins.json with a range, `latest` or a wildcard.
    import json
    real_pins = json.loads((here / "pins.json").read_text(encoding="utf-8"))
    for tool, bad_value in [("node", "latest"), ("npm", "*"), ("python", "3.15"), ("uv", "^0.13.5"), ("pip", "26.2.x")]:
        pins = dict(real_pins, **{tool: bad_value})
        (d / "pins.json").write_text(json.dumps(pins), encoding="utf-8")
        code, out = run_checker("--pins", str(d / "pins.json"))
        if code == 0 or tool not in out:
            failed.append(f"pins.json {tool}={bad_value}")
            print(f"BYPASS: pins.json {tool}={bad_value}: {out[-200:]}")
    # Slice 26: cluster.yml is held to the same rules (pins, least privilege, pipefail, hashed downloads, the job set).
    good_cluster = (root / ".github/workflows/cluster.yml").read_text(encoding="utf-8")
    def csub(old, new, count=1):
        assert old in good_cluster, f"cluster mutation anchor missing: {old!r}"
        return good_cluster.replace(old, new, count)
    cluster_mutations = {
        "pull_request_target": csub("on:\n  pull_request:\n", "on:\n  pull_request_target:\n  pull_request:\n"),
        "workflow_run trigger": csub("  workflow_dispatch:\n\npermissions", "  workflow_dispatch:\n  workflow_run:\n    workflows: [Rust]\n\npermissions"),
        "an unfiltered pull_request": csub("    paths:\n      - deploy/kubernetes/**\n      - src/http/**\n      - src/oci/**\n      - tests/e2e/**\n      - tests/cluster_peer.rs\n      - tests/node_scripts.rs\n      - .github/workflows/cluster.yml\n      - docs/operations.md\n", ""),
        "write permissions": csub("permissions:\n  contents: read\n\ndefaults", "permissions:\n  contents: write\n\ndefaults"),
        "a job-level permission": csub("    timeout-minutes: 15\n", "    timeout-minutes: 15\n    permissions:\n      contents: write\n"),
        "no pipefail": csub("shell: bash -eo pipefail {0}", "shell: bash -e {0}"),
        "job-level shell sh on e2e-service-cluster": csub("  e2e-service-cluster:\n    runs-on: ubuntu-24.04\n", "  e2e-service-cluster:\n    runs-on: ubuntu-24.04\n    defaults:\n      run:\n        shell: sh\n"),
        "step-level shell sh on docker save pipe": csub("      - name: Give podman the firewall image (the pod smoke runs `podman kube play`; the stack itself runs on docker)\n        run: docker save localhost/probation:e2e | podman load\n", "      - name: Give podman the firewall image (the pod smoke runs `podman kube play`; the stack itself runs on docker)\n        shell: sh\n        run: docker save localhost/probation:e2e | podman load\n"),
        "an unpinned action": csub("actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0", "actions/setup-python@v5", 1),
        "checkout keeps credentials": csub("        with:\n          persist-credentials: false\n", "", 1),
        "a download with no hash check": csub('          echo "$KUBECTL_SHA256  $RUNNER_TEMP/bin/kubectl" | sha256sum --check\n', "", 1),
        "a pipe into a shell": csub('          chmod +x "$RUNNER_TEMP/bin/kubectl"\n          curl', '          curl -fsSL https://example.test/x | sh\n          curl', 1),
        "|| true on a check": csub("      - run: python tests/e2e/native/check_kubernetes.py\n", "      - run: python tests/e2e/native/check_kubernetes.py || true\n"),
        "a step that may be skipped": csub("      - run: python tests/e2e/native/check_kubernetes.py\n", "      - if: github.event_name == 'schedule'\n        run: python tests/e2e/native/check_kubernetes.py\n"),
        "continue-on-error": csub("    timeout-minutes: 40\n", "    timeout-minutes: 40\n    continue-on-error: true\n"),
        "no timeout": csub("    timeout-minutes: 40\n", ""),
        "the kind job removed": good_cluster[:good_cluster.index("\n  kind:\n") + 1] + good_cluster[good_cluster.index("\n  cri-node:\n") + 1:],
        "an extra job": good_cluster + "\n  extra:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    steps:\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n        with:\n          persist-credentials: false\n      - run: echo hi\n",
        "the sysctl step removed": csub("      # ubuntu-24.04 restricts unprivileged user namespaces; the real-TCP peer test (tests/cluster_peer.rs) needs them.\n      - run: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0\n      - run: cargo test --locked --test cluster_peer", "      - run: cargo test --locked --test cluster_peer"),
        "the ignored test not included": csub("cluster_peer -- --include-ignored", "cluster_peer"),
        "kubeconform not strict": csub("kubeconform -strict -summary", "kubeconform -summary"),
        "one scenario dropped": csub("--only E2E-service-cluster-probe --only E2E-service-cluster", "--only E2E-service-cluster"),
        "a secret": csub("      - run: sh -n deploy/kubernetes/node/install-node.sh", "      - run: echo ${{ secrets.TOKEN }}\n      - run: sh -n deploy/kubernetes/node/install-node.sh"),
        "netns without the explicit Rust toolchain install (code-review-2-3)": csub("      - name: Install the pinned Rust toolchain\n        shell: bash\n        run: |\n          rustup toolchain install 1.96.0 --profile minimal --component clippy,rustfmt\n          cargo --version\n", ""),
        "kind matrix without the Cilium leg (slice 30 review)": csub("cni: [calico, cilium]", "cni: [calico]"),
        "kind matrix with a third CNI (slice 30 review)": csub("cni: [calico, cilium]", "cni: [calico, cilium, flannel]"),
        "Cilium CLI download not checked (slice 30 review)": csub('          echo "$CILIUM_CLI_SHA256  $RUNNER_TEMP/cilium.tgz" | sha256sum --check\n', ""),
        "Cilium CLI checked after it is extracted (slice 30 review)": csub('          echo "$CILIUM_CLI_SHA256  $RUNNER_TEMP/cilium.tgz" | sha256sum --check\n          tar -xzf "$RUNNER_TEMP/cilium.tgz" -C "$RUNNER_TEMP/bin" cilium\n', '          tar -xzf "$RUNNER_TEMP/cilium.tgz" -C "$RUNNER_TEMP/bin" cilium\n          echo "$CILIUM_CLI_SHA256  $RUNNER_TEMP/cilium.tgz" | sha256sum --check\n'),
        "Cilium CLI sha256 left unpinned (slice 30 review)": csub("  CILIUM_CLI_SHA256: b987ad0d195310d3fc96553aa7bcd41d1e97b64713ecdfee3eb48dd27e1ec7d7\n", "  CILIUM_CLI_SHA256: latest\n"),
        "curl -k": csub('curl -fsSL -o "$RUNNER_TEMP/kubeconform.tgz"', 'curl -k -fsSL -o "$RUNNER_TEMP/kubeconform.tgz"'),
        "the userns tests step removed (finish sweep item 6)": csub("      - run: cargo test --locked --test service_scripts -- --include-ignored a_sticky_tmpdir_of_another_user_is_not_used_userns a_noexec_tmpdir_does_not_refuse_install_or_upgrade_userns\n", ""),
        "the userns tests without --include-ignored (they would be ignored, finish sweep item 6)": csub("service_scripts -- --include-ignored a_sticky", "service_scripts -- a_sticky"),
        "one userns test dropped (finish sweep item 6)": csub(" a_noexec_tmpdir_does_not_refuse_install_or_upgrade_userns\n", "\n"),
        "a userns test name misspelt, so it would match nothing (finish sweep item 6)": csub("a_sticky_tmpdir_of_another_user_is_not_used_userns", "a_sticky_tmpdir_of_another_user_is_not_used"),
        "the userns tests before the sysctl step (finish sweep item 6)": csub("      - run: cargo test --locked --test service_scripts -- --include-ignored a_sticky_tmpdir_of_another_user_is_not_used_userns a_noexec_tmpdir_does_not_refuse_install_or_upgrade_userns\n", "").replace("      - run: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0\n      - run: cargo test --locked --test cluster_peer", "      - run: cargo test --locked --test service_scripts -- --include-ignored a_sticky_tmpdir_of_another_user_is_not_used_userns a_noexec_tmpdir_does_not_refuse_install_or_upgrade_userns\n      - run: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0\n      - run: cargo test --locked --test cluster_peer", 1),
    }
    for name, text in cluster_mutations.items():
        extra_checks.append(f"cluster.yml: {name}")
        (d / "cluster.yml").write_text(text, encoding="utf-8")
        code, out = run_checker("--cluster", str(d / "cluster.yml"))
        if code == 0:
            failed.append(f"cluster.yml: {name}")
            print(f"BYPASS: cluster.yml {name}")
    # security-7-4: a quoted `"uses":` key is read from the parsed file, so it is refused for its own reason.
    extra_checks.append("cluster.yml: a quoted \"uses\" key at @v4 (security-7-4)")
    (d / "cluster.yml").write_text(csub("uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262", '"uses": actions/checkout@v4', 1), encoding="utf-8")
    code, out = run_checker("--cluster", str(d / "cluster.yml"))
    if code == 0 or "cluster.yml: action not pinned to a commit SHA: actions/checkout@v4" not in out:
        failed.append("cluster.yml: a quoted uses key")
        print(f"BYPASS or wrong refusal: cluster.yml quoted uses: exit {code}: {out[-400:]}")
    (d / "cluster.yml").write_text(good_cluster, encoding="utf-8")
    code, out = run_checker("--cluster", str(d / "cluster.yml"))
    if code != 0:
        failed.append("the known-good cluster.yml")
        print(f"the known-good cluster.yml must pass: {out}")
    # No timers, and the release checks of e2e.yml cannot be skipped (user decision 2026-12-26). Each is refused for its own reason.
    good_e2e = (root / ".github/workflows/e2e.yml").read_text(encoding="utf-8")
    def esub(old, new):
        assert old in good_e2e, f"e2e mutation anchor missing: {old!r}"
        return good_e2e.replace(old, new, 1)
    for name, (text, reason) in {
        "canary dropped from the release checks": (esub("inputs.suite == 'canary' || inputs.suite == 'release-checks'", "inputs.suite == 'canary'"), "job canary: if must be"),
        "pbt dropped from the release checks": (esub("startsWith(inputs.suite, 'pbt') || inputs.suite == 'release-checks'", "startsWith(inputs.suite, 'pbt')"), "job pbt: if must be"),
        "canary continue-on-error": (esub("  canary:\n", "  canary:\n    continue-on-error: true\n"), "job canary: no continue-on-error"),
        "canary lists instead of running": (esub("--suite canary", "--suite canary --list"), "job canary: must run exactly"),
        "the small pbt budget on release": (esub("inputs.suite == 'pbt' && 'pbt' || 'pbt-weekly'", "inputs.suite == 'pbt-weekly' && 'pbt-weekly' || 'pbt'"), "job pbt: SUITE must be"),
        "no workflow_call": (esub("  workflow_call:\n    inputs:\n      suite:\n        type: string\n        required: true\n", ""), "e2e.yml triggers must be exactly"),
    }.items():
        extra_checks.append(f"e2e.yml: {name}")
        (d / "e2e.yml").write_text(text, encoding="utf-8")
        code, out = run_checker("--e2e", str(d / "e2e.yml"))
        if code == 0 or reason not in out:
            failed.append(f"e2e.yml: {name}")
            print(f"BYPASS or wrong refusal: e2e.yml {name}: exit {code}: {out[-400:]}")
    timers = d / "workflows"
    timers.mkdir()
    for name, trigger in {"a cron map": "on:\n  schedule:\n    - cron: \"17 2 * * *\"\n", "a trigger list": "on: [push, schedule]\n", "a quoted key": "\"on\":\n  \"schedule\":\n    - cron: \"47 3 * * 0\"\n"}.items():
        extra_checks.append(f"a schedule trigger: {name}")
        (timers / "other.yml").write_text(f"name: Other\n{trigger}jobs: {{}}\n", encoding="utf-8")
        code, out = run_checker("--workflows-dir", str(timers))
        if code == 0 or "other.yml must have no schedule trigger" not in out:
            failed.append(f"a schedule trigger: {name}")
            print(f"BYPASS or wrong refusal: a schedule trigger as {name}: exit {code}: {out[-400:]}")
    # G10: a scenario meta inside a block comment declares nothing.
    scenarios = d / "scenarios"
    scenarios.mkdir()
    (scenarios / "a.mjs").write_text('/*\nexport const meta = { id: "E2E-service-policy", suites: [] };\n*/\nexport const meta = { id: "E2E-other", suites: [] };\n', encoding="utf-8")
    code, out = run_checker("--scenarios-dir", str(scenarios), "--verify-ids", "E2E-service-policy")
    if code == 0:
        failed.append("scenario meta in a block comment")
        print("BYPASS: a meta in a block comment passed verify_ids")
    code, out = run_checker("--scenarios-dir", str(scenarios), "--verify-ids", "E2E-other")
    if code != 0:
        failed.append("real scenario meta not found")
        print(f"a real meta must be found: {out}")
if failed:
    sys.exit(1)
print(f"check_workflow.test: {len(mutations) + len(release_mutations) + len(script_mutations) + len(probe_mutations) + len(extra_checks)} bypasses all fail, known-good passes")
