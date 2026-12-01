import { mkdirSync, writeFileSync, existsSync } from "node:fs";
import { spawn } from "node:child_process";
import http from "node:http";
import https from "node:https";
import { join } from "node:path";
import { remoteSnapshotFindings } from "../native/assertions.mjs";
import { setupRealCatalog } from "../native/portal-setup.mjs";
import { tunnelHostname } from "../native/rendezvous.mjs";
import { SNAPSHOT_PATH, startSnapshotProxy } from "../native/snapshot-proxy.mjs";

// The real Linux policy server for the macOS, Windows and Linux native jobs (native-clients.yml). This scenario runs in
// the real-server job: it makes the throwaway catalog and key through the portal, exposes ONLY the policy snapshot
// (a filtering proxy, GET + the throwaway key) through a cloudflared quick tunnel, publishes the handshake file for the
// workflow to upload, then holds the stack up until the workflow writes `release` (the native jobs are done) or the hard
// deadline passes. It then checks that each native job really reached this server through the tunnel with the key, and
// writes result.json for the workflow to read. Run only by name (no suite).
//   E2E_REMOTE_DIR (required)  directory for handshake.json, release, result.json, cloudflared.pid
//   CLOUDFLARED                the verified cloudflared binary (cloudflared.mjs)
//   NATIVE_REMOTE_EXPECT       job labels that must have reached the server (default linux-x64,darwin-arm64,win32-x64)
//   NATIVE_REMOTE_DEADLINE_S   hard deadline for the whole wait (default 3600)
//   CLOUDFLARE_TUNNEL_TOKEN    with NATIVE_TUNNEL_HOSTNAME (both or neither): run a named tunnel (D33) to https://<hostname> instead of a
//                              quick tunnel; the user's tunnel routes that hostname to http://localhost:8787 (NAMED_TUNNEL_PORT).
//                              The tunnel's only route in the Cloudflare dashboard must be <NATIVE_TUNNEL_HOSTNAME> to
//                              http://localhost:8787, plus the catch-all 404: cloudflared serves every route the account lists, so
//                              any extra route would expose another loopback listener of the real stack on the runner. This
//                              scenario does not check the routes (security-10-5).
//   E2E_TUNNEL=stub            test seam: no tunnel, the proxy's own http address is the "tunnel" (local checks only)
export const meta = { id: "E2E-publishing-native-remote", title: "real policy server behind a Cloudflare tunnel (quick, or the named tunnel of D33) for the native jobs", suites: [], stack: "own" };

const NPM_PORT = 43111;

/// The loopback port the snapshot proxy listens on in named mode; the user's tunnel route (Service URL http://localhost:8787) points here.
export const NAMED_TUNNEL_PORT = 8787;

/// null for a quick tunnel; {token, hostname} for a named one. Exactly one of the two settings is a configuration error.
/// Unset and empty are the same (an unset repository secret or variable expands to ""). Messages never carry the token.
export function namedTunnel(env = process.env) {
  const token = (env.CLOUDFLARE_TUNNEL_TOKEN ?? "").trim();
  const hostname = tunnelHostname(env.NATIVE_TUNNEL_HOSTNAME);
  if (!token && !hostname) return null;
  if (!token || !hostname) {
    throw new Error(`the named tunnel needs both or neither: ${token ? "CLOUDFLARE_TUNNEL_TOKEN (secret) is set but NATIVE_TUNNEL_HOSTNAME (variable) is not" : "NATIVE_TUNNEL_HOSTNAME (variable) is set but CLOUDFLARE_TUNNEL_TOKEN (secret) is not"}`);
  }
  return { token, hostname };
}

/// namedTunnel, read once: the token then leaves this process's environment, so no child but cloudflared (TUNNEL_TOKEN) gets it (security-10-6).
export function takeNamedTunnel(env = process.env) {
  const named = namedTunnel(env);
  delete env.CLOUDFLARE_TUNNEL_TOKEN;
  return named;
}

// One cloudflared launch. Rejects with an error that carries the last output (`tail`) and the exit code (`code`).
function launchTunnel(proxyPort, dir, named) {
  return new Promise((resolve, reject) => {
    // A named tunnel gets its token only as TUNNEL_TOKEN (argv shows in process lists) and its routing from the account, so there is no --url.
    const { CLOUDFLARE_TUNNEL_TOKEN: _token, ...inherited } = process.env;
    const child = named
      ? spawn(process.env.CLOUDFLARED, ["tunnel", "--no-autoupdate", "--protocol", "http2", "run"], { stdio: ["ignore", "pipe", "pipe"], env: { ...inherited, TUNNEL_TOKEN: named.token } })
      : spawn(process.env.CLOUDFLARED, ["tunnel", "--no-autoupdate", "--protocol", "http2", "--url", `http://127.0.0.1:${proxyPort}`], { stdio: ["ignore", "pipe", "pipe"] });
    writeFileSync(join(dir, "cloudflared.pid"), `${child.pid}\n`);
    // The last ~40 lines (at most 8 KiB) of each stream, stdout's then stderr's, so a failure says why cloudflared stopped. The
    // streams are kept apart because the two pipes' chunks arrive in either order (on Windows a stderr line came in before the
    // stdout lines printed ahead of it), and in one combined tail the later stream's lines would push the other's last lines out.
    const tails = { stdout: "", stderr: "" };
    const fail = (message, code) => {
      const tail = `${tails.stdout}${tails.stderr}`;
      reject(Object.assign(new Error(`${message}\n--- cloudflared output (last lines) ---\n${tail}`), { tail, code }));
    };
    const timer = setTimeout(() => { child.kill(); fail("cloudflared printed no tunnel address in 90 s"); }, 90_000);
    const seen = (stream) => (chunk) => {
      let tail = `${tails[stream]}${chunk}`;
      if (named) tail = tail.split(named.token).join("***"); // the tail is the only place cloudflared's output can reach a log
      tails[stream] = tail.split("\n").slice(-41).join("\n").slice(-8192);
      const found = named ? /Registered tunnel connection/.test(chunk.toString()) && { 0: `https://${named.hostname}` } : chunk.toString().match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/);
      if (found) { clearTimeout(timer); resolve({ url: found[0], stop: () => child.kill() }); }
    };
    child.stdout.on("data", seen("stdout"));
    child.stderr.on("data", seen("stderr"));
    // "close", not "exit": by then the pipes are drained, so the last output is in the tail.
    child.on("close", (code) => { clearTimeout(timer); fail(`cloudflared exited ${code} before the tunnel was up`, code); });
  });
}

// Quick-tunnel provisioning is rate limited (HTTP 429 from the Tunnelstore); that, and only that, is retried.
const RETRY_WAITS_MS = [20_000, 40_000, 80_000, 160_000, 300_000, 300_000, 300_000]; // about 20 min; the native jobs wait up to 50 min
const isRateLimit = (error) => error.code === 1 && /quick tunnel provisioning failed with status 429/.test(error.tail ?? "");

// `sleep` and `log` are test seams: the retry waits and the retry log lines.
export async function openTunnel(proxyPort, dir, { sleep = (ms) => new Promise((r) => setTimeout(r, ms)), log = () => {}, named = namedTunnel() } = {}) {
  if (process.env.E2E_TUNNEL === "stub") return { url: `http://127.0.0.1:${proxyPort}`, stop() {} };
  if (named) return launchTunnel(proxyPort, dir, named); // no 429 retry: that is the quick tunnel's rate limit
  for (let attempt = 1; ; attempt++) {
    try {
      return await launchTunnel(proxyPort, dir, null);
    } catch (error) {
      if (!isRateLimit(error)) throw error;
      if (attempt > RETRY_WAITS_MS.length) { error.message += `\n(gave up after ${attempt} attempts)`; throw error; }
      log(`quick tunnel rate limited (429); retry ${attempt} of ${RETRY_WAITS_MS.length} in ${RETRY_WAITS_MS[attempt - 1] / 1000} s`);
      await sleep(RETRY_WAITS_MS[attempt - 1]);
    }
  }
}

const probe = (url, key, label) => new Promise((resolve) => {
  const lib = url.startsWith("https:") ? https : http;
  lib.get(`${url}${SNAPSHOT_PATH}`, { headers: { authorization: `Bearer ${key}`, "x-native-job": label } }, (res) => { res.resume(); resolve(res.statusCode); }).on("error", () => resolve(0));
});

export default async function nativeRemote(h) {
  const dir = process.env.E2E_REMOTE_DIR;
  h.expect(dir, "E2E_REMOTE_DIR names the handshake directory");
  mkdirSync(dir, { recursive: true });
  const labels = (process.env.NATIVE_REMOTE_EXPECT ?? "linux-x64,darwin-arm64,win32-x64").split(",");
  const deadline = Date.now() + Number(process.env.NATIVE_REMOTE_DEADLINE_S ?? 3600) * 1000;
  const result = (ok, message) => writeFileSync(join(dir, "result.json"), `${JSON.stringify({ ok, message })}\n`);
  let proxy, tunnel;
  try {
    const named = takeNamedTunnel(); // a half-configured named tunnel fails here, before the stack is built
    const catalog = await setupRealCatalog(h, { npmPort: NPM_PORT, keyName: "native-remote-service" });
    proxy = await startSnapshotProxy({
      key: catalog.key, labels, ...(named && { port: NAMED_TUNNEL_PORT }),
      forward: async (authorization) => {
        const answer = await h.request("https://sync.e2e.test/api/v1/policy/snapshot", { headers: { authorization } });
        return { status: answer.status, contentType: answer.headers["content-type"], body: answer.bytes };
      },
    });
    tunnel = await openTunnel(proxy.port, dir, { log: h.log, named });
    await h.waitFor("the tunnel answers the snapshot probe with the key", async () => (await probe(tunnel.url, catalog.key, "linux-server")) === 200, { timeout: 120_000, every: 3_000 });
    writeFileSync(join(dir, "handshake.json"), `${JSON.stringify({ status: "ready", url: tunnel.url, key: catalog.key, npmId: catalog.npmId, pypiId: catalog.pypiId, npmPort: NPM_PORT, hiddenName: catalog.hiddenName })}\n`, { mode: 0o600 });
    h.log("handshake written; waiting for the native jobs to finish");
    while (!existsSync(join(dir, "release")) && Date.now() < deadline) await h.sleep(2_000);
    const released = existsSync(join(dir, "release"));
    const findings = remoteSnapshotFindings({ entries: proxy.log, labels });
    const refused = proxy.log.filter((e) => e.status === 404 || e.status === 401).length;
    h.log(`snapshot requests seen: ${proxy.log.length} (${refused} refused); released=${released}`);
    h.expect(released, "the workflow released the scenario before the hard deadline");
    // On a failure, who the proxy saw (no keys): label, via (the job a derived key belongs to), address and answer.
    if (findings.length) h.log(`proxy entries: ${JSON.stringify(proxy.log.map(({ label, via, cfIp, status, keyOk }) => ({ label, via, cfIp, status, keyOk })))}`);
    h.expect(findings.length === 0, `every native job reached the real server through the tunnel with the throwaway key: ${findings.join("; ")}`);
    result(true, `${labels.length} native jobs reached the real server; ${proxy.log.length} snapshot requests`);
  } catch (error) {
    result(false, error.message);
    throw error;
  } finally {
    tunnel?.stop();
    await proxy?.close();
  }
}
