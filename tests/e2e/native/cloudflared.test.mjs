// The pinned cloudflared: official URL for the pinned version only, SHA-256 checked before it can run.
// NATIVE_TEST_SCRATCH=<disk dir> node tests/e2e/native/cloudflared.test.mjs
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import http from "node:http";
import { NAMED_TUNNEL_PORT, openTunnel, takeNamedTunnel } from "../scenarios/publishing-native-remote.mjs";
import { defaultDownload, downloadUrl, installVerified, loadPin, redirectAllowed, sha256Of } from "./cloudflared.mjs";

const scratch = process.env.NATIVE_TEST_SCRATCH;
assert(scratch, "set NATIVE_TEST_SCRATCH");
const pin = loadPin();
assert.match(pin.version, /^\d{4}\.\d+\.\d+$/, "an exact release, not latest");
assert.match(pin.sha256, /^[0-9a-f]{64}$/);
assert.equal(pin.asset, "cloudflared-linux-amd64");
assert.equal(downloadUrl(pin), `https://github.com/cloudflare/cloudflared/releases/download/${pin.version}/cloudflared-linux-amd64`, "the official release URL of that version");
for (const bad of [{ version: "latest", asset: pin.asset }, { version: "2026.10", asset: pin.asset }, { version: pin.version, asset: "cloudflared-linux-amd64.deb" },
  { version: pin.version, asset: "../x" }, { version: `${pin.version}/../../evil`, asset: pin.asset }]) {
  assert.throws(() => downloadUrl(bad), /official|version|asset/, JSON.stringify(bad));
}
// Redirects stay on GitHub's own hosts over https.
for (const ok of ["https://github.com/cloudflare/cloudflared/releases/download/x/y", "https://objects.githubusercontent.com/a", "https://release-assets.githubusercontent.com/a"]) assert.ok(redirectAllowed(ok), ok);
for (const bad of ["http://github.com/x", "https://evil.example/x", "https://github.com.evil.example/x", "https://githubusercontent.com.evil.example/x", "https://user@github.com/x", "not a url"]) assert.ok(!redirectAllowed(bad), bad);

const bytes = Buffer.from("pretend cloudflared binary");
assert.equal(sha256Of(bytes), createHash("sha256").update(bytes).digest("hex"));
const dir = mkdtempSync(join(scratch, "cf-"));
// A matching download is installed executable; the checksum is verified before the file gets its name or mode.
const dest = join(dir, "cloudflared");
await installVerified({ url: "https://github.com/x", expected: sha256Of(bytes), dest, download: async () => bytes });
assert.deepEqual(readFileSync(dest), bytes);
assert.ok(process.platform === "win32" || (statSync(dest).mode & 0o100), "executable after verification"); // Windows has no mode bit; the call count stays equal on every platform
// A different file is refused, never written under the final name, and any older file there is removed.
const dest2 = join(dir, "other");
writeFileSync(dest2, "stale");
await assert.rejects(installVerified({ url: "https://github.com/x", expected: sha256Of(bytes), dest: dest2, download: async () => Buffer.from("tampered") }), /checksum/);
assert.ok(!existsSync(dest2), "nothing is left under the final name");
assert.ok(!existsSync(`${dest2}.part`), "nor a partial file");
await assert.rejects(installVerified({ url: "https://github.com/x", expected: "0".repeat(63), dest: join(dir, "z"), download: async () => bytes }), /expected/);
rmSync(dir, { recursive: true, force: true });

// F3: a stalled server is cut off, and a redirect without a Location header is a clean rejection (not an uncaught throw).
{
  const sockets = new Set();
  const server = http.createServer((req, res) => {
    if (req.url === "/stall") return; // never answers
    if (req.url === "/stall-body") { res.writeHead(200, { "content-length": "100" }); res.write("x"); return; }
    if (req.url === "/no-location") { res.writeHead(302); return res.end(); }
    res.writeHead(200); res.end("ok");
  });
  server.on("connection", (s) => { sockets.add(s); s.on("close", () => sockets.delete(s)); });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const url = (p) => `http://127.0.0.1:${server.address().port}${p}`;
  const opts = { get: http.get, timeoutMs: 300 };
  const uncaught = []; const onUncaught = (e) => uncaught.push(e); process.on("uncaughtException", onUncaught);
  await assert.rejects(defaultDownload(url("/stall"), opts), /timed out/);
  await assert.rejects(defaultDownload(url("/stall-body"), opts), /timed out|aborted|reset/i);
  await assert.rejects(defaultDownload(url("/no-location"), opts), /Location/);
  assert.deepEqual(Buffer.from(await defaultDownload(url("/ok"), opts)), Buffer.from("ok"), "a normal download still works");
  await new Promise((r) => setTimeout(r, 100));
  process.off("uncaughtException", onUncaught);
  assert.deepEqual(uncaught, [], "nothing escaped as an uncaught exception");
  for (const s of sockets) s.destroy();
  await new Promise((r) => server.close(r));
}
// openTunnel with a portable stub: CLOUDFLARED is node itself and NODE_OPTIONS=--require <stub.cjs> makes node run the stub
// (print, keep state, exit) before it treats `tunnel` as a script, so the same code runs on Linux, macOS and Windows.
const tunnelWith = async (sdir, stubSource, extra = {}, env = {}) => {
  const stub = join(sdir, "stub.cjs");
  writeFileSync(stub, stubSource);
  const saved = Object.fromEntries(["CLOUDFLARED", "NODE_OPTIONS", "CLOUDFLARE_TUNNEL_TOKEN", "NATIVE_TUNNEL_HOSTNAME", "TUNNEL_TOKEN"].map((k) => [k, process.env[k]]));
  for (const k of ["CLOUDFLARE_TUNNEL_TOKEN", "NATIVE_TUNNEL_HOSTNAME", "TUNNEL_TOKEN"]) delete process.env[k];
  Object.assign(process.env, env);
  process.env.CLOUDFLARED = process.execPath;
  process.env.NODE_OPTIONS = `--require ${JSON.stringify(stub)}`;
  const delays = []; const logs = [];
  try {
    const out = await openTunnel(1, sdir, { sleep: async (ms) => { delays.push(ms); }, log: (m) => logs.push(m), ...extra }).then((tunnel) => ({ tunnel }), (err) => ({ err }));
    return { ...out, delays, logs };
  } finally {
    for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
};
// Stub prologue: `calls` counts the launches in a file; say() writes synchronously (a piped stdout is async on Windows).
const prologue = (sdir) => `const fs = require("fs"); const st = ${JSON.stringify(join(sdir, "calls"))};
const calls = (fs.existsSync(st) ? Number(fs.readFileSync(st, "utf8")) : 0) + 1; fs.writeFileSync(st, String(calls));
const say = (fd, t) => fs.writeSync(fd, t + "\\n");\n`;
const RATE_LINE = `say(2, "2026-12-01T00:00:00Z ERR quick tunnel provisioning failed with status 429: [10000] Tunnelstore request failed");`;
const RATE = `${RATE_LINE} process.exit(1);`;
const callsOf = (sdir) => Number(readFileSync(join(sdir, "calls"), "utf8"));

// A cloudflared that dies before the tunnel is up: the rejection carries the tail of what it printed (bounded), after the old message.
{
  const sdir = mkdtempSync(join(scratch, "cf-tail-"));
  const { err } = await tunnelWith(sdir, `${prologue(sdir)}for (let i = 1; i <= 100; i++) say(1, "filler line " + i); say(2, "ERR failed to dial edge: boom-recognisable"); process.exit(1);`);
  assert.match(err.message, /^cloudflared exited 1 before the tunnel was up/, "the old message stays the prefix");
  assert.match(err.message, /boom-recognisable/, "the last output line reaches the error");
  assert.match(err.message, /filler line 100/, "the lines before it too");
  assert.doesNotMatch(err.message, /filler line 1\r?\n/, "only the last ~40 lines are kept");
  assert.ok(err.message.length < 9000, "the tail is bounded");
  rmSync(sdir, { recursive: true, force: true });
}
// stdout and stderr are two pipes whose chunks arrive in either order: on Windows the stderr line above came in before the stdout lines
// printed ahead of it, and those then pushed it out of a combined tail (Native package clients 46722846520, win32 job 142912671801).
// Printing it first makes that order the usual one here too; stdout's lines arriving later must not push stderr's last line out.
{
  const sdir = mkdtempSync(join(scratch, "cf-order-"));
  const { err } = await tunnelWith(sdir, `${prologue(sdir)}say(2, "ERR failed to dial edge: boom-first"); for (let i = 1; i <= 100; i++) say(1, "filler line " + i); process.exit(1);`);
  assert.match(err.message, /boom-first/, "the stderr line survives the stdout lines that arrive after it");
  assert.match(err.message, /filler line 100/, "and stdout's last line is kept too");
  assert.doesNotMatch(err.message, /filler line 1\r?\n/, "each stream keeps only its last ~40 lines");
  rmSync(sdir, { recursive: true, force: true });
}
// A 429 from quick-tunnel provisioning is retried with a growing wait; any other failure is not.
{
  const sdir = mkdtempSync(join(scratch, "cf-retry-"));
  const ok = `say(1, "INF +-----+ https://rate-ok-1.trycloudflare.com"); setInterval(() => {}, 1000);`;
  // 429 on the first 2 calls, then a tunnel: resolved after 2 retries, waits 20 s and 40 s, each retry logged with its attempt number.
  const won = await tunnelWith(sdir, `${prologue(sdir)}if (calls <= 2) { ${RATE} } ${ok}`);
  won.tunnel?.stop();
  assert.equal(won.tunnel?.url, "https://rate-ok-1.trycloudflare.com", `resolved: ${won.err?.message}`);
  assert.equal(callsOf(sdir), 3, "two failures and one success");
  assert.deepEqual(won.delays, [20_000, 40_000], "bounded growing backoff");
  assert.match(won.logs.join("\n"), /retry 1\b.*\n.*retry 2\b/s, "each retry is logged with its attempt number");
  // 429 on the first 4 calls, then a tunnel: the 5th launch succeeds (release 46675383540 gave up after 4 attempts).
  rmSync(join(sdir, "calls"));
  const late = await tunnelWith(sdir, `${prologue(sdir)}if (calls <= 4) { ${RATE} } ${ok}`);
  late.tunnel?.stop();
  assert.equal(late.tunnel?.url, "https://rate-ok-1.trycloudflare.com", `resolved on the 5th attempt: ${late.err?.message}`);
  assert.equal(callsOf(sdir), 5, "four failures and one success");
  assert.deepEqual(late.delays, [20_000, 40_000, 80_000, 160_000]);
  // 429 on every call: gives up after 7 retries (8 launches) and says how many attempts were made, keeping the old prefix and the tail.
  rmSync(join(sdir, "calls"));
  const lost = await tunnelWith(sdir, `${prologue(sdir)}${RATE}`);
  assert.equal(callsOf(sdir), 8, "the first launch plus 7 retries");
  assert.deepEqual(lost.delays, [20_000, 40_000, 80_000, 160_000, 300_000, 300_000, 300_000]);
  assert.match(lost.err.message, /^cloudflared exited 1 before the tunnel was up/, "old prefix");
  assert.match(lost.err.message, /status 429/, "the tail");
  assert.match(lost.err.message, /8 attempts/, "the attempt count");
  // Any other output fails at once, with no wait.
  rmSync(join(sdir, "calls"));
  const other = await tunnelWith(sdir, `${prologue(sdir)}say(2, "ERR failed to dial edge: boom"); process.exit(1);`);
  assert.equal(callsOf(sdir), 1, "no retry for another failure");
  assert.deepEqual(other.delays, []);
  assert.match(other.err.message, /^cloudflared exited 1 before the tunnel was up/);
  // A 429 line with another exit code is not the rate limit either.
  rmSync(join(sdir, "calls"));
  const code2 = await tunnelWith(sdir, `${prologue(sdir)}${RATE_LINE} process.exit(2);`);
  assert.equal(callsOf(sdir), 1, "exit code 2 is not retried");
  assert.match(code2.err.message, /exited 2/);
  rmSync(sdir, { recursive: true, force: true });
}
// The named tunnel (D33): with CLOUDFLARE_TUNNEL_TOKEN and NATIVE_TUNNEL_HOSTNAME both set, `cloudflared tunnel run` gets the token through
// TUNNEL_TOKEN only, the handshake URL is https://<hostname>, and a failure's tail never shows the token. The quick tunnel above is untouched.
{
  const sdir = mkdtempSync(join(scratch, "cf-named-"));
  const token = `eyJhIjoiTEVBSy1NRSIsInQiOiJ0b2tlbi1zZWNyZXQi${"x".repeat(24)}`;
  const named = { CLOUDFLARE_TUNNEL_TOKEN: token, NATIVE_TUNNEL_HOSTNAME: "e2e.example.com" };
  assert.equal(NAMED_TUNNEL_PORT, 8787, "the port the user's tunnel route points at (docs cite it)");
  const record = `fs.writeFileSync(${JSON.stringify(join(sdir, "seen.json"))}, JSON.stringify({ argv: process.argv.slice(1).map((a, i) => (i === 0 ? "tunnel" : a)), tunnelToken: process.env.TUNNEL_TOKEN ?? null, legacy: process.env.CLOUDFLARE_TUNNEL_TOKEN ?? null }));`;
  const seenOf = () => JSON.parse(readFileSync(join(sdir, "seen.json"), "utf8"));
  // Success: the registered-connection line is the ready signal; no retry wait, one launch.
  const up = await tunnelWith(sdir, `${prologue(sdir)}${record} say(2, "INF Registered tunnel connection connIndex=0 location=fra01 protocol=http2"); setInterval(() => {}, 1000);`, {}, named);
  up.tunnel?.stop();
  assert.equal(up.tunnel?.url, "https://e2e.example.com", `resolved: ${up.err?.message}`);
  assert.equal(callsOf(sdir), 1);
  assert.deepEqual(up.delays, []);
  const seen = seenOf();
  assert.equal(seen.tunnelToken, token, "the token reaches cloudflared in TUNNEL_TOKEN");
  assert.equal(seen.legacy, null, "and under no other name");
  assert.deepEqual(seen.argv.slice(0, 4), ["tunnel", "--no-autoupdate", "--protocol", "http2"]);
  assert.equal(seen.argv.at(-1), "run", "the named tunnel runs by token, with no --url");
  assert.ok(!seen.argv.some((a) => a.includes(token) || a === "--token" || a === "--url"), "the token is never in argv");
  assert.ok(!up.logs.join("\n").includes(token), "nor in the log");
  // security-10-6: the scenario reads the settings once, and the token then leaves its environment, so no child but cloudflared gets it.
  const taken = { ...named };
  assert.deepEqual(takeNamedTunnel(taken), { token, hostname: "e2e.example.com" }, "takeNamedTunnel returns the settings");
  assert.ok(!("CLOUDFLARE_TUNNEL_TOKEN" in taken), "and removes the token from the environment it read");
  assert.equal(takeNamedTunnel({}), null, "no tunnel configured: the quick tunnel");
  assert.throws(() => takeNamedTunnel({ CLOUDFLARE_TUNNEL_TOKEN: token }), /both or neither/);
  const scenarioText = readFileSync(fileURLToPath(new URL("../scenarios/publishing-native-remote.mjs", import.meta.url)), "utf8");
  assert.ok(scenarioText.includes("takeNamedTunnel()") && scenarioText.indexOf("takeNamedTunnel()") < scenarioText.indexOf("setupRealCatalog(h"), "the token is taken out of the environment before the stack is built");
  assert.match(scenarioText, /openTunnel\(proxy\.port, dir, \{ log: h\.log, named \}\)/, "and handed to openTunnel");
  // openTunnel takes the already-read settings, so the token need not be in process.env.
  const handed = await tunnelWith(sdir, `${prologue(sdir)}${record} say(2, "INF Registered tunnel connection connIndex=0"); setInterval(() => {}, 1000);`, { named: { token, hostname: "e2e.example.com" } }, {});
  handed.tunnel?.stop();
  assert.equal(handed.tunnel?.url, "https://e2e.example.com", `resolved: ${handed.err?.message}`);
  assert.equal(seenOf().tunnelToken, token, "a handed-over token reaches cloudflared in TUNNEL_TOKEN with none in the environment");
  assert.equal(seenOf().legacy, null);
  // A failure that echoes the token: the token is redacted from the tail, the rest stays, and a 429 line is not retried here.
  rmSync(join(sdir, "calls"));
  const failed = await tunnelWith(sdir, `${prologue(sdir)}say(2, "ERR bad token ${token} status 429"); say(2, "ERR quick tunnel provisioning failed with status 429"); process.exit(1);`, {}, named);
  assert.match(failed.err.message, /^cloudflared exited 1 before the tunnel was up/);
  assert.ok(!failed.err.message.includes(token), "the token is not in the failure tail");
  assert.match(failed.err.message, /bad token \*\*\* status 429/, "the redaction leaves the rest of the line");
  assert.equal(callsOf(sdir), 1, "named mode has no quick-tunnel retry");
  assert.deepEqual(failed.delays, []);
  // One of the two alone fails before anything is launched, naming what is missing and never the token.
  rmSync(join(sdir, "calls"));
  const onlyToken = await tunnelWith(sdir, `${prologue(sdir)}process.exit(0);`, {}, { CLOUDFLARE_TUNNEL_TOKEN: token });
  assert.match(onlyToken.err.message, /NATIVE_TUNNEL_HOSTNAME/);
  assert.match(onlyToken.err.message, /both or neither/);
  assert.ok(!onlyToken.err.message.includes(token));
  const onlyHost = await tunnelWith(sdir, `${prologue(sdir)}process.exit(0);`, {}, { NATIVE_TUNNEL_HOSTNAME: "e2e.example.com" });
  assert.match(onlyHost.err.message, /CLOUDFLARE_TUNNEL_TOKEN/);
  assert.match(onlyHost.err.message, /both or neither/);
  const badHost = await tunnelWith(sdir, `${prologue(sdir)}process.exit(0);`, {}, { ...named, NATIVE_TUNNEL_HOSTNAME: "https://e2e.example.com/x" });
  assert.match(badHost.err.message, /NATIVE_TUNNEL_HOSTNAME must be a bare lowercase hostname/);
  assert.ok(!badHost.err.message.includes(token));
  assert.ok(!existsSync(join(sdir, "calls")), "cloudflared was not launched for any of them");
  // Neither set (or both empty, which is what an unset repository variable and secret expand to): the quick tunnel, as before.
  for (const empty of [{}, { CLOUDFLARE_TUNNEL_TOKEN: "", NATIVE_TUNNEL_HOSTNAME: "" }]) {
    const quick = await tunnelWith(sdir, `${prologue(sdir)}${record} say(1, "INF https://quick-1.trycloudflare.com"); setInterval(() => {}, 1000);`, {}, empty);
    quick.tunnel?.stop();
    assert.equal(quick.tunnel?.url, "https://quick-1.trycloudflare.com", `resolved: ${quick.err?.message}`);
    assert.deepEqual(seenOf().argv, ["tunnel", "--no-autoupdate", "--protocol", "http2", "--url", "http://127.0.0.1:1"], "the quick tunnel's command line is unchanged");
    assert.equal(seenOf().tunnelToken, null);
    rmSync(join(sdir, "calls"));
  }
  rmSync(sdir, { recursive: true, force: true });
}
console.log("cloudflared.test: ok");
