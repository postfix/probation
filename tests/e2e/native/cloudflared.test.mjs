// The pinned cloudflared: official URL for the pinned version only, SHA-256 checked before it can run.
// NATIVE_TEST_SCRATCH=<disk dir> node tests/e2e/native/cloudflared.test.mjs
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import http from "node:http";
import { openTunnel } from "../scenarios/publishing-native-remote.mjs";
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
// A cloudflared that dies before the tunnel is up: the rejection carries the tail of what it printed (bounded), after the old message.
if (process.platform !== "win32") {
  const sdir = mkdtempSync(join(scratch, "cf-tail-"));
  const stub = join(sdir, "cloudflared");
  writeFileSync(stub, `#!/bin/sh\ni=1\nwhile [ $i -le 100 ]; do echo "filler line $i"; i=$((i+1)); done\necho "ERR failed to dial edge: boom-recognisable" >&2\nexit 1\n`, { mode: 0o755 });
  const previous = process.env.CLOUDFLARED;
  process.env.CLOUDFLARED = stub;
  const err = await openTunnel(1, sdir).catch((e) => e);
  if (previous === undefined) delete process.env.CLOUDFLARED; else process.env.CLOUDFLARED = previous;
  assert.match(err.message, /^cloudflared exited 1 before the tunnel was up/, "the old message stays the prefix");
  assert.match(err.message, /boom-recognisable/, "the last output line reaches the error");
  assert.match(err.message, /filler line 100/, "the lines before it too");
  assert.doesNotMatch(err.message, /filler line 1\n/, "only the last ~40 lines are kept");
  assert.ok(err.message.length < 9000, "the tail is bounded");
  rmSync(sdir, { recursive: true, force: true });
}
console.log("cloudflared.test: ok");
