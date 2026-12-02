// The gateway's DNS resolver depends on the container engine: Docker's embedded DNS is 127.0.0.11, Podman's (netavark/aardvark)
// answers on the network's gateway address. Hosted runners run Docker Engine; the harness had only the Podman value, so nginx's
// upstream names (firewall-1 ...) never resolved and fw1's TLS handshake timed out (hosted linux-managed run 42214231528).
// node tests/e2e/native/harness-engine.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CA_MIN_REMAINING_SECONDS, caFixtureStaleReason, certExpiresWithin, resolverFor } from "../harness/stack.mjs";

assert.equal(resolverFor({ versionText: "podman version 5.4.2", net: "11.220.0" }), "11.220.0.1");
assert.equal(resolverFor({ versionText: "Docker version 28.0.4, build b8034c0", net: "11.220.0" }), "127.0.0.11");
assert.equal(resolverFor({ versionText: "Docker version 29.9.2, build x", net: "11.221.0" }), "127.0.0.11");
assert.equal(resolverFor({ versionText: "", net: "11.220.0" }), "127.0.0.11", "an unknown engine is treated as Docker");
assert.equal(resolverFor({ versionText: "Docker version 28", net: "11.220.0", override: "10.0.0.53" }), "10.0.0.53", "E2E_RESOLVER wins");
// The gateway configuration still takes its resolver from the placeholder the harness fills in.
assert.match(readFileSync(new URL("../compose/gateway-nginx.conf", import.meta.url), "utf8"), /resolver E2E_RESOLVER/);
// Each TLS tunnel holds four nginx connections (443 in, relay out, relay in, upstream); the pollers hold ~128 tunnels, and a 512-connection
// gateway reset a live portal POST (Release run 46252300520). The warning must also stay visible in the collected log.
const conf = readFileSync(new URL("../compose/gateway-nginx.conf", import.meta.url), "utf8");
const connections = Number(/worker_connections\s+(\d+);/.exec(conf)?.[1]);
assert.ok(connections >= 4096, `worker_connections ${connections} must be at least 4096`);
assert.ok(Number(/worker_rlimit_nofile\s+(\d+);/.exec(conf)?.[1]) >= 2 * connections, "worker_rlimit_nofile must be at least twice worker_connections");
assert.match(conf, /^error_log\s+\/dev\/stderr\s+(warn|notice|info|debug);/m, "error_log must reach stderr at warn or lower");

// make-ca.sh issues 7-day certificates; a kept work directory must not reuse expired (or soon expiring) ones.
const fresh = { exists: true, stamp: "abc", sourceHash: "abc", expiring: false };
assert.equal(caFixtureStaleReason(fresh), null, "a present, current, unexpired CA is reused");
assert.match(caFixtureStaleReason({ ...fresh, exists: false }), /missing/);
assert.match(caFixtureStaleReason({ ...fresh, stamp: "old" }), /make-ca\.sh changed/);
assert.match(caFixtureStaleReason({ ...fresh, expiring: true }), /expir/);
assert.ok(CA_MIN_REMAINING_SECONDS >= 3 * 3600, "the margin covers the longest CI job (180 minutes)");
// certExpiresWithin asks openssl about a real certificate: a 1-day certificate is fine for an hour, not for two days.
const scratch = mkdtempSync(join(process.env.TMPDIR ?? tmpdir(), "ca-expiry-"));
try {
  const made = spawnSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
    "-subj", "/CN=expiry-probe", "-keyout", join(scratch, "k.pem"), "-out", join(scratch, "c.pem")], { encoding: "utf8" });
  assert.equal(made.status, 0, made.stderr);
  assert.equal(certExpiresWithin(join(scratch, "c.pem"), 3600), false);
  assert.equal(certExpiresWithin(join(scratch, "c.pem"), 2 * 86400), true);
  assert.equal(certExpiresWithin(join(scratch, "absent.pem"), 1), true, "an unreadable certificate counts as expiring");
} finally { rmSync(scratch, { recursive: true, force: true }); }
console.log("harness-engine.test: ok");
