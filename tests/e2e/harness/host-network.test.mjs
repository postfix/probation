// Run: node --test tests/e2e/harness/host-network.test.mjs
// settleHostNetwork waits out tentative IPv6 addresses (Chromium turns the DAD-done RTM_NEWADDR into ERR_NETWORK_CHANGED).
import assert from "node:assert/strict";
import test from "node:test";
import { harnessEventsLine, settleHostNetwork } from "./stack.mjs";

const TENTATIVE = "12: veth1    inet6 fe80::1/64 scope link tentative \\ valid_lft forever";
const opts = (outputs, extra = {}) => {
  let calls = 0;
  const run = () => ({ status: 0, stdout: outputs[Math.min(calls++, outputs.length - 1)] });
  return { run, every: 1, timeout: 1000, settles: [], calls: () => calls, ...extra };
};

test("waits while tentative addresses exist, returns once none, and records the wait", async () => {
  const o = opts([TENTATIVE, TENTATIVE, ""]);
  await settleHostNetwork(o);
  assert.equal(o.calls(), 3);
  assert.equal(o.settles.length, 1);
  assert.match(o.settles[0].addresses, /fe80::1/);
  assert.equal(typeof o.settles[0].waitedMs, "number");
});

test("is instant and records nothing when nothing is tentative", async () => {
  const o = opts([""]);
  await settleHostNetwork(o);
  assert.equal(o.calls(), 1);
  assert.equal(o.settles.length, 0);
});

test("is instant when ip is missing or fails", async () => {
  for (const result of [{ status: 1, stdout: TENTATIVE }, { error: new Error("ENOENT"), status: null, stdout: "" }]) {
    const o = opts([""], { run: () => result });
    await settleHostNetwork(o);
    assert.equal(o.settles.length, 0);
  }
});

test("a timeout is a named harness setup error with the tentative addresses", async () => {
  const o = opts([TENTATIVE], { timeout: 20 });
  await assert.rejects(settleHostNetwork(o), (err) => /harness setup: host network did not settle/.test(err.message) && /fe80::1/.test(err.message));
});

test("the summary line reports host-network settles", () => {
  const line = harnessEventsLine({ upRetries: [], netResends: 2, purgedDnsRecords: [], hostNetworkSettles: [{ waitedMs: 5, addresses: "x" }] });
  assert.match(line, /1 host-network settles/);
  assert.match(line, /0 stack-up retries.*2 idempotent resends, 0 stale DNS records removed/);
});

test("an ERR_NETWORK_CHANGED failure dumps ip addresses next to the logs; other failures do not", async () => {
  const { mkdtempSync, existsSync, readFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { dumpAddrOnNetworkChanged } = await import("./stack.mjs");
  const base = mkdtempSync(join(tmpdir(), "ipdump-"));
  try {
    dumpAddrOnNetworkChanged(new Error("page.goto: net::ERR_TIMED_OUT"), join(base, "a"), () => ({ stdout: "x" }));
    assert.ok(!existsSync(join(base, "a")));
    dumpAddrOnNetworkChanged(new Error("page.goto: net::ERR_NETWORK_CHANGED at /signup"), join(base, "b"), () => ({ stdout: "2: eth0 inet 10.0.0.1/24\n" }));
    assert.match(readFileSync(join(base, "b", "ip-addr.txt"), "utf8"), /eth0/);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
