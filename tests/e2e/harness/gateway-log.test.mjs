// Run: node --test tests/e2e/harness/gateway-log.test.mjs
// A gateway that ran out of nginx connections resets live tunnels (Release run 46252300520); the harness must fail the scenario.
import assert from "node:assert/strict";
import test from "node:test";
import { gatewayLogProblem } from "./stack.mjs";

test("a worker_connections warning is a problem that names the cause", () => {
  const log = "gateway-1 | 2026/11/29 [warn] 7#7: 512 worker_connections are not enough, reusing connections\n";
  assert.match(gatewayLogProblem(log), /worker_connections are not enough/);
  assert.match(gatewayLogProblem(log), /worker_connections/);
});

test("an ordinary gateway log is clean", () => {
  assert.equal(gatewayLogProblem("gateway-1 | 11.220.0.9 [29/Nov] \"GET /\" 200\n"), null);
  assert.equal(gatewayLogProblem(""), null);
});
