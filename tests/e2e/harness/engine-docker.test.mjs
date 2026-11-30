// Run: node --test tests/e2e/harness/engine-docker.test.mjs
// Release run 46138969710: on Docker every check of the firewall-1 decision log came back empty from E2E-012 on.
// `docker compose build` labels the image it builds for firewall-1 with com.docker.compose.project and
// com.docker.compose.service=firewall-1, and a container `docker run` starts from that image (an `ops.firewall()`
// extra) inherits them. `docker rm` has no -t, so `removeExtras()` never removed E2E-006's extra, and the
// newest container with firewall-1's labels, the extra, was read as firewall-1. A fake `docker` here keeps
// Docker's behaviour for exactly these points: label inheritance is in the state, `rm` rejects -t.
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after } from "node:test";
import { ops } from "./ops.mjs";
import { Stack } from "./stack.mjs";

const FAKE = `#!/usr/bin/env node
const { readFileSync, writeFileSync } = require("node:fs");
const state = process.env.FAKE_DOCKER_STATE;
const containers = JSON.parse(readFileSync(state, "utf8"));
const save = () => writeFileSync(state, JSON.stringify(containers));
const [cmd, ...rest] = process.argv.slice(2);
const flags = rest.filter((a) => a.startsWith("-"));
const fail = (m) => { process.stderr.write(m + "\\n"); process.exit(125); };
if (cmd === "--version") { console.log("Docker version 29.1.0, build fake"); process.exit(0); }
if (cmd === "ps") {
  const all = rest.includes("-a") || rest.includes("-aq");
  const filters = rest.flatMap((a, i) => (rest[i - 1] === "--filter" ? [a.replace(/^label=/, "")] : []));
  const match = (c) => (all || c.running) && filters.every((f) => {
    const [k, ...v] = f.split("=");
    return v.length ? c.labels[k] === v.join("=") : k in c.labels;
  });
  // Docker lists the newest first.
  console.log(containers.filter(match).reverse().map((c) => c.id).join("\\n"));
  process.exit(0);
}
if (cmd === "rm") {
  for (const f of flags) if (!["-f", "--force", "-v", "--volumes"].includes(f)) fail("unknown shorthand flag: '" + f.slice(1, 2) + "' in " + f);
  const ids = rest.filter((a) => !a.startsWith("-"));
  for (const id of ids) if (containers.find((c) => c.id === id)?.running && !flags.includes("-f")) fail("container is running");
  writeFileSync(state, JSON.stringify(containers.filter((c) => !ids.includes(c.id))));
  process.exit(0);
}
if (cmd === "stop") {
  const ids = rest.filter((a, i) => !a.startsWith("-") && rest[i - 1] !== "-t");
  for (const c of containers) if (ids.includes(c.id)) c.running = false;
  save();
  process.exit(0);
}
if (cmd === "inspect") { console.log(JSON.stringify(rest.map(() => ({ Mounts: [] })))); process.exit(0); }
if (cmd === "volume") process.exit(0);
fail("fake docker: no " + cmd);
`;

const dirs = [];
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

function fakeDocker() {
  const dir = mkdtempSync(join(tmpdir(), "fake-docker-"));
  dirs.push(dir);
  const bin = join(dir, "docker");
  writeFileSync(bin, FAKE);
  chmodSync(bin, 0o755);
  const project = "probation-e2e";
  const service = { "com.docker.compose.project": project, "com.docker.compose.service": "firewall-1" };
  const state = join(dir, "state.json");
  writeFileSync(state, JSON.stringify([
    { id: "aaaaaaaaaaaa", running: true, labels: { ...service, "com.docker.compose.oneoff": "False" } },
    // Started later by ops.firewall() from localhost/probation:e2e: the image's compose labels plus its own.
    { id: "bbbbbbbbbbbb", running: true, labels: { ...service, "e2e.extra": project } },
  ]));
  process.env.FAKE_DOCKER_STATE = state;
  process.env.E2E_ENGINE = bin;
  const stack = new Stack({ project, work: dir });
  return { stack, ids: () => JSON.parse(readFileSync(state, "utf8")).map((c) => c.id) };
}

test("a compose service's container is its own, not an extra started from the image compose built", () => {
  const { stack } = fakeDocker();
  assert.equal(stack.container("firewall-1"), "aaaaaaaaaaaa");
  assert.equal(ops({ stack, log() {} }).id("firewall-1"), "aaaaaaaaaaaa");
});

test("removeExtras removes the extras on Docker", () => {
  const { stack, ids } = fakeDocker();
  ops({ stack, log() {} }).removeExtras();
  assert.deepEqual(ids(), ["aaaaaaaaaaaa"]);
});
