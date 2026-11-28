// Run: node --test tests/e2e/harness/stack-dns.test.mjs
// purgeStaleDns removes stale aardvark-dns records of the stack's own project (any name) and of `probation-*`, never another project's.
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { Stack } from "./stack.mjs";

function setup(project, files) {
  const base = mkdtempSync(join(process.env.TMPDIR ?? ".", "dns-"));
  const bin = join(base, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "podman"), "#!/bin/sh\nexit 0\n"); // no live networks, no graph root
  chmodSync(join(bin, "podman"), 0o755);
  const dir = join(base, "run/containers/networks/aardvark-dns");
  mkdirSync(dir, { recursive: true });
  for (const f of files) {
    writeFileSync(join(dir, f), "10.89.0.2 a\n");
    utimesSync(join(dir, f), new Date(Date.now() - 3600_000), new Date(Date.now() - 3600_000));
  }
  const stack = Object.create(Stack.prototype);
  Object.assign(stack, { engine: "podman", project });
  const saved = { ...process.env };
  Object.assign(process.env, { PATH: `${bin}:${process.env.PATH}`, XDG_RUNTIME_DIR: join(base, "run"), HOME: join(base, "home"), XDG_DATA_HOME: join(base, "data"), XDG_CONFIG_HOME: join(base, "config") });
  return { stack, dir, done: () => { process.env.PATH = saved.PATH; process.env.XDG_RUNTIME_DIR = saved.XDG_RUNTIME_DIR; process.env.HOME = saved.HOME; delete process.env.XDG_DATA_HOME; delete process.env.XDG_CONFIG_HOME; if (saved.XDG_DATA_HOME) process.env.XDG_DATA_HOME = saved.XDG_DATA_HOME; if (saved.XDG_CONFIG_HOME) process.env.XDG_CONFIG_HOME = saved.XDG_CONFIG_HOME; rmSync(base, { recursive: true, force: true }); } };
}

test("a non-probation project's own stale records are purged, another project's are kept", () => {
  const { stack, dir, done } = setup("s30-run1", ["s30-run1_default", "s30-run1_default%int", "s30-run10_default", "s30-other_default", "probation-old_default", "aardvark.pid"]);
  try {
    stack.purgeStaleDns();
    assert.ok(!existsSync(join(dir, "s30-run1_default")));
    assert.ok(!existsSync(join(dir, "s30-run1_default%int")));
    assert.ok(!existsSync(join(dir, "probation-old_default")), "probation-* behaviour is kept");
    for (const kept of ["s30-run10_default", "s30-other_default", "aardvark.pid"]) assert.ok(existsSync(join(dir, kept)), kept);
  } finally {
    done();
  }
});
