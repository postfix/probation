import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { platform } from "node:os";

const repo = resolve(fileURLToPath(new URL("../../..", import.meta.url)));
mkdirSync(join(repo, ".scratch"), { recursive: true });
const dir = mkdtempSync(join(repo, ".scratch/docker-desktop-test-"));
const installer = join(dir, platform() === "win32" ? "installer.exe" : "installer\\with\nnewline.exe");
const contents = Buffer.from("pinned installer fixture\n");
const digest = createHash("sha256").update(contents).digest("hex");
const installerArg = platform() === "win32" ? installer : relative(repo, installer).split(sep).join("/");

try {
  writeFileSync(installer, contents);
  const verify = (pin) => spawnSync("bash", [
    "-c",
    'source "$1"; INSTALLER_SHA256="$2"; verify_installer "$3"',
    "_",
    "tests/e2e/native/docker-desktop.sh",
    pin,
    installerArg,
  ], { cwd: repo, encoding: "utf8" });

  const accepted = verify(digest);
  assert.equal(accepted.status, 0, accepted.stderr);
  assert.match(accepted.stdout, new RegExp(`installer sha256 ${digest} \\(the published checksum\\)`));

  const rejected = verify("0".repeat(64));
  assert.equal(rejected.status, 1);
  assert.match(rejected.stderr, /refusing to run it/);
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log("docker-desktop.test: ok");
