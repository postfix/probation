import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { delimiter, join, relative, resolve, sep } from "node:path";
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
const fakeBin = join(dir, "bin");
mkdirSync(fakeBin);
const fakeUname = join(fakeBin, "uname");
writeFileSync(fakeUname, '#!/bin/sh\ncase "$1" in -s) echo Darwin;; -m) echo "$FAKE_UNAME_M";; *) exit 1;; esac\n');
chmodSync(fakeUname, 0o755);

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

  const pinForMac = (arch) => spawnSync("bash", [
    "-c",
    'source "$1"; pin_for mac; printf "%s\\n%s\\n" "$INSTALLER_URL" "$INSTALLER_SHA256"',
    "_",
    "tests/e2e/native/docker-desktop.sh",
  ], { cwd: repo, encoding: "utf8", env: { ...process.env, PATH: `${fakeBin}${delimiter}${process.env.PATH}`, FAKE_UNAME_M: arch } });

  const intelPin = pinForMac("x86_64");
  assert.equal(intelPin.status, 0, intelPin.stderr);
  assert.match(intelPin.stdout, /\/mac\/main\/amd64\/244584\/Docker\.dmg/);
  assert.match(intelPin.stdout, /98da1a82dac734ba6a14c3e0379f5655ce0bd52a04cf8bb47f4e4642c914f695/);

  const armPin = pinForMac("arm64");
  assert.equal(armPin.status, 0, armPin.stderr);
  assert.match(armPin.stdout, /\/mac\/main\/arm64\/244584\/Docker\.dmg/);
  assert.match(armPin.stdout, /94e4ccec4a035b7dcdf67cfff0520d4b46ee873ae04b155abc0d22b333cc90ad/);

  const unsupportedPin = pinForMac("riscv64");
  assert.equal(unsupportedPin.status, 1);
  assert.match(unsupportedPin.stderr, /unsupported macOS architecture riscv64/);

  const windowsPin = spawnSync("bash", [
    "-c",
    'source "$1"; pin_for windows; printf "%s\\n%s\\n" "$INSTALLER_URL" "$INSTALLER_SHA256"',
    "_",
    "tests/e2e/native/docker-desktop.sh",
  ], { cwd: repo, encoding: "utf8", env: { ...process.env, PATH: `${fakeBin}${delimiter}${process.env.PATH}`, FAKE_UNAME_M: "x86_64" } });
  assert.equal(windowsPin.status, 0, windowsPin.stderr);
  assert.match(windowsPin.stdout, /\/win\/main\/amd64\/244584\/Docker%20Desktop%20Installer\.exe/);
  assert.match(windowsPin.stdout, /2668273f82b342a058a28f9ab53ea7bddde10bb6d51307ce2ec54c2d36459744/);

  const windowsArmPin = spawnSync("bash", [
    "-c",
    'source "$1"; pin_for windows',
    "_",
    "tests/e2e/native/docker-desktop.sh",
  ], { cwd: repo, encoding: "utf8", env: { ...process.env, PATH: `${fakeBin}${delimiter}${process.env.PATH}`, FAKE_UNAME_M: "arm64" } });
  assert.equal(windowsArmPin.status, 1);
  assert.match(windowsArmPin.stderr, /unsupported Windows architecture arm64/);
} finally {
  rmSync(dir, { recursive: true, force: true });
}

console.log("docker-desktop.test: ok");
