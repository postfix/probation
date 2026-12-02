#!/usr/bin/env python3
"""Install a PUBLISHED release package with its full verification, and show that a copy with one flipped byte is refused (release.yml, job install-published).

    python3 tests/e2e/native/published-install.py ARCHIVE BUNDLE WORKDIR

ARCHIVE is the released probation-<tag>-<target>.tar.gz or .zip, BUNDLE its probation-<tag>-<target>.sigstore.json. The installer is the one
inside the package, run exactly as a user runs it: no --dev-package, no -DevPackage, no -NoVerify and no --no-verify, so `gh attestation
verify` and `cosign verify-blob` both run (a release package refuses when either tool is missing). Windows installs for real (hosted runners
are throwaway); Linux and macOS install into a staging root with no service manager.
Order: the flipped copy first (it must be refused, and nothing may be written), then the real package (it must install and say it verified).
"""
import hashlib, os, pathlib, shutil, subprocess, sys, tarfile, zipfile

WINDOWS = os.name == "nt"
FORBIDDEN = ("--dev-package", "-DevPackage", "-NoVerify", "--no-verify", "--allow-unverified")


def extract(archive, into):
    into.mkdir(parents=True)
    if archive.name.endswith(".zip"):
        zipfile.ZipFile(archive).extractall(into)
    else:
        with tarfile.open(archive) as t:
            t.extractall(into, filter="data")  # keeps the executable bit, refuses links and paths outside `into`
    (pkg,) = [p for p in into.iterdir() if p.is_dir()]
    assert (pkg / "RELEASE-PACKAGE").is_file(), f"{pkg} carries no RELEASE-PACKAGE marker: not a release package"
    return pkg


def install_command(pkg, root):
    if WINDOWS:
        return ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(pkg / "install-service.ps1"), "install", "-NoStart"]
    return ["bash", str(pkg / "install-service.sh"), "install", "--scope", "user", "--root", str(root), "--no-start"]


def run(pkg, root):
    command = install_command(pkg, root)
    assert not any(flag in command for flag in FORBIDDEN), f"the install must verify: {command}"
    done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=600)
    print(f"$ {' '.join(command)}\n{done.stdout}\nexit {done.returncode}", flush=True)
    return done


def flip_one_byte(pkg):
    """Flip one bit of the middle of the binary and make SHA256SUMS agree, so that only the attestation and the signature can refuse it."""
    binary = pkg / ("probation.exe" if WINDOWS else "probation")
    data = bytearray(binary.read_bytes())
    data[len(data) // 2] ^= 1
    binary.write_bytes(data)
    sums = pkg / "SHA256SUMS"
    lines = []
    for line in sums.read_text(encoding="utf-8").splitlines():
        digest, name = line.split(None, 1)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}" if name.lstrip("*") == binary.name else line)
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(archive, bundle, work):
    archive, bundle, work = pathlib.Path(archive).resolve(), pathlib.Path(bundle).resolve(), pathlib.Path(work).resolve()
    genuine = extract(archive, work / "genuine")
    shutil.copy2(bundle, genuine / "probation.sigstore.json")  # where the installers look for the package's own bundle
    flipped = work / "flipped" / genuine.name
    shutil.copytree(genuine, flipped)
    flip_one_byte(flipped)

    refused_root, root = work / "root-flipped", work / "root"
    refused_root.mkdir()
    bad = run(flipped, refused_root)
    assert bad.returncode != 0, "the package with one flipped byte was INSTALLED"
    assert "does not verify" in bad.stdout, "the flipped package was refused, but not by the attestation or signature check"
    if WINDOWS:
        installed = pathlib.Path(os.environ["ProgramFiles"]) / "Probation" / "probation.exe"
        assert not installed.exists(), f"the refused package left {installed}"
    else:
        assert not any(refused_root.iterdir()), f"the refused package wrote {list(refused_root.rglob('*'))}"

    root.mkdir()
    good = run(genuine, root)
    assert good.returncode == 0, "the published package did not install"
    for said in ("Verified the attestation", "Verified the cosign signature"):
        assert said in good.stdout, f"the installer never said `{said}`: the verification did not run"
    print("published package installed and verified; the flipped copy was refused", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
