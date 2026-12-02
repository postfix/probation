#!/usr/bin/env python3
"""Judge the facts of a Docker Desktop lane (tests/e2e/native/docker-desktop.sh witness). Reads one JSON object on stdin: runner_os, installer_sha256
(of the installer that ran), pinned_sha256, pin ("4.97.0 (244584)"), server_platform (`docker version` Server.Platform.Name), server_version,
client_version, server_os_arch. Prints one witness line and exits 0, or prints the wrong fact to stderr and exits 1.
Tests: docker_desktop_facts.test.py."""
import json, sys


def judge(facts):
    if not isinstance(facts, dict):
        raise ValueError("the facts are not a JSON object")
    got = facts.get("installer_sha256")
    if not got or got != facts.get("pinned_sha256"):
        raise ValueError(f"the installer's sha256 {got!r} is not the pinned {facts.get('pinned_sha256')!r}")
    platform = str(facts.get("server_platform") or "")
    if not platform.startswith("Docker Desktop "):
        raise ValueError(f"the daemon is {platform!r}, not Docker Desktop")
    pin = facts.get("pin")
    if platform != f"Docker Desktop {pin}":
        raise ValueError(f"the daemon is {platform!r}, not Docker Desktop {pin}")
    if not facts.get("server_version"):
        raise ValueError("no engine version")
    if not str(facts.get("server_os_arch") or "").startswith("linux/"):
        raise ValueError(f"the server is {facts.get('server_os_arch')!r}, not a Linux VM")
    if not facts.get("runner_os"):
        raise ValueError("no runner identity")
    return (f"DOCKER DESKTOP WITNESS: {platform}, runner {facts['runner_os']}, installer sha256 {got}, "
            f"engine {facts['server_version']} (client {facts.get('client_version')}), server {facts['server_os_arch']}")


if __name__ == "__main__":
    try:
        try:
            facts = json.load(sys.stdin)
        except ValueError as error:
            raise ValueError(f"stdin is not JSON: {error}")
        print(judge(facts))
    except (ValueError, TypeError, AttributeError) as error:
        print(f"docker_desktop_facts: {error}", file=sys.stderr)
        sys.exit(1)
