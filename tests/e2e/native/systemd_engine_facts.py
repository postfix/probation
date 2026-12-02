#!/usr/bin/env python3
"""Judge the facts of the systemd-in-container Docker Engine lane (tests/e2e/native/systemd-engine.sh witness). Reads one JSON object on stdin:
pin, systemd (first line of `systemctl --version`), pid1 (name of PID 1 in the container), docker_info (`docker info --format '{{json .}}'`),
host_netns and container_netns (readlink of /proc/self/ns/net on the runner and in the container). Prints one witness line and exits 0, or
prints the wrong fact to stderr and exits 1. Tests: systemd_engine_facts.test.py."""
import json, re, sys


def judge(facts):
    """The witness line for facts that meet the design, or ValueError naming the first that does not."""
    if not isinstance(facts, dict):
        raise ValueError("the facts are not a JSON object")
    info = facts.get("docker_info")
    if not isinstance(info, dict):
        raise ValueError("docker_info is missing or not an object")
    match = re.match(r"systemd (\d+)\b", str(facts.get("systemd") or ""))
    if not match:
        raise ValueError(f"no systemd version in {facts.get('systemd')!r}")
    if facts.get("pid1") != "systemd":
        raise ValueError(f"PID 1 of the container is {facts.get('pid1')!r}, not systemd")
    if info.get("ServerVersion") != facts.get("pin") or not facts.get("pin"):
        raise ValueError(f"the engine is {info.get('ServerVersion')!r}, not the pinned {facts.get('pin')!r}")
    if info.get("Driver") != "overlay2":
        raise ValueError(f"the storage driver is {info.get('Driver')!r}, not overlay2")
    if any("rootless" in str(option) for option in info.get("SecurityOptions") or []):
        raise ValueError("the daemon is rootless (docker info SecurityOptions names rootless); a root daemon is required")
    netns = facts.get("container_netns")
    if not netns or netns != facts.get("host_netns"):
        raise ValueError(f"the daemon's network namespace {netns!r} is not the runner's {facts.get('host_netns')!r}, so the firewall on the runner's loopback is not its route")
    return f"SYSTEMD ENGINE WITNESS: systemd {match.group(1)}, pid1 systemd, engine {info['ServerVersion']}, storage overlay2, rootless false, route host-network loopback"


if __name__ == "__main__":
    try:
        try:
            facts = json.load(sys.stdin)
        except ValueError as error:
            raise ValueError(f"stdin is not JSON: {error}")
        print(judge(facts))
    except (ValueError, TypeError, AttributeError) as error:
        print(f"systemd_engine_facts: {error}", file=sys.stderr)
        sys.exit(1)
