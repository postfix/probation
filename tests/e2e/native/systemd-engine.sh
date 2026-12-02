#!/usr/bin/env bash
# The systemd-in-container Docker Engine lane (native-service.yml job docker-engine-systemd). The design asks for a ROOT Docker Engine daemon,
# on the overlay2 storage driver, managed by systemd, not the user-namespace vfs daemon of the local witness. Here that daemon runs inside a
# privileged container whose PID 1 is systemd, on a disposable GitHub-hosted ubuntu-24.04 runner (x86_64, sudo, podman):
#   up        build the image, start the container (--network=host: the daemon reaches the firewall on the runner's loopback, the route
#             tests/oci_native.rs uses), install the pinned Engine inside it with docker-engine.sh, and publish its socket at
#             $RUNNER_TEMP/systemd-engine/docker.sock for the runner's `docker` (DOCKER_HOST), group = the runner's group, mode 0660
#   witness   print the facts and the judged witness line (systemd_engine_facts.py); fail when any fact is not what the design asks for
# A missing prerequisite, a container that does not boot, an engine of another version, a storage driver other than overlay2 or a rootless
# daemon FAILS the script. Nothing here skips.
#   tests/e2e/native/systemd-engine.sh up|witness
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NAME=probation-systemd-engine
IMAGE=localhost/probation-systemd-engine:ubuntu24.04
PIN=29.9.2
SOCKDIR="${RUNNER_TEMP:?RUNNER_TEMP names the disposable runner directory}/systemd-engine"

fail() { echo "systemd-engine.sh: $*" >&2; exit 1; }

case "${1:-}" in
  up)
    [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || fail "the lane is for linux x86_64; this is $(uname -s)-$(uname -m)"
    for tool in podman sudo; do command -v "$tool" >/dev/null || fail "$tool is required and missing"; done
    sudo -n true || fail "passwordless sudo is required"
    mkdir -p "$SOCKDIR"
    sudo podman build --file "$here/systemd-engine/Containerfile" --tag "$IMAGE" "$here/systemd-engine"
    # Rootful podman, privileged, with the host cgroup namespace: systemd needs a writable cgroup tree. /var/lib/docker is a volume (a
    # directory of the runner's disk), because overlay2 cannot stack on the container's own overlay root.
    sudo podman run --detach --name "$NAME" --privileged --systemd=always --network=host --cgroupns=host --security-opt label=disable \
      --volume "$SOCKDIR:/srv/docker-host" --volume "$NAME-lib:/var/lib/docker" \
      --volume "$here/docker-engine.sh:/usr/local/bin/docker-engine.sh:ro" "$IMAGE"
    # Detached creation can return before systemd's bus socket exists; --wait alone does not wait for that socket.
    if ! timeout 180 bash -c '
      while [ "$(sudo podman inspect --format "{{.State.Running}}" "$1")" = true ]; do
        state="$(sudo podman exec "$1" systemctl is-system-running 2>/dev/null || true)"
        echo "systemd state in the container: ${state:-bus unavailable}"
        case "$state" in
          running|degraded) exit 0 ;;
          initializing|starting|"") sleep 1 ;;
          *) exit 1 ;;
        esac
      done
      exit 1
    ' _ "$NAME"; then
      timeout 10 sudo podman inspect "$NAME" >&2 || true
      timeout 10 sudo podman logs --tail 100 "$NAME" >&2 || true
      timeout 10 sudo podman exec "$NAME" journalctl --boot --no-pager --lines=100 >&2 || true
      fail "systemd did not finish booting in the container within 180 seconds (or the container stopped); see diagnostics above"
    fi
    sudo podman exec --env DOCKER_ENGINE_SOCKET=/srv/docker-host/docker.sock --env "DOCKER_ENGINE_GROUP=$(id -g)" "$NAME" /usr/local/bin/docker-engine.sh install
    [ -S "$SOCKDIR/docker.sock" ] || fail "the daemon's socket did not appear at $SOCKDIR/docker.sock"
    echo "DOCKER_HOST=unix://$SOCKDIR/docker.sock" >> "${GITHUB_ENV:-/dev/null}"
    ;;
  witness)
    inside() { sudo podman exec "$NAME" "$@"; }
    export DOCKER_HOST="unix://$SOCKDIR/docker.sock"
    systemd_line="$(inside systemctl --version | head -n 1)"
    pid1="$(inside cat /proc/1/comm)"
    info="$(docker info --format '{{json .}}')"
    container_netns="$(inside readlink /proc/1/ns/net)"
    host_netns="$(readlink /proc/self/ns/net)"
    echo "$systemd_line"; inside systemctl is-active "dockerd-$PIN.service" || fail "the daemon is not an active unit of the container's systemd"
    echo "docker info: $(echo "$info" | python3 -c 'import json,sys; i=json.load(sys.stdin); print("version", i["ServerVersion"], "driver", i["Driver"], "security", i["SecurityOptions"])')"
    python3 - "$PIN" "$systemd_line" "$pid1" "$host_netns" "$container_netns" "$info" <<'PY' | python3 "$here/systemd_engine_facts.py"
import json, sys
pin, systemd, pid1, host, container, info = sys.argv[1:]
print(json.dumps({"pin": pin, "systemd": systemd, "pid1": pid1, "host_netns": host, "container_netns": container, "docker_info": json.loads(info)}))
PY
    ;;
  *) echo "usage: $0 up|witness" >&2; exit 2 ;;
esac
