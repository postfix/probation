# Sourced by run-kind-lane.sh (and by tests/node_scripts.rs, which drives these functions with a stub `probe`): the assertion bookkeeping
# and the assertions over what a probe prints. Executed against kind by cluster.yml (run 45977663713); the functions' own decisions are tested with stubs.
#
# `probe FROM ADDRESS` (defined by the lane) prints the body the service answered, and fails (curl's status) when nothing answered.
# Each helper captures the output first: `probe | grep -q` under `pipefail` would turn grep's early exit (SIGPIPE) into a failure.
ran=0
failed=0
expect() { # expect NAME COMMAND...: the command's exit status decides
  local name=$1; shift
  ran=$((ran + 1))
  rm -f "$WORK_DIR/logs/probe-setup-error"
  local ok=0
  "$@" >>"$WORK_DIR/logs/expect.log" 2>&1 || ok=1
  # A probe pod that never started (pod_probe) is a broken lane, not a policy outcome: no pass and no FAIL line, the lane aborts naming the cause.
  if [ -s "$WORK_DIR/logs/probe-setup-error" ]; then echo "setup error: probe pod did not start: $(cat "$WORK_DIR/logs/probe-setup-error") (assertion: $name)"; exit 1; fi
  if [ "$ok" = 0 ]; then echo "ok   $name"; else echo "FAIL $name"; failed=1; fi
}
fail() { echo "FAIL $*"; exit 1; }
finish() {
  local rc=$?  # the status of whatever ended the script: kept, never replaced by $failed
  # Whatever ended the lane, the policies it lifted are put back first (the cluster is deleted next, but an operator who runs the lane against a
  # cluster of their own with a keep-flag, or a `kind` that fails to delete, must not be left with an open ingress).
  [ -z "${POLICIES_LIFTED:-}" ] || restore_policies >/dev/null 2>&1 || true
  kind export logs "$WORK_DIR/logs/kind" --name "$CLUSTER" >/dev/null 2>&1 || true
  # the policy server's compose stack (LANE=cluster, pull_through_service), if it got that far; its logs go with the lane's
  [ -z "${POLICY_STACK:-}" ] || node "$ROOT/tests/e2e/cluster/policy-server.mjs" down --work "$POLICY_STACK" --logs "$WORK_DIR/logs/policy-stack" >/dev/null 2>&1 || true
  # the lane's private registry container and its front, if it got that far
  docker rm -f "$CLUSTER-private-registry" "$CLUSTER-private-registry-front" >/dev/null 2>&1 || true
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true
  if [ "$rc" -ne 0 ]; then echo "lane aborted with status $rc after $ran assertion(s)"; exit "$rc"; fi
  echo "assertions ran: $ran, failed: $failed"
  if [ "$ran" -eq 0 ]; then echo "FAIL no assertion ran"; exit 3; fi
  exit "$failed"
}
# The service itself refused the caller, naming its own view of the address.
refused_by_service() { local out; out=$(probe "$@" || true); grep -q NETWORK_NOT_ALLOWED <<<"$out"; }
# The service answered and did not refuse the caller.
admitted() { local out; out=$(probe "$@") && [ -n "$out" ] && ! grep -q NETWORK_NOT_ALLOWED <<<"$out"; }
# Nothing answered at all (a layer in front dropped the packet). Only curl's own "no answer" statuses (7 refused, 28 timeout, 52 empty reply,
# 56 reset) count: an HTTP answer (status 0), even with an empty body, is an answer, and a probe that could not run (unbound variable, missing
# tool, usage error) is not a drop.
no_answer_status() { case $1 in 7|28|52|56) return 0 ;; *) return 1 ;; esac; }
dropped() { local out rc=0; out=$(probe "$@") || rc=$?; [ -z "$out" ] && no_answer_status "$rc"; }
dropped_or_refused() { local out rc=0; out=$(probe "$@") || rc=$?; if grep -q NETWORK_NOT_ALLOWED <<<"$out"; then return 0; fi; [ -z "$out" ] && no_answer_status "$rc"; }
# The address the service says it saw: the refusal names it ("this API key may not be used from ADDRESS").
source_seen() { local out; out=$(probe "$@" || true); sed -n 's/.*may not be used from \([0-9A-Fa-f:.]*\).*/\1/p' <<<"$out" | sed -n 1p; }
source_is() { local want=$1; shift; [ "$(source_seen "$@")" = "$want" ]; }
# A probe pod run to completion WITHOUT attaching: `kubectl run --rm -i` loses the stdout of a container that exits before the attach is made
# (run 46185065802: curl answered, the output was empty). The pod is created, waited for (bounded) to reach Succeeded or Failed, its logs are read
# and curl's own exit status is taken from the container status. A pod that is created but whose status or logs cannot be read returns 125, which
# no_answer_status rejects: a probe that could not run is not a drop. A pod that never terminates (the kubelet could not pull the image, run
# 46252305644: Docker Hub 429) returns 126 AND writes its phase, waiting reason and events to stderr and its reason to logs/probe-setup-error,
# which `expect` turns into a setup error that aborts the lane. pod_probe OVERRIDES COMMAND (needs PROBE_IMAGE).
pod_done() { case $(kubectl get pod -n default "$1" -o jsonpath='{.status.phase}' 2>/dev/null) in Succeeded|Failed) return 0 ;; *) return 1 ;; esac; }
pod_not_started() { # pod_not_started POD: say why the pod has not terminated
  local phase wait events
  phase=$(kubectl get pod -n default "$1" -o jsonpath='{.status.phase}' 2>/dev/null) || phase=
  wait=$(kubectl get pod -n default "$1" -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}: {.status.containerStatuses[0].state.waiting.message}' 2>/dev/null) || wait=
  events=$(kubectl get events -n default --field-selector "involvedObject.name=$1" -o jsonpath='{range .items[*]}{.reason}: {.message}{"\n"}{end}' 2>/dev/null) || events=
  printf 'probe pod %s did not terminate: phase %s, container waiting %s\nevents:\n%s\n' "$1" "${phase:-unknown}" "${wait:-none}" "$events" >&2
  printf 'phase %s, %s' "${phase:-unknown}" "${wait:-no container status}" > "$WORK_DIR/logs/probe-setup-error"
}
pod_probe() {
  local name="probe-$RANDOM" rc=125 code out
  if kubectl run "$name" -n default --restart=Never --image="$PROBE_IMAGE" --overrides="$1" -- sh -c "$2" >/dev/null 2>&1; then
    if wait_until "${PROBE_BUDGET:-120}" pod_done "$name"; then
      code=$(kubectl get pod -n default "$name" -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}' 2>/dev/null) || code=
      if out=$(kubectl logs -n default "$name" 2>/dev/null) && [[ $code =~ ^[0-9]+$ ]]; then printf '%s' "$out"; rc=$code; fi
    else
      pod_not_started "$name"; rc=126
    fi
  fi
  kubectl delete pod -n default "$name" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  return "$rc"
}
node_ip() { docker inspect -f '{{ .NetworkSettings.Networks.kind.IPAddress }}' "$1"; } # a container's address on the kind network
# Bounded wait for a node's CRI (a kind node's containerd) to answer.
wait_cri() { local i; for i in $(seq 1 60); do docker exec "$1" crictl info >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }

# The admission backstop refuses a switch to Cluster. kubectl EXITS 1 with the policy's name when it denies, so the output is captured first: a
# `kubectl ... | grep -q` under pipefail takes that exit status and is never true (recheck-3 M-2).
denied() {
  local out
  out=$(kubectl -n probation patch svc probation --type merge -p '{"spec":{"externalTrafficPolicy":"Cluster"}}' --dry-run=server 2>&1 || true)
  grep -q 'probation-one-local-service' <<<"$out"
}
# D1 phase A: the namespace's default-deny (podSelector {}, Ingress and Egress) and probation-ingress would drop an unapproved caller BEFORE the
# service. NetworkPolicies add up, so a temporary policy that allows ALL ingress to the service pod lifts the ingress layer (deleting only
# probation-ingress leaves default-deny in force and nobody reaches the pod). restore_policies puts back everything phase A and the negative
# control changed (the temporary policy goes, `apply -k` restores externalTrafficPolicy Local and the admission binding); finish calls it.
lift_ingress_policy() {
  POLICIES_LIFTED=1
  kubectl -n probation apply -f - <<'POLICY'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: phase-a-allow-ingress, namespace: probation}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: probation}}
  policyTypes: [Ingress]
  ingress: [{}]
POLICY
}
restore_policies() {
  kubectl -n probation delete networkpolicy phase-a-allow-ingress --ignore-not-found
  kubectl apply -k "$WORK_DIR/k"
  POLICIES_LIFTED=
}

# ---- the cri lane: what the KUBELET did (events and phase of a pod) and what systemd did to the node firewall ----
# wait_until SECONDS COMMAND...: run COMMAND every POLL_SECONDS (2) until it succeeds; fails when the budget is spent.
wait_until() { local budget=$1 waited=0; shift; while ! "$@"; do [ "$waited" -lt "$budget" ] || return 1; sleep "${POLL_SECONDS:-2}"; waited=$((waited + 2)); done; }
# Some event of the pod matches REGEX (an extended regular expression over "Reason: message"). A kubectl that fails matches nothing: its error text is not an event.
pod_event_matches() { # pod_event_matches NAMESPACE POD REGEX
  local out
  out=$(kubectl -n "$1" get events --field-selector "involvedObject.name=$2" -o jsonpath='{range .items[*]}{.reason}: {.message}{"\n"}{end}' 2>/dev/null) || return 1
  grep -Eqi "$3" <<<"$out"
}
pod_phase_is() { [ "$(kubectl -n "$1" get pod "$2" -o jsonpath='{.status.phase}' 2>/dev/null)" = "$3" ]; } # pod_phase_is NAMESPACE POD PHASE
not() { ! "$@"; } # for `expect NAME not COMMAND...`
# nft tables of a kind node (docker exec): present or absent as `nft list table` says.
nft_table_present() { docker exec "$1" nft list table inet "$2" >/dev/null 2>&1; } # nft_table_present NODE TABLE
nft_table_absent() { ! nft_table_present "$@"; }
fw_loaded() { nft_table_present "$1" probation_node_egress && nft_table_present "$1" probation_node_ingress; }
fw_gone() { nft_table_absent "$1" probation_node_egress && nft_table_absent "$1" probation_node_ingress; }
# Cilium leg only (NOT D1 phase A, which lifts the ingress layer with an allow-all policy instead): take networkpolicy.yaml's ipBlock rule away so that
# the namespace's default-deny alone is in force, to show that optional/cilium-networkpolicy.yaml is what admits the labelled node.
remove_ipblock_policy() { kubectl -n probation delete networkpolicy probation-ingress; }
