#!/usr/bin/env bash
# Run only in a dedicated Kali guest, after all VirtualBox adapters are disabled.
set -euo pipefail
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
name=edvyro-legal-lab
image=bkimminich/juice-shop
docker_local() { docker --host unix:///var/run/docker.sock "$@"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
check_container() { docker_local container inspect "$name" | python3 "$base/check_lab.py" "$1"; }
guest_gate() {
    for tool in ip docker python3; do command -v "$tool" >/dev/null || fail "Missing required tool: $tool"; done
    # Explicit pipelines with pipefail: failed inspections must never count as isolation.
    ip -j -4 route show table all | python3 "$base/check_lab.py" routes || fail "IPv4 route check failed"
    ip -j -6 route show table all | python3 "$base/check_lab.py" routes || fail "IPv6 route check failed"
    ip -j -d link show up | python3 "$base/check_lab.py" links || fail "Active interface check failed"
    printf 'PASS: selected guest route/link checks\n'
}
dedicated_gate() {
    local others
    others="$(docker_local ps --format '{{.Names}}')" || fail "Cannot inspect Docker running containers"
    if printf '%s\n' "$others" | grep -qvxE "(|$name)"; then
        fail "Other running containers detected; use a dedicated lab VM."
    fi
}
exists() {
    local names
    names="$(docker_local ps -a --format '{{.Names}}')" || return 2
    grep -Fxq "$name" <<<"$names"
}
# Returns success only when target is absent; distinguishes Docker errors from absence.
presence() {
    local rc=0
    exists || rc=$?
    case "$rc" in 0) echo present;; 1) echo absent;; *) fail "Cannot query local Docker daemon";; esac
}
case "${1:-}" in
start)
    guest_gate
    dedicated_gate
    docker_local image inspect "$image" >/dev/null || fail "Prepare image while online, then isolate."
    present="$(presence)" || fail "Could not determine container state"
    if [[ "$present" == present ]]; then
        check_container config || fail "Existing container is not the expected safe configuration"
        docker_local start "$name" >/dev/null
    else
        # Explicit no-restart policy; no public binding, no pull, no host mounts.
        docker_local run --pull never -d --name "$name" --label org.edvyro.local-lab=task-02 --restart=no --network bridge -p 127.0.0.1:3000:3000 "$image" >/dev/null
    fi
    if ! check_container running || ! guest_gate; then
        docker_local stop "$name" >/dev/null || true
        fail "Post-start checks failed; attempted container stop. Verify stopped state manually."
    fi
    echo "Started local target. Run verify after startup."
    ;;
verify)
    printf 'Verification UTC: %s\n' "$(date -u +%FT%TZ)"
    guest_gate
    dedicated_gate
    check_container running
    id="$(docker_local inspect --format '{{.Image}}' "$name")" || fail "Cannot inspect image"
    docker_local image inspect "$id" --format 'Image ID: {{.Id}}; repo digests: {{json .RepoDigests}}; version label: {{index .Config.Labels "org.opencontainers.image.version"}}'
    echo "Binding: 127.0.0.1:3000 -> container TCP 3000"
    python3 "$base/check_lab.py" homepage
    echo 'PASS: selected automated guest/container/homepage checks. Manual settings, firewall, signature and phone test remain required.'
    ;;
stop)
    present="$(presence)" || fail "Could not determine container state"
    if [[ "$present" == present ]]; then
        check_container cleanup || fail "Refusing to stop an unmanaged container"
        docker_local stop "$name" >/dev/null
        docker_local rm "$name" >/dev/null
        echo "Managed container removed."
    else
        echo "Managed container not found."
    fi
    echo "Verify target port no longer listening before reconnecting."
    ;;
*) echo "Usage: sudo bash scripts/lab.sh {start|verify|stop}"; exit 2;;
esac
