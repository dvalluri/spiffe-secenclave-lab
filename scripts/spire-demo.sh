#!/usr/bin/env bash
# Milestone 3: authorized and unauthorized workloads using real SPIRE SVIDs.
#   scripts/spire-lab demo --loopback   (unprivileged, disposable)
#   sudo scripts/spire-demo.sh          (namespaces, after start + register 3)

set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(cd -- "${SCRIPT_DIR}/.." && pwd -P)
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=lib/spire.sh
source "${SCRIPT_DIR}/lib/spire.sh"

LABCTL="${SCRIPT_DIR}/labctl"
LAB="${SCRIPT_DIR}/spire-lab"
DEMO=/usr/local/lib/spire-lab/mtls-demo
pass=0
fail=0
srv=
workloads=
tmp=$(mktemp -d /tmp/spire-demo.XXXXXXXX)
srvlog="${tmp}/server.log"

cleanup() {
    if [[ -n ${srv} ]]; then
        kill "${srv}" 2>/dev/null || true
        wait "${srv}" 2>/dev/null || true
        echo "== server log (node 2)"
        sed 's/^/          /' "${srvlog}"
    fi
    if [[ -n ${workloads} ]]; then
        "${LAB}" stop
        rm -rf -- "${workloads}"
    fi
    rm -rf -- "${tmp}"
}
trap cleanup EXIT

setup_loopback() {
    [[ ${EUID} -ne 0 ]] || die "run --loopback as your normal user"
    # Use short socket paths, separate from any running lab. Only our own
    # processes can reach these sockets. Keep executables off noexec tmpfs.
    SPIRE_LAB_DATA="${tmp}/data"
    SPIRE_LAB_RUN="${tmp}/run"
    SPIRE_LAB_DISCOVER_PATH=true
    SPIRE_LAB_PORT=$(python3 -c '
import socket
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])')
    mkdir -m 0700 "${SPIRE_LAB_RUN}"
    workloads=$(mktemp -d "${REPO_DIR}/.cache/workloads.XXXXXXXX")
    "${LAB}" start

    # Four paths to the same executable let one UID exercise distinct
    # workload identities. The fourth has no registration entry.
    local i
    for i in 1 2 3 4; do
        ln "${DEMO_BUILD}" "${workloads}/${i}"
        if (( i < 4 )); then
            server entry create -socketPath "${SPIRE_LAB_DATA}/server/private/api.sock" \
                -parentID "${HOST_AGENT_ID}" -spiffeID "$(node_spiffe_id "${i}")" \
                -selector "unix:uid:${EUID}" -selector "unix:path:${workloads}/${i}" >/dev/null
        fi
    done
    listen=127.0.0.1:0
}

setup_namespaces() {
    require_root demo
    [[ -S ${SPIRE_LAB_RUN}/agent/public/api.sock ]] || die "agent socket missing: run 'scripts/spire-lab start' as your user"
    # /run may be noexec, and the node users cannot traverse the operator's home.
    install -D -o root -g root -m 0755 "${DEMO_BUILD}" "${DEMO}"
    "${LABCTL}" up 4
    listen="$(node_ip 2):8443"
}

# Always called in a command substitution or background job. exec makes $!
# the actual server PID so cleanup also works on an interrupted run.
run_node() {
    local id=$1
    shift
    if [[ -n ${workloads} ]]; then
        exec "${workloads}/${id}" "$@" -socket "${socket}"
    fi
    exec "${LABCTL}" exec "${id}" -- "${DEMO}" "$@" -socket "${socket}"
}

check() {  # check DESCRIPTION OUTCOME EXPECTED_TEXT NODE COMMAND [FLAGS...]
    local desc=$1 outcome=$2 expected_text=$3
    shift 3
    local out rc expected_rc=1 deadline=$((SECONDS + 20))
    if [[ ${outcome} == success ]]; then expected_rc=0; fi
    while true; do
        rc=0
        out=$(run_node "$@" 2>&1) || rc=$?
        # Newly registered entries take a moment to reach the agent.
        [[ $2 == whoami && ${outcome} == success && ${out} == *"code = PermissionDenied"* ]] || break
        (( SECONDS < deadline )) || break
        sleep 0.25
    done

    # A TLS client gets a generic alert for a rejected certificate. Only the
    # server knows which verified SPIFFE ID it refused, and it can log the
    # decision just after the alert reaches the client.
    local evidence="${out}"
    if [[ ${outcome} == server-denied ]]; then
        deadline=$((SECONDS + 2))
        until grep -Fq -- "${expected_text}" "${srvlog}"; do
            (( SECONDS < deadline )) || break
            sleep 0.05
        done
        evidence=$(<"${srvlog}")
    fi
    if [[ ${rc} -eq ${expected_rc} && ${evidence} == *"${expected_text}"* ]]; then
        printf '  PASS  %s\n' "${desc}"
        pass=$((pass + 1))
    else
        printf '  FAIL  %s (exit %d, expected %d and %s)\n' "${desc}" "${rc}" "${expected_rc}" "${expected_text}"
        fail=$((fail + 1))
    fi
    # shellcheck disable=SC2001
    sed 's/^/          /' <<<"${out}"
}

start_server() {
    run_node 2 server -listen "${listen}" -allow "${one}" -timeout 90s >"${srvlog}" 2>&1 &
    srv=$!
    local deadline=$((SECONDS + 20))
    while kill -0 "${srv}" 2>/dev/null && (( SECONDS < deadline )); do
        endpoint=$(sed -n 's/^server: accepting only .* on //p' "${srvlog}")
        [[ -n ${endpoint} ]] && return
        sleep 0.1
    done
    die "node 2 failed to start listening"
}

validate_config
[[ -x ${DEMO_BUILD} ]] || die "run 'scripts/spire-lab build-demo' as your user"
case "$*" in
    "") setup_namespaces ;;
    --loopback) setup_loopback ;;
    *) die "usage: $0 [--loopback]" ;;
esac
socket="unix://${SPIRE_LAB_RUN}/agent/public/api.sock"
one=$(node_spiffe_id 1)
two=$(node_spiffe_id 2)
three=$(node_spiffe_id 3)

echo "== workload identities"
for node in 1 2 3; do
    id=$(node_spiffe_id "${node}")
    check "node ${node} gets ${id}" success "${id} (expires " "${node}" whoami
done
check "node 4 has no registration" denied "code = PermissionDenied" 4 whoami

echo "== mTLS: server on node 2 accepts only node 1"
start_server
check "node 1 exchanges a ping with node 2" success "server ${two} replied: hello ${one}, you said \"ping\"" \
    1 client -connect "${endpoint}" -expect "${two}"
check "node 2 rejects node 3's valid SVID" server-denied "unexpected ID \"${three}\"" \
    3 client -connect "${endpoint}" -expect "${two}"
check "node 1 rejects node 2 when expecting node 3" denied "unexpected ID \"${two}\"" \
    1 client -connect "${endpoint}" -expect "${three}"

echo "passed: ${pass}  failed: ${fail}"
[[ ${fail} -eq 0 ]]
