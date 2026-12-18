# shellcheck shell=bash
# Shared by spire-lab and spire-demo.sh, including the isolated loopback run.
readonly SPIRE_VERSION=1.16.0
readonly SPIRE_BIN_DIR="${REPO_DIR}/.cache/spire/${SPIRE_VERSION}/bin"
# shellcheck disable=SC2034 # used by both callers
readonly DEMO_BUILD="${REPO_DIR}/.cache/bin/mtls-demo"
readonly TRUST_DOMAIN=lab.internal
# shellcheck disable=SC2034 # used by both callers
readonly HOST_AGENT_ID="spiffe://${TRUST_DOMAIN}/host/devbox"

: "${SPIRE_LAB_DATA:=${REPO_DIR}/.data/spire}"
: "${SPIRE_LAB_RUN:=/run/spire-lab}"
: "${SPIRE_LAB_PORT:=8081}"
: "${SPIRE_LAB_DISCOVER_PATH:=false}"
export SPIRE_LAB_DATA SPIRE_LAB_RUN SPIRE_LAB_PORT SPIRE_LAB_DISCOVER_PATH

server() { "${SPIRE_BIN_DIR}/spire-server" "$@"; }
agent()  { "${SPIRE_BIN_DIR}/spire-agent" "$@"; }
node_spiffe_id() { printf 'spiffe://%s/ns-node/%04d' "${TRUST_DOMAIN}" "$((10#$1))"; }
