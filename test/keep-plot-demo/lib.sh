# shellcheck shell=bash
# Shared settings and helpers for the Keep and Plot capability demo.
#
# Override any of these in the environment:
#   OTDFCTL       otdfctl binary built from this branch (default: otdfctl on PATH)
#   PLATFORM      platform endpoint (default: http://localhost:8080)
#   CLIENT_ID     client credentials used for every call (default: opentdf)
#   CLIENT_SECRET (default: secret)
#   KEEP          the Rust keep CLI, an independent Keep implementation (optional)
#   OTDF_LOG      file the platform logs to; audit events are read from it
#   WORKDIR       scratch directory for demo files (default: a new temp dir)

OTDFCTL="${OTDFCTL:-otdfctl}"
PLATFORM="${PLATFORM:-http://localhost:8080}"
CLIENT_ID="${CLIENT_ID:-opentdf}"
CLIENT_SECRET="${CLIENT_SECRET:-secret}"
KEEP="${KEEP:-}"
OTDF_LOG="${OTDF_LOG:-/tmp/otdf-svc.log}"

DEMO_NS="keepplot.demo"
DEMO_ATTR="https://${DEMO_NS}/attr"
CONFIDENTIAL="${DEMO_ATTR}/clearance/value/confidential"
TOPSECRET="${DEMO_ATTR}/clearance/value/topsecret"
APOLLO="${DEMO_ATTR}/program/value/apollo"
GEMINI="${DEMO_ATTR}/program/value/gemini"

# The demo client holds clearance=secret and program=apollo.
DEMO_SUBJECT_SETS='[{"condition_groups":[{"conditions":[{"subject_external_selector_value":".clientId","operator":"SUBJECT_MAPPING_OPERATOR_ENUM_IN","subject_external_values":["'"${CLIENT_ID}"'"]}],"boolean_operator":"CONDITION_BOOLEAN_TYPE_ENUM_AND"}]}]'

if [[ -t 1 ]]; then
  bold=$'\e[1m' dim=$'\e[2m' green=$'\e[32m' red=$'\e[31m' reset=$'\e[0m'
else
  bold='' dim='' green='' red='' reset=''
fi

otdf() {
  "$OTDFCTL" --host "$PLATFORM" \
    --with-client-creds "{\"clientId\":\"${CLIENT_ID}\",\"clientSecret\":\"${CLIENT_SECRET}\"}" "$@"
}

die() {
  echo "${red}error:${reset} $*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required"
}

# value_id FQN prints the id of an attribute value, or nothing when it is absent.
value_id() {
  otdf policy attributes list --limit 300 --json |
    jq -r --arg fqn "$1" '.attributes[]?.values[]? | select(.fqn == $fqn) | .id'
}

# mapping_ids FQN prints the ids of the subject mappings on an attribute value.
mapping_ids() {
  otdf policy subject-mappings list --limit 300 --json |
    jq -r --arg fqn "$1" '.subject_mappings[]? | select(.attribute_value.fqn == $fqn) | .id'
}

# map_value FQN grants the demo client read on an attribute value.
map_value() {
  local id
  id="$(value_id "$1")"
  [[ -n "$id" ]] || die "attribute value $1 is missing; run setup.sh"
  otdf policy subject-mappings create -a "$id" --action read \
    --subject-condition-set-new "$DEMO_SUBJECT_SETS" --json | jq -r .id
}

# unmap_value FQN deletes every subject mapping on an attribute value.
unmap_value() {
  local id
  for id in $(mapping_ids "$1"); do
    otdf policy subject-mappings delete --id "$id" --force >/dev/null
  done
}
