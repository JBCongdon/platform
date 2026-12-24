#!/usr/bin/env bash
# setup.sh creates the demo policy. It is safe to run repeatedly: anything that
# already exists is kept, and the demo client's mappings are reset to
# clearance=secret and program=apollo.
#
#   keepplot.demo/attr/clearance  HIERARCHY  topsecret > secret > confidential
#   keepplot.demo/attr/program    ANY_OF     apollo, gemini
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$here/lib.sh"
need jq

ns_id="$(otdf policy attributes namespaces list --json |
  jq -r --arg name "$DEMO_NS" '.namespaces[]? | select(.name == $name) | .id')"
if [[ -z "$ns_id" ]]; then
  ns_id="$(otdf policy attributes namespaces create --name "$DEMO_NS" --json | jq -r .id)"
  echo "created namespace $DEMO_NS"
fi

if [[ -z "$(value_id "$CONFIDENTIAL")" ]]; then
  otdf policy attributes create -s "$ns_id" -n clearance -r HIERARCHY \
    -v topsecret -v secret -v confidential --json >/dev/null
  echo "created clearance (hierarchy)"
fi
if [[ -z "$(value_id "$APOLLO")" ]]; then
  otdf policy attributes create -s "$ns_id" -n program -r ANY_OF \
    -v apollo -v gemini --json >/dev/null
  echo "created program (anyOf)"
fi

for fqn in "$TOPSECRET" "${DEMO_ATTR}/clearance/value/secret" "$CONFIDENTIAL" "$APOLLO" "$GEMINI"; do
  unmap_value "$fqn"
done
map_value "${DEMO_ATTR}/clearance/value/secret" >/dev/null
map_value "$APOLLO" >/dev/null
echo "client ${CLIENT_ID} holds clearance=secret and program=apollo"
