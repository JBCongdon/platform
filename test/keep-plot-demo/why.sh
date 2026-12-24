#!/usr/bin/env bash
# why.sh explains the most recent authorization decisions made through Plot.
#
# It reads GetDecision audit events from the platform log and prints, for each
# resource, the relationship path that granted each attribute value (or the
# value nobody granted), with the policy revision and digest the decision used.
#
#   why.sh [-n COUNT] [LOGFILE]
#
# LOGFILE defaults to $OTDF_LOG or /tmp/otdf-svc.log. COUNT defaults to 1.
set -euo pipefail

count=1
if [[ "${1:-}" == "-n" ]]; then
  count="$2"
  shift 2
fi
log="${1:-${OTDF_LOG:-/tmp/otdf-svc.log}}"

if ! command -v jq >/dev/null; then
  echo "why.sh needs jq" >&2
  exit 2
fi

grep '"relation_evidence"' "$log" | tail -n "$count" | jq -r '
  def short: sub("^https?://"; "") | sub("/attr/"; " ") | sub("/value/"; "=");
  def node:
    if startswith("entity:") then "entity " + ltrimstr("entity:")
    elif startswith("subject-mapping:") then
      ltrimstr("subject-mapping:") | split("@") | "subject mapping " + .[0][0:8] + " on " + (.[1] | short)
    elif startswith("registered-resource:") then "registered resource " + ltrimstr("registered-resource:")
    elif startswith("value:") then ltrimstr("value:") | short
    else . end;
  def edge:
    if . == "" then ""
    elif . == "matched" then "conditions matched"
    elif . == "dominates" then "hierarchy: dominates"
    elif startswith("grants:") then "grants " + (ltrimstr("grants:") | split(";")[0])
    else . end;
  .audit as $a
  | ($a.action.result | if . == "success" then "PERMIT" else "DENY" end) as $result
  | "\($result)  \($a.actor.id)  action=\($a.object.name | ltrimstr("decisionRequest-"))  at \(.time // $a.timestamp // "")",
    ( $a.eventMetaData.resource_decisions[]
      | . as $rd
      | "  resource \(.resource_id): \(if .entitled then "entitled" else "not entitled" end)",
        ( .relation_evidence.paths[]?
          | "    \(.attribute_value | short)  <- granted by path:",
            ( .steps[] | "        \(.node | node)\(if .via != "" then "   [" + (.via | edge) + "]" else "" end)" ) ),
        ( .data_rule_results[]?.entitlement_failures[]?
          | "    \(.attribute_value | short)  <- no path grants \(.action)" ),
        "    policy revision \(.relation_evidence.revision), digest \(.relation_evidence.digest[0:23])..."
    ),
    ""
'
