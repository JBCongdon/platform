#!/usr/bin/env bash
# demo.sh walks through what the Keep container and the Plot relationship engine
# add to the platform, against a running platform. Every step checks its claim,
# so the script exits non-zero if the platform does not behave as narrated and
# doubles as a live end-to-end test.
#
#   DEMO_PAUSE=1 demo.sh     pause for Enter between steps (presenting)
#   demo.sh                  run straight through (testing)
#
# Prerequisites: see README.md. Run setup.sh once first.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$here/lib.sh"
need jq

WORKDIR="${WORKDIR:-$(mktemp -d -t keep-plot-demo)}"
mkdir -p "$WORKDIR"
cd "$WORKDIR"
step_no=0
failures=0

step() {
  step_no=$((step_no + 1))
  if [[ "${DEMO_PAUSE:-0}" == 1 && $step_no -gt 1 ]]; then
    read -r -p "${dim}press Enter to continue${reset}" _
  fi
  echo
  echo "${bold}${step_no}. $1${reset}"
  shift
  local line
  for line in "$@"; do echo "   ${dim}${line}${reset}"; done
}

show() {
  echo "   \$ $*"
}

pass() { echo "   ${green}✔ $*${reset}"; }
fail() {
  echo "   ${red}✘ $*${reset}"
  failures=$((failures + 1))
}

# decrypt_error FILE prints the first line of the error a failed decrypt reports.
decrypt_error() {
  otdf decrypt "$1" 2>&1 | jq -r '.message // empty' 2>/dev/null | head -n 1 || true
}

decrypts() {
  otdf decrypt "$1" >/dev/null 2>&1
}

decision_count() {
  grep -c '"relation_evidence"' "$OTDF_LOG" || true
}

# wait_decision BEFORE waits until a decision newer than BEFORE is in the log.
wait_decision() {
  local i
  for i in $(seq 1 20); do
    [[ "$(decision_count)" -gt "$1" ]] && return 0
    sleep 0.25
  done
  return 1
}

# until_outcome WANT FILE retries a decrypt until it is permitted (WANT=permit) or denied
# (WANT=deny), for up to POLICY_WAIT seconds, and prints the seconds it took. Policy reaches the
# graph on its next refresh (relationship_engine.refresh_interval), not on the next request.
until_outcome() {
  local want=$1 file=$2 start=$SECONDS outcome
  while ((SECONDS - start <= ${POLICY_WAIT:-45})); do
    if decrypts "$file"; then outcome=permit; else outcome=deny; fi
    if [[ $outcome == "$want" ]]; then
      echo $((SECONDS - start))
      return 0
    fi
    sleep 1
  done
  return 1
}

last_revision() {
  grep '"relation_evidence"' "$OTDF_LOG" | tail -n 1 |
    jq -r '.audit.eventMetaData.resource_decisions[0].relation_evidence.revision'
}

why() {
  "$here/why.sh" -n "${1:-1}" "$OTDF_LOG" | sed 's/^/   /'
}

# ---------------------------------------------------------------------------
step "Preflight" "platform at $PLATFORM, audit log at $OTDF_LOG, files in $WORKDIR"
[[ -r "$OTDF_LOG" ]] || die "cannot read OTDF_LOG=$OTDF_LOG"
grep -q "reads the policy graph maintained in Plot" "$OTDF_LOG" ||
  die "the platform is not using Plot; set services.authorization.relationship_engine (see README.md)"
pass "authorization reads the policy graph maintained in Plot"
[[ -n "$(value_id "$APOLLO")" ]] || die "demo policy is missing; run setup.sh"
pass "demo policy present: client ${CLIENT_ID} holds clearance=secret, program=apollo"

# ---------------------------------------------------------------------------
step "One platform, both containers" \
  "TDFs are written in a Keep container by default. --container zip writes the" \
  "original ZIP layout, so rollback is a per-file choice, not a migration."
echo "Apollo program memo: launch window moves to Tuesday." >memo.txt
show "otdfctl encrypt memo.txt -a clearance/confidential -a program/apollo"
otdf encrypt memo.txt -o memo.tdf -a "$CONFIDENTIAL" -a "$APOLLO" >/dev/null
show "otdfctl encrypt memo.txt --container zip ..."
otdf encrypt memo.txt -o memo-zip.tdf --container zip -a "$CONFIDENTIAL" -a "$APOLLO" >/dev/null
for f in memo.tdf memo-zip.tdf; do
  printf '   %-14s %5d bytes, starts with %s\n' "$f" "$(wc -c <"$f")" "$(head -c 4 "$f" | LC_ALL=C tr -c '[:print:]' '.')"
done
[[ "$(head -c 4 memo.tdf)" == KEEP ]] && pass "default output is a Keep container" || fail "default output is not Keep"
[[ "$(head -c 2 memo-zip.tdf)" == PK ]] && pass "--container zip is a ZIP archive" || fail "--container zip is not ZIP"
if [[ -n "$KEEP" ]]; then
  show "keep verify memo.tdf   # the Rust implementation, no keys needed"
  "$KEEP" verify memo.tdf | sed 's/^/   /'
  "$KEEP" list memo.tdf | sed 's/^/   /'
  pass "an independent Keep implementation reads and verifies the Go-written TDF"
fi

# ---------------------------------------------------------------------------
step "Existing files keep working" "The reader detects the container, so ZIP TDFs decrypt as before."
for f in memo.tdf memo-zip.tdf; do
  show "otdfctl decrypt $f"
  if out="$(otdf decrypt "$f" 2>&1)" && [[ "$out" == "$(cat memo.txt)" ]]; then
    echo "   $out"
    pass "$f decrypts"
  else
    fail "$f did not decrypt: $out"
  fi
done

# ---------------------------------------------------------------------------
step "Every byte of the container is checked" \
  "Change one character of the manifest's mimeType in both files. mimeType is" \
  "not covered by the policy binding, so only the container can notice."
for f in memo memo-zip; do
  cp "$f.tdf" "$f-edited.tdf"
  off="$(grep -abo 'text/plain' "$f-edited.tdf" | head -n 1 | cut -d: -f1)"
  printf 'N' | dd of="$f-edited.tdf" bs=1 seek=$((off + 9)) conv=notrunc 2>/dev/null
done
show "otdfctl decrypt memo-edited.tdf       # Keep"
msg="$(decrypt_error memo-edited.tdf)"
echo "   $msg"
if ! decrypts memo-edited.tdf && [[ "$msg" == *"hash mismatch"* ]]; then
  pass "Keep refuses the edited manifest"
else
  fail "Keep accepted an edited manifest"
fi
show "otdfctl decrypt memo-zip-edited.tdf   # ZIP"
if decrypts memo-zip-edited.tdf; then
  mime="$(otdf inspect memo-zip-edited.tdf 2>/dev/null | jq -r '.. | .mimeType? // empty' | head -n 1)"
  echo "   decrypted; the manifest now says mimeType: $mime"
  pass "the ZIP reader accepts the edit silently"
else
  fail "the ZIP reader refused the edit (the comparison no longer holds)"
fi
echo "   ${dim}This is integrity, not tamper-proofing: Keep's checksums are unkeyed, so a"
echo "   deliberate attacker can recompute them. The policy binding, assertion"
echo "   signatures and payload authentication tags remain the security controls.${reset}"

# ---------------------------------------------------------------------------
step "Why was access granted?" \
  "Each decision records the relationship path that granted every attribute value," \
  "and the Plot revision and digest it was read from. Nothing is inferred afterwards."
before="$(decision_count)"
show "otdfctl decrypt memo.tdf && why.sh"
decrypts memo.tdf || fail "memo.tdf did not decrypt"
wait_decision "$before" || fail "no decision appeared in the audit log"
why
if "$here/why.sh" "$OTDF_LOG" | grep -q "hierarchy: dominates"; then
  pass "confidential was granted through secret, by hierarchy"
else
  fail "the decision does not show the hierarchy path"
fi

# ---------------------------------------------------------------------------
step "Why was access denied?" "A denial names the value no relationship grants."
otdf encrypt memo.txt -o topsecret.tdf -a "$TOPSECRET" -a "$APOLLO" >/dev/null
otdf encrypt memo.txt -o gemini.tdf -a "$CONFIDENTIAL" -a "$GEMINI" >/dev/null
before="$(decision_count)"
show "otdfctl decrypt topsecret.tdf; otdfctl decrypt gemini.tdf; why.sh -n 2"
decrypts topsecret.tdf && fail "topsecret.tdf decrypted"
decrypts gemini.tdf && fail "gemini.tdf decrypted"
wait_decision $((before + 1)) || fail "denials did not appear in the audit log"
why 2
denials="$("$here/why.sh" -n 2 "$OTDF_LOG" | grep -c "no path grants read" || true)"
[[ "$denials" == 2 ]] && pass "both denials name the missing grant" || fail "expected 2 explained denials, saw $denials"

# ---------------------------------------------------------------------------
step "Policy changes reach the graph on its next refresh, visibly" \
  "Remove the program=apollo mapping. No restart. Within one refresh interval the" \
  "graph commits the change and decisions are denied at a new revision; restoring" \
  "the mapping grants access at another. Nothing is rebuilt per request."
decrypts memo.tdf
granted_rev="$(last_revision)"
show "otdfctl policy subject-mappings delete (program=apollo)"
unmap_value "$APOLLO"
if took="$(until_outcome deny memo.tdf)"; then pass "revoked: memo.tdf is denied after ${took}s"; else fail "memo.tdf still decrypts after revocation"; fi
revoked_rev="$(last_revision)"
why
show "otdfctl policy subject-mappings create (program=apollo)"
map_value "$APOLLO" >/dev/null
if took="$(until_outcome permit memo.tdf)"; then pass "restored: memo.tdf decrypts after ${took}s"; else fail "memo.tdf did not decrypt after restoring"; fi
restored_rev="$(last_revision)"
echo "   revisions: granted $granted_rev -> revoked $revoked_rev -> restored $restored_rev"
if ((revoked_rev > granted_rev && restored_rev > revoked_rev)); then
  pass "each policy change is a new revision in the decision record"
else
  fail "revisions did not advance with the policy changes"
fi

# ---------------------------------------------------------------------------
step "If the engine fails, access fails closed" \
  "Kill the Plot sidecar. The in-flight decision is refused, never permitted;" \
  "the platform starts a new sidecar for the next request."
show "pkill -x plot-relations"
if pkill -x plot-relations; then
  if decrypts memo.tdf; then
    fail "a request was permitted while the engine was down"
  else
    pass "the request during the failure is refused (403, pdp-denied)"
  fi
  recovered=0
  for _ in 1 2 3; do
    if decrypts memo.tdf; then
      recovered=1
      break
    fi
    sleep 1
  done
  ((recovered)) && pass "a new sidecar answers the next request" || fail "the platform did not recover"
else
  fail "no plot-relations process was running"
fi

# ---------------------------------------------------------------------------
step "What it costs" "Measured on this branch; full tables in .project/benchmarks/."
cat <<'EOF'
   Container (Keep vs ZIP)            Authorization (Plot vs in-process)
   write throughput   about half       one-resource decision   ~0.4 ms vs ~0.02 ms
   encrypt, 4 KiB      +5%             20-resource decision    ~1.1 ms vs ~0.11 ms
   decrypt with KAS    no change       entitlement listing     ~1.4 ms vs ~0.04 ms
   random ReadAt       42% faster      sidecar process         one per platform
   size, small file    +111 bytes      enabled by              configuration, off by default
   only Go reads Keep today: the JS and Java SDKs and older Go SDKs read ZIP only
EOF

echo
if ((failures)); then
  echo "${red}${failures} claim(s) did not hold${reset}"
  exit 1
fi
echo "${green}all claims held${reset}  (files in $WORKDIR)"
