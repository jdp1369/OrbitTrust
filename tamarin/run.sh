#!/usr/bin/env bash
# OrbitTrust: prove every lemma of the paper's Tamarin models and check the attack models.
# Usage: ./run.sh [per-lemma timeout in s, default 1800] [Haskell heap, default 6g]
# Needs tamarin-prover 1.12 and maude 3.x on PATH; about 8 GB RAM. Writes logs/ and logs/summary.txt.
set -u
export LC_ALL=C.UTF-8
cd "$(dirname "$0")"
TO=${1:-1800}; HEAP=${2:-6g}
mkdir -p logs; : > logs/summary.txt
fail=0

run() {  # model lemma expected(verified|falsified) heuristic
  local m=$1 l=$2 exp=$3 h=$4 t0=$(date +%s) log="logs/$(basename "$1" .spthy)_$2.log"
  timeout "$TO" tamarin-prover --heuristic="$h" --prove="$l" "$m" +RTS -M"$HEAP" -RTS > "$log" 2>&1
  local rc=$? r
  r=$(grep -E "^\s+$l \(" "$log" | head -1 | sed 's/^ *//')
  [ -z "$r" ] && r="$l: NO RESULT (exit $rc$([ $rc = 124 ] && echo ', timeout'))"
  local ok=MISMATCH
  case "$r" in *verified*) [ "$exp" = verified ] && ok=ok;; *falsified*) [ "$exp" = falsified ] && ok=ok;; esac
  [ $ok = ok ] || fail=1
  printf "%-8s %-36s %-72s %5ss\n" "$ok" "$(basename "$m")" "$r" "$(( $(date +%s) - t0 ))" | tee -a logs/summary.txt
}

echo "== Handover model (Table 1), any number of handovers"
for l in state_origin ct_origin ss_secrecy sig_origin auth_sig_origin accept_auth_issued \
         executable_caps_applied executable_boot_accept \
         epoch_key_secrecy terminal_auth_at_new_node node_auth_at_terminal caps_issued no_identity_misbinding; do
  run orbit_handover_v05_unbounded.spthy "$l" verified s
done

echo "== Outer handshake (PDK and full mode)"
for l in executable_pdk executable_full k0_secrecy_terminal k0_secrecy_gateway gateway_auth_at_terminal \
         terminal_auth_at_gateway_injective identity_hiding identity_hiding_external; do
  run orbit_phase1.spthy "$l" verified S
done

echo "== Delegation"
for l in executable delegation_integrity context_ownership server_binding; do
  run orbit_phase3_auth.spthy "$l" verified S
done

echo "== Outer handshake composed with the handover model (pre-v0.5 handover rules)"
for spec in "key_shape s" "leak_owner s" "state_origin s" "ct_origin s" "confss_origin s" \
            "k0_secrecy S" "p1_terminal_auth S" "p1_gateway_auth S" "ss_secrecy s" "sig_origin s" \
            "executable_handshake_pdk s" "executable_handshake_full s" "executable_one_handover s" \
            "executable_reactive_one S" "identity_hiding S" "epoch_key_secrecy s" \
            "terminal_auth_epoch0 S" "node_auth_epoch0 S" "capability_integrity S" "no_identity_misbinding S"; do
  set -- $spec; run orbit_composed_p1_p5.spthy "$1" verified "$2"
done

echo "== Attacks of Table 2: each model lacks one mechanism, the lemma must be falsified"
run attacks/orbit_handover_v1.spthy        terminal_auth_at_new_node falsified S   # A1
run attacks/orbit_handover_v02.spthy       capability_integrity      falsified S   # A2
run attacks/orbit_handover_v03_withT.spthy no_identity_misbinding    falsified S   # A4
run attacks/orbit_phase3_insecure.spthy    context_ownership         falsified S   # A5

[ $fail = 0 ] && echo "ALL AS EXPECTED" | tee -a logs/summary.txt || echo "SOME RESULTS DIFFER, see logs/" | tee -a logs/summary.txt
exit $fail
