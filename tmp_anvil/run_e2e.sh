#!/usr/bin/env bash
# End-to-end on-chain validation of the BLS12-381 Groth16 Solidity verifier on
# anvil (EIP-2537 final precompile addresses: G1MSM=0x0c, PAIRING=0x0f).
#
# Confirms:
#  A. the exported verifier at HEAD verifies a valid proof on-chain via the
#     real EIP-2537 precompiles, and rejects tampered proofs / wrong public
#     inputs;
#  B. a verifier mis-wired to 0x10 (MAP_FP_TO_G1 — the draft-EIP numbering
#     trap) rejects everything: the 0x0f address in the template is correct;
#  C. the precompile output validation (commit "validate BLS12-381 precompile
#     outputs") matters: the OLD check is a BITWISE and(1, word) — only bit 0
#     of the pairing result is tested, so an odd non-1 response (3, 43) lets
#     tampered proofs and wrong public inputs through (soundness hole); the
#     checks at HEAD (result==1, returndatasize==0x20) reject all
#     non-conforming responses (3, 43, empty).
set -u
# forge routes http://127.0.0.1 through $http_proxy otherwise (502)
export no_proxy=127.0.0.1,localhost NO_PROXY=127.0.0.1,localhost

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$ROOT/tmp_anvil"
F="$T/foundry"
RPC=http://127.0.0.1:8545
PASS=0; FAIL=0

say() { printf '%s\n' "$*"; }

# ---------- Phase 0: regenerate proof artifacts from current tree ----------
say "== regenerating proof/vk artifacts (fresh setup) =="
( cd "$ROOT" && go run ./tmp_anvil/gen "$T/out" ) || { say "gen failed"; exit 1; }

# ---------- Phase 1: anvil + funded throwaway key ----------
say "== starting anvil =="
PK=$(cast wallet new | grep -oE '0x[0-9a-f]{64}' | head -1)
ADDR=$(cast wallet address "$PK")
anvil --port 8545 > "$T/anvil2.log" 2>&1 &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null' EXIT
for i in $(seq 1 50); do cast rpc eth_chainId --rpc-url $RPC >/dev/null 2>&1 && break; sleep 0.2; done
cast rpc anvil_setBalance "$ADDR" 0xDE0B6B3A7640000 --rpc-url $RPC >/dev/null # 100 ETH

# ---------- Phase 2: rebuild foundry sources from the fresh export ----------
say "== building verifier variants from fresh export =="
rm -rf "$F/src" "$F/out"; mkdir -p "$F/src"

cat > "$F/src/Mocks.sol" <<'EOF'
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract MockPairing3 { fallback() external { assembly { mstore(0, 3) return(0, 0x20) } } }
contract MockPairing43 { fallback() external { assembly { mstore(0, 43) return(0, 0x20) } } }
contract MockPairingEmpty { fallback() external { assembly { return(0, 0) } } }
EOF

V="$T/out/verifier_fixed.sol"

# mkvariant <ContractName> <pairAddr:0xHEX|-> <oldChecks:0|1>
mkvariant() {
  local name=$1 pair=$2 old=$3 out="$F/src/$1.sol"
  cp "$V" "$out"
  sed -i '' "s/^contract Verifier {/contract $name {/" "$out"
  if [ "$pair" != "-" ]; then
    # decimal form: a checksummed hex literal types as address, not uint256
    pair=$(python3 -c "print(int('$pair',16))")
    sed -i '' "s/PRECOMPILE_BLS12_PAIR = 0x0f;/PRECOMPILE_BLS12_PAIR = $pair;/" "$out"
  fi
  if [ "$old" = "1" ]; then
    # revert to pre-validation checks
    sed -i '' '/success := and(success, eq(returndatasize(), 0x80))/d' "$out"
    sed -i '' '/success := and(success, eq(returndatasize(), 0x20))/d' "$out"
    sed -i '' 's/success := and(success, eq(mload(f), 1))/success := and(success, mload(f))/' "$out"
  fi
}

# deploy <file:Contract> ; echoes address
deploy() { forge create --broadcast --root "$F" --rpc-url $RPC --private-key "$PK" "$1" 2>&1 | grep 'Deployed to:' | awk '{print $3}'; }

# ---------- Phase 3: deploy mocks, then wire variants to them ----------
say "== deploying mocks =="
M3=$(deploy src/Mocks.sol:MockPairing3)
M43=$(deploy src/Mocks.sol:MockPairing43)
ME=$(deploy src/Mocks.sol:MockPairingEmpty)
case "$M3$M43$ME" in 0x*0x*0x*) ;; *) say "mock deploy failed"; kill $ANVIL_PID 2>/dev/null; exit 1;; esac
say "MockPairing3=$M3 MockPairing43=$M43 MockPairingEmpty=$ME"

mkvariant VerifierAsIs      -      0  # HEAD template, untouched (0x0f + validation checks)
mkvariant VerifierMapFp     0x10   0  # pairing mis-wired to MAP_FP_TO_G1 (draft-EIP trap)
mkvariant VerifierOldChecks -      1  # 0x0f, checks reverted to truthy-word
mkvariant VerifierNewM3     "$M3"  0
mkvariant VerifierOldM3     "$M3"  1
mkvariant VerifierNewM43    "$M43" 0
mkvariant VerifierOldM43    "$M43" 1
mkvariant VerifierNewME     "$ME"  0
mkvariant VerifierOldME     "$ME"  1

( cd "$F" && forge build ) >/dev/null 2>&1 || { say "forge build failed"; kill $ANVIL_PID 2>/dev/null; exit 1; }

say "== deploying verifiers =="
for n in VerifierAsIs VerifierMapFp VerifierOldChecks VerifierNewM3 VerifierOldM3 VerifierNewM43 VerifierOldM43 VerifierNewME VerifierOldME; do
  a=$(deploy src/$n.sol:$n)
  [ -n "$a" ] || { say "deploy failed for $n"; kill $ANVIL_PID 2>/dev/null; exit 1; }
  eval "$n=$a"
done

# ---------- Phase 4: run the matrix ----------
PROOF="0x$(cat "$T/out/proof.hex")"
BAD="0x$(cat "$T/out/proof_bad.hex")"
PUB=$(cat "$T/out/pub.txt")

# check <label> <contractVar> <proof> <pub> <expected:ACCEPT|REJECT>
check() {
  local label=$1 cvar=$2 proof=$3 pub=$4 expect=$5 out rc result verdict
  eval c=\$$cvar
  out=$(cast call "$c" "verifyProof(bytes,uint256[1])" "$proof" "[$pub]" --rpc-url $RPC 2>&1); rc=$?
  if [ $rc -eq 0 ]; then result=ACCEPT; else result=REJECT; fi
  if [ "$expect" = INFO ]; then verdict='(informational)'; 
  elif [ "$result" = "$expect" ]; then verdict=ok; PASS=$((PASS+1)); else verdict=**MISMATCH**; FAIL=$((FAIL+1)); fi
  printf '  %-46s %-6s (want %s) %s\n' "$label" "$result" "$expect" "$verdict"
}

say; say "== A. HEAD template against real precompiles (0x0f pairing) =="
check "AsIs / valid proof"                VerifierAsIs     "$PROOF" "$PUB" ACCEPT
check "AsIs / tampered proof"             VerifierAsIs     "$BAD"   "$PUB" REJECT
check "AsIs / wrong public input"         VerifierAsIs     "$PROOF" 36    REJECT
check "OldChecks / valid proof"           VerifierOldChecks "$PROOF" "$PUB" ACCEPT
check "OldChecks / tampered proof"        VerifierOldChecks "$BAD"   "$PUB" REJECT
check "OldChecks / wrong public input"    VerifierOldChecks "$PROOF" 36    REJECT

say "== B. pairing mis-wired to 0x10 (MAP_FP_TO_G1) =="
check "MapFp / valid proof"               VerifierMapFp    "$PROOF" "$PUB" REJECT

say "== C. non-conforming pairing responses (mocked precompile) =="
check "OldChecks+Mock3 / valid proof"     VerifierOldM3    "$PROOF" "$PUB" ACCEPT
check "OldChecks+Mock3 / wrong pub input" VerifierOldM3    "$PROOF" 36    ACCEPT
check "HEAD+Mock3 / valid proof"          VerifierNewM3    "$PROOF" "$PUB" REJECT
# old check is BITWISE and(1, word): only bit 0 of the result word is tested.
# 3 and 43 are odd (bit0 set, != 1) -> old checks accept (hole), HEAD checks reject.
# empty return -> mload reads stale pairing-input memory; its bit 0 varies per
# proof, so the old check's outcome is not deterministic (informational only).
check "OldChecks+Mock3 / tampered proof"  VerifierOldM3    "$BAD"   "$PUB" ACCEPT
check "OldChecks+Mock43 / valid proof"    VerifierOldM43   "$PROOF" "$PUB" ACCEPT
check "HEAD+Mock43 / valid proof"         VerifierNewM43   "$PROOF" "$PUB" REJECT
check "OldChecks+MockEmpty (bit0 varies)" VerifierOldME    "$PROOF" "$PUB" INFO
check "HEAD+MockEmpty / valid proof"      VerifierNewME    "$PROOF" "$PUB" REJECT

say
say "RESULT: $PASS passed, $FAIL mismatched"
[ $FAIL -eq 0 ]
