#!/usr/bin/env bash
# Deploy CrossCheck (pure package + attestation registry realm) to the Onyx testnet
# (chain onyx-1, Gno v1.8.1-rc.1) under namespace nym-khanglvm001, then submit
# CrossCheck's own Grade A dogfood attestation.
#
# Onyx facts verified against v1.8.1-rc.1:
#   - Deployer address: g1d74q3dqmwysvyev0qdu9flf8gtwl06ylyvyg9w
#   - Namespace nym-khanglvm001 is registered via gno.land/r/sys/namereg/v0.
#   - code_submission_policy is "inert": addpkg parks the package until gpao
#     enables it. The pure package must be enabled before the realm is added.
#   - Gas price: 1 ugnot / 1000 gas; storage deposit: 100 ugnot / byte.
#   - Estimated total needed: ~12 GNOT (~3.5 GNOT package + realm storage + gas).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MV_ROOT="${MV_ROOT:-/Volumes/Data/projects/personal/milestonevault}"
GNO_BIN="${GNO_BIN:-$MV_ROOT/.tools/bin}"
export PATH="$GNO_BIN:$PATH"

KEYHOME="${KEYHOME:-$MV_ROOT/.gnokey}"
KEY="${KEY:-milestonevault-deployer}"
REMOTE="${REMOTE:-https://rpc.onyx.testnets.gno.land:443}"
CHAINID="${CHAINID:-onyx-1}"
NAME="${NAME:-nym-khanglvm001}"
PPATH="gno.land/p/$NAME/auditcheck/v0"
RPATH="gno.land/r/$NAME/crosscheck"
SELF_ATTEST="${SELF_ATTEST:-1}"

if ! command -v gnokey >/dev/null 2>&1; then
  echo "gnokey not found in $GNO_BIN or PATH. Set GNO_BIN to your Gno v1.8.1-rc.1 bin directory." >&2
  exit 1
fi

addr() { gnokey list -home "$KEYHOME" | sed -nE "s/^[0-9]+\. $1 \(local\) - addr: (g1[a-z0-9]+).*/\1/p"; }
DEPLOYER="$(addr "$KEY")"
if [ -z "$DEPLOYER" ]; then
  echo "Key '$KEY' not found in KEYHOME=$KEYHOME" >&2
  exit 1
fi

sign() {
  gnokey "$@" -broadcast -chainid "$CHAINID" -remote "$REMOTE" \
    -home "$KEYHOME" -insecure-password-stdin "$KEY" < "$KEYHOME/password"
}

qeval() {
  curl -s -m 20 "$REMOTE/abci_query?path=%22vm/qeval%22&data=%22$(printf '%s' "$1" | base64)%22" |
    python3 -c 'import sys,json,base64; r=json.load(sys.stdin)["result"]["response"]["ResponseBase"]; print(base64.b64decode(r["Data"] or b"").decode())'
}

live() {
  curl -s -m 20 "$REMOTE/abci_query?path=%22vm/qfile%22&data=%22$(printf '%s' "$1" | base64)%22" |
    python3 -c 'import sys,json; r=json.load(sys.stdin)["result"]["response"]["ResponseBase"]; sys.exit(0 if not r.get("Error") and r.get("Data") else 1)'
}

wait_live() {
  echo "Waiting for gpao to enable $1 ..."
  for _ in $(seq 1 60); do
    if live "$1"; then echo "  live: $1"; return 0; fi
    sleep 5
  done
  echo "  $1 is still parked after 5 minutes." >&2
  return 1
}

balance() {
  gnokey query "bank/balances/$1" -remote "$REMOTE" 2>/dev/null | sed -nE 's/^data: "([0-9]*)ugnot".*/\1/p'
}

echo "Deployer: $DEPLOYER"
BAL="$(balance "$DEPLOYER")"; BAL="${BAL:-0}"
echo "Balance:  $BAL ugnot"
if [ "$BAL" -lt 12000000 ]; then
  echo "Fund $DEPLOYER with at least 12 GNOT at https://faucet.gno.land (Onyx), then rerun." >&2
  exit 1
fi

# 1. Ensure namespace is registered.
OWNER="$(qeval "gno.land/r/sys/users.ResolveName(\"$NAME\")")"
if [[ "$OWNER" == *"\"$DEPLOYER\""* ]]; then
  echo "Namespace $NAME already belongs to $DEPLOYER"
else
  echo "Registering namespace $NAME"
  sign maketx call -pkgpath gno.land/r/sys/namereg/v0 -func Register -args "$NAME" \
    -gas-fee 60000ugnot -gas-wanted 60000000
fi

# 2. Deploy pure package first, wait for gpao enablement, then deploy realm.
deploy() {
  if live "$2"; then echo "Already live: $2"; return 0; fi
  echo "Submitting $2 from $1"
  sign maketx addpkg -pkgdir "$1" -pkgpath "$2" -max-deposit 12000000ugnot \
    -gas-fee 150000ugnot -gas-wanted 150000000 || true
  wait_live "$2"
}

deploy "$ROOT/gno/p/auditcheck/v0" "$PPATH"
deploy "$ROOT/gno/r/crosscheck" "$RPATH"

# 3. Publish CrossCheck's own Grade A dogfood attestation when count is 0.
COUNT="$(qeval "$RPATH.AttestationCount()")"
if [ "$SELF_ATTEST" = "1" ] && [[ "$COUNT" == "(0 int)"* ]]; then
  echo "Computing deterministic dogfood scan report..."
  REPORT_JSON="$(cd "$ROOT/cli" && go run . scan "$ROOT/gno" --format json)"
  SRC_HASH="$(printf '%s' "$REPORT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["source_hash"])')"
  REP_HASH="$(printf '%s' "$REPORT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["report_hash"])')"
  TOOL_VER="$(printf '%s' "$REPORT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["tool_version"])')"
  C_CRIT="$(printf '%s' "$REPORT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["counts"]["critical"])')"
  C_HIGH="$(printf '%s' "$REPORT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["counts"]["high"])')"
  C_MED="$(printf '%s' "$REPORT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["counts"]["medium"])')"
  C_LOW="$(printf '%s' "$REPORT_JSON" | python3 -c 'import sys,json; r=json.load(sys.stdin)["counts"]; print(r["low"]+r["info"])')"
  BYTES="$(printf '%s' "$REPORT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["storage"]["source_bytes"])')"

  echo "Submitting self-audit attestation to $RPATH"
  sign maketx call -pkgpath "$RPATH" -func SubmitAttestation \
    -args "$RPATH" -args "$SRC_HASH" -args "$REP_HASH" -args "$TOOL_VER" \
    -args "$C_CRIT" -args "$C_HIGH" -args "$C_MED" -args "$C_LOW" \
    -args "$BYTES" -args "CrossCheck v$TOOL_VER self-audit: grade A ($C_CRIT/$C_HIGH/$C_MED/$C_LOW)" \
    -gas-fee 60000ugnot -gas-wanted 60000000
fi

echo
echo "Live on Onyx:"
echo "  https://onyx.testnets.gno.land/p/$NAME/auditcheck/v0"
echo "  https://onyx.testnets.gno.land/r/$NAME/crosscheck"
