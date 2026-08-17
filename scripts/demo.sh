#!/usr/bin/env bash
#
# zkasper hybrid consensus demo.
#
# Runs the zkasper adaptor against a fixture proof feed served over HTTP, then
# proves the failure mode: with the feed down the client refuses to serve
# finality rather than silently falling back to the sync committee.
#
# Everything runs offline. No RPC credentials, no network access.
#
#   ./scripts/demo.sh
#
set -euo pipefail

PORT="${ZKASPER_PORT:-8731}"
WORK="${ZKASPER_WORK:-/tmp/zkasper-demo}"
FIXTURES="$WORK/fixtures"
HTTPROOT="$WORK/http"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$REPO"

bold() { printf '\n\033[1m%s\033[0m\n' "$*"; }
fail() { printf '\033[31mFAIL: %s\033[0m\n' "$*" >&2; exit 1; }

command -v cargo >/dev/null || fail "cargo not found"
command -v python3 >/dev/null || fail "python3 not found (needed for the fixture HTTP server)"
[ -f ethereum/testdata/blocks/7109344.json ] || fail "mainnet testdata missing; run from a full checkout"

SERVER_PID=""
cleanup() { [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup EXIT

bold "==> Building"
cargo build -q -p helios-ethereum --example zkasper_demo || fail "build failed"

# ---------------------------------------------------------------------------
bold "==> Pass 1: generate fixtures and run against a file:// feed"
# ---------------------------------------------------------------------------
rm -rf "$WORK"; mkdir -p "$WORK"
ZKASPER_FIXTURES="$FIXTURES" ZKASPER_FEED="file://$FIXTURES" \
  cargo run -q -p helios-ethereum --example zkasper_demo || fail "file:// run failed"

# ---------------------------------------------------------------------------
bold "==> Pass 2: serve the same fixtures over HTTP and run against them"
# ---------------------------------------------------------------------------
# Lay the fixture files out under the routes the feed client requests, so a
# plain static file server satisfies them.
mkdir -p "$HTTPROOT/zkasper/v1/epoch-diff" "$HTTPROOT/zkasper/v1/finalization"
cp "$FIXTURES/vks.json"                  "$HTTPROOT/zkasper/v1/vks"
cp "$FIXTURES/bootstrap.json"            "$HTTPROOT/zkasper/v1/bootstrap"
cp "$FIXTURES/finalization/latest.json"  "$HTTPROOT/zkasper/v1/finalization/latest"
for f in "$FIXTURES"/epoch_diff/*.json; do
  cp "$f" "$HTTPROOT/zkasper/v1/epoch-diff/$(basename "$f" .json)"
done

(cd "$HTTPROOT" && exec python3 -m http.server "$PORT" --bind 127.0.0.1) >/dev/null 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
  if curl -sf "http://127.0.0.1:$PORT/zkasper/v1/vks" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
curl -sf "http://127.0.0.1:$PORT/zkasper/v1/vks" >/dev/null \
  || fail "fixture HTTP server never came up on port $PORT"
echo "    proof feed serving on http://127.0.0.1:$PORT"

ZKASPER_FIXTURES="$FIXTURES" ZKASPER_FEED="http://127.0.0.1:$PORT" \
  cargo run -q -p helios-ethereum --example zkasper_demo || fail "http run failed"

# ---------------------------------------------------------------------------
bold "==> Pass 3: with the proof feed DOWN, the client must refuse to continue"
# ---------------------------------------------------------------------------
kill "$SERVER_PID" 2>/dev/null || true
wait "$SERVER_PID" 2>/dev/null || true
SERVER_PID=""
sleep 0.3

set +e
ZKASPER_FIXTURES="$FIXTURES" ZKASPER_FEED="http://127.0.0.1:$PORT" \
  cargo run -q -p helios-ethereum --example zkasper_demo 2>&1 | tail -6
STATUS="${PIPESTATUS[0]}"
set -e

if [ "$STATUS" -eq 0 ]; then
  fail "client succeeded with the proof feed down; it must fail loudly instead"
fi
printf '\n\033[32m    correct: exited %s rather than degrading to unproved finality\033[0m\n' "$STATUS"

bold "==> Demo complete"
cat <<'TXT'
    PROOF-BACKED   finalized root, its beacon block, and the execution payload
                   derived from it. Accumulator confirmed against the canonical
                   chain before anything was served.
    FIXTURE        the Zisk proof bodies are empty; no mainnet prover exists yet,
                   so verify_vadcop_final_proof is skipped. Every other check runs.
    SYNC-COMMITTEE latest / eth_call, unchanged from upstream Helios.

    See README-zkasper.md for the trust model and the open soundness gap.
TXT
