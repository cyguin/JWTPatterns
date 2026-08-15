#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_RESULTS="$ROOT/results/tmp"

echo "=== JWTPatterns Slice 3 ==="
echo ""

rm -rf "$TMP_RESULTS"

# --- Node.js harnesses ---
echo "--- harness: node-jsonwebtoken ---"
cd "$ROOT/harnesses/node-jsonwebtoken"
npm install --silent 2>/dev/null
npm test 2>&1 || true

echo ""
echo "--- harness: node-jose ---"
cd "$ROOT/harnesses/node-jose"
npm install --silent 2>/dev/null
npm test 2>&1 || true

echo ""
echo "--- harness: node-fast-jwt ---"
cd "$ROOT/harnesses/node-fast-jwt"
npm install --silent 2>/dev/null
npm test 2>&1 || true

# --- Python harnesses ---
echo ""
echo "--- harness: python-pyjwt ---"
cd "$ROOT/harnesses/python-pyjwt"
pip3 install -r requirements.txt -q 2>/dev/null
python3 -m pytest tests/ -v 2>&1 || true
pip3 freeze > "$ROOT/results/python-pyjwt-pip-freeze.txt"

echo ""
echo "--- harness: python-jose ---"
cd "$ROOT/harnesses/python-jose"
pip3 install -r requirements.txt -q 2>/dev/null
python3 -m pytest tests/ -v 2>&1 || true
pip3 freeze > "$ROOT/results/python-jose-pip-freeze.txt"

# --- Go harnesses ---
echo ""
echo "--- harness: go-golang-jwt ---"
cd "$ROOT/harnesses/go-golang-jwt"
go mod tidy 2>/dev/null
go test ./... -v -count=1 2>&1 || true

echo ""
echo "--- harness: go-lestrrat-jwx ---"
cd "$ROOT/harnesses/go-lestrrat-jwx"
go mod tidy 2>/dev/null
go test ./... -v -count=1 2>&1 || true

# --- .NET harness ---
echo ""
echo "--- harness: dotnet-system-identitymodel ---"
cd "$ROOT/harnesses/dotnet-system-identitymodel"
dotnet test --verbosity normal 2>&1 || true

echo ""
echo "--- aggregating results ---"
node "$ROOT/runner/aggregate.js"

echo ""
echo "=== Done ==="
echo "Results written to $ROOT/results/matrix.json"
