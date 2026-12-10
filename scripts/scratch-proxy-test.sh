#!/usr/bin/env bash
# Proxy test for the `FROM scratch` image (Docker itself is not installed on this machine):
# run the exact static musl sidecar binary as a non-root user, with an EMPTY environment
# (no PATH/HOME, as in scratch), a read-only cert mount and a writable state dir.
set -u
REPO="${REPO:-$(cd "$(dirname "$0")/.." && pwd)}"
T=$(mktemp -d /tmp/legion-scratch-test.XXXXXX)
cp "$REPO/target/x86_64-unknown-linux-musl/release/sidecar" "$T/legion-pq-sidecar"
chmod +x "$T/legion-pq-sidecar"
GC="${GC:-$REPO/scripts/gen-certs.sh}"
cp "$GC" "$T/gen-certs.sh"

echo "uid: $(id -u) ($(id -un))   (must be non-root)"
echo "--- static? ---"
file "$T/legion-pq-sidecar" | sed 's/,.*statically/, statically/' | cut -c1-160
ldd "$T/legion-pq-sidecar" 2>&1 | head -n1

echo "--- gen-certs.sh ---"
( cd "$T" && CERT_DIR="$T/certs" sh ./gen-certs.sh ci.legion.local 127.0.0.1 >/dev/null 2>&1 ) && ls "$T/certs" | tr '\n' ' ' && echo
chmod a-w "$T/certs" "$T/certs"/*.pem
mkdir -m 700 "$T/data"

PORT=19443
env -i LEGION_LISTEN="127.0.0.1:$PORT" LEGION_DATA_DIR="$T/data" \
  LEGION_CERT="$T/certs/cert.pem" LEGION_KEY="$T/certs/key.pem" \
  LEGION_DOMAIN=ci.legion.local LEGION_UPSTREAM=127.0.0.1:1 \
  LEGION_ISSUER_PK=$(printf '%064d' 0) \
  "$T/legion-pq-sidecar" > "$T/log.txt" 2>&1 &
PID=$!
sleep 6
echo "--- sidecar process alive: $(kill -0 $PID 2>/dev/null && echo yes || echo NO) ---"
echo "--- /_legion/status over pinned TLS ---"
curl -sS --cacert "$T/certs/ca.pem" --resolve ci.legion.local:$PORT:127.0.0.1 https://ci.legion.local:$PORT/_legion/status | cut -c1-200
echo
echo "--- GET / with no token ---"
curl -s -o /dev/null -w "HTTP %{http_code}\n" --cacert "$T/certs/ca.pem" --resolve ci.legion.local:$PORT:127.0.0.1 https://ci.legion.local:$PORT/
echo "--- plain HTTP to TLS port ---"
curl -s -m 3 -o /dev/null -w "HTTP %{http_code}\n" http://127.0.0.1:$PORT/ || true
kill $PID 2>/dev/null; wait $PID 2>/dev/null
echo "--- sidecar log ---"
cat "$T/log.txt" | cut -c1-200
chmod -R u+w "$T"; rm -rf "$T"
