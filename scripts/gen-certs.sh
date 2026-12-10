#!/usr/bin/env sh
# Generate a private CA and a server certificate for the sidecar (demo / self-hosted use).
# Usage: scripts/gen-certs.sh <domain> [extra-ip]
#   e.g. scripts/gen-certs.sh app.legion.local 127.0.0.1
#
# Output (in ./certs):
#   ca.pem      public CA cert  -> give to clients (goes inside each .legionkey via `legion_issuer add --ca`)
#   cert.pem    server cert     -> mounted into the sidecar
#   key.pem     server key      -> mounted into the sidecar
#   ca_key.pem  CA private key  -> KEEP OFFLINE. Never mount into the container.
#
# Production deployments should use a real ACME/PKI-issued certificate instead.
set -eu

DOMAIN="${1:?usage: gen-certs.sh <domain> [extra-ip]}"
EXTRA_IP="${2:-127.0.0.1}"
OUT="${CERT_DIR:-certs}"
mkdir -p "$OUT"
cd "$OUT"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout ca_key.pem -out ca.pem -days 3650 -subj "/CN=Legion-PQ Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout key.pem -out server.csr -subj "/CN=$DOMAIN"

cat > ext.cnf <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:$DOMAIN,IP:$EXTRA_IP
EOF

openssl x509 -req -in server.csr -CA ca.pem -CAkey ca_key.pem -CAcreateserial \
  -out cert.pem -days 365 -extfile ext.cnf
rm -f server.csr ext.cnf

# The container runs as UID 65532, so it must be able to read the server key.
# This is acceptable for a local demo directory; use Docker/Kubernetes secrets in production.
chmod 644 cert.pem ca.pem key.pem
chmod 600 ca_key.pem

echo "Wrote $OUT/{ca.pem,cert.pem,key.pem,ca_key.pem}. Keep ca_key.pem offline."
