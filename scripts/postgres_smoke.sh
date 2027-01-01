#!/usr/bin/env bash
# Local proof that the broker's state outlives its container, wired exactly as infra/ecs.yaml
# wires it: ACB_DATABASE_URL with no password in it, TLS with the server certificate verified
# (sslmode=verify-full), and the user and password
# read from a Secrets Manager secret shaped like the one RDS manages (ACB_DATABASE_CREDENTIALS).
#
#   scripts/postgres_smoke.sh [--image TAG] [--no-build]
#
# Starts PostgreSQL 17 with TLS on (its certificate issued by a CA made for this run), a local
# Secrets Manager (moto server), and the broker image read-only and non-root. Then:
#   0. a connection that trusts the wrong CA (the RDS bundle baked into the image) or names the
#      wrong host is refused, so verify-full really checks
#   1. broker A issues a grant and leaves one pending; A is removed (a replaced ECS task)
#   2. broker B sees both grants, introspects A's token as active, approves and picks up the
#      pending one, and the audit chain verifies as one chain across A and B
#   3. the database password is rotated as RDS does it (role and secret), and broker C, started
#      afterwards, connects with nothing but the secret
# Every password, API key and signing key is made for this run and none is printed. No AWS.
set -euo pipefail

IMAGE="acb:smoke"
BUILD=1
PG_IMAGE="postgres:17"
MOTO_IMAGE="motoserver/moto:5.2.7"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    *) echo "usage: $0 [--image TAG] [--no-build]" >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
PY="${ACB_PYTHON:-}"
if [[ -z "$PY" ]]; then
  if [[ -x .venv/bin/python ]]; then PY=".venv/bin/python"; else PY="python3"; fi
fi
unset PYTHONPATH PYTHONHOME
"$PY" -c 'import boto3' 2>/dev/null || { echo "error: $PY lacks boto3; set ACB_PYTHON" >&2; exit 1; }

RUN="acb-pgsmoke-$$"
NET="$RUN-net"
TLS_DIR="$(mktemp -d)"
cleanup() {
  docker rm -fv "$RUN-a" "$RUN-b" "$RUN-c" "$RUN-pg" "$RUN-sm" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf -- "$TLS_DIR"
}
trap cleanup EXIT

if [[ "$BUILD" == 1 ]]; then
  docker build -q -t "$IMAGE" . >/dev/null
fi
docker network create "$NET" >/dev/null

rand() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
PG_PASSWORD="$(rand)"
API_KEY="smoke-$(rand)"
APPROVER_KEY="smoke-$(rand)"
sha() { printf '%s' "$1" | "$PY" -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'; }
SIGNING_PEM="$("$PY" -c '
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K
print(K.generate().private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode())')"
# policy.example.yaml with this run's agent key and an approver key added.
POLICY="$(sed -E "s/^(    key_sha256: )[0-9a-f]{64}$/\1$(sha "$API_KEY")/; s/^(  tim: \{key_sha256: )[0-9a-f]{64}\}$/\1$(sha "$APPROVER_KEY")}/" policy.example.yaml)"

echo "== PostgreSQL 17 with TLS"
# A CA for this run, and a server certificate from it that names the host "pg" only, the way an
# RDS certificate names the instance endpoint. The brokers trust this CA with sslmode=verify-full.
openssl req -x509 -nodes -newkey rsa:2048 -keyout "$TLS_DIR/ca.key" -out "$TLS_DIR/ca.crt" \
  -subj '/CN=acb smoke CA' -days 1 >/dev/null 2>&1
openssl req -nodes -newkey rsa:2048 -keyout "$TLS_DIR/server.key" -out "$TLS_DIR/server.csr" \
  -subj '/CN=pg' >/dev/null 2>&1
printf 'subjectAltName=DNS:pg\n' > "$TLS_DIR/san.ext"
openssl x509 -req -in "$TLS_DIR/server.csr" -CA "$TLS_DIR/ca.crt" -CAkey "$TLS_DIR/ca.key" -CAcreateserial \
  -out "$TLS_DIR/server.crt" -days 1 -extfile "$TLS_DIR/san.ext" >/dev/null 2>&1
rm -f -- "$TLS_DIR/ca.key"
chmod 755 "$TLS_DIR"
chmod 644 "$TLS_DIR/server.key" "$TLS_DIR/server.crt" "$TLS_DIR/ca.crt"
CA_IN="/etc/acb/smoke-ca.pem"
DB_URL="postgresql://pg:5432/acb?sslmode=verify-full&sslrootcert=${CA_IN}&connect_timeout=5&application_name=acb"
# PostgreSQL wants its key owned by the postgres user with mode 600. A non-root
# host user can't chown to the container's uid, so the container copies the
# files in as root before handing off to the image's normal entrypoint.
docker run -d --name "$RUN-pg" --network "$NET" --network-alias pg --network-alias pg-other \
  -e POSTGRES_USER=acb -e POSTGRES_DB=acb -e POSTGRES_PASSWORD="$PG_PASSWORD" \
  -v "$TLS_DIR:/tls-src:ro" \
  --entrypoint sh "$PG_IMAGE" -c '
    mkdir -p /tls &&
    install -o postgres -g postgres -m 600 /tls-src/server.key /tls/server.key &&
    install -o postgres -g postgres -m 644 /tls-src/server.crt /tls/server.crt &&
    exec docker-entrypoint.sh postgres -c ssl=on \
      -c ssl_cert_file=/tls/server.crt -c ssl_key_file=/tls/server.key' >/dev/null
for _ in $(seq 1 60); do
  docker exec "$RUN-pg" pg_isready -U acb -h 127.0.0.1 >/dev/null 2>&1 && break
  sleep 0.5
done
# Like rds.force_ssl: TCP connections without TLS are refused.
docker exec "$RUN-pg" sh -c 'printf "local all all trust\nhostnossl all all all reject\nhostssl all all all scram-sha-256\n" > "$PGDATA/pg_hba.conf"'
docker exec -u postgres "$RUN-pg" pg_ctl reload -D /var/lib/postgresql/data >/dev/null
sleep 1
if docker exec -e PGPASSWORD="$PG_PASSWORD" "$RUN-pg" psql "host=127.0.0.1 sslmode=disable user=acb dbname=acb" \
  -tAc 'SELECT 1' >/dev/null 2>&1; then
  echo "error: a connection without TLS was accepted" >&2
  exit 1
fi
echo "a connection without TLS is refused"

echo "== verify-full refuses the wrong CA and the wrong host name"
# $1: URL. Exits 0 only if the connection succeeds; prints the libpq reason otherwise.
try_connect() {
  docker run --rm --network "$NET" --read-only --cap-drop ALL \
    -v "$TLS_DIR/ca.crt:${CA_IN}:ro" -e PGUSER=acb -e PGPASSWORD="$PG_PASSWORD" \
    --entrypoint python "$IMAGE" -c '
import sys, psycopg
try:
    psycopg.connect(sys.argv[1]).close()
except psycopg.OperationalError as e:
    print(str(e).strip().splitlines()[-1]); sys.exit(1)' "$1"
}
if WHY="$(try_connect "postgresql://pg:5432/acb?sslmode=verify-full&sslrootcert=/etc/acb/rds-ca.pem&connect_timeout=5")"; then
  echo "error: a server certificate from a CA outside the RDS bundle was accepted" >&2
  exit 1
fi
echo "trusting only the RDS bundle: refused ($WHY)"
[[ "$WHY" == *"certificate verify failed"* ]]
if WHY="$(try_connect "postgresql://pg-other:5432/acb?sslmode=verify-full&sslrootcert=${CA_IN}&connect_timeout=5")"; then
  echo "error: a certificate for pg was accepted on the host name pg-other" >&2
  exit 1
fi
echo "right CA, wrong host name: refused ($WHY)"
[[ "$WHY" == *"does not match"* ]]
try_connect "$DB_URL" >/dev/null
echo "right CA, right host name: connected"

echo "== Secrets Manager (moto server), holding an RDS-shaped secret"
docker run -d --name "$RUN-sm" --network "$NET" --network-alias sm -p 127.0.0.1::5000 "$MOTO_IMAGE" >/dev/null
SM_PORT="$(docker port "$RUN-sm" 5000/tcp | head -n1 | sed 's/.*://')"
export AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing
export AWS_REGION=us-west-2 AWS_DEFAULT_REGION=us-west-2
for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:${SM_PORT}/moto-api/" >/dev/null 2>&1 && break
  sleep 0.5
done
put_secret() {
  SM_URL="http://127.0.0.1:${SM_PORT}" DB_PW="$1" "$PY" -c '
import json, os, boto3
sm = boto3.client(
    "secretsmanager",
    endpoint_url=os.environ["SM_URL"],
    region_name=os.environ["AWS_REGION"],
)
value = json.dumps({"username": "acb", "password": os.environ["DB_PW"]})
try:
    print(sm.create_secret(Name="rds!db-smoke", SecretString=value)["ARN"])
except sm.exceptions.ResourceExistsException:
    print(sm.put_secret_value(SecretId="rds!db-smoke", SecretString=value)["ARN"])'
}
SECRET_ARN="$(put_secret "$PG_PASSWORD")"
echo "secret: ${SECRET_ARN%%:secret:*}:secret:rds!db-smoke-..."

start_broker() {
  docker run -d --name "$1" --network "$NET" \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    -p 127.0.0.1::8000 \
    -e ACB_POLICY_YAML="$POLICY" \
    -e ACB_SIGNING_KEY_PEM="$SIGNING_PEM" \
    -v "$TLS_DIR/ca.crt:${CA_IN}:ro" \
    -e ACB_DATABASE_URL="$DB_URL" \
    -e ACB_DATABASE_CREDENTIALS="$SECRET_ARN" \
    -e AWS_ENDPOINT_URL_SECRETS_MANAGER="http://sm:5000" \
    -e AWS_REGION=us-west-2 -e AWS_ACCESS_KEY_ID=testing -e AWS_SECRET_ACCESS_KEY=testing \
    "$IMAGE" >/dev/null
  local port
  port="$(docker port "$1" 8000/tcp | head -n1 | sed 's/.*://')"
  URL="http://127.0.0.1:${port}"
  for _ in $(seq 1 75); do
    curl -fsS "$URL/healthz" >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  docker logs "$1" >&2
  echo "error: broker $1 did not start" >&2
  exit 1
}
json() { "$PY" -c "import json, sys; d = json.load(sys.stdin); print($1)"; }
ask() {
  curl -fsS -X POST "$URL/v1/grants" -H "X-Agent-Key: $API_KEY" -H 'content-type: application/json' -d "$1"
}

echo "== broker A"
start_broker "$RUN-a"
ISSUED="$(ask '{"action":"read","resource":"s3://acme-data/kb/faq.md","ttl_seconds":600,"justification":"postgres smoke"}')"
TOKEN="$(printf '%s' "$ISSUED" | json 'd["credentials"]["token"]')"
PENDING="$(ask '{"action":"write","resource":"s3://acme-data/outbox/r.json","ttl_seconds":300,"justification":"postgres smoke"}' \
  | json 'd["grant"]["id"]')"
HEAD_A="$(curl -fsS "$URL/healthz" | json 'd["audit_head"]')"
echo "issued one grant, left one pending; audit head ${HEAD_A:0:12}..."
if grep -q "database TLS:" < <(docker logs "$RUN-a" 2>&1); then
  echo "error: broker A warned about its database TLS settings" >&2
  exit 1
fi
echo "TLS on the broker's connection: $(docker exec "$RUN-pg" psql -U acb -d acb -tAc \
  "SELECT bool_and(s.ssl) FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) WHERE a.application_name = 'acb'")"
docker rm -f "$RUN-a" >/dev/null
echo "broker A removed"

echo "== broker B (the replacement task)"
start_broker "$RUN-b"
HEAD_B="$(curl -fsS "$URL/healthz" | json 'd["audit_head"]')"
[[ "$HEAD_B" == "$HEAD_A" ]] || { echo "error: audit head changed across the restart" >&2; exit 1; }
echo "audit head unchanged: ${HEAD_B:0:12}..."
ACTIVE="$(curl -fsS -X POST "$URL/v1/introspect" -H 'content-type: application/json' -d "{\"token\":\"$TOKEN\"}" | json 'd["active"]')"
[[ "$ACTIVE" == True ]] || { echo "error: A's token is not active on B" >&2; exit 1; }
echo "A's token introspects as active on B"
STATE="$(curl -fsS "$URL/v1/grants/$PENDING" -H "X-Agent-Key: $API_KEY" | json 'd["state"]')"
echo "A's pending grant on B: $STATE"
[[ "$STATE" == pending ]]
curl -fsS -X POST "$URL/v1/approvals/$PENDING/approve" -H "X-Approver-Key: $APPROVER_KEY" >/dev/null
STATE="$(curl -fsS -X POST "$URL/v1/grants/$PENDING/credentials" -H "X-Agent-Key: $API_KEY" | json 'd["grant"]["state"]')"
echo "approved and picked up on B: $STATE"
[[ "$STATE" == issued ]]
VERIFY="$(docker run --rm --network "$NET" --read-only --cap-drop ALL -v "$TLS_DIR/ca.crt:${CA_IN}:ro" \
  --entrypoint python "$IMAGE" \
  -m acb.cli verify-audit --database-url "postgresql://acb:${PG_PASSWORD}@pg:5432/acb?sslmode=verify-full&sslrootcert=${CA_IN}")"
echo "verify-audit (one chain, both brokers): $VERIFY"
[[ "$VERIFY" == OK:* ]]
docker rm -f "$RUN-b" >/dev/null

echo "== rotate the password as RDS does, then broker C"
NEW_PASSWORD="$(rand)"
docker exec "$RUN-pg" psql -U acb -d acb -qc "ALTER ROLE acb PASSWORD '${NEW_PASSWORD}'" >/dev/null
put_secret "$NEW_PASSWORD" >/dev/null
start_broker "$RUN-c"
STATE="$(curl -fsS "$URL/v1/grants/$PENDING" -H "X-Agent-Key: $API_KEY" | json 'd["state"]')"
echo "broker C, started after the rotation, reads the grant: $STATE"
[[ "$STATE" == issued ]]
echo "postgres smoke test passed"
