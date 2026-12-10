#!/usr/bin/env bash
# Local proof that the image works the way ECS will run it: read-only root filesystem,
# non-root, policy and signing key injected as environment text.
#
#   scripts/docker_smoke.sh [--image TAG] [--no-build]
#
# Builds the image, starts it on a free loopback port, checks /healthz, requests and
# introspects one JWT grant with an API key, checks the uid and the read-only root, then
# removes the container. The API key and signing key are throwaway values made for this
# run; neither is printed.
set -euo pipefail

IMAGE="acb:smoke"
BUILD=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --image) IMAGE="$2"; shift 2 ;;
    --no-build) BUILD=0; shift ;;
    *) echo "usage: $0 [--image TAG] [--no-build]" >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
NAME="acb-smoke-$$"
cleanup() { docker rm -fv "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

if [[ "$BUILD" == 1 ]]; then
  docker build -q -t "$IMAGE" . >/dev/null
fi
echo "image: $IMAGE ($(docker image inspect "$IMAGE" --format '{{.Architecture}}, {{.Size}} bytes'))"

# Throwaway credentials for this run only.
API_KEY="smoke-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
KEY_SHA="$(printf '%s' "$API_KEY" | docker run --rm -i --entrypoint python "$IMAGE" -c \
  'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"
SIGNING_PEM="$(docker run --rm --entrypoint python "$IMAGE" -c '
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K
print(K.generate().private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()).decode())')"
# policy.example.yaml with the demo agent key swapped for this run's key.
POLICY="$(sed -E "s/^(    key_sha256: )[0-9a-f]{64}$/\1${KEY_SHA}/" policy.example.yaml)"

docker run -d --name "$NAME" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1::8000 \
  -e ACB_POLICY_YAML="$POLICY" \
  -e ACB_SIGNING_KEY_PEM="$SIGNING_PEM" \
  "$IMAGE" >/dev/null
PORT="$(docker port "$NAME" 8000/tcp | head -n1 | sed 's/.*://')"
URL="http://127.0.0.1:${PORT}"

for _ in $(seq 1 50); do
  curl -fsS "$URL/healthz" >/dev/null 2>&1 && break
  sleep 0.2
done
echo "healthz: $(curl -fsS "$URL/healthz")"

GRANT="$(curl -fsS -X POST "$URL/v1/grants" -H "X-Agent-Key: $API_KEY" -H 'content-type: application/json' \
  -d '{"action":"read","resource":"s3://acme-data/kb/faq.md","ttl_seconds":600,"justification":"docker smoke test"}')"
TOKEN="$(printf '%s' "$GRANT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["credentials"]["token"])')"
printf '%s' "$GRANT" | python3 -c '
import json, sys
g = json.load(sys.stdin)
print("grant:", json.dumps({k: g["grant"][k] for k in ("agent", "scope", "backend", "ttl_seconds", "state")}))
print("credentials:", g["credentials"]["type"], "(token not shown)")'
echo "introspect: $(curl -fsS -X POST "$URL/v1/introspect" -H 'content-type: application/json' \
  -d "{\"token\":\"$TOKEN\"}" | sed -E 's/"grant":"[^"]*"/"grant":"g-..."/')"
echo "wrong key: HTTP $(curl -s -o /dev/null -w '%{http_code}' -X POST "$URL/v1/grants" -H 'X-Agent-Key: nope' \
  -H 'content-type: application/json' -d '{"action":"read","resource":"s3://acme-data/kb/faq.md","justification":"x"}')"

echo "uid:gid in container: $(docker exec "$NAME" id -u):$(docker exec "$NAME" id -g)"
echo "pid 1: $(docker exec "$NAME" sh -c 'tr "\0" " " </proc/1/cmdline; echo; grep -E "^(Uid|CapEff)" /proc/1/status' | tr '\n\t' '  ')"
echo "ReadonlyRootfs: $(docker inspect "$NAME" --format '{{.HostConfig.ReadonlyRootfs}}')"
echo "write to /app: $(docker exec "$NAME" sh -c 'touch /app/x 2>&1 || true')"
echo "data dir: $(docker exec "$NAME" sh -c 'ls -ld /data | cut -d" " -f1,3,4; ls /data' | tr '\n' ' ')"
echo "audit chain in the container: $(docker exec "$NAME" python -m acb.cli verify-audit /data/audit.jsonl)"
echo "secrets in image env: $(docker image inspect "$IMAGE" --format '{{json .Config.Env}}' | grep -ciE 'PEM|POLICY_YAML|SECRET|TOKEN' || true)"

for _ in $(seq 1 40); do
  H="$(docker inspect "$NAME" --format '{{.State.Health.Status}}')"
  [[ "$H" != starting ]] && break
  sleep 1
done
echo "docker HEALTHCHECK: $H"
[[ "$H" == healthy ]]
echo "smoke test passed"
