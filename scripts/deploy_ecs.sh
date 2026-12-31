#!/usr/bin/env bash
# Deploy the broker to ECS Fargate for a short live test.
#
#   scripts/deploy_ecs.sh [--profile P] [--region us-west-2] [--allowed-cidr A.B.C.D/32]
#                         [--certificate-arn ARN] [--policy FILE] [--stack acb-ecs]
#                         [--sts-stack acb-sts] [--repo acb] [--retention-mode GOVERNANCE]
#                         [--retention-days 1] [--no-database] [--deletion-protection]
#
# What it does, in order. Every step can be run again.
#   1. creates the ECR repository if it is missing, builds the arm64 image, pushes it
#   2. creates an Ed25519 signing key directly in Secrets Manager (never on disk, never printed);
#      an existing secret is left as it is
#   3. stores the policy in SSM Parameter Store (your --policy FILE, or a small demo policy
#      that lets the identity running this script ask for grants with its IAM signature)
#   4. deploys infra/ecs.yaml (with PostgreSQL on RDS unless --no-database; the first deploy
#      waits about 10 minutes for the database)
#   5. updates the sts stack so the ceiling role's trust policy admits the new task role
#   6. prints the stack outputs
#
# It changes the existing sts stack (step 5: one more principal in the ceiling role's trust
# policy). scripts/teardown_ecs.sh puts that back.
#
# Needs: aws CLI v2, docker, and a Python with this repo's requirements (boto3, cryptography).
# Set ACB_PYTHON to choose the interpreter; otherwise .venv/bin/python, then python3.
set -euo pipefail

REGION="us-west-2"
PROFILE=""
STACK="acb-ecs"
STS_STACK="acb-sts"
REPO="acb"
ALLOWED_CIDR=""
CERT_ARN=""
POLICY_FILE=""
RETENTION_MODE="GOVERNANCE"
RETENTION_DAYS="1"
CREATE_DATABASE="true"
DELETION_PROTECTION="false"

usage() { sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --stack) STACK="$2"; shift 2 ;;
    --sts-stack) STS_STACK="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --allowed-cidr) ALLOWED_CIDR="$2"; shift 2 ;;
    --certificate-arn) CERT_ARN="$2"; shift 2 ;;
    --policy) POLICY_FILE="$2"; shift 2 ;;
    --retention-mode) RETENTION_MODE="$2"; shift 2 ;;
    --retention-days) RETENTION_DAYS="$2"; shift 2 ;;
    --no-database) CREATE_DATABASE="false"; shift ;;
    --deletion-protection) DELETION_PROTECTION="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
ROOT="$PWD"
if [[ -n "$PROFILE" ]]; then export AWS_PROFILE="$PROFILE"; fi
export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION" AWS_PAGER=""
# Python and the AWS SDK must not pick up a stray interpreter path.
unset PYTHONPATH PYTHONHOME

say() { printf '\n== %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }

command -v aws >/dev/null || die "aws CLI not found"
command -v docker >/dev/null || die "docker not found"
PY="${ACB_PYTHON:-}"
if [[ -z "$PY" ]]; then
  if [[ -x "$ROOT/.venv/bin/python" ]]; then PY="$ROOT/.venv/bin/python"; else PY="python3"; fi
fi
"$PY" -c 'import boto3, cryptography, yaml' 2>/dev/null \
  || die "$PY lacks boto3/cryptography/PyYAML. pip install -r requirements.txt, or set ACB_PYTHON"

if [[ "$RETENTION_MODE" == "COMPLIANCE" ]]; then
  echo "note: COMPLIANCE retention cannot be shortened or removed by anyone, including the root"
  echo "      user. The audit bucket will not be deletable until every checkpoint has expired"
  echo "      (${RETENTION_DAYS} day(s) after the last one is written)."
fi

ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
CALLER_ARN="$(aws sts get-caller-identity --query Arn --output text)"
# An assumed-role session ARN becomes the role ARN (what the broker maps agents by).
CALLER_IAM_ARN="$(printf '%s' "$CALLER_ARN" | sed -E 's#^arn:aws:sts::([0-9]+):assumed-role/([^/]+)/.*$#arn:aws:iam::\1:role/\2#')"
REGISTRY="${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com"
SECRET_NAME="${STACK}/signing-key"
PARAM_NAME="/${STACK}/policy"
say "account ${ACCOUNT}, region ${REGION}, stack ${STACK}"

sts_output() {
  aws cloudformation describe-stacks --stack-name "$STS_STACK" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue | [0]" --output text
}
CEILING_ROLE_ARN="$(sts_output CeilingRoleArn)" || die "stack ${STS_STACK} not found; deploy infra/sts-backend.yaml first"
BROKER_POLICY_ARN="$(sts_output BrokerPolicyArn)"
DEMO_BUCKET="$(sts_output DemoBucketName)"
[[ "$CEILING_ROLE_ARN" == arn:* && "$BROKER_POLICY_ARN" == arn:* ]] || die "stack ${STS_STACK} has no CeilingRoleArn/BrokerPolicyArn outputs"

if [[ -z "$ALLOWED_CIDR" ]]; then
  MY_IP="$(curl -fsS --max-time 10 https://checkip.amazonaws.com | tr -d '[:space:]')" \
    || die "could not find this machine's public address; pass --allowed-cidr"
  [[ "$MY_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "unexpected answer from checkip; pass --allowed-cidr"
  ALLOWED_CIDR="${MY_IP}/32"
fi
if [[ -z "$CERT_ARN" ]]; then
  [[ "$ALLOWED_CIDR" != "0.0.0.0/0" ]] || die "plain HTTP open to the world is refused; pass --certificate-arn or a narrower --allowed-cidr"
  echo "note: no certificate, so the API is plain HTTP from ${ALLOWED_CIDR} to the load balancer."
  echo "      Credentials the broker returns cross that path unencrypted. Short tests only."
fi

say "1/6 image"
if ! aws ecr describe-repositories --repository-names "$REPO" >/dev/null 2>&1; then
  aws ecr create-repository --repository-name "$REPO" \
    --image-scanning-configuration scanOnPush=true \
    --encryption-configuration encryptionType=AES256 >/dev/null
  echo "created ECR repository ${REPO}"
fi
TAG="$(git rev-parse --short=12 HEAD 2>/dev/null || date -u +%Y%m%d%H%M%S)"
if [[ -n "$(git status --porcelain 2>/dev/null || true)" ]]; then TAG="${TAG}-dirty-$(date -u +%H%M%S)"; fi
aws ecr get-login-password | docker login --username AWS --password-stdin "$REGISTRY" >/dev/null
docker build --platform linux/arm64 --provenance=false -t "${REGISTRY}/${REPO}:${TAG}" .
docker push "${REGISTRY}/${REPO}:${TAG}"
DIGEST="$(aws ecr describe-images --repository-name "$REPO" --image-ids "imageTag=${TAG}" \
  --query 'imageDetails[0].imageDigest' --output text)"
[[ "$DIGEST" == sha256:* ]] || die "could not read the pushed image digest"
IMAGE_URI="${REGISTRY}/${REPO}@${DIGEST}"
echo "image ${IMAGE_URI}"

say "2/6 signing key"
# Generated inside the Python process and sent to Secrets Manager. Only the ARN is printed.
"$PY" -m acb.cli gen-signing-key-secret "$SECRET_NAME"
SECRET_ARN="$(aws secretsmanager describe-secret --secret-id "$SECRET_NAME" --query ARN --output text)"

say "3/6 policy"
TMP_POLICY=""
cleanup() { if [[ -n "$TMP_POLICY" ]]; then rm -f "$TMP_POLICY"; fi; }
trap cleanup EXIT
if [[ -z "$POLICY_FILE" ]]; then
  # No shared secret: the operator signs in with an IAM signature. No approvers are defined.
  TMP_POLICY="$(mktemp)"
  cat >"$TMP_POLICY" <<EOF
version: 1
max_ttl_seconds: 3600
server_id: ${STACK}
sts:
  role_arn: ${CEILING_ROLE_ARN}
  region: ${REGION}
  probe_bucket: ${DEMO_BUCKET}
agents:
  operator:
    aws_principals: [${CALLER_IAM_ARN}]
    rules:
      - {action: read, resource: "s3://${DEMO_BUCKET}/feeds/*", decision: allow, backend: sts, max_ttl_seconds: 900}
      - {action: read, resource: "s3://acme-data/kb/*", decision: allow, max_ttl_seconds: 600}
EOF
  POLICY_FILE="$TMP_POLICY"
  echo "using a generated demo policy (agent 'operator' = ${CALLER_IAM_ARN})"
fi
[[ -f "$POLICY_FILE" ]] || die "policy file ${POLICY_FILE} not found"
"$PY" -m acb.cli check-policy "$POLICY_FILE"
POLICY_BYTES="$(wc -c <"$POLICY_FILE" | tr -d ' ')"
TIER="Standard"
if (( POLICY_BYTES > 8192 )); then die "policy is ${POLICY_BYTES} bytes; SSM parameters hold at most 8192"; fi
if (( POLICY_BYTES > 4096 )); then TIER="Advanced"; fi
POLICY_DIGEST="$("$PY" -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest()[:32])' "$POLICY_FILE")"
aws ssm put-parameter --name "$PARAM_NAME" --type String --tier "$TIER" --overwrite \
  --description "agent-credential-broker policy for ${STACK}" --value "file://${POLICY_FILE}" >/dev/null
echo "stored ${POLICY_BYTES} bytes in SSM parameter ${PARAM_NAME}"

say "4/6 stack ${STACK}"
aws cloudformation deploy --stack-name "$STACK" --template-file infra/ecs.yaml \
  --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset \
  --parameter-overrides \
    "ImageUri=${IMAGE_URI}" \
    "EcrRepositoryName=${REPO}" \
    "PolicyParameterName=${PARAM_NAME}" \
    "SigningKeySecretArn=${SECRET_ARN}" \
    "CeilingRoleArn=${CEILING_ROLE_ARN}" \
    "BrokerPolicyArn=${BROKER_POLICY_ARN}" \
    "AllowedCidr=${ALLOWED_CIDR}" \
    "CertificateArn=${CERT_ARN}" \
    "AuditRetentionMode=${RETENTION_MODE}" \
    "AuditRetentionDays=${RETENTION_DAYS}" \
    "ConfigVersion=${POLICY_DIGEST}" \
    "CreateDatabase=${CREATE_DATABASE}" \
    "DatabaseDeletionProtection=${DELETION_PROTECTION}" \
    "TestPrincipalArn=${CALLER_IAM_ARN}"
# The task reads the SSM parameter only when it starts. ConfigVersion carries the policy's
# digest, so a changed policy changes the task definition and ECS starts a fresh task. An
# unchanged deploy leaves the running task (and its audit chain) alone.
CLUSTER="$(aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Outputs[?OutputKey=='ClusterName'].OutputValue | [0]" --output text)"
SERVICE="$(aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Outputs[?OutputKey=='ServiceName'].OutputValue | [0]" --output text)"
TASK_ROLE_ARN="$(aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Outputs[?OutputKey=='TaskRoleArn'].OutputValue | [0]" --output text)"
aws ecs wait services-stable --cluster "$CLUSTER" --services "$SERVICE"

say "5/6 trust: ${STS_STACK} admits the task role"
aws cloudformation deploy --stack-name "$STS_STACK" --template-file infra/sts-backend.yaml \
  --capabilities CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset \
  --parameter-overrides "ExtraBrokerPrincipalArn=${TASK_ROLE_ARN}"

say "6/6 outputs"
aws cloudformation describe-stacks --stack-name "$STACK" \
  --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output table
URL="$(aws cloudformation describe-stacks --stack-name "$STACK" --query "Stacks[0].Outputs[?OutputKey=='ServiceUrl'].OutputValue | [0]" --output text)"
# One address is allowed by default. Behind a NAT pool the next connection may leave from another one.
if [[ "$URL" == http* ]] && ! curl -fsS --max-time 10 -o /dev/null "${URL}/healthz" 2>/dev/null; then
  echo
  echo "warning: ${URL}/healthz did not answer from this machine (allowed range: ${ALLOWED_CIDR})."
  echo "         If your network leaves through a NAT pool, one /32 is not enough: run this script"
  echo "         again with --allowed-cidr set to your provider's range."
fi
cat <<EOF

Try it:        curl ${URL}/healthz
Live tests:    ACB_AWS_TESTS=1 ACB_ECS_STACK=${STACK} pytest tests/test_aws_live.py -k audit_checkpoint -s
Tear it down:  scripts/teardown_ecs.sh --region ${REGION}${PROFILE:+ --profile ${PROFILE}} --stack ${STACK}
This stack bills by the hour while it exists (load balancer, task, public IPv4 addresses).
EOF
