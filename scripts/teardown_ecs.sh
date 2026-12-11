#!/usr/bin/env bash
# Remove everything scripts/deploy_ecs.sh created.
#
#   scripts/teardown_ecs.sh [--profile P] [--region us-west-2] [--stack acb-ecs]
#                           [--sts-stack acb-sts] [--repo acb] [--keep-repo]
#
# In order. Every step checks first, so the script can be run again after a failure.
#   1. puts the sts stack's ExtraBrokerPrincipalArn back to empty (the task role leaves the
#      ceiling role's trust policy)
#   2. deletes the service stack (the audit bucket is retained by the template)
#   3. empties the audit bucket, including locked versions, using governance bypass, and
#      deletes it
#   4. deletes the signing-key secret, the SSM policy parameter and the ECR repository
#
# Step 3 needs s3:BypassGovernanceRetention and only works for GOVERNANCE-mode objects.
# COMPLIANCE-mode objects cannot be removed by anyone, including the root user, until their
# retention expires. If any are present the bucket is left in place and the script says so.
set -euo pipefail

REGION="us-west-2"
PROFILE=""
STACK="acb-ecs"
STS_STACK="acb-sts"
REPO="acb"
KEEP_REPO=0

usage() { sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    --stack) STACK="$2"; shift 2 ;;
    --sts-stack) STS_STACK="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --keep-repo) KEEP_REPO=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
if [[ -n "$PROFILE" ]]; then export AWS_PROFILE="$PROFILE"; fi
export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION" AWS_PAGER=""

say() { printf '\n== %s\n' "$*"; }
command -v aws >/dev/null || { echo "error: aws CLI not found" >&2; exit 1; }

ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
BUCKET="${STACK}-audit-${ACCOUNT}-${REGION}"
SECRET_NAME="${STACK}/signing-key"
PARAM_NAME="/${STACK}/policy"
LEFT_BEHIND=0
say "account ${ACCOUNT}, region ${REGION}, stack ${STACK}"

stack_exists() { aws cloudformation describe-stacks --stack-name "$1" >/dev/null 2>&1; }

say "1/4 trust: remove the task role from ${STS_STACK}"
if stack_exists "$STS_STACK"; then
  EXTRA="$(aws cloudformation describe-stacks --stack-name "$STS_STACK" \
    --query "Stacks[0].Parameters[?ParameterKey=='ExtraBrokerPrincipalArn'].ParameterValue | [0]" --output text)"
  if [[ -n "$EXTRA" && "$EXTRA" != "None" ]]; then
    aws cloudformation deploy --stack-name "$STS_STACK" --template-file infra/sts-backend.yaml \
      --capabilities CAPABILITY_NAMED_IAM --no-fail-on-empty-changeset \
      --parameter-overrides "ExtraBrokerPrincipalArn="
    echo "ExtraBrokerPrincipalArn is empty again"
  else
    echo "already empty"
  fi
else
  echo "stack ${STS_STACK} not found; nothing to restore"
fi

say "2/4 stack ${STACK}"
if stack_exists "$STACK"; then
  aws cloudformation delete-stack --stack-name "$STACK"
  aws cloudformation wait stack-delete-complete --stack-name "$STACK"
  echo "deleted"
else
  echo "already gone"
fi

say "3/4 audit bucket ${BUCKET}"
if aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
  # The backticks below are JMESPath literals, not shell.
  # shellcheck disable=SC2016
  QUERY='{Objects: [(Versions || `[]`)[].{Key: Key, VersionId: VersionId}, (DeleteMarkers || `[]`)[].{Key: Key, VersionId: VersionId}][], Quiet: `false`}'
  while :; do
    BATCH="$(aws s3api list-object-versions --bucket "$BUCKET" --max-items 200 --query "$QUERY" --output json)"
    if ! grep -q '"Key"' <<<"$BATCH"; then break; fi
    # shellcheck disable=SC2016
    if ! RESULT="$(aws s3api delete-objects --bucket "$BUCKET" --bypass-governance-retention --delete "$BATCH" \
      --query '{deleted: length(Deleted || `[]`), refused: length(Errors || `[]`), first_error: (Errors || `[]`)[0].Code}' \
      --output json | tr -d '\n ')"; then
      echo "  the delete request itself was refused (see the error above)"
      LEFT_BEHIND=1
      break
    fi
    echo "  ${RESULT}"
    if ! grep -Eq '"refused": *0[,}]' <<<"$RESULT"; then
      LEFT_BEHIND=1
      break
    fi
  done
  if [[ "$LEFT_BEHIND" == 0 ]]; then
    aws s3api delete-bucket --bucket "$BUCKET"
    echo "emptied and deleted"
  else
    echo "NOT deleted: some object versions were refused."
    echo "  COMPLIANCE-mode versions cannot be removed by anyone, including the root user, until"
    echo "  their retention expires. GOVERNANCE-mode versions need s3:BypassGovernanceRetention."
    echo "  Check one with: aws s3api get-object-retention --bucket ${BUCKET} --key KEY --version-id ID"
    echo "  Run this script again after the retention date. The bucket costs almost nothing meanwhile."
  fi
else
  echo "already gone"
fi

say "4/4 secret, parameter, repository"
if aws secretsmanager describe-secret --secret-id "$SECRET_NAME" >/dev/null 2>&1; then
  aws secretsmanager delete-secret --secret-id "$SECRET_NAME" --force-delete-without-recovery >/dev/null
  echo "deleted secret ${SECRET_NAME}"
else
  echo "secret ${SECRET_NAME} already gone"
fi
if aws ssm get-parameter --name "$PARAM_NAME" --query Parameter.Name --output text >/dev/null 2>&1; then
  aws ssm delete-parameter --name "$PARAM_NAME"
  echo "deleted parameter ${PARAM_NAME}"
else
  echo "parameter ${PARAM_NAME} already gone"
fi
if [[ "$KEEP_REPO" == 1 ]]; then
  echo "kept ECR repository ${REPO} (--keep-repo)"
elif aws ecr describe-repositories --repository-names "$REPO" >/dev/null 2>&1; then
  aws ecr delete-repository --repository-name "$REPO" --force >/dev/null
  echo "deleted ECR repository ${REPO} and its images"
else
  echo "ECR repository ${REPO} already gone"
fi

if [[ "$LEFT_BEHIND" == 1 ]]; then
  printf '\nDone, except the audit bucket %s (see step 3).\n' "$BUCKET"
  exit 3
fi
printf '\nDone. Nothing from %s is left.\n' "$STACK"
