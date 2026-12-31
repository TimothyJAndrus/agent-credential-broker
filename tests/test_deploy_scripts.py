"""scripts/deploy_ecs.sh and teardown_ecs.sh, run for real against stub `aws` and `docker` binaries.

Nothing here touches AWS. The stubs log every call, so the tests check what the scripts would
do, in what order, and that no secret reaches the terminal. What the real services answer is
not covered: that needs an actual deploy.
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import jmespath
import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")

AWS_STUB = r"""#!/usr/bin/env bash
echo "aws[${AWS_PROFILE:-}/${AWS_REGION:-}] $*" >>"$STUB_LOG"
ALL="$*"
has() { [[ "$ALL" == *"$1"* ]]; }
gone() { [[ ",${STUB_GONE:-}," == *",$1,"* ]]; }
case "$1 $2" in
  "sts get-caller-identity")
    if has "Account"; then echo 123456789012; else echo "arn:aws:iam::123456789012:user/dev"; fi ;;
  "cloudformation describe-stacks")
    if has "acb-ecs" && gone stack; then exit 254; fi
    if has "acb-sts" && gone sts; then exit 254; fi
    if has "CeilingRoleArn"; then echo "arn:aws:iam::123456789012:role/acb-sts-ceiling"
    elif has "BrokerPolicyArn"; then echo "arn:aws:iam::123456789012:policy/acb-sts-broker"
    elif has "DemoBucketName"; then echo "acb-demo-bucket"
    elif has "ExtraBrokerPrincipalArn"; then echo "${STUB_EXTRA-None}"
    elif has "ClusterName"; then echo "the-cluster"
    elif has "ServiceName"; then echo "the-service"
    elif has "TaskRoleArn"; then echo "arn:aws:iam::123456789012:role/acb-ecs-TaskRole-ABC"
    elif has "ServiceUrl"; then echo "http://the-alb.example"
    else echo "(outputs table)"; fi ;;
  "cloudformation describe-stack-resource") if has "Database"; then echo "acb-ecs-database-x1y2z3"; fi ;;
  "rds describe-db-instances") echo "${STUB_DB_PROTECTED:-False}" ;;
  "rds describe-db-snapshots") if ! gone snapshot; then echo "acb-ecs-database-x1y2z3-snapshot-abc"; fi ;;
  "ecr describe-repositories") if gone repo; then exit 254; fi ;;
  "ecr get-login-password") echo "ECR-PASSWORD-DO-NOT-PRINT" ;;
  "ecr describe-images") echo "sha256:0123abcd" ;;
  "secretsmanager describe-secret")
    if gone secret; then exit 254; fi
    echo "arn:aws:secretsmanager:us-west-2:123456789012:secret:acb-ecs/signing-key-AbCdEf" ;;
  "ssm get-parameter") if gone param; then exit 254; fi; echo "/acb-ecs/policy" ;;
  "s3api head-bucket") if gone bucket; then exit 254; fi ;;
  "s3api list-object-versions")
    n=$(cat "$STUB_LOG.lists" 2>/dev/null || echo 0); echo $((n + 1)) >"$STUB_LOG.lists"
    if [[ "$n" -lt 2 || -n "${STUB_COMPLIANCE:-}" ]]; then
      printf '{\n "Objects": [{"Key": "audit-head/a.json", "VersionId": "v1"}],\n "Quiet": false\n}\n'
    else
      printf '{\n "Objects": [],\n "Quiet": false\n}\n'
    fi ;;
  "s3api delete-objects")
    if [[ -n "${STUB_COMPLIANCE:-}" ]]; then
      printf '{\n    "deleted": 0,\n    "refused": 1,\n    "first_error": "AccessDenied"\n}\n'
    else
      printf '{\n    "deleted": 1,\n    "refused": 0,\n    "first_error": null\n}\n'
    fi ;;
esac
exit 0
"""

DOCKER_STUB = r"""#!/usr/bin/env bash
echo "docker $*" >>"$STUB_LOG"
if [[ "$1" == login ]]; then cat >/dev/null; fi
exit 0
"""

# Stands in for the project's Python: the one command that would call AWS is logged instead.
PY_STUB = r"""#!/usr/bin/env bash
if [[ "$*" == *gen-signing-key-secret* ]]; then
  echo "python[${AWS_PROFILE:-}/${AWS_REGION:-}] $*" >>"$STUB_LOG"
  echo "arn:aws:secretsmanager:us-west-2:123456789012:secret:acb-ecs/signing-key-AbCdEf"
  exit 0
fi
exec "$REAL_PYTHON" "$@"
"""


@pytest.fixture
def run(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, body in (("aws", AWS_STUB), ("docker", DOCKER_STUB), ("stub-python", PY_STUB)):
        (bindir / name).write_text(body)
        (bindir / name).chmod(0o755)
    log = tmp_path / "calls.log"

    def go(script: str, *args: str, **stub_env: str):
        log.write_text("")
        (tmp_path / "calls.log.lists").unlink(missing_ok=True)
        env = {
            "PATH": f"{bindir}:{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "STUB_LOG": str(log),
            "REAL_PYTHON": sys.executable,
            "ACB_PYTHON": str(bindir / "stub-python"),
            **stub_env,
        }
        p = subprocess.run(  # noqa: S603
            [shutil.which("bash"), str(ROOT / "scripts" / script), *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        return p.returncode, p.stdout + p.stderr, log.read_text().splitlines()

    return go


def index(calls: list[str], *needles: str) -> int:
    hits = [i for i, c in enumerate(calls) if all(n in c for n in needles)]
    assert hits, f"no call containing {needles} in:\n" + "\n".join(calls)
    return hits[0]


def absent(calls: list[str], *needles: str) -> bool:
    return not any(all(n in c for n in needles) for c in calls)


# --- deploy ----------------------------------------------------------------------------------


def test_deploy_runs_every_step_in_order(run):
    rc, out, calls = run("deploy_ecs.sh", "--profile", "Tian001", "--allowed-cidr", "203.0.113.7/32", STUB_GONE="repo")
    assert rc == 0, out
    order = [
        index(calls, "ecr create-repository", "--repository-name acb"),
        index(calls, "docker login", "--password-stdin"),
        index(calls, "docker build", "--platform linux/arm64"),
        index(calls, "docker push"),
        index(calls, "python", "acb.cli gen-signing-key-secret acb-ecs/signing-key"),
        index(calls, "ssm put-parameter", "--name /acb-ecs/policy", "--type String"),
        index(calls, "cloudformation deploy", "--stack-name acb-ecs", "infra/ecs.yaml"),
        index(calls, "cloudformation deploy", "--stack-name acb-sts", "infra/sts-backend.yaml"),
    ]
    assert order == sorted(order)
    ecs = calls[order[6]]
    for want in (
        "ImageUri=123456789012.dkr.ecr.us-west-2.amazonaws.com/acb@sha256:0123abcd",  # pinned by digest
        "PolicyParameterName=/acb-ecs/policy",
        "SigningKeySecretArn=arn:aws:secretsmanager:us-west-2:123456789012:secret:acb-ecs/signing-key-AbCdEf",
        "CeilingRoleArn=arn:aws:iam::123456789012:role/acb-sts-ceiling",
        "BrokerPolicyArn=arn:aws:iam::123456789012:policy/acb-sts-broker",
        "AllowedCidr=203.0.113.7/32",
        "CertificateArn= ",
        "AuditRetentionMode=GOVERNANCE",
        "AuditRetentionDays=1",
        "CreateDatabase=true",
        "DatabaseDeletionProtection=false",
    ):
        assert want in ecs + " ", want
    assert "ExtraBrokerPrincipalArn=arn:aws:iam::123456789012:role/acb-ecs-TaskRole-ABC" in calls[order[7]]
    # Every AWS call, and the key generation, used the requested profile and the default region.
    assert all(c.startswith(("aws[Tian001/us-west-2]", "python[Tian001/us-west-2]", "docker ")) for c in calls)
    assert "plain HTTP" in out and "the-alb.example/healthz" in out


def test_deploy_database_switches(run):
    rc, out, calls = run("deploy_ecs.sh", "--allowed-cidr", "203.0.113.7/32", "--no-database", "--deletion-protection")
    assert rc == 0, out
    ecs = calls[index(calls, "cloudformation deploy", "--stack-name acb-ecs")]
    assert "CreateDatabase=false" in ecs and "DatabaseDeletionProtection=true" in ecs


def test_deploy_never_shows_or_stores_a_secret(run, tmp_path):
    rc, out, calls = run("deploy_ecs.sh", "--allowed-cidr", "203.0.113.7/32")
    assert rc == 0, out
    everything = out + "\n".join(calls)
    assert "ECR-PASSWORD-DO-NOT-PRINT" not in everything  # went to docker login on stdin only
    assert "PRIVATE KEY" not in everything and "--secret-string" not in everything
    assert absent(calls, "secretsmanager create-secret") and absent(calls, "secretsmanager put-secret-value")
    assert not list(tmp_path.glob("**/*.pem"))
    assert "set -x" not in (ROOT / "scripts/deploy_ecs.sh").read_text()


def test_deploy_is_repeatable(run):
    rc, out, calls = run("deploy_ecs.sh", "--allowed-cidr", "203.0.113.7/32")  # the repository already exists
    assert rc == 0, out
    assert absent(calls, "ecr create-repository")
    assert absent(calls, "--force-new-deployment")  # an unchanged deploy must not replace the running task
    first = calls[index(calls, "cloudformation deploy", "--stack-name acb-ecs")]
    _, _, again = run("deploy_ecs.sh", "--allowed-cidr", "203.0.113.7/32")
    assert again[index(again, "cloudformation deploy", "--stack-name acb-ecs")] == first  # same ConfigVersion too


def test_deploy_generated_policy_is_valid_and_has_no_shared_key(run, tmp_path):
    """The policy the script writes for the demo: IAM sign-in only, STS rule under the ceiling."""
    aws = tmp_path / "bin" / "aws"
    aws.write_text(
        aws.read_text().replace(
            'case "$1 $2" in',
            'if [[ "$1 $2" == "ssm put-parameter" ]]; then for a in "$@"; do '
            'if [[ "$a" == file://* ]]; then cp "${a#file://}" "$STUB_LOG.policy"; fi; done; fi\ncase "$1 $2" in',
            1,
        )
    )
    rc, out, _ = run("deploy_ecs.sh", "--allowed-cidr", "203.0.113.7/32")
    assert rc == 0, out
    from acb.policy import load

    p = load(tmp_path / "calls.log.policy")
    assert p.aws_principals == {"arn:aws:iam::123456789012:user/dev": "operator"}
    assert p.agent_keys["operator"].key_sha256 == "" and p.approvers == {}
    assert p.sts_role_arn == "arn:aws:iam::123456789012:role/acb-sts-ceiling" and p.server_id == "acb-ecs"
    assert "valid: 1 agent(s), 2 rule(s), 0 approver(s)" in out


@pytest.mark.parametrize(
    "args, message",
    [
        (["--allowed-cidr", "0.0.0.0/0"], "plain HTTP open to the world is refused"),
        (["--allowed-cidr", "203.0.113.7/32", "--policy", "/nonexistent/policy.yaml"], "not found"),
        (["--bogus"], "unknown argument"),
    ],
)
def test_deploy_refuses_before_touching_the_stack(run, args, message):
    rc, out, calls = run("deploy_ecs.sh", *args)
    assert rc != 0 and message in out
    assert absent(calls, "cloudformation deploy")


def test_deploy_stops_when_the_policy_is_invalid(run, tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: 2\n")
    rc, out, calls = run("deploy_ecs.sh", "--allowed-cidr", "203.0.113.7/32", "--policy", str(bad))
    assert rc != 0 and "invalid:" in out
    assert absent(calls, "ssm put-parameter") and absent(calls, "cloudformation deploy")


def test_deploy_needs_the_sts_stack(run):
    rc, out, calls = run("deploy_ecs.sh", "--allowed-cidr", "203.0.113.7/32", STUB_GONE="sts")
    assert rc != 0 and "deploy infra/sts-backend.yaml first" in out
    assert absent(calls, "docker build") and absent(calls, "cloudformation deploy")


# --- teardown --------------------------------------------------------------------------------


def test_teardown_removes_everything_in_order(run):
    rc, out, calls = run(
        "teardown_ecs.sh", "--profile", "Tian001", STUB_EXTRA="arn:aws:iam::123456789012:role/acb-ecs-TaskRole-ABC"
    )
    assert rc == 0, out
    order = [
        index(calls, "cloudformation deploy", "--stack-name acb-sts", "ExtraBrokerPrincipalArn="),
        index(calls, "cloudformation delete-stack", "--stack-name acb-ecs"),
        index(calls, "cloudformation wait stack-delete-complete"),
        index(calls, "rds delete-db-snapshot", "acb-ecs-database-x1y2z3-snapshot-abc"),
        index(calls, "s3api delete-objects", "--bypass-governance-retention"),
        index(calls, "s3api delete-bucket", "acb-ecs-audit-123456789012-us-west-2"),
        index(calls, "secretsmanager delete-secret", "acb-ecs/signing-key", "--force-delete-without-recovery"),
        index(calls, "ssm delete-parameter", "/acb-ecs/policy"),
        index(calls, "ecr delete-repository", "--repository-name acb", "--force"),
    ]
    assert order == sorted(order)
    assert calls[order[0]].endswith("ExtraBrokerPrincipalArn=")  # restored to empty, not to some other role
    assert sum("s3api delete-objects" in c for c in calls) == 2  # looped until the listing came back empty
    assert {c.split("]")[0] for c in calls if c.startswith("aws[")} == {"aws[Tian001/us-west-2"}
    assert "Nothing from acb-ecs is left" in out


def test_teardown_checks_deletion_protection_before_deleting_the_stack(run):
    rc, out, calls = run("teardown_ecs.sh")
    assert rc == 0, out
    assert index(calls, "rds describe-db-instances", "acb-ecs-database-x1y2z3") < index(calls, "delete-stack")
    snap = calls[index(calls, "rds describe-db-snapshots")]
    assert "--snapshot-type manual" in snap and "acb-stack" in snap and "acb-ecs" in snap
    rc, out, calls = run("teardown_ecs.sh", STUB_DB_PROTECTED="True")
    assert rc == 4 and "deletion protection on" in out
    assert absent(calls, "delete-stack") and absent(calls, "delete-db-snapshot") and absent(calls, "delete-bucket")


def test_teardown_can_keep_the_final_snapshot(run):
    rc, out, calls = run("teardown_ecs.sh", "--keep-db-snapshot")
    assert rc == 0, out
    assert absent(calls, "rds delete-db-snapshot") and "kept acb-ecs-database-x1y2z3-snapshot-abc" in out


def test_teardown_says_compliance_objects_cannot_be_removed(run):
    rc, out, calls = run("teardown_ecs.sh", STUB_COMPLIANCE="1")
    assert rc == 3
    assert "COMPLIANCE-mode versions cannot be removed by anyone, including the root user" in out
    assert absent(calls, "s3api delete-bucket")
    assert sum("s3api delete-objects" in c for c in calls) == 1  # no endless retry
    # The rest of the cleanup still happened.
    index(calls, "secretsmanager delete-secret")
    index(calls, "ecr delete-repository")
    assert "except the audit bucket acb-ecs-audit-123456789012-us-west-2" in out


def test_teardown_twice_is_a_no_op(run):
    rc, out, calls = run("teardown_ecs.sh", STUB_GONE="stack,bucket,secret,param,repo,snapshot", STUB_EXTRA="")
    assert rc == 0, out
    for verb in ("delete", "deploy", "put-", "create"):
        assert absent(calls, verb), verb
    assert out.count("already gone") == 5 and "already empty" in out and "no final snapshot" in out


def test_teardown_keep_repo_and_missing_sts_stack(run):
    rc, out, calls = run("teardown_ecs.sh", "--keep-repo", STUB_GONE="sts")
    assert rc == 0, out
    assert absent(calls, "ecr delete-repository") and absent(calls, "cloudformation deploy")


def test_teardown_jmespath_queries_do_what_the_script_assumes():
    text = (ROOT / "scripts/teardown_ecs.sh").read_text()
    list_q = re.search(r"QUERY='(.*)'\n", text).group(1)
    result_q = re.search(r"--query '(\{deleted.*\})'", text).group(1)
    page = {
        "Versions": [{"Key": "audit-head/a.json", "VersionId": "v1", "Size": 3}],
        "DeleteMarkers": [{"Key": "audit-head/b.json", "VersionId": "v2"}],
    }
    assert jmespath.search(list_q, page) == {
        "Objects": [{"Key": "audit-head/a.json", "VersionId": "v1"}, {"Key": "audit-head/b.json", "VersionId": "v2"}],
        "Quiet": False,
    }
    assert jmespath.search(list_q, {})["Objects"] == []  # an empty bucket lists no keys at all
    assert '"Key"' not in json.dumps(jmespath.search(list_q, {"Versions": None}))
    assert jmespath.search(result_q, {"Deleted": [{}, {}]}) == {"deleted": 2, "refused": 0, "first_error": None}
    refused = {"Errors": [{"Key": "k", "Code": "AccessDenied"}]}
    assert jmespath.search(result_q, refused) == {"deleted": 0, "refused": 1, "first_error": "AccessDenied"}


def test_deploy_says_so_when_the_service_does_not_answer(run):
    """One /32 is allowed by default; behind a NAT pool the caller's next connection may not match it."""
    rc, out, _ = run("deploy_ecs.sh", "--allowed-cidr", "203.0.113.7/32")
    assert rc == 0, out  # the stub's URL (the-alb.example) never answers; that is a warning, not a failure
    assert "did not answer from this machine (allowed range: 203.0.113.7/32)" in out
    assert "--allowed-cidr set to your provider's range" in out
