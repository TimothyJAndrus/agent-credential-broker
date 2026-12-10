"""Live AWS proof for the STS backend and IAM agent auth. Skipped unless ACB_AWS_TESTS=1.

Needs the acb-sts stack (infra/sts-backend.yaml). The audit checkpoint test at the end also
needs the ECS stack (infra/ecs.yaml, deployed by scripts/deploy_ecs.sh) and skips without it.
The Bedrock test makes three tiny model
calls (well under a cent) and needs access to the stack's two demo models. The broker side runs as
acb-sts-broker-test, a role holding ONLY the broker's least-privilege policy,
so these tests prove what a real (or compromised) broker can and can't do.
"""

import json
import os
import time
import uuid
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.exceptions import ClientError

from acb.auth import AuthError, AwsIamVerifier, sign_identity_request
from acb.backends.sts_backend import PROBE_KEY, REVOCATION_POLICY, ProbeObjectMissing, StsBackend, revocation_policy
from acb.scope import parse

EMBED_BODY = json.dumps({"inputText": "hello", "dimensions": 256})

pytestmark = [
    pytest.mark.aws,
    pytest.mark.skipif(os.environ.get("ACB_AWS_TESTS") != "1", reason="set ACB_AWS_TESTS=1 to hit real AWS"),
]

REGION = os.environ.get("AWS_REGION", "us-west-2")


def session_for(role_arn: str, name: str) -> boto3.Session:
    c = boto3.client("sts", region_name=REGION).assume_role(RoleArn=role_arn, RoleSessionName=name)["Credentials"]
    return boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
        region_name=REGION,
    )


@pytest.fixture(scope="module")
def stack():
    cfn = boto3.client("cloudformation", region_name=REGION)
    out = {o["OutputKey"]: o["OutputValue"] for o in cfn.describe_stacks(StackName="acb-sts")["Stacks"][0]["Outputs"]}
    s3 = boto3.client("s3", region_name=REGION)
    for key in ("feeds/a.json", "feeds/b.json", "payroll/2026.csv", PROBE_KEY):
        s3.put_object(Bucket=out["DemoBucketName"], Key=key, Body=b'{"ok":true}')
    broker = session_for(out["BrokerTestRoleArn"], "acb-live-tests")
    backend = StsBackend(
        out["CeilingRoleArn"],
        broker.client("sts"),
        broker.client("iam"),
        probe_bucket=out["DemoBucketName"],
        region=REGION,
    )
    yield out, backend, broker
    backend.sync_revocations([])


def pk(value: str) -> dict:
    return {"pk": {"S": value}}


@pytest.fixture(scope="module")
def demo_data(stack):
    """Rows and secrets on both sides of the ceiling. Secrets are created per run and deleted after."""
    out, _, _ = stack
    ddb = boto3.client("dynamodb", region_name=REGION)
    for key in ("tenant-a#order-1", "tenant-a#order-2", "tenant-b#order-1"):
        ddb.put_item(TableName=out["DemoTableName"], Item={**pk(key), "total": {"N": "42"}})
    sm = boto3.client("secretsmanager", region_name=REGION)
    run = uuid.uuid4().hex[:8]
    names = {
        "zendesk": f"acb-demo/feeds/zendesk.{run}",
        "stripe": f"acb-demo/feeds/stripe.{run}",
        "root": f"acb-demo/vault/root.{run}",
    }
    for label, name in names.items():
        sm.create_secret(Name=name, SecretString=f"value-of-{label}")
    yield names
    for name in names.values():
        sm.delete_secret(SecretId=name, ForceDeleteWithoutRecovery=True)


def as_agent(creds, service="s3"):
    return boto3.client(
        service,
        region_name=REGION,
        aws_access_key_id=creds["access_key_id"],
        aws_secret_access_key=creds["secret_access_key"],
        aws_session_token=creds["session_token"],
    )


def denied(fn) -> bool:
    try:
        fn()
        return False
    except ClientError as e:
        return e.response["Error"]["Code"] in ("AccessDenied", "403", "AccessDeniedException")


def wait_denied(fn, timeout=60) -> float | None:
    t0 = time.time()
    while time.time() - t0 < timeout:
        if denied(fn):
            return time.time() - t0
        time.sleep(2)
    return None


def test_session_policy_narrows_and_ceiling_holds(stack):
    out, backend, _ = stack
    bucket = out["DemoBucketName"]
    gid = f"g-test-{uuid.uuid4().hex[:8]}"
    creds = backend.issue(gid, "reporter", parse("read", f"s3://{bucket}/feeds/a.json"), 900)
    s3 = as_agent(creds)
    assert s3.get_object(Bucket=bucket, Key="feeds/a.json")["Body"].read() == b'{"ok":true}'
    assert denied(lambda: s3.get_object(Bucket=bucket, Key="feeds/b.json"))
    assert denied(lambda: s3.put_object(Bucket=bucket, Key="feeds/a.json", Body=b"x"))
    wide = as_agent(backend.issue(f"{gid}w", "reporter", parse("read", f"s3://{bucket}/*"), 900))
    assert wide.get_object(Bucket=bucket, Key="feeds/b.json")
    assert denied(lambda: wide.get_object(Bucket=bucket, Key="payroll/2026.csv"))


def test_compromised_broker_cannot_escape_the_boundary(stack):
    """Limit fixed: the broker can write ANY inline policy on the ceiling role. The boundary caps it."""
    out, backend, broker = stack
    bucket, role = out["DemoBucketName"], backend.role_name
    iam = broker.client("iam")
    evil = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="evil", PolicyDocument=json.dumps(evil))  # broker CAN do this
    try:
        # ...but it can't take the boundary off, or swap it, or re-point the trust policy:
        for attempt in (
            lambda: iam.delete_role_permissions_boundary(RoleName=role),
            lambda: iam.put_role_permissions_boundary(
                RoleName=role, PermissionsBoundary="arn:aws:iam::aws:policy/AdministratorAccess"
            ),
            lambda: iam.attach_role_policy(RoleName=role, PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess"),
            lambda: iam.update_assume_role_policy(RoleName=role, PolicyDocument=json.dumps(evil)),
        ):
            assert denied(attempt)
        # IAM's own evaluator (admin view) agrees the boundary wins over the inline Allow:
        sim = boto3.client("iam", region_name=REGION).simulate_principal_policy(
            PolicySourceArn=out["CeilingRoleArn"],
            ActionNames=["s3:GetObject", "s3:DeleteBucket"],
            ResourceArns=[f"arn:aws:s3:::{bucket}/payroll/2026.csv"],
        )
        assert {r["EvalActionName"]: r["EvalDecision"] for r in sim["EvaluationResults"]} == {
            "s3:GetObject": "implicitDeny",
            "s3:DeleteBucket": "implicitDeny",
        }
        # And a live session with an everything session policy, after propagation, still can't read payroll:
        time.sleep(15)
        sess = backend.sts.assume_role(
            RoleArn=out["CeilingRoleArn"],
            RoleSessionName="g-evil-probe",
            Policy=json.dumps(evil),
            SourceIdentity="reporter",
            Tags=[{"Key": "acb_grant", "Value": "g-evil-probe"}],
        )["Credentials"]
        s3 = as_agent(
            {
                "access_key_id": sess["AccessKeyId"],
                "secret_access_key": sess["SecretAccessKey"],
                "session_token": sess["SessionToken"],
            }
        )
        assert denied(lambda: s3.get_object(Bucket=bucket, Key="payroll/2026.csv"))
        assert denied(lambda: s3.delete_object(Bucket=bucket, Key="feeds/a.json"))
        assert s3.get_object(Bucket=bucket, Key="feeds/a.json")  # inside the boundary still works
    finally:
        iam.delete_role_policy(RoleName=role, PolicyName="evil")


def test_revocation_is_confirmed_by_canary(stack):
    out, backend, _ = stack
    bucket = out["DemoBucketName"]
    keep, kill = f"g-keep-{uuid.uuid4().hex[:8]}", f"g-kill-{uuid.uuid4().hex[:8]}"
    scope = parse("read", f"s3://{bucket}/feeds/*")
    s3_keep = as_agent(backend.issue(keep, "reporter", scope, 900))
    s3_kill = as_agent(backend.issue(kill, "reporter", scope, 900))
    assert s3_kill.get_object(Bucket=bucket, Key="feeds/a.json")
    assert backend.sync_revocations([kill])["mode"] == "list"
    took = backend.confirm_revoked(kill, "reporter")
    assert took is not None, "canary was never refused"
    print(f"\ncanary refused after {took:.1f}s")
    assert wait_denied(lambda: s3_kill.get_object(Bucket=bucket, Key="feeds/a.json"), timeout=20) is not None
    assert s3_keep.get_object(Bucket=bucket, Key="feeds/a.json")


def test_cutoff_fallback_kills_older_sessions_only(stack):
    """When the revoked list outgrows the policy budget, deny by aws:TokenIssueTime instead."""
    out, backend, broker = stack
    bucket = out["DemoBucketName"]
    scope = parse("read", f"s3://{bucket}/feeds/*")
    old = as_agent(backend.issue(f"g-old-{uuid.uuid4().hex[:8]}", "reporter", scope, 900))
    time.sleep(2)
    cutoff = datetime.now(UTC) - timedelta(seconds=1)
    broker.client("iam").put_role_policy(
        RoleName=backend.role_name,
        PolicyName=REVOCATION_POLICY,
        PolicyDocument=json.dumps(revocation_policy([], cutoff=cutoff)),
    )
    took = wait_denied(lambda: old.get_object(Bucket=bucket, Key="feeds/a.json"))
    assert took is not None
    print(f"\ncutoff took effect after {took:.1f}s")
    new = as_agent(backend.issue(f"g-new-{uuid.uuid4().hex[:8]}", "reporter", scope, 900))
    assert new.get_object(Bucket=bucket, Key="feeds/a.json")  # sessions after the cutoff are unaffected
    backend.sync_revocations([])


def test_agent_authenticates_with_its_iam_role(stack):
    """Limit fixed: no API key. The agent proves its role by signing sts:GetCallerIdentity."""
    out, _, _ = stack
    agent_sess = session_for(out["AgentTestRoleArn"], "agent-task-1")
    used: set[str] = set()

    def use_nonce(n, ttl):
        if n in used:
            return False
        used.add(n)
        return True

    v = AwsIamVerifier("acb-prod", regions=(REGION,), use_nonce=use_nonce)
    header = sign_identity_request(agent_sess, "acb-prod", REGION)
    assert v.verify(header) == out["AgentTestRoleArn"]  # session ARN normalized to the role ARN
    with pytest.raises(AuthError, match="already used"):
        v.verify(header)  # replay
    with pytest.raises(AuthError, match="different broker"):
        AwsIamVerifier("acb-staging", regions=(REGION,)).verify(sign_identity_request(agent_sess, "acb-prod", REGION))
    # Two sign-ins in the same second are both accepted by the same verifier: the signed nonce
    # header makes their signatures differ, and real STS accepts the extra signed header.
    first, second = (sign_identity_request(agent_sess, "acb-prod", REGION) for _ in range(2))
    assert first != second
    assert v.verify(first) == v.verify(second) == out["AgentTestRoleArn"]
    # Tamper with a signed header after signing -> AWS itself rejects the signature.
    import base64

    p = json.loads(base64.b64decode(sign_identity_request(agent_sess, "acb-prod", REGION)))
    p["headers"]["X-Amz-Date"] = p["headers"]["X-Amz-Date"][:-3] + "00Z"
    with pytest.raises(AuthError, match="rejected"):
        AwsIamVerifier("acb-prod", regions=(REGION,)).verify(base64.b64encode(json.dumps(p).encode()).decode())


def test_dynamodb_grant_is_pinned_to_the_partition_key(stack, demo_data):
    out, backend, _ = stack
    table = out["DemoTableName"]
    run = uuid.uuid4().hex[:8]

    def agent(n, action, key):
        scope = parse(action, f"dynamodb://{table}/{key}")
        return as_agent(backend.issue(f"g-ddb{n}-{run}", "reporter", scope, 900), "dynamodb")

    one = agent(1, "read", "tenant-a#order-1")
    assert one.get_item(TableName=table, Key=pk("tenant-a#order-1"))["Item"]["total"]["N"] == "42"
    assert denied(lambda: one.get_item(TableName=table, Key=pk("tenant-a#order-2")))
    assert denied(lambda: one.get_item(TableName=table, Key=pk("tenant-b#order-1")))
    both = {table: {"Keys": [pk("tenant-a#order-1"), pk("tenant-a#order-2")]}}
    assert denied(lambda: one.batch_get_item(RequestItems=both))  # one allowed key does not carry the other
    assert denied(lambda: one.scan(TableName=table))
    assert denied(lambda: one.put_item(TableName=table, Item=pk("tenant-a#order-1")))
    assert denied(lambda: one.delete_item(TableName=table, Key=pk("tenant-a#order-1")))
    assert denied(lambda: one.describe_table(TableName=table))

    tenant = agent(2, "read", "tenant-a#*")
    q = tenant.query(
        TableName=table,
        KeyConditionExpression="pk = :p",
        ExpressionAttributeValues={":p": {"S": "tenant-a#order-2"}},
    )
    assert q["Count"] == 1
    assert tenant.batch_get_item(RequestItems=both)["Responses"][table]
    assert denied(lambda: tenant.get_item(TableName=table, Key=pk("tenant-b#order-1")))
    assert denied(lambda: tenant.scan(TableName=table))

    wide = agent(3, "read", "*")  # a whole-table grant is still cut to the ceiling's tenant
    assert wide.get_item(TableName=table, Key=pk("tenant-a#order-1"))["Item"]
    assert denied(lambda: wide.get_item(TableName=table, Key=pk("tenant-b#order-1")))
    assert denied(lambda: wide.scan(TableName=table))

    writer = agent(4, "write", "tenant-a#scratch#*")
    scratch = f"tenant-a#scratch#{run}"
    try:
        writer.put_item(TableName=table, Item={**pk(scratch), "note": {"S": "written by an agent"}})
        assert denied(lambda: writer.get_item(TableName=table, Key=pk(scratch)))  # write does not imply read
        assert denied(lambda: writer.put_item(TableName=table, Item=pk("tenant-a#order-1")))
        assert denied(lambda: writer.put_item(TableName=table, Item=pk("tenant-b#scratch#x")))
        assert denied(lambda: writer.delete_item(TableName=table, Key=pk(scratch)))
    finally:
        boto3.client("dynamodb", region_name=REGION).delete_item(TableName=table, Key=pk(scratch))


def test_secret_grant_reads_one_secret(stack, demo_data):
    out, backend, _ = stack
    run = uuid.uuid4().hex[:8]

    def agent(n, name):
        scope = parse("read", f"secretsmanager://{name}")
        return as_agent(backend.issue(f"g-sec{n}-{run}", "reporter", scope, 900), "secretsmanager")

    one = agent(1, demo_data["zendesk"])
    assert one.get_secret_value(SecretId=demo_data["zendesk"])["SecretString"] == "value-of-zendesk"
    assert denied(lambda: one.get_secret_value(SecretId=demo_data["stripe"]))
    assert denied(lambda: one.get_secret_value(SecretId=demo_data["root"]))
    assert denied(lambda: one.describe_secret(SecretId=demo_data["zendesk"]))
    assert denied(lambda: one.put_secret_value(SecretId=demo_data["zendesk"], SecretString="overwritten"))
    assert denied(lambda: one.list_secrets())

    folder = agent(2, "acb-demo/feeds/*")
    assert folder.get_secret_value(SecretId=demo_data["stripe"])["SecretString"] == "value-of-stripe"
    assert denied(lambda: folder.get_secret_value(SecretId=demo_data["root"]))

    wide = agent(3, "*")  # every secret in the account, as far as the session policy goes
    assert wide.get_secret_value(SecretId=demo_data["zendesk"])["SecretString"] == "value-of-zendesk"
    assert denied(lambda: wide.get_secret_value(SecretId=demo_data["root"]))  # the ceiling holds


def test_bedrock_grant_invokes_one_model(stack):
    out, backend, _ = stack
    model, profile = out["DemoModelId"], out["DemoInferenceProfileId"]
    run = uuid.uuid4().hex[:8]
    hello = {
        "messages": [{"role": "user", "content": [{"text": "Reply with the single word: ok"}]}],
        "inferenceConfig": {"maxTokens": 5},
    }

    def agent(n, resource):
        scope = parse("invoke", f"bedrock://{resource}")
        return as_agent(backend.issue(f"g-br{n}-{run}", "reporter", scope, 900), "bedrock-runtime")

    direct = agent(1, f"foundation-model/{model}")
    vector = json.loads(direct.invoke_model(modelId=model, body=EMBED_BODY)["body"].read())["embedding"]
    assert len(vector) == 256
    assert denied(lambda: direct.converse(modelId=profile, **hello))  # a model grant is not a profile grant

    routed = agent(2, f"inference-profile/{profile}")
    reply = routed.converse(modelId=profile, **hello)
    assert reply["output"]["message"]["content"][0]["text"]
    assert denied(lambda: routed.invoke_model(modelId=model, body=EMBED_BODY))  # only through the profile

    wide = agent(3, "foundation-model/*")  # every model in the region, cut to the ceiling's one
    assert wide.invoke_model(modelId=model, body=EMBED_BODY)["body"].read()
    models = boto3.client("bedrock", region_name=REGION).list_foundation_models(
        byOutputModality="EMBEDDING", byInferenceType="ON_DEMAND"
    )["modelSummaries"]
    others = [m["modelId"] for m in models if m["modelId"] != model and m["modelLifecycle"]["status"] == "ACTIVE"]
    assert others, "no second on-demand model to try"
    assert denied(lambda: wide.invoke_model(modelId=others[0], body=EMBED_BODY))


def test_canary_refuses_to_measure_without_its_probe_object(stack):
    """With no object to read, S3 answers from ListBucket, which lags object reads by minutes."""
    out, backend, _ = stack
    s3 = boto3.client("s3", region_name=REGION)
    s3.delete_object(Bucket=out["DemoBucketName"], Key=PROBE_KEY)
    try:
        with pytest.raises(ProbeObjectMissing):
            backend.confirm_revoked(f"g-noprobe-{uuid.uuid4().hex[:8]}", "reporter", timeout=20)
    finally:
        s3.put_object(Bucket=out["DemoBucketName"], Key=PROBE_KEY, Body=b"canary")


def test_revocation_time_by_service(stack, demo_data):
    """One revoked grant per service; how long each real session keeps working. Slow: DynamoDB takes minutes."""
    out, backend, _ = stack
    table, model = out["DemoTableName"], out["DemoModelId"]
    run = uuid.uuid4().hex[:8]

    def session(service, client, action, resource):
        gid = f"g-rev-{service}-{run}"
        return gid, as_agent(backend.issue(gid, "reporter", parse(action, resource), 900), client)

    g_s3, s3 = session("s3", "s3", "read", f"s3://{out['DemoBucketName']}/feeds/*")
    g_ddb, ddb = session("ddb", "dynamodb", "read", f"dynamodb://{table}/tenant-a#*")
    g_sec, sec = session("sec", "secretsmanager", "read", f"secretsmanager://{demo_data['zendesk']}")
    g_br, br = session("br", "bedrock-runtime", "invoke", f"bedrock://foundation-model/{model}")
    calls = {
        "s3": lambda: s3.get_object(Bucket=out["DemoBucketName"], Key="feeds/a.json"),
        "secretsmanager": lambda: sec.get_secret_value(SecretId=demo_data["zendesk"]),
        "bedrock": lambda: br.invoke_model(modelId=model, body=EMBED_BODY),
        "dynamodb": lambda: ddb.get_item(TableName=table, Key=pk("tenant-a#order-1")),
    }
    for call in calls.values():
        call()  # every session works before the revocation
    assert backend.sync_revocations([g_s3, g_ddb, g_sec, g_br])["mode"] == "list"
    t0, took = time.time(), {}
    while len(took) < len(calls) and time.time() - t0 < 480:
        for name, call in calls.items():
            if name not in took and denied(call):
                took[name] = round(time.time() - t0, 1)
        time.sleep(3)
    print(f"\nrevoked sessions refused after (seconds): {took}")
    assert set(took) == set(calls), f"still working after 480 s: {set(calls) - set(took)}"
    backend.sync_revocations([])


def test_mcp_file_delivery_works_with_the_aws_cli(stack, tmp_path):
    """MCP tool -> broker -> real STS -> private file -> the aws CLI, using the hint the tool returns."""
    import hashlib
    import shutil
    import subprocess

    import anyio
    import httpx2
    from mcp.client import Client

    from acb.app import create_app
    from acb.audit import AuditLog
    from acb.backends.jwt_backend import JwtBackend
    from acb.mcp_server import BrokerTools, Settings, build_server
    from acb.policy import load
    from acb.store import Store

    if not shutil.which("aws"):
        pytest.skip("aws CLI not installed")
    out, backend, _ = stack
    bucket = out["DemoBucketName"]
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        f"version: 1\nsts: {{role_arn: {out['CeilingRoleArn']}, region: {REGION}}}\nagents:\n  reporter:\n"
        f"    key_sha256: {hashlib.sha256(b'live-mcp-key').hexdigest()}\n    rules:\n"
        f'      - {{action: read, resource: "s3://{bucket}/feeds/*", decision: allow, backend: sts}}\n'
    )
    audit = AuditLog(tmp_path / "audit.jsonl")
    app = create_app(load(policy), Store(":memory:"), audit, JwtBackend.generate(), backend, confirm_revocations=False)
    http = httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url="http://broker")
    tools = BrokerTools(Settings("http://broker", cred_dir=tmp_path / "creds", agent_key="live-mcp-key"), http=http)

    async def ask(resource):
        async with Client(build_server(tools)) as c:
            args = {"action": "read", "resource": resource, "justification": "read today's feed"}
            return (await c.call_tool("acb_request_grant", args)).structured_content

    r = anyio.run(ask, f"s3://{bucket}/feeds/a.json")
    assert r["status"] == "issued" and r["delivery"] == "file" and "secret_access_key" not in json.dumps(r)
    assert anyio.run(ask, f"s3://{bucket}/payroll/2026.csv")["status"] == "denied"

    def cli(key):
        cmd = r["use"].replace("aws ...", f"aws s3 cp s3://{bucket}/{key} - --region {REGION}")
        env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "AWS_CONFIG_FILE": str(tmp_path / "none")}
        return subprocess.run(cmd, shell=True, env=env, capture_output=True, text=True, timeout=60)  # noqa: S602

    ok = cli("feeds/a.json")
    assert ok.returncode == 0 and ok.stdout == '{"ok":true}', ok.stderr
    no = cli("feeds/b.json")  # the grant was for a.json only
    assert no.returncode != 0 and ("AccessDenied" in no.stderr or "403" in no.stderr)
    assert [json.loads(x)["event"] for x in audit.path.read_text().splitlines()] == [
        "grant.requested",
        "grant.issued",
        "grant.denied",
    ]


# --- audit head export to S3 Object Lock -----------------------------------------------------

ECS_STACK = os.environ.get("ACB_ECS_STACK", "acb-ecs")


@pytest.fixture(scope="module")
def audit_stack():
    cfn = boto3.client("cloudformation", region_name=REGION)
    try:
        outputs = cfn.describe_stacks(StackName=ECS_STACK)["Stacks"][0].get("Outputs", [])
    except ClientError:
        pytest.skip(f"stack {ECS_STACK} is not deployed (scripts/deploy_ecs.sh); set ACB_ECS_STACK to use another")
    out = {o["OutputKey"]: o["OutputValue"] for o in outputs}
    if "AuditTestRoleArn" not in out:
        pytest.skip(f"stack {ECS_STACK} was deployed without TestPrincipalArn, so there is no AuditTestRole")
    return out


def test_audit_checkpoint_is_locked_and_the_broker_cannot_remove_it(audit_stack, tmp_path):
    """A checkpoint lands with retention, and neither the broker nor an admin without bypass can remove it.

    The writer is the stack's AuditTestRole: the task role's audit-bucket policy and nothing else.
    Each run leaves two small object versions behind, locked for the bucket's retention period;
    scripts/teardown_ecs.sh removes them (GOVERNANCE mode only). Nothing here uses governance bypass
    successfully, so this test never deletes a locked version.
    """
    from acb.audit import AuditLog
    from acb.audit_export import AuditHeadExporter, S3CheckpointStore, read_records, snapshot, verify_checkpoints

    bucket = audit_stack["AuditBucketName"]
    writer = session_for(audit_stack["AuditTestRoleArn"], "acb-live-audit").client("s3")
    admin = boto3.client("s3", region_name=REGION)
    server_id = f"acb-live-{uuid.uuid4().hex[:8]}"  # this run's checkpoints only; the service shares the prefix

    audit = AuditLog(tmp_path / "audit.jsonl")
    for i in range(3):
        audit.write("live.test", n=i)
    store = S3CheckpointStore(writer, bucket, "audit-head/")  # no explicit mode: the bucket default applies
    exporter = AuditHeadExporter(audit, store, server_id)
    key = exporter.export_once()
    assert key, exporter.status()

    # 1. Written, with retention, without the writer ever naming a lock mode.
    head = admin.head_object(Bucket=bucket, Key=key)
    version = head["VersionId"]
    default = admin.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]["Rule"]["DefaultRetention"]
    assert head["ObjectLockMode"] == default["Mode"] and default["Mode"] in ("GOVERNANCE", "COMPLIANCE")
    assert head["ObjectLockRetainUntilDate"] > datetime.now(UTC) + timedelta(hours=1)
    body = json.loads(admin.get_object(Bucket=bucket, Key=key, VersionId=version)["Body"].read())
    assert (body["server_id"], body["head"], body["records"]) == (server_id, audit.head, 3)
    print(
        f"\n  checkpoint s3://{bucket}/{key} locked {head['ObjectLockMode']} until {head['ObjectLockRetainUntilDate']}"
    )

    # 2. The broker's permissions cannot delete it, bypass the lock, shorten it, hide it, or read it.
    sooner = {"Mode": default["Mode"], "RetainUntilDate": datetime.now(UTC) + timedelta(minutes=5)}
    for name, attempt in {
        "delete the version": lambda: writer.delete_object(Bucket=bucket, Key=key, VersionId=version),
        "delete with governance bypass": lambda: writer.delete_object(
            Bucket=bucket, Key=key, VersionId=version, BypassGovernanceRetention=True
        ),
        "hide it behind a delete marker": lambda: writer.delete_object(Bucket=bucket, Key=key),
        "shorten the retention": lambda: writer.put_object_retention(
            Bucket=bucket, Key=key, VersionId=version, Retention=sooner
        ),
        "shorten with governance bypass": lambda: writer.put_object_retention(
            Bucket=bucket, Key=key, VersionId=version, Retention=sooner, BypassGovernanceRetention=True
        ),
        "read it back": lambda: writer.get_object(Bucket=bucket, Key=key),
        "write outside the prefix": lambda: writer.put_object(Bucket=bucket, Key="elsewhere/x.json", Body=b"{}"),
    }.items():
        assert denied(attempt), f"the broker's audit permissions were able to: {name}"

    # 3. Object Lock itself: an administrator who does not ask for the bypass is refused too.
    assert denied(lambda: admin.delete_object(Bucket=bucket, Key=key, VersionId=version))
    assert refused(lambda: admin.put_object_retention(Bucket=bucket, Key=key, VersionId=version, Retention=sooner))

    # 4. Exporting the same head again adds nothing (conditional write).
    assert store.put(server_id, snapshot(audit)) == (key, False)
    listed = admin.list_object_versions(Bucket=bucket, Prefix=key)
    assert [v["VersionId"] for v in listed.get("Versions", [])] == [version] and not listed.get("DeleteMarkers")

    # 5. "Overwriting" is only ever a new version. The locked original is still there, byte for byte,
    #    and the verifier checks every version, so the forgery is what fails.
    operator = S3CheckpointStore(admin, bucket, "audit-head/")
    ok, checked, msg = verify_checkpoints(read_records(audit.path), operator.list(), server_id)
    assert ok and checked == 1, msg
    forged = {**body, "head": "f" * 64}
    writer.put_object(Bucket=bucket, Key=key, Body=json.dumps(forged).encode())  # PutObject is all it has
    still = admin.get_object(Bucket=bucket, Key=key, VersionId=version)["Body"].read()
    assert json.loads(still) == body
    ok, checked, msg = verify_checkpoints(read_records(audit.path), operator.list(), server_id)
    assert not ok and key in msg and "rewritten after this export" in msg

    # 6. And the point of it all: rewrite the local chain, and the surviving original gives it away.
    lines = audit.path.read_text().splitlines()
    audit.path.write_text("\n".join(lines[:2]) + "\n")
    checkpoints = [c for c in operator.list() if c.version_id == version]
    ok, _, msg = verify_checkpoints(read_records(audit.path), checkpoints, server_id)
    assert not ok and "truncated" in msg


def refused(fn) -> bool:
    """Denied, or rejected as an invalid Object Lock change. Either way it did not happen."""
    try:
        fn()
    except ClientError as e:
        return e.response["Error"]["Code"] in ("AccessDenied", "InvalidRequest", "InvalidArgument")
    return False
