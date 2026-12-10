"""Unit tests: scope grammar, policy evaluation, session policies, audit chain."""

import json

import pytest

from acb.audit import AuditLog
from acb.backends.sts_backend import revocation_policy, session_policy
from acb.policy import PolicyError, evaluate, load
from acb.scope import ScopeError, parse


@pytest.mark.parametrize(
    "action,resource",
    [
        ("read", "s3://b/k"),  # bucket too short
        ("read", "s3://acme-data"),  # no key
        ("read", "s3://acme-data/a*b"),  # mid-string wildcard
        ("read", "s3://acme-data/${aws:username}/*"),  # IAM policy variable injection
        ("read", "s3://acme-data/reports/../payroll/*"),  # traversal
        ("read", "s3://acme-data/a?c"),  # IAM single-char wildcard
        ("read", "s3://acme-data//x"),
        ("read", "s3://acme-data/"),  # empty exact key
        ("list", "s3://acme-data/reports/x.csv"),  # list needs a prefix
        ("delete", "s3://acme-data/x"),
        ("read", "arn:aws:s3:::acme-data/*"),
        ("read", "iam://role/admin"),  # a resource type the broker does not know
        ("read", "S3://acme-data/x"),  # scheme is case-sensitive
        ("read", "dynamodb://orders"),  # no partition key
        ("read", "dynamodb://orders/"),  # empty exact key
        ("read", "dynamodb://or/tenant-a#1"),  # table name too short
        ("read", "dynamodb://orders/tenant-${aws:PrincipalTag/team}#1"),  # IAM policy variable injection
        ("read", "dynamodb://orders/tenant-*#1"),  # mid-string wildcard
        ("read", "dynamodb://orders/tenant-?#1"),  # IAM single-char wildcard
        ("read", "dynamodb://orders/tenant a"),
        ("list", "dynamodb://orders/*"),  # no table scans
        ("invoke", "dynamodb://orders/tenant-a#1"),
        ("write", "secretsmanager://prod/db"),  # secrets are read only
        ("read", "secretsmanager://"),  # empty exact name
        ("read", "secretsmanager://prod/db-??????"),  # the ARN suffix pattern is ours to add, not the caller's
        ("read", "secretsmanager://prod/*/password"),
        ("read", "bedrock://foundation-model/amazon.titan-embed-text-v2:0"),  # models are invoked, not read
        ("invoke", "bedrock://amazon.titan-embed-text-v2:0"),  # needs foundation-model/ or inference-profile/
        ("invoke", "bedrock://provisioned-model/abc"),
        ("invoke", "bedrock://foundation-model/"),
        ("invoke", "bedrock://foundation-model/Anthropic.Claude"),
        ("invoke", "bedrock://foundation-model/anthropic.*-sonnet"),
        ("invoke", "bedrock://foundation-model/../inference-profile/x"),
        ("read", "s3://acme-data/" + "a" * 600),
    ],
)
def test_bad_scopes_rejected(action, resource):
    with pytest.raises(ScopeError):
        parse(action, resource)


def test_containment():
    allowed = parse("read", "s3://acme-data/reports/*")
    assert parse("read", "s3://acme-data/reports/q3.csv").within(allowed)
    assert parse("read", "s3://acme-data/reports/2026/*").within(allowed)
    assert not parse("read", "s3://acme-data/*").within(allowed)  # broader
    assert not parse("write", "s3://acme-data/reports/q3.csv").within(allowed)  # other action
    assert not parse("read", "s3://acme-datax/reports/q3.csv").within(allowed)  # other bucket
    exact = parse("read", "s3://acme-data/exports/summary.csv")
    assert parse("read", "s3://acme-data/exports/summary.csv").within(exact)
    assert not parse("read", "s3://acme-data/exports/summary.csv*").within(exact)  # wildcard widens exact


def test_containment_never_crosses_service_or_container():
    ddb = parse("read", "dynamodb://orders/tenant-a#*")
    assert parse("read", "dynamodb://orders/tenant-a#order-1").within(ddb)
    assert parse("read", "dynamodb://orders/tenant-a#2026#*").within(ddb)
    assert not parse("read", "dynamodb://orders/tenant-b#order-1").within(ddb)
    assert not parse("read", "dynamodb://orders/*").within(ddb)
    assert not parse("read", "dynamodb://invoices/tenant-a#order-1").within(ddb)  # other table
    assert not parse("write", "dynamodb://orders/tenant-a#order-1").within(ddb)
    # Same text after the scheme, different service: never contained, never overlapping.
    s3 = parse("read", "s3://orders/tenant-a/*")
    assert not parse("read", "dynamodb://orders/tenant-a/x").within(s3)
    assert not parse("read", "dynamodb://orders/tenant-a/x").overlaps(s3)
    sec = parse("read", "secretsmanager://prod/support/*")
    assert parse("read", "secretsmanager://prod/support/zendesk").within(sec)
    assert not parse("read", "secretsmanager://prod/*").within(sec)
    assert parse("read", "secretsmanager://prod/*").overlaps(sec)
    fm = parse("invoke", "bedrock://foundation-model/anthropic.*")
    assert parse("invoke", "bedrock://foundation-model/anthropic.claude-haiku-4-5").within(fm)
    assert not parse("invoke", "bedrock://inference-profile/anthropic.claude-haiku-4-5").within(fm)  # other kind
    assert not parse("invoke", "bedrock://foundation-model/amazon.nova-micro-v1:0").within(fm)
    # Round trip: what the store keeps parses back to the same scope.
    for sc in (ddb, sec, fm, parse("read", "dynamodb://orders/a:b#c")):
        action, _, resource = str(sc).partition(":")
        assert parse(action, resource) == sc


def test_strictest_rule_wins_and_ttl_is_clamped(env):
    p = env.policy
    assert evaluate(p, "reporter", parse("read", "s3://acme-data/reports/q3.csv"), 3600).decision == "allow"
    assert evaluate(p, "reporter", parse("read", "s3://acme-data/reports/q3.csv"), 3600).ttl == 900
    assert evaluate(p, "reporter", parse("read", "s3://acme-data/reports/board/q3.pdf"), 60).decision == "approve"
    assert evaluate(p, "reporter", parse("read", "s3://acme-data/reports/board/salaries.csv"), 60).decision == "deny"
    # A wildcard that would reach a denied object is refused outright, even though a human could approve it:
    d = evaluate(p, "reporter", parse("read", "s3://acme-data/reports/board/*"), 60)
    assert d.decision == "deny" and "overlaps denied" in d.reason
    d = evaluate(p, "reporter", parse("read", "s3://acme-data/reports/*"), 60)
    assert d.decision == "deny"  # the broad allow rule can't hand out salaries.csv either
    assert evaluate(p, "intruder", parse("read", "s3://acme-data/reports/q3.csv"), 60).decision == "deny"
    assert evaluate(p, "nobody", parse("read", "s3://acme-data/reports/q3.csv"), 60).decision == "deny"


def test_policy_validation(tmp_path):
    bad = tmp_path / "p.yaml"
    bad.write_text(
        "version: 1\nagents:\n  a:\n    key_sha256: "
        + "a" * 64
        + "\n    rules:\n      - {action: read, resource: 's3://acme-data/*', backend: sts}\n"
    )
    with pytest.raises(PolicyError, match="sts.role_arn"):
        load(bad)
    bad.write_text(
        "version: 1\nsts: {role_arn: arn:aws:iam::1:role/r}\nagents:\n  a:\n    key_sha256: "
        + "a" * 64
        + "\n    rules:\n      - {action: read, resource: 's3://acme-data/*', backend: sts, max_ttl_seconds: 60}\n"
    )
    with pytest.raises(PolicyError, match="900"):
        load(bad)
    bad.write_text(
        "version: 1\napprovers:\n  a: {key_sha256: " + "b" * 64 + "}\nagents:\n  a:\n    key_sha256: " + "a" * 64 + "\n"
    )
    with pytest.raises(PolicyError, match="both"):
        load(bad)


def test_sibling_prefix_warning(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(
        "version: 1\nagents:\n  a:\n    key_sha256: "
        + "a" * 64
        + "\n    rules:\n      - {action: read, resource: 's3://acme-data/reports*'}\n"
    )
    assert any("reports-archive" in w for w in load(p).warnings)


def test_sibling_prefix_warning_for_partition_keys(tmp_path):
    """tenant-42* also matches tenant-420: warn unless the prefix ends at a delimiter."""
    p = tmp_path / "p.yaml"
    head = "version: 1\nagents:\n  a:\n    key_sha256: " + "a" * 64 + "\n    rules:\n"
    p.write_text(head + "      - {action: read, resource: 'dynamodb://orders/tenant-42*'}\n")
    assert any("tenant-420" in w for w in load(p).warnings)
    p.write_text(head + "      - {action: read, resource: 'dynamodb://orders/tenant-42#*'}\n")
    assert load(p).warnings == []


AWS = {"region": "us-west-2", "account": "123456789012"}


def test_dynamodb_session_policy_pins_the_partition_key():
    r = session_policy(parse("read", "dynamodb://orders/tenant-a#order-1"), **AWS)["Statement"]
    assert len(r) == 1 and r[0]["Resource"] == "arn:aws:dynamodb:us-west-2:123456789012:table/orders"
    assert r[0]["Action"] == ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:BatchGetItem"]
    assert r[0]["Condition"] == {
        "ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["tenant-a#order-1"]},
        "Null": {"dynamodb:LeadingKeys": "false"},
    }
    w = session_policy(parse("write", "dynamodb://orders/tenant-a#*"), **AWS)["Statement"][0]
    assert w["Action"] == ["dynamodb:PutItem", "dynamodb:UpdateItem"]
    assert w["Condition"]["ForAllValues:StringLike"] == {"dynamodb:LeadingKeys": ["tenant-a#*"]}
    for s in (r[0], w):  # no scan, no delete, no table-level or index access
        assert not {"dynamodb:Scan", "dynamodb:DeleteItem", "dynamodb:*"} & set(s["Action"])
        assert "Null" in s["Condition"] and "/index/" not in s["Resource"]


def test_secret_session_policy_matches_one_secret_arn():
    exact = session_policy(parse("read", "secretsmanager://prod/support/zendesk"), **AWS)["Statement"]
    assert exact == [
        {
            "Effect": "Allow",
            "Action": ["secretsmanager:GetSecretValue"],
            "Resource": "arn:aws:secretsmanager:us-west-2:123456789012:secret:prod/support/zendesk-??????",
            "Sid": "AcbGrant",
        }
    ]
    wide = session_policy(parse("read", "secretsmanager://prod/support/*"), **AWS)["Statement"][0]
    assert wide["Resource"] == "arn:aws:secretsmanager:us-west-2:123456789012:secret:prod/support/*"


def test_bedrock_session_policy_for_model_and_profile():
    fm = session_policy(parse("invoke", "bedrock://foundation-model/amazon.titan-embed-text-v2:0"), **AWS)["Statement"]
    assert len(fm) == 1 and fm[0]["Action"] == ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
    assert fm[0]["Resource"] == "arn:aws:bedrock:us-west-2::foundation-model/amazon.titan-embed-text-v2:0"
    prof = session_policy(parse("invoke", "bedrock://inference-profile/us.amazon.nova-micro-v1:0"), **AWS)["Statement"]
    arn = "arn:aws:bedrock:us-west-2:123456789012:inference-profile/us.amazon.nova-micro-v1:0"
    assert [s["Sid"] for s in prof] == ["AcbGrant", "AcbGrant2"] and prof[0]["Resource"] == arn
    # The models behind the profile are reachable only through that profile:
    assert prof[1]["Resource"] == "arn:aws:bedrock:*::foundation-model/*"
    assert prof[1]["Condition"] == {"StringLike": {"bedrock:InferenceProfileArn": arn}}


def test_session_policy_needs_region_and_account_outside_s3():
    with pytest.raises(ValueError, match="region and account"):
        session_policy(parse("read", "dynamodb://orders/tenant-a#1"))
    gov = session_policy(parse("read", "secretsmanager://a/b"), "us-gov-west-1", "123456789012", "aws-us-gov")
    assert gov["Statement"][0]["Resource"].startswith("arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:")


def test_session_policies_are_exactly_scoped():
    r = session_policy(parse("read", "s3://acme-data/reports/*"))["Statement"][0]
    assert r["Action"] == ["s3:GetObject"] and r["Resource"] == "arn:aws:s3:::acme-data/reports/*"
    w = session_policy(parse("write", "s3://acme-data/outbox/a.json"))["Statement"][0]
    assert w["Action"] == ["s3:PutObject"] and w["Resource"] == "arn:aws:s3:::acme-data/outbox/a.json"
    lst = session_policy(parse("list", "s3://acme-data/reports/*"))["Statement"][0]
    assert lst["Resource"] == "arn:aws:s3:::acme-data"
    assert lst["Condition"] == {"StringLike": {"s3:prefix": ["reports/*"]}}
    for s in (r, w, lst):
        assert s["Effect"] == "Allow" and "*" not in s["Action"]


def test_revocation_policy_denies_tagged_sessions():
    doc = revocation_policy(["g-2", "g-1"])
    st = doc["Statement"][0]
    assert st["Effect"] == "Deny" and st["Action"] == "*"
    assert st["Condition"]["StringEquals"]["aws:PrincipalTag/acb_grant"] == ["g-1", "g-2"]


def test_audit_chain_detects_edit_delete_reorder(tmp_path):
    path = tmp_path / "a.jsonl"
    log = AuditLog(path)
    for i in range(5):
        log.write("e", i=i)
    assert log.verify() == (True, 5, "ok")
    assert AuditLog(path).head == log.head  # head survives restart

    lines = path.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["i"] = 99
    path.write_text("\n".join(lines[:2] + [json.dumps(rec)] + lines[3:]) + "\n")
    ok, n, msg = AuditLog(path).verify()
    assert not ok and n == 3 and "changed" in msg

    path.write_text("\n".join(lines[:2] + lines[3:]) + "\n")
    ok, n, msg = AuditLog(path).verify()
    assert not ok and n == 3 and "removed or reordered" in msg

    path.write_text("\n".join([lines[1], lines[0]] + lines[2:]) + "\n")
    assert not AuditLog(path).verify()[0]


def test_revocation_list_falls_back_to_cutoff_when_too_big():
    from datetime import UTC, datetime

    from acb.backends.sts_backend import REVOCATION_BUDGET_CHARS, fit_revocations

    now = datetime(2026, 11, 5, 16, 0, 0, tzinfo=UTC)
    doc, cut = fit_revocations([f"g-{i:024x}" for i in range(10)], now)
    assert not cut and len(doc["Statement"][0]["Condition"]["StringEquals"]["aws:PrincipalTag/acb_grant"]) == 10
    many = [f"g-{i:024x}" for i in range(400)]
    doc, cut = fit_revocations(many, now)
    assert cut
    assert doc["Statement"] == [
        {
            "Sid": "AcbRevokeAllBefore",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": "2026-11-05T16:00:00Z"}},
        }
    ]
    assert len(json.dumps(doc)) < REVOCATION_BUDGET_CHARS


def test_canary_needs_its_probe_object():
    """A missing probe object would make the canary time ListBucket, not object reads. Refuse to guess."""
    from botocore.exceptions import ClientError

    from acb.backends.sts_backend import ProbeObjectMissing, StsBackend

    class Sts:
        def assume_role(self, **kw):
            self.kw = kw
            return {"Credentials": {"AccessKeyId": "a", "SecretAccessKey": "b", "SessionToken": "c"}}

    class S3:
        def __init__(self, codes):
            self.codes = list(codes)

        def get_object(self, **kw):
            code = self.codes.pop(0)
            if code:
                raise ClientError({"Error": {"Code": code}}, "GetObject")

    now = [0.0]

    def backend(codes):
        return StsBackend(
            "arn:aws:iam::123456789012:role/acb-ceiling",
            Sts(),
            probe_bucket="acme-live",
            s3_factory=lambda creds: S3(codes),
            clock=lambda: now[0],
        )

    with pytest.raises(ProbeObjectMissing, match="s3://acme-live/acb-probe/canary"):
        backend(["NoSuchKey"]).confirm_revoked("g-1", "reporter", interval=0)
    b = backend([None, None, "AccessDenied"])
    assert b.confirm_revoked("g-1", "reporter", interval=0) == 0.0
    assert b.sts.kw["Tags"][0] == {"Key": "acb_grant", "Value": "g-1"}  # the canary carries the revoked grant's tag
    with pytest.raises(ClientError):  # anything else is a real failure, not a confirmation
        backend(["SlowDown"]).confirm_revoked("g-1", "reporter", interval=0)


def test_sqlite_store_reads_survive_concurrent_request_threads():
    """One connection serves every request thread. A read must not come back empty because another thread wrote."""
    import threading

    from acb.store import SqliteStore

    misses = []
    for trial in range(150):
        store = SqliteStore(":memory:")
        g = store.create("a", "read:s3://b/k", "jwt", 60, "why", "pending", 900)
        start = threading.Barrier(8)

        def work(store=store, g=g, start=start, trial=trial):
            start.wait()
            if store.get(g.id) is None or not store.pending():
                misses.append(trial)
            store.use_nonce(f"n-{trial}", 10)

        threads = [threading.Thread(target=work) for _ in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
    assert misses == []
