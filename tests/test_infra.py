"""Static checks on the templates and the Dockerfile: the properties a reviewer would look for.

cfn-lint (run in CI) checks that the templates are valid CloudFormation. These tests check
that they say what the README claims. They do not prove AWS enforces it; the live tests do.
"""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent


class CfnLoader(yaml.SafeLoader):
    pass


def _tag(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        value = loader.construct_scalar(node)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_mapping(node, deep=True)
    return {suffix: value}


CfnLoader.add_multi_constructor("!", _tag)


def template(name: str) -> dict:
    return yaml.load((ROOT / "infra" / name).read_text(), Loader=CfnLoader)  # noqa: S506 (SafeLoader subclass)


@pytest.fixture(scope="module")
def ecs() -> dict:
    return template("ecs.yaml")


def statements(doc: dict) -> list[dict]:
    return doc["Statement"]


def actions(stmt: dict) -> list[str]:
    a = stmt["Action"]
    return [a] if isinstance(a, str) else list(a)


def test_broker_can_only_add_checkpoints_to_the_audit_bucket(ecs):
    stmts = statements(ecs["Resources"]["AuditWriterPolicy"]["Properties"]["PolicyDocument"])
    allows = [s for s in stmts if s["Effect"] == "Allow"]
    assert [actions(s) for s in allows] == [["s3:PutObject"]]
    assert allows[0]["Resource"] == {"Sub": "${AuditBucket.Arn}/audit-head/*"}
    (deny,) = [s for s in stmts if s["Effect"] == "Deny"]
    for never in ("s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention", "s3:PutObjectRetention"):
        assert never in actions(deny)


def test_task_role_holds_the_broker_policy_the_audit_writer_and_nothing_that_allows_more(ecs):
    role = ecs["Resources"]["TaskRole"]["Properties"]
    assert role["ManagedPolicyArns"] == [{"Ref": "BrokerPolicyArn"}, {"Ref": "AuditWriterPolicy"}]
    inline = [s for p in role["Policies"] for s in statements(p["PolicyDocument"])]
    assert [s["Effect"] for s in inline] == ["Deny"]  # the only inline statement narrows; none widens
    assert inline[0]["Action"] == "sts:AssumeRole" and inline[0]["NotResource"] == {"Ref": "CeilingRoleArn"}
    trust = statements(role["AssumeRolePolicyDocument"])[0]
    assert trust["Principal"] == {"Service": "ecs-tasks.amazonaws.com"} and "aws:SourceAccount" in str(trust)
    assert "RoleName" not in role and "Path" not in role  # aws:PrincipalArn matching needs no path


def test_execution_role_reads_only_the_named_config_and_one_repository(ecs):
    role = ecs["Resources"]["ExecutionRole"]["Properties"]
    assert "ManagedPolicyArns" not in role  # not the AWS-managed policy, which pulls from every repository
    by_sid = {s["Sid"]: s for p in role["Policies"] for s in statements(p["PolicyDocument"])}
    assert {sid for sid, s in by_sid.items() if s["Resource"] == "*"} == {"EcrLogin"}
    assert by_sid["ReadTheSigningKey"]["Resource"] == {"Ref": "SigningKeySecretArn"}
    assert actions(by_sid["ReadTheSigningKey"]) == ["secretsmanager:GetSecretValue"]
    assert by_sid["ReadThePolicy"]["Resource"]["Sub"].endswith(":parameter${PolicyParameterName}")
    assert by_sid["PullTheBrokerImage"]["Resource"]["Sub"].endswith(":repository/${EcrRepositoryName}")
    for s in by_sid.values():
        assert not any(a.endswith("*") for a in actions(s))


def test_container_is_read_only_non_root_and_small(ecs):
    td = ecs["Resources"]["TaskDefinition"]["Properties"]
    assert (td["Cpu"], td["Memory"], td["RuntimePlatform"]["CpuArchitecture"]) == ("256", "512", "ARM64")
    (c,) = td["ContainerDefinitions"]
    assert c["ReadonlyRootFilesystem"] is True and c.get("Privileged", False) is False
    assert c["User"] == "10001:10001" and c["LinuxParameters"]["Capabilities"] == {"Drop": ["ALL"]}
    assert c["MountPoints"] == [{"SourceVolume": "data", "ContainerPath": "/data", "ReadOnly": False}]
    assert c["LogConfiguration"]["LogDriver"] == "awslogs" and "healthz" in c["HealthCheck"]["Command"][-1]
    # Secrets come from SSM / Secrets Manager, never from plain environment values or parameters.
    assert {s["Name"] for s in c["Secrets"]} == {"ACB_POLICY_YAML", "ACB_SIGNING_KEY_PEM"}
    assert not any(re.search("KEY|PEM|SECRET|TOKEN|PASSWORD", e["Name"]) for e in c["Environment"])
    assert ecs["Resources"]["LogGroup"]["Properties"]["RetentionInDays"] <= 14


def test_network_only_the_alb_reaches_the_task_and_only_allowed_cidr_reaches_the_alb(ecs):
    res = ecs["Resources"]
    assert not [n for n, r in res.items() if r["Type"] in ("AWS::EC2::NatGateway", "AWS::EC2::EIP")]
    task_sg = res["TaskSecurityGroup"]["Properties"]
    assert "SecurityGroupIngress" not in task_sg
    ingress = [r["Properties"] for r in res.values() if r["Type"] == "AWS::EC2::SecurityGroupIngress"]
    assert len(ingress) == 1 and ingress[0]["SourceSecurityGroupId"] == {"Ref": "AlbSecurityGroup"}
    assert ingress[0]["GroupId"] == {"Ref": "TaskSecurityGroup"} and "CidrIp" not in ingress[0]
    alb_in = res["AlbSecurityGroup"]["Properties"]["SecurityGroupIngress"]
    assert alb_in[0]["CidrIp"] == {"Ref": "AllowedCidr"} and alb_in[0]["FromPort"] == 80
    cond, https, otherwise = alb_in[1]["If"]
    assert (
        cond == "HasCertificate" and https["CidrIp"] == {"Ref": "AllowedCidr"} and otherwise == {"Ref": "AWS::NoValue"}
    )
    assert "0.0.0.0/0" not in str(res["AlbSecurityGroup"])
    assert "Default" not in ecs["Parameters"]["AllowedCidr"]  # the operator must choose
    rule = ecs["Rules"]["PlainHttpIsNeverOpenToTheWorld"]
    assert rule["Assertions"][0]["Assert"] == {"Not": [{"Equals": [{"Ref": "AllowedCidr"}, "0.0.0.0/0"]}]}
    svc = res["Service"]["Properties"]
    assert (
        svc["DesiredCount"] == 1 and svc["NetworkConfiguration"]["AwsvpcConfiguration"]["AssignPublicIp"] == "ENABLED"
    )


def test_https_listener_and_redirect_exist_only_with_a_certificate(ecs):
    res = ecs["Resources"]
    assert res["HttpsListener"]["Condition"] == "HasCertificate" and res["HttpsListener"]["Properties"]["Port"] == 443
    cond, redirect, forward = res["HttpListener"]["Properties"]["DefaultActions"][0]["If"]
    assert (
        cond == "HasCertificate" and redirect["RedirectConfig"]["Protocol"] == "HTTPS" and forward["Type"] == "forward"
    )
    assert ecs["Parameters"]["CertificateArn"]["Default"] == ""


def test_audit_bucket_is_locked_versioned_private_and_demo_defaults_are_governance_one_day(ecs):
    b = ecs["Resources"]["AuditBucket"]
    p = b["Properties"]
    assert b["DeletionPolicy"] == "Retain" and p["ObjectLockEnabled"] is True
    assert p["VersioningConfiguration"] == {"Status": "Enabled"}
    assert set(p["PublicAccessBlockConfiguration"].values()) == {True} and len(p["PublicAccessBlockConfiguration"]) == 4
    assert p["ObjectLockConfiguration"]["Rule"]["DefaultRetention"] == {
        "Mode": {"Ref": "AuditRetentionMode"},
        "Days": {"Ref": "AuditRetentionDays"},
    }
    params = ecs["Parameters"]
    assert params["AuditRetentionMode"]["Default"] == "GOVERNANCE" and params["AuditRetentionDays"]["Default"] == 1
    assert params["AuditRetentionMode"]["AllowedValues"] == ["GOVERNANCE", "COMPLIANCE"]
    (tls,) = statements(ecs["Resources"]["AuditBucketPolicy"]["Properties"]["PolicyDocument"])
    assert tls["Effect"] == "Deny" and tls["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}


def test_outputs_the_task_asked_for(ecs):
    assert {"ServiceUrl", "AuditBucketName", "TaskRoleArn", "ClusterName", "ServiceName"} <= set(ecs["Outputs"])


def test_extra_broker_principal_is_optional_and_weakens_nothing():
    sts = template("sts-backend.yaml")
    assert sts["Parameters"]["ExtraBrokerPrincipalArn"]["Default"] == ""
    allow, tags, source_identity = statements(sts["Resources"]["CeilingRole"]["Properties"]["AssumeRolePolicyDocument"])
    arns = allow["Condition"]["ArnEquals"]["aws:PrincipalArn"]
    assert arns[:2] == [
        {"Ref": "BrokerPrincipalArn"},
        {"Sub": "arn:aws:iam::${AWS::AccountId}:role/${AWS::StackName}-broker-test"},
    ]
    # Empty parameter: the third entry vanishes and the list is what it was before.
    assert arns[2:] == [
        {"If": ["HasExtraBrokerPrincipal", {"Ref": "ExtraBrokerPrincipalArn"}, {"Ref": "AWS::NoValue"}]}
    ]
    assert sts["Conditions"]["HasExtraBrokerPrincipal"] == {
        "Not": [{"Equals": [{"Ref": "ExtraBrokerPrincipalArn"}, ""]}]
    }
    assert (tags["Sid"], tags["Effect"]) == ("OnlyBrokerTagKeys", "Deny")
    assert (source_identity["Sid"], source_identity["Effect"]) == ("SourceIdentityRequired", "Deny")
    pattern = sts["Parameters"]["ExtraBrokerPrincipalArn"]["AllowedPattern"]
    assert re.fullmatch(pattern, "") and re.fullmatch(pattern, "arn:aws:iam::123456789012:role/acb-ecs-TaskRole-AB12")
    for bad in ("*", "arn:aws:iam::123456789012:root", "arn:aws:iam::123456789012:role/*", "arn:aws:iam::*:role/x"):
        assert not re.fullmatch(pattern, bad), bad


def test_dockerfile_and_dockerignore():
    df = (ROOT / "Dockerfile").read_text()
    assert df.count("FROM ") == 1 and "FROM python:3.13-slim" in df
    assert re.search(r"^USER 10001:10001$", df, re.M) and "EXPOSE 8000" in df
    assert "HEALTHCHECK" in df and "/healthz" in df
    assert 'ENTRYPOINT ["uvicorn", "acb.app:app_from_env", "--factory"' in df
    assert df.index("USER 10001") < df.index("ENTRYPOINT")
    copies = re.findall(r"^COPY (.+)$", df, re.M)
    assert copies == ["requirements.txt ./", "acb/ ./acb/"]  # no policy, key or data is copied in
    assert not re.search(r"^(ARG|ENV)\b.*(KEY|PEM|SECRET|TOKEN|PASSWORD)", df, re.M | re.I)
    ignore = (ROOT / ".dockerignore").read_text().split()
    assert "*" in ignore and "!acb/" in ignore and "!requirements.txt" in ignore


@pytest.mark.parametrize("script", ["deploy_ecs.sh", "teardown_ecs.sh", "docker_smoke.sh"])
def test_scripts_fail_fast_and_never_trace(script):
    text = (ROOT / "scripts" / script).read_text()
    assert text.startswith("#!/usr/bin/env bash\n") and "\nset -euo pipefail\n" in text
    assert "set -x" not in text and "xtrace" not in text
