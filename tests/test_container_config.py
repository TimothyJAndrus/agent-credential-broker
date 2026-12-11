"""Configuration from environment text (how ECS injects secrets) and the audit export hook in the service."""

import hashlib

import pytest
from botocore.exceptions import ClientError
from conftest import KEYS
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from test_audit_export import FakeS3

import acb.audit_export
from acb import cli
from acb.app import app_from_env
from acb.backends.jwt_backend import JwtBackend
from acb.envconfig import ConfigError, load_policy, signing_key_pem
from acb.policy import PolicyError
from acb.secret_key import ensure_signing_key_secret

JWT_POLICY = f"""\
version: 1
agents:
  reporter:
    key_sha256: {hashlib.sha256(KEYS["reporter"].encode()).hexdigest()}
    rules:
      - {{action: read, resource: "s3://acme-data/reports/*", decision: allow, max_ttl_seconds: 900}}
"""

ACB_VARS = (
    "ACB_POLICY",
    "ACB_POLICY_YAML",
    "ACB_SIGNING_KEY",
    "ACB_SIGNING_KEY_PEM",
    "ACB_DATA_DIR",
    "ACB_DATABASE_URL",
    "ACB_AUDIT_EXPORT_BUCKET",
    "ACB_AUDIT_EXPORT_PREFIX",
    "ACB_AUDIT_EXPORT_INTERVAL",
    "ACB_AUDIT_EXPORT_LOCK_MODE",
    "ACB_AUDIT_EXPORT_RETENTION_DAYS",
)


def new_pem() -> bytes:
    return Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


@pytest.fixture
def clean_env(monkeypatch, tmp_path):
    for v in ACB_VARS:
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("ACB_DATA_DIR", str(tmp_path / "data"))
    return monkeypatch


def kid_free_public(jb: JwtBackend) -> str:
    return jb.public_jwk()["x"]


def ask(client):
    return client.post(
        "/v1/grants",
        headers={"X-Agent-Key": KEYS["reporter"]},
        json={"action": "read", "resource": "s3://acme-data/reports/q3.csv", "justification": "weekly report"},
    )


# --- policy and signing key as text ----------------------------------------------------------


def test_policy_and_key_from_env_text(clean_env, tmp_path):
    pem = new_pem()
    clean_env.setenv("ACB_POLICY_YAML", JWT_POLICY)
    clean_env.setenv("ACB_SIGNING_KEY_PEM", pem.decode())
    client = TestClient(app_from_env())
    r = ask(client)
    assert r.status_code == 201, r.text
    token = r.json()["credentials"]["token"]
    assert client.post("/v1/introspect", json={"token": token}).json()["active"] is True
    # Signed by the key from the environment, not an ephemeral one.
    assert client.get("/.well-known/jwks.json").json()["keys"][0]["x"] == kid_free_public(JwtBackend.from_pem(pem))
    assert "audit_export" not in client.get("/healthz").json()  # export is off unless a bucket is set
    # The policy text was parsed through a private scratch file that is gone again.
    assert sorted(p.name for p in (tmp_path / "data").iterdir()) == ["audit.jsonl", "grants.db"]


def test_file_paths_still_work(clean_env, tmp_path):
    pem = new_pem()
    (tmp_path / "policy.yaml").write_text(JWT_POLICY)
    (tmp_path / "signing.pem").write_bytes(pem)
    clean_env.setenv("ACB_POLICY", str(tmp_path / "policy.yaml"))
    clean_env.setenv("ACB_SIGNING_KEY", str(tmp_path / "signing.pem"))
    client = TestClient(app_from_env())
    assert ask(client).status_code == 201
    assert client.get("/.well-known/jwks.json").json()["keys"][0]["x"] == kid_free_public(JwtBackend.from_pem(pem))


def test_default_policy_path_is_policy_yaml_in_cwd(clean_env, tmp_path):
    clean_env.chdir(tmp_path)
    with pytest.raises(FileNotFoundError):
        app_from_env()
    (tmp_path / "policy.yaml").write_text(JWT_POLICY)
    assert ask(TestClient(app_from_env())).status_code == 201


@pytest.mark.parametrize(
    "path_var, text_var", [("ACB_POLICY", "ACB_POLICY_YAML"), ("ACB_SIGNING_KEY", "ACB_SIGNING_KEY_PEM")]
)
def test_both_forms_of_one_setting_is_refused(clean_env, tmp_path, path_var, text_var):
    (tmp_path / "policy.yaml").write_text(JWT_POLICY)
    (tmp_path / "signing.pem").write_bytes(new_pem())
    clean_env.setenv("ACB_POLICY", str(tmp_path / "policy.yaml"))
    clean_env.setenv("ACB_SIGNING_KEY", str(tmp_path / "signing.pem"))
    assert TestClient(app_from_env()).get("/healthz").status_code == 200  # the files alone are fine
    clean_env.setenv(text_var, JWT_POLICY if text_var == "ACB_POLICY_YAML" else new_pem().decode())
    with pytest.raises(ConfigError, match=f"set {path_var} or {text_var}, not both"):
        app_from_env()


def test_bad_policy_text_fails_and_leaves_no_scratch_file(tmp_path):
    with pytest.raises(PolicyError):
        load_policy({"ACB_POLICY_YAML": "version: 2\n"}, tmp_path)
    assert list(tmp_path.iterdir()) == []
    assert load_policy({"ACB_POLICY_YAML": JWT_POLICY}, tmp_path).agents["reporter"]
    assert list(tmp_path.iterdir()) == []


def test_signing_key_text_forms():
    pem = new_pem()
    assert signing_key_pem({}) is None
    assert signing_key_pem({"ACB_SIGNING_KEY_PEM": "  "}) is None
    for text in (pem.decode(), pem.decode().strip(), pem.decode().replace("\n", "\\n")):  # one-line paste too
        got = signing_key_pem({"ACB_SIGNING_KEY_PEM": text})
        assert kid_free_public(JwtBackend.from_pem(got)) == kid_free_public(JwtBackend.from_pem(pem))
    with pytest.raises(ValueError):
        JwtBackend.from_pem(signing_key_pem({"ACB_SIGNING_KEY_PEM": "not a key"}))


# --- the export hook in the service ----------------------------------------------------------


def test_service_exports_the_head_and_reports_it_in_healthz(clean_env):
    s3 = FakeS3()
    clean_env.setattr(acb.audit_export, "make_s3_client", lambda: s3)
    clean_env.setenv("ACB_POLICY_YAML", JWT_POLICY)
    clean_env.setenv("ACB_AUDIT_EXPORT_BUCKET", "audit-bucket")
    clean_env.setenv("ACB_AUDIT_EXPORT_INTERVAL", "3600")  # the thread ticks once at start, then we drive it
    app = app_from_env()
    exporter = app.state.audit_exporter
    try:
        client = TestClient(app)
        h = client.get("/healthz").json()
        assert h["ok"] is True and h["audit_export"]["bucket"] == "audit-bucket"
        assert h["audit_export"]["prefix"] == "audit-head/" and h["audit_export"]["last_head"] is None
        assert ask(client).status_code == 201
        assert exporter.export_once()
        h = client.get("/healthz").json()
        assert h["audit_export"]["last_head"] == h["audit_head"] and h["audit_export"]["last_records"] == 2
        assert h["audit_export"]["last_export_ts"] and h["audit_export"]["last_error"] is None
        assert exporter.server_id == "agent-credential-broker"  # the policy's server_id
        # S3 goes away: requests still work, health still answers, and the error is visible.
        s3.fail_with = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "PutObject")
        assert ask(client).status_code == 201
        assert exporter.export_once() is None
        h = client.get("/healthz").json()
        assert h["ok"] is True and h["audit_export"]["last_error"] == "ClientError: AccessDenied"
        assert h["audit_export"]["last_head"] != h["audit_head"]
    finally:
        exporter.stop()


# --- signing key straight into Secrets Manager -----------------------------------------------


class FakeSecrets:
    def __init__(self):
        self.secrets, self.calls = {}, []

    def describe_secret(self, SecretId):  # noqa: N803 (boto3's argument names)
        self.calls.append("describe")
        if SecretId not in self.secrets:
            raise ClientError({"Error": {"Code": "ResourceNotFoundException", "Message": "nope"}}, "DescribeSecret")
        return {
            "ARN": f"arn:aws:secretsmanager:us-west-2:123456789012:secret:{SecretId}-AbCdEf",
            **self.secrets[SecretId],
        }

    def create_secret(self, Name, Description, SecretString):  # noqa: N803
        self.calls.append("create")
        self.secrets[Name] = {"SecretString": SecretString}
        return {"ARN": f"arn:aws:secretsmanager:us-west-2:123456789012:secret:{Name}-AbCdEf"}


def test_signing_key_goes_to_the_secret_and_nowhere_else(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    sm = FakeSecrets()
    assert cli.main(["gen-signing-key-secret", "acb/signing-key"], secrets_client=sm) == 0
    out = capsys.readouterr()
    pem = sm.secrets["acb/signing-key"]["SecretString"]
    JwtBackend.from_pem(signing_key_pem({"ACB_SIGNING_KEY_PEM": pem}))  # usable exactly as ECS will inject it
    assert out.out.strip() == "arn:aws:secretsmanager:us-west-2:123456789012:secret:acb/signing-key-AbCdEf"
    body = "".join(pem.strip().splitlines()[1:-1])
    assert "PRIVATE KEY" not in out.out + out.err and body not in out.out + out.err
    assert list(tmp_path.iterdir()) == []  # nothing on disk


def test_existing_signing_key_secret_is_never_replaced():
    sm = FakeSecrets()
    arn, created = ensure_signing_key_secret(sm, "k")
    first = sm.secrets["k"]["SecretString"]
    assert created and ensure_signing_key_secret(sm, "k") == (arn, False)
    assert sm.secrets["k"]["SecretString"] == first and sm.calls.count("create") == 1
    sm.secrets["k"]["DeletedDate"] = "2026-12-10"
    with pytest.raises(RuntimeError, match="scheduled for deletion"):
        ensure_signing_key_secret(sm, "k")

    class Denied(FakeSecrets):
        def describe_secret(self, SecretId):  # noqa: N803
            raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "DescribeSecret")

    d = Denied()
    with pytest.raises(ClientError):  # an unreadable secret is not "missing": do not create over it
        ensure_signing_key_secret(d, "k")
    assert d.calls == []
