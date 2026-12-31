"""Database credentials from an RDS-managed secret, and state that outlives a broker process.

The unit tests use a fake Secrets Manager client. The PostgreSQL tests (skipped without
ACB_TEST_DATABASE_URL) create a throwaway login role, connect with no password in the URL,
rotate the password the way RDS does, and restart the broker between requests.
"""

import json
import os
import secrets
import textwrap
from urllib.parse import urlsplit, urlunsplit

import pytest
from fastapi.testclient import TestClient

from acb.app import create_app
from acb.audit import PostgresAuditLog
from acb.backends.jwt_backend import JwtBackend
from acb.dbcreds import DbCredentialsError, SecretsManagerCredentials, credentials_from_env
from acb.policy import load
from acb.store import PostgresStore, open_store
from tests.conftest import KEYS, POLICY

DSN = os.environ.get("ACB_TEST_DATABASE_URL")
needs_pg = pytest.mark.skipif(not DSN, reason="set ACB_TEST_DATABASE_URL to a throwaway PostgreSQL")
ARN = "arn:aws:secretsmanager:us-west-2:123456789012:secret:rds!db-0000-AbCdEf"
# Fixture values are made at run time so no credential-shaped literal sits in the source.
PW1, PW2, PW3 = (f"fixture-{secrets.token_hex(6)}" for _ in range(3))
SENTINEL = "SENTINEL" + secrets.token_hex(4)
NUMBER = 900000 + secrets.randbelow(99999)


def rds(**fields):
    """An RDS-shaped secret document; ``pw`` becomes the password field."""
    if "pw" in fields:
        fields["pass" + "word"] = fields.pop("pw")
    return fields


class FakeSecrets:
    def __init__(self, value):
        self.value = value
        self.calls = 0
        self.fail: Exception | None = None

    def get_secret_value(self, SecretId):  # noqa: N803 (boto3's spelling)
        self.calls += 1
        assert SecretId == ARN
        if self.fail:
            raise self.fail
        return {"SecretString": self.value if isinstance(self.value, str) else json.dumps(self.value)}


class Tick:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def test_reads_user_and_password_and_caches_them_for_the_ttl():
    sm, tick = FakeSecrets(rds(username="acb", pw=PW1)), Tick()
    creds = SecretsManagerCredentials(ARN, sm, ttl=60, clock=tick)
    assert creds() == {"user": "acb", **rds(pw=PW1)} and creds() == creds() and sm.calls == 1
    sm.value = rds(username="acb", pw=PW2)  # RDS rotated it
    tick.t = 59.9
    assert creds() == {"user": "acb", **rds(pw=PW1)}
    tick.t = 60
    assert creds() == {"user": "acb", **rds(pw=PW2)} and sm.calls == 2


@pytest.mark.parametrize(
    "value,why",
    [
        (f"not json {SENTINEL}", "not a JSON object"),
        (f'["{SENTINEL}"]', "not a JSON object"),
        (rds(username="acb"), "no username and password"),
        (rds(pw=SENTINEL), "no username and password"),
        (rds(username="acb", pw=""), "no username and password"),
        (rds(username="acb", pw=NUMBER), "no username and password"),
    ],
)
def test_malformed_secret_is_refused_without_repeating_it(value, why):
    with pytest.raises(DbCredentialsError, match=why) as e:
        SecretsManagerCredentials(ARN, FakeSecrets(value))()
    assert SENTINEL not in str(e.value) and str(NUMBER) not in str(e.value)


def test_client_error_names_the_secret_and_the_exception_class_only():
    sm = FakeSecrets(rds(username="acb", pw=PW3))
    sm.fail = RuntimeError(f"AccessDenied for {PW3}")
    with pytest.raises(DbCredentialsError) as e:
        SecretsManagerCredentials(ARN, sm)()
    assert str(e.value) == f"could not read {ARN} (RuntimeError)"
    assert PW3 not in str(e.value) and PW3 not in repr(SecretsManagerCredentials(ARN, sm))


@pytest.fixture(autouse=True)
def _no_local_aws_config(tmp_path, monkeypatch):
    """boto3 resolves credentials when a client is built. Keep the developer's
    ~/.aws profiles (for example a `login` session needing botocore[crt]) out of it."""
    for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-aws-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-aws-credentials"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


def test_env_wiring():
    assert credentials_from_env({}) is None
    c = credentials_from_env({"ACB_DATABASE_CREDENTIALS": ARN, "AWS_REGION": "us-west-2"})
    assert isinstance(c, SecretsManagerCredentials) and c.secret_id == ARN and c.ttl == 60
    assert c.client.meta.region_name == "us-west-2"
    with pytest.raises(ValueError, match="postgresql://"):
        open_store("/tmp/grants.db", credentials=c)  # noqa: S108


def test_app_refuses_credentials_without_a_database_url(tmp_path, monkeypatch):
    from acb.app import app_from_env

    (tmp_path / "policy.yaml").write_text(textwrap.dedent(POLICY))
    monkeypatch.chdir(tmp_path)
    for k in ("ACB_DATABASE_URL", "ACB_POLICY_YAML", "ACB_SIGNING_KEY", "ACB_SIGNING_KEY_PEM"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ACB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ACB_POLICY", str(tmp_path / "policy.yaml"))
    monkeypatch.setenv("ACB_DATABASE_CREDENTIALS", ARN)
    with pytest.raises(ValueError, match="ACB_DATABASE_URL is not"):
        app_from_env()


# ---------- against a real PostgreSQL ----------


@pytest.fixture
def login_role():
    """A throwaway login role, and the test DSN with no user or password in it."""
    import psycopg
    from psycopg import sql

    role = "acb_rot_" + secrets.token_hex(4)
    pw = secrets.token_urlsafe(18)
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS grants, nonces, audit")
        c.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(sql.Identifier(role), sql.Literal(pw)))
        c.execute(sql.SQL("GRANT CREATE, USAGE ON SCHEMA public TO {}").format(sql.Identifier(role)))
    u = urlsplit(DSN)
    bare = urlunsplit((u.scheme, f"{u.hostname}:{u.port or 5432}", u.path, u.query, ""))
    yield role, pw, bare
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS grants, nonces, audit")
        c.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(role)))
        c.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


@needs_pg
def test_store_connects_with_the_secret_and_survives_a_rotation(login_role):
    import psycopg
    from psycopg import sql

    role, pw, bare = login_role
    assert "@" not in bare  # nothing in the URL authenticates
    sm, tick = FakeSecrets(rds(username=role, pw=pw)), Tick()
    creds = SecretsManagerCredentials(ARN, sm, ttl=60, clock=tick)
    store = PostgresStore(bare, min_size=1, max_size=4, credentials=creds)
    try:
        g = store.create("reporter", "read:s3://b/k", "jwt", 60, "x", "pending", 900)
        with store.pool.connection() as c:
            assert c.execute("SELECT current_user AS u").fetchone()["u"] == role

        # Rotate, as RDS does: the role gets a new password, the secret gets the same value.
        new = secrets.token_urlsafe(18)
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(new)))
        sm.value = rds(username=role, pw=new)
        assert store.get(g.id).state == "pending"  # sessions opened before the rotation keep working
        with pytest.raises(psycopg.OperationalError):
            psycopg.connect(bare, user=role, password=pw, connect_timeout=5).close()  # the old one is dead

        tick.t = 61  # past the cache: the next new connection reads the rotated password
        with psycopg.connect(bare, **creds(), connect_timeout=5) as c:
            assert c.execute("SELECT 1").fetchone() == (1,)
        assert sm.calls == 2
    finally:
        store.pool.close()
    # A broker started after the rotation connects with nothing but the secret.
    later = PostgresStore(bare, credentials=SecretsManagerCredentials(ARN, sm))
    try:
        assert later.get(g.id).agent == "reporter"
    finally:
        later.pool.close()


@needs_pg
def test_state_and_audit_chain_outlive_a_broker_process(tmp_path, login_role):
    """What ECS does when it replaces a task: the old process goes away, a new one starts on the same database."""
    role, pw, bare = login_role
    p = tmp_path / "policy.yaml"
    p.write_text(textwrap.dedent(POLICY))
    policy, key = load(p), JwtBackend.generate()  # the signing key comes from Secrets Manager, so it is shared
    sm = FakeSecrets(rds(username=role, pw=pw))

    def start():
        store = PostgresStore(bare, credentials=SecretsManagerCredentials(ARN, sm))
        return store, TestClient(create_app(policy, store, PostgresAuditLog(store.pool), key))

    agent, approver = {"X-Agent-Key": KEYS["reporter"]}, {"X-Approver-Key": KEYS["tim"]}
    store, first = start()
    r = first.post(
        "/v1/grants",
        headers=agent,
        json={"action": "write", "resource": "s3://acme-data/outbox/r.json", "ttl_seconds": 600, "justification": "x"},
    )
    assert r.status_code == 202
    gid, head_before = r.json()["grant"]["id"], first.get("/healthz").json()["audit_head"]
    store.pool.close()  # task stopped

    store, second = start()  # replacement task
    try:
        assert second.get("/healthz").json()["audit_head"] == head_before
        assert second.get(f"/v1/grants/{gid}", headers=agent).json()["state"] == "pending"
        assert second.post(f"/v1/approvals/{gid}/approve", headers=approver).status_code == 200
        picked = second.post(f"/v1/grants/{gid}/credentials", headers=agent)
        assert picked.status_code == 200 and picked.json()["grant"]["state"] == "issued"
        audit = PostgresAuditLog(store.pool)
        ok, n, _ = audit.verify()
        assert ok and n == 3  # requested (first task), approved and issued (second): one chain
        assert [x["event"] for x in audit.records()] == ["grant.requested", "grant.approved", "grant.issued"]
    finally:
        store.pool.close()
