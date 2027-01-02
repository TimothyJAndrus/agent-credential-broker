"""Multi-instance: several brokers sharing one PostgreSQL. Skipped without ACB_TEST_DATABASE_URL.

These race real connections, so they test the database guarantees, not Python locks.
"""

import os
import textwrap
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import KEYS, POLICY
from fastapi.testclient import TestClient

from acb.app import create_app
from acb.audit import PostgresAuditLog
from acb.backends.jwt_backend import JwtBackend
from acb.policy import load
from acb.store import PostgresStore

DSN = os.environ.get("ACB_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DSN, reason="set ACB_TEST_DATABASE_URL to a throwaway PostgreSQL")


@pytest.fixture
def cluster(tmp_path):
    import psycopg

    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS grants, nonces, audit")
    p = tmp_path / "policy.yaml"
    p.write_text(textwrap.dedent(POLICY))
    policy = load(p)
    key = JwtBackend.generate()  # instances share the signing key, as they would in production
    nodes = []
    for _ in range(3):  # three broker "instances", each with its own pool
        store = PostgresStore(DSN, max_size=8)
        nodes.append((TestClient(create_app(policy, store, PostgresAuditLog(store.pool), key)), store))
    yield nodes
    for _, s in nodes:
        s.pool.close()


def test_pickup_is_exactly_once_across_instances(cluster):
    a = {"X-Agent-Key": KEYS["reporter"]}
    h = {"X-Approver-Key": KEYS["tim"]}
    c0 = cluster[0][0]
    gids = []
    for i in range(10):
        r = c0.post(
            "/v1/grants",
            headers=a,
            json={"action": "write", "resource": f"s3://acme-data/outbox/{i}.json", "justification": "race"},
        )
        gids.append(r.json()["grant"]["id"])
        assert cluster[1][0].post(f"/v1/approvals/{gids[-1]}/approve", headers=h).status_code == 200

    barrier = threading.Barrier(30)

    def grab(args):
        node, gid = args
        barrier.wait()
        return gid, cluster[node][0].post(f"/v1/grants/{gid}/credentials", headers=a).status_code

    jobs = [(n, g) for g in gids for n in range(3)]  # every grant hit by all 3 instances at once
    with ThreadPoolExecutor(30) as ex:
        results = list(ex.map(grab, jobs))
    for gid in gids:
        codes = sorted(code for g, code in results if g == gid)
        assert codes == [200, 409, 409], (gid, codes)


def test_one_audit_chain_across_instances(cluster):
    a = {"X-Agent-Key": KEYS["reporter"]}

    def ask(i):
        node = cluster[i % 3][0]
        return node.post(
            "/v1/grants",
            headers=a,
            json={"action": "read", "resource": f"s3://acme-data/reports/{i}.csv", "justification": "load"},
        ).status_code

    with ThreadPoolExecutor(24) as ex:
        assert set(ex.map(ask, range(60))) == {201}
    audit = PostgresAuditLog(cluster[0][1].pool)
    ok, n, msg = audit.verify()
    assert ok, msg
    assert n == 120  # requested + issued for each of 60
    assert cluster[2][0].get("/healthz").json()["audit_head"] == audit.head


def test_audit_tamper_detected_in_postgres(cluster):
    import psycopg

    a = {"X-Agent-Key": KEYS["reporter"]}
    for i in range(3):
        cluster[0][0].post(
            "/v1/grants",
            headers=a,
            json={"action": "read", "resource": f"s3://acme-data/reports/{i}.csv", "justification": "x"},
        )
    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("UPDATE audit SET body = jsonb_set(body, '{agent}', '\"someone-else\"') WHERE seq = 3")
    ok, n, msg = PostgresAuditLog(cluster[0][1].pool).verify()
    assert not ok and n == 3 and "changed" in msg


def test_nonce_is_single_use_across_instances(cluster):
    s1, s2 = cluster[0][1], cluster[1][1]
    assert s1.use_nonce("sigv4:abc", 600)
    assert not s2.use_nonce("sigv4:abc", 600)


def test_an_ended_approver_session_is_seen_by_every_instance(cluster):
    """Sign-out on one instance must end the session on all of them (they share the nonces table)."""
    s1, s2 = cluster[0][1], cluster[1][1]
    assert not s2.nonce_active("sso-session-ended:abc")
    assert s1.use_nonce("sso-session-ended:abc", 600)
    assert s2.nonce_active("sso-session-ended:abc") and cluster[2][1].nonce_active("sso-session-ended:abc")
    assert s2.use_nonce("sso-session-ended:old", -1) and not s1.nonce_active("sso-session-ended:old")  # expired


def test_approval_link_decides_once_across_instances(tmp_path):
    """Ten links, each clicked on all three instances at once: one decision per grant, the rest are 410."""
    import httpx2
    import psycopg

    from tests.approval_fakes import ENV, LINKS, PUBLIC, FakeIdp, Outbound

    with psycopg.connect(DSN, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS grants, nonces, audit")
    p = tmp_path / "policy.yaml"
    p.write_text(textwrap.dedent(POLICY) + "\n" + LINKS + "\n")
    policy, key = load(p), JwtBackend.generate()
    out = Outbound(FakeIdp(lambda: 0))
    http = httpx2.Client(transport=httpx2.MockTransport(out.handler))
    stores = [PostgresStore(DSN, max_size=8) for _ in range(3)]
    try:
        apps = [
            create_app(
                policy, s, PostgresAuditLog(s.pool), key, run_async=lambda fn: fn(), outbound_http=http, environ=ENV
            )
            for s in stores
        ]
        agent = TestClient(apps[0])
        gids = []
        for i in range(10):
            r = agent.post(
                "/v1/grants",
                headers={"X-Agent-Key": KEYS["reporter"]},
                json={"action": "write", "resource": f"s3://acme-data/outbox/{i}.json", "justification": "race"},
            )
            assert r.status_code == 202
            gids.append(r.json()["grant"]["id"])
        paths = [u.removeprefix(PUBLIC) for u in out.links()["telegram"]]
        assert len(paths) == 10
        barrier = threading.Barrier(30)

        def click(args):
            node, path = args
            browser = TestClient(apps[node], base_url=PUBLIC)
            barrier.wait()
            return path, browser.post(path, data={"decision": "approve"}).status_code

        with ThreadPoolExecutor(30) as ex:
            results = list(ex.map(click, [(n, path) for path in paths for n in range(3)]))
        for path in paths:
            assert sorted(code for p_, code in results if p_ == path) == [200, 410, 410], path
        records = PostgresAuditLog(stores[0].pool).records()
        decided = [r["grant"] for r in records if r["event"] in ("grant.approved", "grant.denied_by_human")]
        assert sorted(decided) == sorted(gids)  # exactly one decision per grant
        assert all(stores[1].get(g).decided_by == "link:telegram" for g in gids)
        assert PostgresAuditLog(stores[2].pool).verify()[0]
    finally:
        for s in stores:
            s.pool.close()
