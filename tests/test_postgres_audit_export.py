"""The audit head export against the PostgreSQL chain. Skipped without ACB_TEST_DATABASE_URL."""

import pytest
from conftest import KEYS
from test_postgres import DSN, cluster  # noqa: F401 (cluster is a fixture)

from acb.audit import PostgresAuditLog

pytestmark = pytest.mark.skipif(not DSN, reason="set ACB_TEST_DATABASE_URL to a throwaway PostgreSQL")


def test_audit_head_export_and_verify_against_postgres(cluster, capsys):  # noqa: F811
    """The PostgreSQL chain: two instances export one head once; SQL rewrites and truncations are caught."""
    import psycopg
    from test_audit_export import FakeS3

    from acb import cli
    from acb.audit_export import AuditHeadExporter, S3CheckpointStore, snapshot

    a = {"X-Agent-Key": KEYS["reporter"]}

    def ask(i):
        body = {"action": "read", "resource": f"s3://acme-data/reports/{i}.csv", "justification": "x"}
        assert cluster[i % 3][0].post("/v1/grants", headers=a, json=body).status_code == 201

    def verify():
        rc = cli.main(["verify-audit", "--database-url", DSN, "--against", "s3://audit-bucket/pg"], s3)
        return rc, capsys.readouterr().out

    s3 = FakeS3()
    store = S3CheckpointStore(s3, "audit-bucket", "pg")
    logs = [PostgresAuditLog(node[1].pool) for node in cluster[:2]]
    for i in range(3):
        ask(i)
    snap = snapshot(logs[0])
    assert (snap.head, snap.records) == (logs[0].head, 6)
    keys = {AuditHeadExporter(log, store, "acb-pg").export_once() for log in logs}  # two instances, same head
    assert len(keys) == 1 and len(s3.versions) == 1
    ask(3)
    rc, out = verify()
    assert rc == 0 and "1 checkpoint(s) match; 2 record(s) after record 6 are not anchored yet" in out
    assert cli.main(["export-audit-head", "--database-url", DSN, "--to", "s3://audit-bucket/pg"], s3) == 0
    assert "exported: record 8" in capsys.readouterr().out and verify()[0] == 0

    with psycopg.connect(DSN, autocommit=True) as c:  # truncate below the second checkpoint
        c.execute("DELETE FROM audit WHERE seq > 7")
    rc, out = verify()
    assert rc == 1 and "was taken at record 8, but the chain has only 7 record(s)" in out

    with psycopg.connect(DSN, autocommit=True) as c:  # start the chain over: it verifies on its own
        c.execute("TRUNCATE audit RESTART IDENTITY")
    for i in range(5):
        ask(10 + i)
    assert logs[0].verify()[0]
    rc, out = verify()
    assert rc == 1 and "OK: 10 line(s) checked: ok" in out and f"checkpoint {min(keys)} " in out
    assert "the chain was rewritten after this export" in out
