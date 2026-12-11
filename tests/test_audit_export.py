"""Audit head export, written as attacks on the log after a checkpoint left the building.

The fake S3 keeps every version and refuses deletes, which is what Object Lock gives the
real bucket. Whether the real bucket behaves that way is proven in tests/test_aws_live.py.
"""

import io
import json
import os
import threading
from datetime import UTC, datetime

import pytest
from botocore.exceptions import ClientError
from conftest import Clock

from acb import cli
from acb.audit import GENESIS, AuditLog, _digest
from acb.audit_export import (
    AuditHeadExporter,
    ExportConfigError,
    S3CheckpointStore,
    Snapshot,
    checkpoint_key,
    exporter_from_env,
    parse_s3_url,
    read_records,
    snapshot,
    verify_checkpoints,
)

BUCKET = "audit-bucket"


def client_error(code: str, op: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


class FakeS3:
    """Versioned bucket with Object Lock: versions only accumulate; nothing can be deleted."""

    def __init__(self, page_size: int = 2, default_retention: str | None = "GOVERNANCE"):
        self.versions: list[dict] = []  # in write order
        self.page_size = page_size
        self.default_retention = default_retention
        self.fail_with: Exception | None = None
        self.puts = 0

    def put_object(self, **kw):
        self.puts += 1
        if self.fail_with is not None:
            raise self.fail_with
        if kw.get("IfNoneMatch") == "*" and any(v["Key"] == kw["Key"] for v in self.versions):
            raise client_error("PreconditionFailed", "PutObject")
        vid = f"v{len(self.versions) + 1}"
        self.versions.append(
            {
                "Bucket": kw["Bucket"],
                "Key": kw["Key"],
                "VersionId": vid,
                "Body": kw["Body"],
                "LastModified": datetime.fromtimestamp(1_800_000_000 + len(self.versions), UTC),
                "ObjectLockMode": kw.get("ObjectLockMode") or self.default_retention,
                "ObjectLockRetainUntilDate": kw.get("ObjectLockRetainUntilDate"),
            }
        )
        return {"VersionId": vid}

    def list_object_versions(self, **kw):
        rows = sorted(
            (v for v in self.versions if v["Bucket"] == kw["Bucket"] and v["Key"].startswith(kw.get("Prefix", ""))),
            key=lambda v: (v["Key"], v["VersionId"]),
        )
        start = 0
        if "KeyMarker" in kw:
            marker = (kw["KeyMarker"], kw["VersionIdMarker"])
            start = next(i for i, v in enumerate(rows) if (v["Key"], v["VersionId"]) == marker) + 1
        page = rows[start : start + self.page_size]
        out = {"Versions": page, "IsTruncated": start + self.page_size < len(rows)}
        if out["IsTruncated"]:
            out["NextKeyMarker"], out["NextVersionIdMarker"] = page[-1]["Key"], page[-1]["VersionId"]
        return out

    def get_object(self, **kw):
        for v in self.versions:
            if (v["Bucket"], v["Key"], v["VersionId"]) == (kw["Bucket"], kw["Key"], kw["VersionId"]):
                return {"Body": io.BytesIO(v["Body"])}
        raise client_error("NoSuchVersion", "GetObject")

    def delete_object(self, **kw):
        raise client_error("AccessDenied", "DeleteObject")


@pytest.fixture
def rig(tmp_path):
    clock = Clock()
    audit = AuditLog(tmp_path / "audit.jsonl", clock=clock)
    s3 = FakeS3()
    store = S3CheckpointStore(s3, BUCKET, "audit-head", clock=clock)
    exporter = AuditHeadExporter(audit, store, "acb-test", interval=60, clock=clock)

    def write(n: int, start: int = 0):
        for i in range(start, start + n):
            clock.t += 1
            audit.write("grant.requested", grant=f"g-{i}", agent="reporter")

    def verify(*extra) -> tuple[int, str]:
        import contextlib

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["verify-audit", str(audit.path), "--against", f"s3://{BUCKET}/audit-head", *extra], s3)
        return rc, buf.getvalue()

    class Rig:
        pass

    r = Rig()
    r.clock, r.audit, r.s3, r.store, r.exporter, r.write, r.verify, r.tmp = (
        clock,
        audit,
        s3,
        store,
        exporter,
        write,
        verify,
        tmp_path,
    )
    return r


def rewrite_chain(path, bodies: list[dict]) -> None:
    """What an attacker with write access does: a brand-new chain that verifies on its own."""
    prev, lines = GENESIS, []
    for body in bodies:
        h = _digest(prev, body)
        lines.append(json.dumps({**body, "prev": prev, "hash": h}, sort_keys=True))
        prev = h
    path.write_text("".join(line + "\n" for line in lines))


def bodies_of(path) -> list[dict]:
    return [{k: v for k, v in r.items() if k not in ("prev", "hash")} for r in read_records(path)]


# --- the checkpoint itself -------------------------------------------------------------------


def test_checkpoint_says_which_record_has_which_hash(rig):
    rig.write(3)
    key = rig.exporter.export_once()
    (v,) = rig.s3.versions
    assert v["Key"] == key and key.startswith("audit-head/") and key.endswith(f"-{rig.audit.head}.json")
    doc = json.loads(v["Body"])
    assert doc == {
        "server_id": "acb-test",
        "head": rig.audit.head,
        "records": 3,
        "head_ts": 1_800_000_003.0,
        "ts": 1_800_000_003.0,
    }
    assert read_records(rig.audit.path)[doc["records"] - 1]["hash"] == doc["head"]


def test_one_object_per_head_and_only_when_the_head_moved(rig):
    assert rig.exporter.export_once() is None and rig.s3.puts == 0  # empty chain: nothing to anchor
    rig.write(1)
    assert rig.exporter.export_once()
    assert rig.exporter.export_once() is None  # same head: no second write
    assert rig.s3.puts == 1
    # A restarted broker (or a second instance) has no memory of the export. Same head, same key,
    # and the conditional write keeps it to one version.
    again = AuditHeadExporter(rig.audit, rig.store, "acb-test", clock=rig.clock)
    assert again.export_once() == rig.s3.versions[0]["Key"]
    assert len(rig.s3.versions) == 1 and again.status()["last_head"] == rig.audit.head
    rig.write(1)
    rig.exporter.export_once()
    assert len(rig.s3.versions) == 2


def test_keys_sort_in_time_order(rig):
    keys = []
    for _ in range(12):
        rig.write(1)
        rig.clock.t += 3600 * 7
        keys.append(rig.exporter.export_once())
    assert keys == sorted(keys) and len(set(keys)) == 12
    # Same second, later record: position breaks the tie.
    a = checkpoint_key("p/", Snapshot("a" * 64, 9, 1_800_000_000.0))
    b = checkpoint_key("p/", Snapshot("b" * 64, 10, 1_800_000_000.0))
    assert a < b and a.startswith("p/20270115T080000.000Z-000000000009-")


def test_retention_is_set_on_the_object_or_left_to_the_bucket(rig):
    rig.write(1)
    S3CheckpointStore(rig.s3, BUCKET, "explicit/", "compliance", 30, clock=rig.clock).put("x", snapshot(rig.audit))
    v = rig.s3.versions[-1]
    assert v["ObjectLockMode"] == "COMPLIANCE"
    assert v["ObjectLockRetainUntilDate"] == datetime.fromtimestamp(rig.clock.t + 30 * 86400, UTC)
    rig.exporter.export_once()  # no mode configured: the request carries no retention at all
    assert rig.s3.versions[-1]["ObjectLockRetainUntilDate"] is None
    assert rig.s3.versions[-1]["ObjectLockMode"] == "GOVERNANCE"  # the fake bucket's default


@pytest.mark.parametrize(
    "mode, days",
    [("GOVERNANCE", None), ("GOVERNANCE", 0), ("LEGAL_HOLD", 5), (None, 5), ("", 5)],
)
def test_half_configured_retention_is_refused(mode, days):
    with pytest.raises(ExportConfigError):
        S3CheckpointStore(FakeS3(), BUCKET, "p/", mode, days)


def test_s3_url_parsing():
    assert parse_s3_url("s3://b/audit-head") == ("b", "audit-head/")
    assert parse_s3_url("s3://b/a/b/") == ("b", "a/b/")
    assert parse_s3_url("s3://b") == ("b", "")
    for bad in ("b/prefix", "s3:///prefix", "https://b/p"):
        with pytest.raises(ExportConfigError):
            parse_s3_url(bad)


def test_snapshot_ignores_a_line_still_being_written(rig):
    rig.write(2)
    head = rig.audit.head
    with rig.audit.path.open("a") as f:
        f.write('{"event":"half a rec')  # a writer mid-append: no newline yet
    snap = snapshot(rig.audit)
    assert (snap.head, snap.records) == (head, 2)


# --- the exporter never takes the service down -----------------------------------------------


def test_s3_failure_is_recorded_and_retried(rig):
    rig.write(1)
    rig.s3.fail_with = client_error("AccessDenied", "PutObject")
    assert rig.exporter.export_once() is None  # does not raise
    st = rig.exporter.status()
    assert st["last_error"] == "ClientError: AccessDenied" and st["last_export_ts"] is None and st["last_head"] is None
    rig.s3.fail_with = None
    assert rig.exporter.export_once()  # next tick: same head is tried again
    st = rig.exporter.status()
    assert st["last_error"] is None and st["last_head"] == rig.audit.head and st["last_records"] == 1
    assert st["last_export_ts"] == rig.clock.t


def test_background_thread_exports_and_survives_errors(rig):
    rig.write(1)
    rig.s3.fail_with = RuntimeError("network down")
    exporter = AuditHeadExporter(rig.audit, rig.store, "acb-test", interval=0.02)
    exporter.start()
    try:
        deadline = threading.Event()
        for _ in range(200):
            if rig.s3.puts >= 2:  # failed at least twice and is still running
                break
            deadline.wait(0.01)
        assert rig.s3.puts >= 2 and exporter.status()["last_error"] == "RuntimeError"
        rig.s3.fail_with = None
        for _ in range(200):
            if rig.s3.versions:
                break
            deadline.wait(0.01)
        assert len(rig.s3.versions) == 1
    finally:
        exporter.stop()
    assert not exporter._thread.is_alive()


def test_exporter_from_env(rig):
    assert exporter_from_env(rig.audit, "x", {}, rig.s3) is None
    assert exporter_from_env(rig.audit, "x", {"ACB_AUDIT_EXPORT_BUCKET": " "}, rig.s3) is None
    e = exporter_from_env(rig.audit, "x", {"ACB_AUDIT_EXPORT_BUCKET": "b"}, rig.s3)
    assert (e.interval, e.store.prefix, e.store.lock_mode, e._thread) == (60.0, "audit-head/", None, None)
    env = {
        "ACB_AUDIT_EXPORT_BUCKET": "b",
        "ACB_AUDIT_EXPORT_PREFIX": "heads/prod",
        "ACB_AUDIT_EXPORT_INTERVAL": "5",
        "ACB_AUDIT_EXPORT_LOCK_MODE": "COMPLIANCE",
        "ACB_AUDIT_EXPORT_RETENTION_DAYS": "365",
    }
    e = exporter_from_env(rig.audit, "x", env, rig.s3)
    assert (e.interval, e.store.prefix, e.store.lock_mode, e.store.retention_days) == (
        5.0,
        "heads/prod/",
        "COMPLIANCE",
        365,
    )
    for bad in (
        {"ACB_AUDIT_EXPORT_INTERVAL": "soon"},
        {"ACB_AUDIT_EXPORT_INTERVAL": "0"},
        {"ACB_AUDIT_EXPORT_RETENTION_DAYS": "x"},
    ):
        with pytest.raises(ExportConfigError):
            exporter_from_env(rig.audit, "x", {**env, **bad}, rig.s3)


# --- attacks ---------------------------------------------------------------------------------


def test_honest_chain_matches_every_checkpoint(rig):
    for _ in range(5):  # five checkpoints: more than one page of the fake's listing
        rig.write(2)
        rig.exporter.export_once()
    rig.write(3)  # written after the last export
    rc, out = rig.verify()
    assert rc == 0, out
    assert "OK: 13 line(s) checked: ok" in out
    assert "5 checkpoint(s) match; 3 record(s) after record 10 are not anchored yet" in out


def test_attack_rewrite_the_whole_chain_after_an_export(rig):
    """The limit this closes: a rewritten chain is self-consistent, so the chain alone says OK."""
    rig.write(4)
    rig.exporter.export_once()
    bodies = bodies_of(rig.audit.path)
    bodies[1]["agent"] = "nobody"  # the record the attacker wants gone
    rewrite_chain(rig.audit.path, bodies)
    assert cli.main(["verify-audit", str(rig.audit.path)]) == 0  # without the checkpoint: undetected
    rc, out = rig.verify()
    assert rc == 1
    assert "OK: 4 line(s) checked: ok" in out
    assert f"MISMATCH: s3://{BUCKET}/audit-head/: checkpoint {rig.s3.versions[0]['Key']} (version v1)" in out
    assert "the chain was rewritten after this export" in out


def test_attack_rewrite_names_the_first_checkpoint_that_no_longer_matches(rig):
    for _ in range(4):
        rig.write(2)
        rig.exporter.export_once()
    keys = [v["Key"] for v in rig.s3.versions]
    bodies = bodies_of(rig.audit.path)
    bodies[4]["agent"] = "nobody"  # record 5: checkpoints at 2 and 4 still hold, 6 and 8 do not
    rewrite_chain(rig.audit.path, bodies)
    rc, out = rig.verify()
    assert rc == 1 and f"checkpoint {keys[2]} " in out and "record 6" in out
    assert keys[3] not in out


def test_attack_truncate_below_a_checkpoint(rig):
    rig.write(5)
    rig.exporter.export_once()
    lines = rig.audit.path.read_text().splitlines(keepends=True)
    rig.audit.path.write_text("".join(lines[:3]))  # drop the last two records; what is left still verifies
    rc, out = rig.verify()
    assert rc == 1
    assert "OK: 3 line(s) checked: ok" in out
    assert "was taken at record 5, but the chain has only 3 record(s)" in out


def test_attack_delete_the_log_entirely(rig):
    rig.write(2)
    rig.exporter.export_once()
    os.unlink(rig.audit.path)
    rc, out = rig.verify()
    assert rc == 1 and "the chain has only 0 record(s)" in out
    assert not rig.audit.path.exists()  # verifying must not create the file


def test_attack_tamper_with_a_record_before_a_checkpoint(rig):
    rig.write(4)
    rig.exporter.export_once()
    recs = read_records(rig.audit.path)
    recs[1]["agent"] = "nobody"  # edit in place, hashes left alone
    rig.audit.path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in recs))
    rc, out = rig.verify()
    assert rc == 1 and "BROKEN: 2 line(s) checked: record 2: contents changed after it was written" in out


def test_attack_withhold_start_over_with_a_clean_log(rig):
    """Swap in a fresh log that never mentions the embarrassing grants, and keep running."""
    rig.write(6)
    rig.exporter.export_once()
    os.unlink(rig.audit.path)
    fresh = AuditLog(rig.audit.path, clock=rig.clock)
    for i in range(8):  # longer than the old one, so the position exists
        rig.clock.t += 1
        fresh.write("grant.requested", grant=f"clean-{i}", agent="reporter")
    AuditHeadExporter(fresh, rig.store, "acb-test", clock=rig.clock).export_once()  # its own checkpoint matches
    rc, out = rig.verify()
    assert rc == 1 and f"checkpoint {rig.s3.versions[0]['Key']} (version v1) says record 6" in out


def test_attack_cover_a_checkpoint_with_a_second_version(rig):
    """The broker's PutObject can add a version on the same key. The locked original is still checked."""
    rig.write(3)
    rig.exporter.export_once()
    original = rig.s3.versions[0]
    bodies = bodies_of(rig.audit.path)
    bodies[0]["agent"] = "nobody"
    rewrite_chain(rig.audit.path, bodies)
    forged = {**json.loads(original["Body"]), "head": read_records(rig.audit.path)[2]["hash"]}
    rig.s3.put_object(Bucket=BUCKET, Key=original["Key"], Body=json.dumps(forged).encode())  # no IfNoneMatch
    assert len(rig.s3.versions) == 2
    rc, out = rig.verify()
    assert rc == 1 and f"checkpoint {original['Key']} (version v1)" in out


def test_attack_garbage_checkpoint_fails_loudly_not_open(rig):
    rig.write(2)
    rig.exporter.export_once()
    for junk in (
        b"not json",
        b'{"server_id":"acb-test","head":"x"}',
        b'{"server_id":"a","head":"x","records":"2"}',
        b"[]",
    ):
        s3 = FakeS3()
        s3.versions = list(rig.s3.versions)
        s3.put_object(Bucket=BUCKET, Key="audit-head/zzz.json", Body=junk)
        ok, _, msg = verify_checkpoints(
            read_records(rig.audit.path), S3CheckpointStore(s3, BUCKET, "audit-head").list()
        )
        assert not ok and "audit-head/zzz.json (version v2) is not a valid checkpoint" in msg


def test_no_checkpoints_is_a_failure_not_a_pass(rig):
    rig.write(2)
    rc, out = rig.verify()
    assert rc == 1 and "no checkpoints found" in out
    rig.exporter.export_once()
    assert rig.verify()[0] == 0
    rc, out = rig.verify("--server-id", "some-other-broker")  # filtered down to nothing: still a failure
    assert rc == 1 and "no checkpoints found" in out
    assert rig.verify("--server-id", "acb-test")[0] == 0


def test_server_id_filter_skips_another_brokers_checkpoints(rig, tmp_path):
    other = AuditLog(tmp_path / "other.jsonl", clock=rig.clock)
    other.write("grant.requested", grant="elsewhere")
    AuditHeadExporter(other, rig.store, "acb-other", clock=rig.clock).export_once()
    rig.write(2)
    rig.exporter.export_once()
    assert rig.verify()[0] == 1  # shared prefix, no filter: the other broker's head is not in this chain
    assert rig.verify("--server-id", "acb-test")[0] == 0


# --- CLI -------------------------------------------------------------------------------------


def test_cli_export_then_verify(rig, capsys):
    target = f"s3://{BUCKET}/cli"
    assert cli.main(["export-audit-head", str(rig.audit.path), "--to", target], rig.s3) == 1  # empty chain
    assert "nothing to export" in capsys.readouterr().out
    rig.write(2)
    args = ["export-audit-head", str(rig.audit.path), "--to", target, "--server-id", "acb-cli"]
    assert cli.main([*args, "--lock-mode", "GOVERNANCE", "--retention-days", "1"], rig.s3) == 0
    out = capsys.readouterr().out
    assert out.startswith(f"exported: record 2 -> s3://{BUCKET}/cli/") and rig.audit.head in out
    v = rig.s3.versions[-1]
    assert json.loads(v["Body"])["server_id"] == "acb-cli" and v["ObjectLockRetainUntilDate"] is not None
    assert cli.main(args, rig.s3) == 0 and capsys.readouterr().out.startswith("already exported: record 2")
    assert len(rig.s3.versions) == 1
    assert cli.main(["verify-audit", str(rig.audit.path), "--against", target], rig.s3) == 0


@pytest.mark.parametrize(
    "argv",
    [
        ["verify-audit", "--against", "s3://b/p"],  # no chain named
        ["verify-audit", "a.jsonl", "--database-url", "postgresql://x/y"],  # two chains named
        ["verify-audit", "a.jsonl", "--lock-mode", "GOVERNANCE"],
        ["export-audit-head", "a.jsonl"],  # no destination
        ["export-audit-head", "a.jsonl", "--to"],
    ],
)
def test_cli_usage_errors(argv, capsys):
    assert cli.main(argv, FakeS3()) == 2
    assert "verify-audit PATH --against" in capsys.readouterr().out


def test_cli_verify_without_against_is_unchanged(rig, capsys):
    rig.write(2)
    assert cli.main(["verify-audit", str(rig.audit.path)]) == 0
    assert capsys.readouterr().out == "OK: 2 line(s) checked: ok\n"
    rig.audit.path.write_text(rig.audit.path.read_text().replace("g-0", "g-9"))
    assert cli.main(["verify-audit", str(rig.audit.path)]) == 1
    assert capsys.readouterr().out.startswith("BROKEN: 1 line(s) checked: record 1: contents changed")
