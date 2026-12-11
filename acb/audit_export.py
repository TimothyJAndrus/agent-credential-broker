"""Audit head export: anchor the hash chain in a store the broker cannot rewrite.

The chain in ``audit.py`` proves order and integrity, but someone who can write the
log can replace the whole thing with a new, self-consistent chain. This module writes
small checkpoints ``{server_id, head, records, head_ts, ts}`` to S3 under Object Lock,
and ``verify_checkpoints`` later checks that record number ``records`` of the chain
still has hash ``head``. A chain rewritten or truncated after an export no longer
matches a checkpoint that nobody could delete.

What this does not cover: records written after the last checkpoint (up to one export
interval) are not anchored yet, and a broker that never exports anchors nothing.

Object Lock modes, exactly:
  COMPLIANCE  nobody, including the account root user, can delete the object version or
              shorten its retention until it expires.
  GOVERNANCE  principals holding ``s3:BypassGovernanceRetention`` can delete it or shorten
              its retention if they ask for the bypass explicitly. Everyone else cannot.

The broker needs ``s3:PutObject`` on the prefix (plus ``s3:PutObjectRetention`` only if it
sets retention itself instead of relying on the bucket default). It never needs delete or
bypass. Verifying needs ``s3:ListBucketVersions`` and ``s3:GetObjectVersion``; that is the
operator's job, not the service's.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .audit import _verify_records

log = logging.getLogger("acb.audit_export")

DEFAULT_PREFIX = "audit-head/"
LOCK_MODES = ("GOVERNANCE", "COMPLIANCE")
_ALREADY_THERE = ("PreconditionFailed", "412")


class ExportConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Snapshot:
    head: str
    records: int
    head_ts: float


@dataclass(frozen=True)
class StoredCheckpoint:
    key: str
    version_id: str
    body: bytes
    last_modified: float = 0.0


def read_records(path: str | Path) -> list[dict | None]:
    """Every line of a JSONL audit file; None where a line is not JSON. Never creates the file."""
    p = Path(path)
    if not p.exists():
        return []
    out: list[dict | None] = []
    for raw in p.read_text().splitlines():
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            rec = None
        out.append(rec if isinstance(rec, dict) else None)
    return out


def snapshot(audit) -> Snapshot | None:
    """Head hash, record count and head timestamp, read together. None for an empty chain."""
    if hasattr(audit, "pool"):
        # One statement, so the count and the last row come from the same snapshot.
        with audit.pool.connection() as c:
            row = c.execute(
                "SELECT (SELECT count(*) FROM audit) AS n, hash, body FROM audit ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return Snapshot(row["hash"], int(row["n"]), float(row["body"].get("ts", 0)))
    path = Path(audit.path)
    if not path.exists():
        return None
    # Only complete lines count: a writer may be in the middle of appending the next one.
    lines = [ln for ln in path.read_bytes().split(b"\n")[:-1] if ln.strip()]
    if not lines:
        return None
    last = json.loads(lines[-1])
    return Snapshot(last["hash"], len(lines), float(last.get("ts", 0)))


def checkpoint_key(prefix: str, snap: Snapshot) -> str:
    """One key per head. Keys sort by the head record's time, then by position in the chain."""
    stamp = datetime.fromtimestamp(snap.head_ts, UTC).strftime("%Y%m%dT%H%M%S.%f")[:-3] + "Z"
    return f"{prefix}{stamp}-{snap.records:012d}-{snap.head}.json"


def parse_s3_url(url: str) -> tuple[str, str]:
    """``s3://bucket/prefix`` -> (bucket, prefix ending in "/" unless empty)."""
    if not url.startswith("s3://"):
        raise ExportConfigError(f"{url!r} is not an s3://bucket/prefix URL")
    bucket, _, prefix = url[5:].partition("/")
    if not bucket:
        raise ExportConfigError(f"{url!r} has no bucket")
    return bucket, normalize_prefix(prefix)


def normalize_prefix(prefix: str) -> str:
    prefix = prefix.lstrip("/")
    return prefix if not prefix or prefix.endswith("/") else prefix + "/"


def _error_code(e: Exception) -> str:
    resp = getattr(e, "response", None)
    code = (resp or {}).get("Error", {}).get("Code") if isinstance(resp, dict) else None
    return str(code) if code else ""


class S3CheckpointStore:
    """Writes and lists checkpoints. ``client`` is a boto3 S3 client or anything shaped like one.

    ``lock_mode`` None relies on the bucket's default retention (the broker then needs
    only ``s3:PutObject``). GOVERNANCE or COMPLIANCE sets retention on each object for
    ``retention_days`` and needs ``s3:PutObjectRetention`` as well.
    """

    def __init__(
        self,
        client,
        bucket: str,
        prefix: str = DEFAULT_PREFIX,
        lock_mode: str | None = None,
        retention_days: int | None = None,
        clock=time.time,
    ):
        lock_mode = (lock_mode or "").upper() or None
        if lock_mode and lock_mode not in LOCK_MODES:
            raise ExportConfigError(
                f"lock mode must be one of {LOCK_MODES} or unset (bucket default), not {lock_mode!r}"
            )
        if lock_mode and (retention_days is None or retention_days < 1):
            raise ExportConfigError("a lock mode needs retention days >= 1")
        if retention_days is not None and not lock_mode:
            raise ExportConfigError("retention days given without a lock mode; set GOVERNANCE or COMPLIANCE")
        self.client, self.bucket, self.prefix = client, bucket, normalize_prefix(prefix)
        self.lock_mode, self.retention_days, self.clock = lock_mode, retention_days, clock

    def put(self, server_id: str, snap: Snapshot) -> tuple[str, bool]:
        """Write the checkpoint for this head. Returns (key, created); created is False if it was there."""
        now = self.clock()
        key = checkpoint_key(self.prefix, snap)
        body = json.dumps(
            {
                "server_id": server_id,
                "head": snap.head,
                "records": snap.records,
                "head_ts": snap.head_ts,
                "ts": round(now, 3),
            },
            sort_keys=True,
        ).encode()
        args = {
            "Bucket": self.bucket,
            "Key": key,
            "Body": body,
            "ContentType": "application/json",
            "IfNoneMatch": "*",  # one object per head: a second writer of the same head adds no version
        }
        if self.lock_mode:
            args["ObjectLockMode"] = self.lock_mode
            args["ObjectLockRetainUntilDate"] = datetime.fromtimestamp(now, UTC) + timedelta(days=self.retention_days)
        try:
            self.client.put_object(**args)
        except Exception as e:
            if _error_code(e) in _ALREADY_THERE:
                return key, False
            raise
        return key, True

    def list(self) -> list[StoredCheckpoint]:
        """Every VERSION of every checkpoint, oldest key first.

        Versions, not current objects: someone holding the broker's PutObject could write a
        second version over a key, and a delete marker hides the current one. The locked
        original is still a version, so it is still checked.
        """
        out: list[StoredCheckpoint] = []
        args = {"Bucket": self.bucket, "Prefix": self.prefix}
        while True:
            page = self.client.list_object_versions(**args)
            for v in page.get("Versions") or []:
                got = self.client.get_object(Bucket=self.bucket, Key=v["Key"], VersionId=v["VersionId"])
                lm = v.get("LastModified")
                out.append(
                    StoredCheckpoint(v["Key"], v["VersionId"], got["Body"].read(), lm.timestamp() if lm else 0.0)
                )
            if not page.get("IsTruncated"):
                break
            args["KeyMarker"] = page["NextKeyMarker"]
            args["VersionIdMarker"] = page["NextVersionIdMarker"]
        out.sort(key=lambda c: (c.key, c.last_modified))
        return out


def verify_checkpoints(
    records: list[dict | None], checkpoints: list[StoredCheckpoint], server_id: str | None = None
) -> tuple[bool, int, str]:
    """Does the chain still contain every exported head, at the position it was exported from?

    Returns (ok, checkpoints checked, message). The message names the first checkpoint that
    does not match. ``server_id`` limits the check to one broker's checkpoints.
    """
    checked, last_pos = 0, 0
    for cp in checkpoints:
        name = f"{cp.key} (version {cp.version_id})"
        try:
            doc = json.loads(cp.body)
            sid, head, pos = doc["server_id"], doc["head"], doc["records"]
            if not (isinstance(head, str) and isinstance(pos, int) and not isinstance(pos, bool) and pos >= 1):
                raise TypeError("bad field types")  # noqa: TRY301
        except (ValueError, KeyError, TypeError):
            return False, checked, f"checkpoint {name} is not a valid checkpoint"
        if server_id is not None and sid != server_id:
            continue
        checked += 1
        if pos > len(records):
            return (
                False,
                checked,
                f"checkpoint {name} was taken at record {pos}, but the chain has only {len(records)} record(s): "
                "it was truncated or replaced by a shorter one",
            )
        rec = records[pos - 1]
        found = rec.get("hash") if isinstance(rec, dict) else None
        if found != head:
            return (
                False,
                checked,
                f"checkpoint {name} says record {pos} has hash {head[:16]}..., but the chain has "
                f"{str(found)[:16]}... there: the chain was rewritten after this export",
            )
        last_pos = max(last_pos, pos)
    if not checked:
        return False, 0, "no checkpoints found, so nothing anchors this chain"
    tail = len(records) - last_pos
    return (
        True,
        checked,
        f"{checked} checkpoint(s) match; {tail} record(s) after record {last_pos} are not anchored yet",
    )


def verify_against(records: list[dict | None], store: S3CheckpointStore, server_id: str | None = None):
    """Chain check plus checkpoint check. Returns (ok, [message lines])."""
    ok, n, msg = _verify_records(records)
    lines = [f"{'OK' if ok else 'BROKEN'}: {n} line(s) checked: {msg}"]
    cp_ok, checked, cp_msg = verify_checkpoints(records, store.list(), server_id)
    where = f"s3://{store.bucket}/{store.prefix}"
    lines.append(f"{'OK' if cp_ok else 'MISMATCH'}: {where}: {cp_msg}")
    return ok and cp_ok, lines


class AuditHeadExporter:
    """Exports the head when it has changed. ``start`` runs it on a daemon thread.

    A failed export is logged, kept in ``status()`` and retried on the next tick; it never
    propagates into the service.
    """

    def __init__(self, audit, store: S3CheckpointStore, server_id: str, interval: float = 60.0, clock=time.time):
        if interval <= 0:
            raise ExportConfigError("export interval must be positive")
        self.audit, self.store, self.server_id, self.interval, self.clock = audit, store, server_id, interval, clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._last_head: str | None = None
        self._last_records: int | None = None
        self._last_key: str | None = None
        self._last_export_ts: float | None = None
        self._last_error: str | None = None
        self._last_error_ts: float | None = None

    def export_once(self) -> str | None:
        """Export the current head if it is new. Returns the key written or already present, else None."""
        try:
            if self._last_head is not None and self.audit.head == self._last_head:
                return None
            snap = snapshot(self.audit)
            if snap is None or snap.head == self._last_head:
                return None
            key, created = self.store.put(self.server_id, snap)
        except Exception as e:  # noqa: BLE001 (S3 or database trouble must not reach the service)
            code = _error_code(e)
            with self._lock:
                self._last_error = type(e).__name__ + (f": {code}" if code else "")
                self._last_error_ts = self.clock()
            log.warning("audit head export failed (%s); will retry", self._last_error)
            return None
        with self._lock:
            self._last_head, self._last_records, self._last_key = snap.head, snap.records, key
            self._last_export_ts = self.clock()
            self._last_error = self._last_error_ts = None
        log.info(
            "audit head exported: record %d -> s3://%s/%s%s",
            snap.records,
            self.store.bucket,
            key,
            "" if created else " (already there)",
        )
        return key

    def status(self) -> dict:
        with self._lock:
            return {
                "bucket": self.store.bucket,
                "prefix": self.store.prefix,
                "interval_seconds": self.interval,
                "last_export_ts": self._last_export_ts,
                "last_head": self._last_head,
                "last_records": self._last_records,
                "last_error": self._last_error,
                "last_error_ts": self._last_error_ts,
            }

    def _run(self) -> None:
        while True:
            self.export_once()
            if self._stop.wait(self.interval):
                return

    def start(self) -> AuditHeadExporter:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="acb-audit-export", daemon=True)
            self._thread.start()
        return self

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)


def make_s3_client():
    import boto3

    return boto3.client("s3")


def store_from_env(environ, s3_client=None) -> S3CheckpointStore | None:
    bucket = environ.get("ACB_AUDIT_EXPORT_BUCKET", "").strip()
    if not bucket:
        return None
    days = environ.get("ACB_AUDIT_EXPORT_RETENTION_DAYS", "").strip()
    try:
        days_n = int(days) if days else None
    except ValueError as e:
        raise ExportConfigError("ACB_AUDIT_EXPORT_RETENTION_DAYS must be a whole number") from e
    return S3CheckpointStore(
        s3_client or make_s3_client(),
        bucket,
        environ.get("ACB_AUDIT_EXPORT_PREFIX", DEFAULT_PREFIX),
        environ.get("ACB_AUDIT_EXPORT_LOCK_MODE", "").strip() or None,
        days_n,
    )


def exporter_from_env(audit, server_id: str, environ, s3_client=None) -> AuditHeadExporter | None:
    """The service's exporter, or None when ACB_AUDIT_EXPORT_BUCKET is unset. Not started."""
    store = store_from_env(environ, s3_client)
    if store is None:
        return None
    try:
        interval = float(environ.get("ACB_AUDIT_EXPORT_INTERVAL", "60"))
    except ValueError as e:
        raise ExportConfigError("ACB_AUDIT_EXPORT_INTERVAL must be a number of seconds") from e
    return AuditHeadExporter(audit, store, server_id, interval)
