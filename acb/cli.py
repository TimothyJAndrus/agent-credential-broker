"""acb: small operator CLI.

python -m acb.cli hash-key            # make a new API key and the sha256 for policy.yaml
python -m acb.cli gen-signing-key PATH
python -m acb.cli gen-signing-key-secret NAME   # new key straight into AWS Secrets Manager; never shown
python -m acb.cli verify-audit PATH   # exit 1 if the hash chain is broken
python -m acb.cli verify-audit PATH --against s3://bucket/prefix [--server-id ID]
                                      # ...or if it no longer matches an exported checkpoint
python -m acb.cli export-audit-head PATH --to s3://bucket/prefix [--server-id ID]
                                      [--lock-mode GOVERNANCE|COMPLIANCE --retention-days N]
python -m acb.cli check-policy PATH

verify-audit and export-audit-head take --database-url postgresql://... instead of PATH
for the PostgreSQL audit chain. Without --lock-mode the bucket's default retention applies.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import secrets
import sys
from pathlib import Path


def _audit_args(cmd: str, rest: list[str], target: str) -> argparse.Namespace | None:
    p = argparse.ArgumentParser(prog=f"acb {cmd}", add_help=False)
    p.add_argument("path", nargs="?")
    p.add_argument("--database-url")
    p.add_argument(target)
    p.add_argument("--server-id")
    p.add_argument("--lock-mode")
    p.add_argument("--retention-days", type=int)
    try:
        a = p.parse_args(rest)
    except SystemExit:
        return None
    return a if bool(a.path) != bool(a.database_url) else None  # exactly one source


@contextlib.contextmanager
def _open_chain(a: argparse.Namespace):
    """Yields (audit log for snapshots, list of records). Read-only for a JSONL file."""
    from .audit import AuditLog, PostgresAuditLog
    from .audit_export import read_records

    if a.database_url:
        from psycopg.rows import dict_row
        from psycopg_pool import ConnectionPool

        kwargs = {"autocommit": True, "row_factory": dict_row}
        with ConnectionPool(a.database_url, min_size=1, max_size=1, open=True, kwargs=kwargs) as pool:
            log = PostgresAuditLog.__new__(PostgresAuditLog)  # read only: do not run the schema DDL
            log.pool = pool
            yield log, log.records()
    else:
        log = AuditLog.__new__(AuditLog)  # path only: do not create or parse the file here
        log.path = Path(a.path)
        yield log, read_records(a.path)


def main(argv: list[str], s3_client=None, secrets_client=None) -> int:
    if not argv:
        print(__doc__)
        return 2
    cmd, *rest = argv
    if cmd == "hash-key":
        key = rest[0] if rest else "acb_" + secrets.token_urlsafe(32)
        print(f"key:        {key}\nkey_sha256: {hashlib.sha256(key.encode()).hexdigest()}")
        return 0
    if cmd == "gen-signing-key" and rest:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        pem = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        p = Path(rest[0])
        p.write_bytes(pem)
        p.chmod(0o600)
        print(f"wrote {p} (mode 600)")
        return 0
    if cmd == "gen-signing-key-secret" and rest:
        from .secret_key import ensure_signing_key_secret

        if secrets_client is None:
            import boto3

            secrets_client = boto3.client("secretsmanager")
        arn, created = ensure_signing_key_secret(secrets_client, rest[0])
        print(arn if created else f"{arn} (already existed; left unchanged)")
        return 0
    if cmd == "verify-audit" and rest:
        from .audit import _verify_records
        from .audit_export import S3CheckpointStore, make_s3_client, parse_s3_url, verify_against

        a = _audit_args(cmd, rest, "--against")
        if a is None or a.lock_mode or a.retention_days is not None:
            print(__doc__)
            return 2
        with _open_chain(a) as (_, records):
            if not a.against:
                ok, n, msg = _verify_records(records)
                print(f"{'OK' if ok else 'BROKEN'}: {n} line(s) checked: {msg}")
                return 0 if ok else 1
            bucket, prefix = parse_s3_url(a.against)
            ok, lines = verify_against(
                records, S3CheckpointStore(s3_client or make_s3_client(), bucket, prefix), a.server_id
            )
        print("\n".join(lines))
        return 0 if ok else 1
    if cmd == "export-audit-head" and rest:
        from .audit_export import S3CheckpointStore, make_s3_client, parse_s3_url, snapshot

        a = _audit_args(cmd, rest, "--to")
        if a is None or not a.to:
            print(__doc__)
            return 2
        bucket, prefix = parse_s3_url(a.to)
        store = S3CheckpointStore(s3_client or make_s3_client(), bucket, prefix, a.lock_mode, a.retention_days)
        with _open_chain(a) as (log, _):
            snap = snapshot(log)
        if snap is None:
            print("nothing to export: the audit chain is empty")
            return 1
        key, created = store.put(a.server_id or "agent-credential-broker", snap)
        print(f"{'exported' if created else 'already exported'}: record {snap.records} -> s3://{bucket}/{key}")
        return 0
    if cmd == "check-policy" and rest:
        from .policy import PolicyError, load

        try:
            p = load(rest[0])
        except PolicyError as e:
            print(f"invalid: {e}")
            return 1
        rules = sum(len(r) for r in p.agents.values())
        print(f"valid: {len(p.agents)} agent(s), {rules} rule(s), {len(p.approvers)} approver(s)")
        for w in p.warnings:
            print(f"warning: {w}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
