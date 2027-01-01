"""Checks on how the broker's PostgreSQL connection uses TLS, made once at start-up.

libpq's ``sslmode`` decides what TLS buys you:

- ``disable``, ``allow``, ``prefer`` (the default): TLS may not happen at all.
- ``require``: encrypted, but any certificate is accepted, so whoever can answer on the
  database's address (an attacker inside the VPC, a poisoned DNS record) can pose as it
  and collect the password.
- ``verify-ca``: the certificate must chain to ``sslrootcert``, but any host name will do.
- ``verify-full``: the certificate must chain to ``sslrootcert`` *and* name the host
  connected to. This is the only mode that stops impersonation.

The ECS template uses ``verify-full`` with the RDS CA bundle baked into the image at
``/etc/acb/rds-ca.pem`` (``infra/certs/rds-global-bundle.pem``). Anything weaker against a
non-local host is logged as a warning, and a ``verify-*`` mode whose ``sslrootcert`` file is
missing is refused here with a clear message instead of a libpq error on the first connection.
"""

from __future__ import annotations

import os
from urllib.parse import parse_qs, urlsplit

LOCAL_HOSTS = {"", "localhost", "127.0.0.1", "::1"}
RDS_CA_PATH = "/etc/acb/rds-ca.pem"


def _conninfo(url: str) -> tuple[str, dict[str, str]]:
    parts = urlsplit(url)
    query = {k: v[-1] for k, v in parse_qs(parts.query).items()}
    host = query.get("host", parts.hostname or "")
    return host, query


def check_database_tls(url: str, exists=os.path.exists) -> str | None:
    """A warning to log for ``url``, or None. Raises ValueError for a setting that cannot work."""
    if not url.startswith(("postgres://", "postgresql://")):
        return None
    host, q = _conninfo(url)
    mode = q.get("sslmode", "prefer")
    root = q.get("sslrootcert", "")
    if mode in ("verify-ca", "verify-full"):
        if not root:
            raise ValueError(f"ACB_DATABASE_URL has sslmode={mode} but no sslrootcert (RDS bundle: {RDS_CA_PATH})")
        if root != "system" and not exists(root):
            raise ValueError(f"ACB_DATABASE_URL sslrootcert {root} does not exist")
    if host in LOCAL_HOSTS or host.startswith("/"):
        return None  # loopback or a Unix socket: nobody in between to impersonate the server
    if mode == "verify-full":
        return None
    if mode == "verify-ca":
        return (
            f"database TLS: sslmode=verify-ca checks the certificate's CA but not that it names {host}; "
            "use sslmode=verify-full"
        )
    return (
        f"database TLS: sslmode={mode} does not check {host}'s certificate, so anyone who can answer on "
        f"that address can pose as the database; use sslmode=verify-full&sslrootcert={RDS_CA_PATH}"
    )
