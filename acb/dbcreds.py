"""Database credentials read from Secrets Manager at connect time, not at start-up.

The ECS template creates PostgreSQL with an RDS-managed master secret
(``ManageMasterUserPassword``). RDS rotates that secret on its own schedule (every 7 days
by default), so a password read once when the task starts would stop working at the first
rotation. Instead the broker's connection pool asks this object for the user name and
password each time it opens a connection:

  ACB_DATABASE_URL=postgresql://db.example.internal:5432/acb?sslmode=verify-full&sslrootcert=/etc/acb/rds-ca.pem
  (no password in it; see dbtls.py for the TLS settings)
  ACB_DATABASE_CREDENTIALS=<secret ARN or name>

The secret must be the JSON object RDS writes: ``{"username": "...", "password": "..."}``.
The value is cached for ``ttl`` seconds, so a burst of new connections makes one call.
Connections already open are not affected by a rotation (PostgreSQL checks the password
only when a session starts); a new connection made in the first ``ttl`` seconds after a
rotation can fail once, and the pool retries it.

Nothing here logs or raises the secret's value: errors name the secret and the failure only.
"""

from __future__ import annotations

import json
import threading
import time


class DbCredentialsError(RuntimeError):
    """The secret could not be read or is not shaped like an RDS credential. Never holds the value."""


class SecretsManagerCredentials:
    def __init__(self, secret_id: str, client, ttl: float = 60.0, clock=time.monotonic):
        if not secret_id:
            raise DbCredentialsError("ACB_DATABASE_CREDENTIALS is empty")
        self.secret_id = secret_id
        self.client = client
        self.ttl = ttl
        self.clock = clock
        self._lock = threading.Lock()
        self._cached: tuple[float, dict[str, str]] | None = None
        self.fetches = 0

    def _fetch(self) -> dict[str, str]:
        try:
            raw = self.client.get_secret_value(SecretId=self.secret_id)["SecretString"]
        except Exception as e:  # noqa: BLE001 (botocore messages name the secret, never its value)
            raise DbCredentialsError(f"could not read {self.secret_id} ({type(e).__name__})") from None
        try:
            doc = json.loads(raw)
        except (TypeError, ValueError):
            doc = None
        if not isinstance(doc, dict):
            raise DbCredentialsError(f"{self.secret_id} is not a JSON object")
        user, password = doc.get("username"), doc.get("password")
        if not isinstance(user, str) or not user or not isinstance(password, str) or not password:
            raise DbCredentialsError(f"{self.secret_id} has no username and password")
        self.fetches += 1
        return {"user": user, "password": password}

    def __call__(self) -> dict[str, str]:
        """psycopg connection keyword arguments: ``user`` and ``password``."""
        with self._lock:
            now = self.clock()
            if self._cached is None or now - self._cached[0] >= self.ttl:
                self._cached = (now, self._fetch())
            return dict(self._cached[1])

    def __repr__(self) -> str:  # never the value
        return f"SecretsManagerCredentials({self.secret_id!r})"


def credentials_from_env(environ, region: str | None = None):
    """``ACB_DATABASE_CREDENTIALS`` -> a credentials callable, or None when it is not set."""
    secret_id = environ.get("ACB_DATABASE_CREDENTIALS", "")
    if not secret_id:
        return None
    import boto3

    client = boto3.Session(region_name=environ.get("AWS_REGION") or region or None).client("secretsmanager")
    return SecretsManagerCredentials(secret_id, client, ttl=float(environ.get("ACB_DATABASE_CREDENTIALS_TTL", "60")))
