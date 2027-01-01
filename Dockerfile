# agent-credential-broker service image.
#
# Nothing secret is baked in (the RDS CA bundle is public): the policy and the signing key arrive at run time, as
# files (ACB_POLICY, ACB_SIGNING_KEY) or as environment text (ACB_POLICY_YAML,
# ACB_SIGNING_KEY_PEM). Runs as uid 10001 and needs only /data to be writable, so it
# works with a read-only root filesystem (docker run --read-only, ECS readonlyRootFilesystem).
FROM python:3.13-slim

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore

WORKDIR /app

COPY requirements.txt ./
RUN pip install -r requirements.txt

COPY acb/ ./acb/
# The RDS CA bundle, so the database connection can use sslmode=verify-full (see acb/dbtls.py).
# Refresh with scripts/update_rds_ca.sh. Root-owned and read-only to the service user.
COPY infra/certs/rds-global-bundle.pem /etc/acb/rds-ca.pem
# Byte-compile now: the root filesystem is read-only at run time.
RUN python -m compileall -q acb \
    && groupadd --system --gid 10001 acb \
    && useradd --system --uid 10001 --gid 10001 --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin acb \
    && mkdir /data \
    && chown 10001:10001 /data \
    && chmod 700 /data

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ACB_DATA_DIR=/data

USER 10001:10001

# The one writable path: SQLite grants.db and audit.jsonl (unless ACB_DATABASE_URL is set).
# Declared after chown so a platform-provided volume (Fargate ephemeral storage) takes this ownership.
VOLUME ["/data"]

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status == 200 else 1)"]

ENTRYPOINT ["uvicorn", "acb.app:app_from_env", "--factory", "--host", "0.0.0.0", "--port", "8000"]
