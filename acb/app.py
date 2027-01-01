"""HTTP API.

Agents authenticate with one of:
  X-Agent-AWS-Auth: <signed sts:GetCallerIdentity>   (IAM role / user; no secret leaves the agent)
  Authorization: Bearer <OIDC token>                  (workload identity)
  X-Agent-Key: <api key>                              (local development)
Approvers authenticate with X-Approver-Key, or decide through a signed, single-use
approval link (approvals.py). Agent and approver identities are disjoint, so no
credential can both ask and approve.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .approvals import install as install_approval_links
from .audit import AuditLog, PostgresAuditLog
from .audit_export import exporter_from_env
from .auth import AuthError, AwsIamVerifier, OidcVerifier
from .backends.jwt_backend import JwtBackend
from .backends.sts_backend import StsBackend
from .dbcreds import credentials_from_env
from .dbtls import check_database_tls
from .envconfig import load_policy, signing_key_pem
from .policy import Policy, evaluate
from .scope import ScopeError, parse
from .store import PostgresStore, SqliteStore, open_store

log = logging.getLogger("acb")


class GrantRequest(BaseModel):
    action: str = Field(examples=["read"])
    resource: str = Field(examples=["s3://acme-data/reports/*", "dynamodb://orders/tenant-42#*"], max_length=512)
    ttl_seconds: int = Field(default=900, ge=1, le=43200)
    justification: str = Field(min_length=1, max_length=500)


class DecisionBody(BaseModel):
    note: str = Field(default="", max_length=500)


class IntrospectBody(BaseModel):
    token: str


def create_app(
    policy: Policy,
    store: SqliteStore | PostgresStore,
    audit: AuditLog | PostgresAuditLog,
    jwt_backend: JwtBackend,
    sts_backend: StsBackend | None = None,
    clock=time.time,
    approval_window: int = 900,
    aws_verifier: AwsIamVerifier | None = None,
    oidc_verifier: OidcVerifier | None = None,
    confirm_revocations: bool = True,
    run_async=None,
    outbound_http=None,
    environ=None,
) -> FastAPI:
    app = FastAPI(title="Agent Credential Broker", version=__version__)
    for w in policy.warnings:
        log.warning("policy: %s", w)
    run_async = run_async or (lambda fn: threading.Thread(target=fn, daemon=True).start())

    def agent(
        x_agent_key: str = Header(default=""),
        x_agent_aws_auth: str = Header(default=""),
        authorization: str = Header(default=""),
    ) -> str:
        try:
            if x_agent_aws_auth:
                if aws_verifier is None:
                    raise AuthError("AWS IAM auth is not enabled on this broker")
                arn = aws_verifier.verify(x_agent_aws_auth)
                name = policy.agent_for_arn(arn)
                if not name:
                    raise AuthError(f"{arn} is not mapped to an agent")
                return name
            if authorization.lower().startswith("bearer "):
                if oidc_verifier is None or not policy.oidc_rules:
                    raise AuthError("OIDC auth is not enabled on this broker")
                return oidc_verifier.verify(authorization[7:].strip(), policy.oidc_rules)
        except AuthError as e:
            audit.write("auth.failed", reason=str(e))
            raise HTTPException(401, str(e)) from e
        name = policy.authenticate(x_agent_key, "agent") if x_agent_key else None
        if not name:
            raise HTTPException(401, "unknown agent key")
        return name

    def approver(x_approver_key: str = Header(default="")) -> str:
        name = policy.authenticate(x_approver_key, "approver") if x_approver_key else None
        if not name:
            raise HTTPException(401, "unknown approver key")
        return name

    def backend_for(name: str):
        if name == "jwt":
            return jwt_backend
        if sts_backend is None:
            raise HTTPException(503, "STS backend is not configured")
        return sts_backend

    def view(g) -> dict:
        return {
            "id": g.id,
            "agent": g.agent,
            "scope": g.scope,
            "backend": g.backend,
            "ttl_seconds": g.ttl,
            "state": g.state,
            "justification": g.justification,
            "approve_by": g.approve_by,
            "decided_by": g.decided_by,
            "expires_at": g.expires_at,
        }

    def mint(g) -> dict:
        """Issue credentials for an allowed/approved grant, exactly once."""
        action, _, resource = g.scope.partition(":")
        scope = parse(action, resource)
        # Policy may have changed since the request; re-check at the moment of issue.
        d = evaluate(policy, g.agent, scope, g.ttl)
        if d.decision == "deny":
            store.transition(g.id, g.state, "denied", decided_by="policy")
            audit.write("grant.denied_at_issue", grant=g.id, agent=g.agent, scope=g.scope, reason=d.reason)
            raise HTTPException(403, f"denied at issue: {d.reason}")
        now = clock()
        if not store.transition(g.id, g.state, "issued", issued_at=now, expires_at=now + d.ttl):
            raise HTTPException(409, "credentials for this grant were already issued")
        try:
            creds = backend_for(g.backend).issue(g.id, g.agent, scope, d.ttl)
        except HTTPException:
            raise
        except Exception as e:  # backend failure: record it, return no partial credentials
            store.transition(g.id, "issued", "denied", decided_by="backend-error")
            audit.write("grant.issue_failed", grant=g.id, agent=g.agent, error=type(e).__name__)
            log.exception("backend issue failed for %s", g.id)
            raise HTTPException(502, "credential backend failed") from e
        audit.write(
            "grant.issued",
            grant=g.id,
            agent=g.agent,
            scope=g.scope,
            backend=g.backend,
            ttl=d.ttl,
            expires_at=creds["expires_at"],
        )
        return {"grant": view(store.get(g.id)), "credentials": creds}

    @app.get("/healthz")
    def healthz():
        out = {"ok": True, "version": __version__, "audit_head": audit.head}
        exporter = getattr(app.state, "audit_exporter", None)  # set by app_from_env when export is on
        if exporter is not None:
            out["audit_export"] = exporter.status()
        return out

    @app.get("/.well-known/jwks.json")
    def jwks():
        return {"keys": [jwt_backend.public_jwk()]}

    @app.post("/v1/grants", status_code=201)
    def request_grant(body: GrantRequest, who: str = Depends(agent)):
        try:
            scope = parse(body.action, body.resource)
        except ScopeError as e:
            audit.write("grant.rejected", agent=who, action=body.action, resource=body.resource, reason=str(e))
            raise HTTPException(400, str(e)) from e
        d = evaluate(policy, who, scope, body.ttl_seconds)
        common = {
            "agent": who,
            "scope": str(scope),
            "justification": body.justification,
            "requested_ttl": body.ttl_seconds,
        }
        if d.decision == "deny":
            audit.write("grant.denied", reason=d.reason, **common)
            raise HTTPException(403, d.reason)
        state = "approved" if d.decision == "allow" else "pending"
        g = store.create(who, str(scope), d.backend, d.ttl, body.justification, state, approval_window)
        audit.write("grant.requested", grant=g.id, decision=d.decision, ttl=d.ttl, backend=d.backend, **common)
        if state == "pending":
            if links:
                links.announce(g)  # never raises; the link goes to the approvers' channel, never to the agent
            nxt = "wait for approval, then POST /v1/grants/{id}/credentials"
            return JSONResponse(status_code=202, content={"grant": view(g), "next": nxt})
        return mint(g)

    @app.get("/v1/grants/{grant_id}")
    def get_grant(grant_id: str, who: str = Depends(agent)):
        g = store.get(grant_id)
        if not g or g.agent != who:
            raise HTTPException(404, "no such grant")
        return view(g)

    @app.post("/v1/grants/{grant_id}/credentials")
    def pickup(grant_id: str, who: str = Depends(agent)):
        g = store.get(grant_id)
        if not g or g.agent != who:
            raise HTTPException(404, "no such grant")
        if g.state == "issued":
            audit.write("grant.replay_blocked", grant=g.id, agent=who)
            raise HTTPException(409, "credentials for this grant were already issued")
        if g.state != "approved":
            raise HTTPException(409, f"grant is {g.state}, not approved")
        return mint(g)

    @app.post("/v1/grants/{grant_id}/revoke")
    def revoke_by_agent(grant_id: str, who: str = Depends(agent)):
        g = store.get(grant_id)
        if not g or g.agent != who:
            raise HTTPException(404, "no such grant")
        return _revoke(g, who)

    def _revoke(g, who: str) -> dict:
        frm = g.state
        if frm not in ("pending", "approved", "issued"):
            raise HTTPException(409, f"grant is already {frm}")
        if not store.transition(g.id, frm, "revoked", decided_by=who):
            raise HTTPException(409, "grant changed state; retry")
        pushed, mode = None, None
        if frm == "issued" and g.backend == "sts":
            sts = backend_for("sts")
            try:
                # Read-modify-write of one IAM document: serialize across broker instances.
                with store.lock("acb-sts-revocations"):
                    mode = sts.sync_revocations(store.revoked_unexpired("sts"))["mode"]
                pushed = True
            except Exception:
                log.exception("STS revocation sync failed")
                pushed = False
        audit.write("grant.revoked", grant=g.id, agent=g.agent, by=who, was=frm, sts_deny_pushed=pushed, sts_mode=mode)
        if pushed and confirm_revocations:
            # The canary is an S3 object read, so it shows the deny reached S3. Other services pick
            # the change up on their own schedule; every record names what was probed and what the
            # grant was for, so "confirmed" is never read as more than it is.
            probed = {"probe": "s3:GetObject", "grant_service": g.scope.partition(":")[2].partition("://")[0]}

            def confirm(gid=g.id, agent_name=g.agent):
                try:
                    took = sts.confirm_revoked(gid, agent_name)
                except Exception as e:  # noqa: BLE001 (record any failure in the audit log)
                    audit.write("grant.revocation_unconfirmed", grant=gid, error=type(e).__name__, **probed)
                    return
                if took is None:
                    audit.write(
                        "grant.revocation_unconfirmed", grant=gid, reason="timeout or no probe bucket", **probed
                    )
                else:
                    audit.write("grant.revocation_confirmed", grant=gid, seconds=round(took, 1), **probed)

            run_async(confirm)
        return {"grant": view(store.get(g.id)), "sts_deny_pushed": pushed, "sts_mode": mode}

    @app.get("/v1/approvals")
    def approvals(who: str = Depends(approver)):
        now = clock()
        return {"pending": [view(g) for g in store.pending() if g.approve_by and g.approve_by > now]}

    def decide(grant_id: str, verdict: str, who: str, note: str = "", **how) -> dict:
        """The one place a pending grant is approved or denied. ``how`` adds fields to the audit record
        (approval links say which link and channel); the API-key endpoints pass nothing."""
        g = store.get(grant_id)
        if not g:
            raise HTTPException(404, "no such grant")
        if verdict == "deny":
            if not store.transition(g.id, "pending", "denied", decided_by=who):
                raise HTTPException(409, f"grant is {g.state}, not pending")
            audit.write("grant.denied_by_human", grant=g.id, agent=g.agent, scope=g.scope, by=who, note=note, **how)
            return view(store.get(g.id))
        if g.state != "pending":
            raise HTTPException(409, f"grant is {g.state}, not pending")
        if g.approve_by is not None and clock() > g.approve_by:
            store.transition(g.id, "pending", "denied", decided_by="expired")
            audit.write("grant.approval_expired", grant=g.id, agent=g.agent, by=who, **how)
            raise HTTPException(410, "approval window closed; the agent must ask again")
        if not store.transition(g.id, "pending", "approved", decided_by=who):
            raise HTTPException(409, "grant changed state; retry")
        audit.write("grant.approved", grant=g.id, agent=g.agent, scope=g.scope, by=who, note=note, **how)
        return view(store.get(g.id))

    links = install_approval_links(
        app, policy, store, audit, jwt_backend, decide, clock, run_async, outbound_http, environ
    )

    @app.post("/v1/approvals/{grant_id}/approve")
    def approve(grant_id: str, body: DecisionBody | None = None, who: str = Depends(approver)):
        return decide(grant_id, "approve", who, body.note if body else "")

    @app.post("/v1/approvals/{grant_id}/deny")
    def deny(grant_id: str, body: DecisionBody | None = None, who: str = Depends(approver)):
        return decide(grant_id, "deny", who, body.note if body else "")

    @app.post("/v1/approvals/{grant_id}/revoke")
    def revoke_by_approver(grant_id: str, who: str = Depends(approver)):
        g = store.get(grant_id)
        if not g:
            raise HTTPException(404, "no such grant")
        return _revoke(g, who)

    @app.post("/v1/introspect")
    def introspect(body: IntrospectBody):
        """For resource servers: is this JWT valid right now, and what may it do?"""
        try:
            claims = jwt_backend.verify(body.token)
        except jwt.InvalidTokenError as e:
            return {"active": False, "reason": type(e).__name__}
        g = store.get(claims["jti"])
        if not g or g.state != "issued":
            return {"active": False, "reason": "revoked" if g and g.state == "revoked" else "unknown grant"}
        if g.agent != claims["sub"] or g.scope != claims["scope"]:
            return {"active": False, "reason": "token does not match its grant"}
        return {"active": True, "sub": claims["sub"], "scope": claims["scope"], "exp": claims["exp"], "grant": g.id}

    return app


def app_from_env() -> FastAPI:
    """uvicorn entrypoint: ``uvicorn acb.app:app_from_env --factory``.

    ACB_DATABASE_URL=postgresql://... runs the multi-instance store and audit chain;
    otherwise SQLite and a JSONL audit file under ACB_DATA_DIR (one process only).
    The policy comes from the file ACB_POLICY or the text ACB_POLICY_YAML; the signing key
    from the file ACB_SIGNING_KEY or the text ACB_SIGNING_KEY_PEM (see envconfig.py).
    ACB_AUDIT_EXPORT_BUCKET turns on the audit head export (see audit_export.py).
    ACB_DATABASE_CREDENTIALS names a Secrets Manager secret holding the database user and
    password (an RDS-managed secret); they are read per new connection (see dbcreds.py).
    """
    logging.basicConfig(level=os.environ.get("ACB_LOG_LEVEL", "INFO"))
    data = Path(os.environ.get("ACB_DATA_DIR", "data"))
    data.mkdir(parents=True, exist_ok=True)
    policy = load_policy(os.environ, data)
    db_url = os.environ.get("ACB_DATABASE_URL", "")
    pem = signing_key_pem(os.environ)
    if pem:
        jb = JwtBackend.from_pem(pem)
    else:
        log.warning("no signing key set (ACB_SIGNING_KEY or ACB_SIGNING_KEY_PEM): using an ephemeral key")
        jb = JwtBackend.generate()
    creds = credentials_from_env(os.environ, policy.sts_region)
    if creds is not None and not db_url:
        raise ValueError("ACB_DATABASE_CREDENTIALS is set but ACB_DATABASE_URL is not")
    if db_url and (tls_warning := check_database_tls(db_url)):
        log.warning(tls_warning)
    store = open_store(db_url, credentials=creds) if db_url else SqliteStore(str(data / "grants.db"))
    audit = PostgresAuditLog(store.pool) if isinstance(store, PostgresStore) else AuditLog(data / "audit.jsonl")
    sts = None
    if policy.sts_role_arn:
        import boto3

        session = boto3.Session(region_name=policy.sts_region)
        sts = StsBackend(
            policy.sts_role_arn,
            session.client("sts"),
            session.client("iam"),
            probe_bucket=policy.sts_probe_bucket,
            region=policy.sts_region,
        )
    aws_v = (
        AwsIamVerifier(policy.server_id, regions=(policy.sts_region,), use_nonce=store.use_nonce)
        if policy.aws_principals
        else None
    )
    oidc_v = OidcVerifier(use_nonce=store.use_nonce) if policy.oidc_rules else None
    app = create_app(
        policy,
        store,
        audit,
        jb,
        sts,
        approval_window=int(os.environ.get("ACB_APPROVAL_WINDOW", "900")),
        aws_verifier=aws_v,
        oidc_verifier=oidc_v,
    )
    exporter = exporter_from_env(audit, policy.server_id, os.environ)
    if exporter is not None:
        app.state.audit_exporter = exporter.start()
    return app
