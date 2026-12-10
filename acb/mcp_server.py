"""MCP server: an agent framework asks the broker for credentials as a tool.

    python -m acb.mcp_server                 # stdio, for a local agent
    python -m acb.mcp_server --http          # streamable HTTP on 127.0.0.1:8765

The server holds no authority of its own. Every tool calls the broker's HTTP API as the
agent, so policy, human approval, TTL clamps and the audit log apply exactly as they do
to a direct API caller.

Two things are deliberate:

- There is no approval tool. An agent must never be able to approve its own request, so
  the approver endpoints are not reachable from here at all.
- Credentials stay out of the model's context by default. Over stdio the server writes
  them to a private file and returns the path; the agent's shell tools read the file, and
  the secret never passes through the model, its transcript or its traces. Returning them
  inline is an explicit choice (ACB_MCP_DELIVERY=inline), and the only option over HTTP,
  where the server cannot reach the agent's disk.

Environment (stdio):
    ACB_URL              broker base URL, e.g. http://127.0.0.1:8000
    ACB_AWS_SERVER_ID    authenticate with the agent's own AWS identity (the broker's server_id)
    ACB_AGENT_KEY        or an API key; local development only
    ACB_MCP_DELIVERY     file (default) | inline
    ACB_MCP_CRED_DIR     where credential files go (default ~/.acb/credentials)

Over HTTP the agent's identity comes from each request's own headers (X-Agent-AWS-Auth,
Authorization, or X-Agent-Key) and is passed through. The server's environment identity is
never lent to an HTTP caller.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any

import httpx2
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__

TOOLS = ("acb_request_grant", "acb_get_grant", "acb_pickup_credentials", "acb_revoke_grant")
DELIVERY = ("file", "inline")
# Headers that carry an agent's identity to the broker. Nothing else is passed through.
IDENTITY_HEADERS = ("x-agent-aws-auth", "authorization", "x-agent-key")
# A grant id goes into a URL path and a file name, and the model supplies it.
_GRANT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}$")
_CRED_FILE = re.compile(r"^(?P<grant>[A-Za-z0-9][A-Za-z0-9_-]{0,79})\.(?P<exp>\d+)\.(ini|jwt)$")

GrantId = Annotated[str, Field(description="The grant_id returned by acb_request_grant.")]

INSTRUCTIONS = (
    "Request short-lived, narrowly scoped credentials from the credential broker. Ask for one action on "
    "one resource, with a short reason. The reason is logged for humans and is never used to decide, so "
    "rewording it does not change the answer. 'denied' is final for that request. 'pending_approval' "
    "means a person must approve: do other work, then call acb_pickup_credentials with the grant id. "
    "You cannot approve a request yourself. Revoke a grant when the task is done."
)


@dataclass
class Settings:
    broker_url: str
    delivery: str = "file"
    cred_dir: Path = field(default_factory=lambda: Path.home() / ".acb" / "credentials")
    agent_key: str | None = None
    aws_server_id: str | None = None
    aws_region: str = "us-west-2"

    def __post_init__(self) -> None:
        if self.delivery not in DELIVERY:
            raise ValueError(f"delivery must be one of {DELIVERY}")
        self.broker_url = self.broker_url.rstrip("/")
        self.cred_dir = Path(self.cred_dir)

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Settings:
        url = env.get("ACB_URL", "")
        if not url:
            raise ValueError("set ACB_URL to the broker's base URL")
        return cls(
            broker_url=url,
            delivery=env.get("ACB_MCP_DELIVERY", "file"),
            cred_dir=Path(env.get("ACB_MCP_CRED_DIR") or Path.home() / ".acb" / "credentials"),
            agent_key=env.get("ACB_AGENT_KEY") or None,
            aws_server_id=env.get("ACB_AWS_SERVER_ID") or None,
            aws_region=env.get("ACB_AWS_REGION") or env.get("AWS_REGION") or "us-west-2",
        )


def _detail(body: Any) -> str:
    """The broker's reason, as one line."""
    detail = body.get("detail") if isinstance(body, dict) else None
    if isinstance(detail, list):  # request validation errors
        return "; ".join(f"{'.'.join(str(p) for p in e.get('loc', [])[1:])}: {e.get('msg', '')}" for e in detail)
    return str(detail) if detail else "no reason given"


class BrokerTools:
    """The four tools, independent of the MCP transport so they can be tested directly.

    ``headers`` is the incoming MCP request's headers: None over stdio, a mapping over HTTP.
    """

    def __init__(self, settings: Settings, http: httpx2.AsyncClient | None = None, clock=time.time, aws_session=None):
        self.settings = settings
        self.http = http or httpx2.AsyncClient(base_url=settings.broker_url, timeout=30)
        self.clock = clock
        self._aws_session = aws_session

    # -- identity -------------------------------------------------------------------------

    def identity(self, headers: Mapping[str, str] | None) -> dict[str, str]:
        if headers is not None:
            # HTTP: act as the caller. Falling back to the server's own identity here would
            # lend it to anyone who can reach the port.
            lowered = {k.lower(): v for k, v in headers.items()}
            passed = {h: lowered[h] for h in IDENTITY_HEADERS if lowered.get(h)}
            if not passed:
                raise ToolError(
                    "This request carries no agent identity. Send X-Agent-AWS-Auth, Authorization: Bearer "
                    "or X-Agent-Key to the MCP server; it is passed through to the broker."
                )
            return passed
        if self.settings.aws_server_id:
            from .auth import sign_identity_request

            if self._aws_session is None:
                import boto3

                self._aws_session = boto3.Session()
            # Signed fresh for every call: the broker accepts each signature once.
            signed = sign_identity_request(self._aws_session, self.settings.aws_server_id, self.settings.aws_region)
            return {"X-Agent-AWS-Auth": signed}
        if self.settings.agent_key:
            return {"X-Agent-Key": self.settings.agent_key}
        raise ToolError(
            "The MCP server has no agent identity. Its operator must set ACB_AWS_SERVER_ID or ACB_AGENT_KEY."
        )

    def _delivery(self, headers: Mapping[str, str] | None) -> str:
        if headers is not None and self.settings.delivery != "inline":
            raise ToolError(
                "This MCP server runs over HTTP and cannot write credentials to your disk. Its operator must "
                "set ACB_MCP_DELIVERY=inline to return them in the tool result, or run it locally over stdio."
            )
        return self.settings.delivery

    async def _call(self, headers, method: str, path: str, json: dict | None = None) -> tuple[int, Any]:
        identity = self.identity(headers)
        try:
            r = await self.http.request(method, path, json=json, headers=identity)
        except httpx2.HTTPError as e:
            raise ToolError(
                f"Cannot reach the credential broker at {self.settings.broker_url} ({type(e).__name__})."
            ) from e
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code == 401:
            raise ToolError(f"The broker did not accept this agent's identity: {_detail(body)}")
        if r.status_code >= 500:
            raise ToolError(f"The broker failed ({r.status_code}): {_detail(body)}. No credential was issued.")
        return r.status_code, body

    # -- credential files -------------------------------------------------------------------

    def _sweep(self) -> None:
        """Delete credential files whose credentials have expired."""
        if not self.settings.cred_dir.is_dir():
            return
        now = self.clock()
        for f in self.settings.cred_dir.iterdir():
            m = _CRED_FILE.match(f.name)
            if m and int(m["exp"]) <= now:
                f.unlink(missing_ok=True)

    def _forget(self, grant_id: str) -> None:
        if not self.settings.cred_dir.is_dir():
            return
        for f in self.settings.cred_dir.iterdir():
            m = _CRED_FILE.match(f.name)
            if m and m["grant"] == grant_id:
                f.unlink(missing_ok=True)

    def _write(self, name: str, text: str) -> Path:
        d = self.settings.cred_dir
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o700)
        path = d / name
        # O_EXCL: never follow or overwrite something already at that name.
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        return path

    def _deliver(self, headers, body: dict) -> dict:
        grant, creds = body["grant"], body["credentials"]
        gid, exp = grant["id"], int(creds["expires_at"])
        out = {
            "status": "issued",
            "grant_id": gid,
            "scope": grant["scope"],
            "backend": grant["backend"],
            "expires_at": exp,
            "expires_in_seconds": max(0, exp - int(self.clock())),
        }
        if self._delivery(headers) == "inline":
            return {**out, "delivery": "inline", "credentials": creds}
        if not _GRANT_ID.match(gid):
            raise ToolError("The broker returned a grant id this server will not use as a file name.")
        if creds["type"] == "aws_sts":
            text = (
                f"[{gid}]\naws_access_key_id = {creds['access_key_id']}\n"
                f"aws_secret_access_key = {creds['secret_access_key']}\naws_session_token = {creds['session_token']}\n"
            )
            path = self._write(f"{gid}.{exp}.ini", text)
            use = f"AWS_SHARED_CREDENTIALS_FILE={shlex.quote(str(path))} AWS_PROFILE={gid} aws ..."
            return {**out, "delivery": "file", "credentials_file": str(path), "profile": gid, "use": use}
        path = self._write(f"{gid}.{exp}.jwt", creds["token"])
        use = f'curl -H "Authorization: Bearer $(cat {shlex.quote(str(path))})" ...'
        return {**out, "delivery": "file", "token_file": str(path), "use": use}

    # -- tools ------------------------------------------------------------------------------

    async def request_grant(self, headers, action: str, resource: str, justification: str, ttl_seconds: int) -> dict:
        self._delivery(headers)  # refuse before asking, so no credential is minted that can't be delivered
        self._sweep()
        ask = {"action": action, "resource": resource, "justification": justification, "ttl_seconds": ttl_seconds}
        status, body = await self._call(headers, "POST", "/v1/grants", ask)
        if status == 201:
            return self._deliver(headers, body)
        if status == 202:
            g = body["grant"]
            return {
                "status": "pending_approval",
                "grant_id": g["id"],
                "scope": g["scope"],
                "approve_by": g["approve_by"],
                "next": "A person must approve this. Do not ask again; call acb_pickup_credentials with this "
                "grant_id later. Approval expires at approve_by.",
            }
        if status == 403:
            return {
                "status": "denied",
                "reason": _detail(body),
                "next": "This is a policy decision. A different justification will not change it. Tell the user.",
            }
        if status in (400, 422):
            return {"status": "rejected", "reason": _detail(body), "next": "Fix the action or resource and ask again."}
        raise ToolError(f"Unexpected answer from the broker ({status}): {_detail(body)}")

    async def get_grant(self, headers, grant_id: str) -> dict:
        self._check_id(grant_id)
        status, body = await self._call(headers, "GET", f"/v1/grants/{grant_id}")
        if status == 404:
            return {"status": "not_found", "grant_id": grant_id}
        if status != 200:
            raise ToolError(f"Unexpected answer from the broker ({status}): {_detail(body)}")
        keep = ("scope", "backend", "ttl_seconds", "approve_by", "decided_by", "expires_at")
        return {"status": body["state"], "grant_id": body["id"], **{k: body[k] for k in keep}}

    async def pickup_credentials(self, headers, grant_id: str) -> dict:
        self._check_id(grant_id)
        self._delivery(headers)
        self._sweep()
        status, body = await self._call(headers, "POST", f"/v1/grants/{grant_id}/credentials")
        if status == 200:
            return self._deliver(headers, body)
        if status == 404:
            return {"status": "not_found", "grant_id": grant_id}
        if status == 403:
            return {"status": "denied", "grant_id": grant_id, "reason": _detail(body)}
        if status == 409:
            return {"status": "not_ready", "grant_id": grant_id, "reason": _detail(body)}
        raise ToolError(f"Unexpected answer from the broker ({status}): {_detail(body)}")

    async def revoke_grant(self, headers, grant_id: str) -> dict:
        self._check_id(grant_id)
        status, body = await self._call(headers, "POST", f"/v1/grants/{grant_id}/revoke")
        if status == 404:
            return {"status": "not_found", "grant_id": grant_id}
        if status == 409:
            return {"status": "not_revoked", "grant_id": grant_id, "reason": _detail(body)}
        if status != 200:
            raise ToolError(f"Unexpected answer from the broker ({status}): {_detail(body)}")
        self._forget(grant_id)
        out = {"status": "revoked", "grant_id": grant_id}
        if body.get("sts_deny_pushed"):
            out["note"] = "AWS stops honoring the credential within seconds to minutes, depending on the service."
        elif body.get("sts_deny_pushed") is False:
            out["note"] = "The broker could not push the deny to AWS. The credential works until it expires."
        return out

    @staticmethod
    def _check_id(grant_id: str) -> None:
        if not isinstance(grant_id, str) or not _GRANT_ID.match(grant_id):
            raise ToolError("grant_id must be the id returned by acb_request_grant (letters, digits, '-' and '_').")


def build_server(tools: BrokerTools) -> MCPServer:
    server = MCPServer("agent-credential-broker", instructions=INSTRUCTIONS, version=__version__)

    def headers_of(ctx: Context):
        return ctx.headers

    @server.tool(
        name="acb_request_grant",
        description=(
            "Ask for a credential for ONE action on ONE resource, for a few minutes. Returns status 'issued' "
            "(with where the credential is), 'pending_approval' (a person must approve; pick it up later), "
            "'denied' (policy says no; final) or 'rejected' (malformed request)."
        ),
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True),
    )
    async def acb_request_grant(
        ctx: Context,
        action: Annotated[str, Field(description="read, write, list or invoke. Depends on the resource type.")],
        resource: Annotated[
            str,
            Field(
                description=(
                    "Exactly what you need, as narrow as possible. s3://bucket/key or s3://bucket/prefix/*; "
                    "dynamodb://table/partition-key; secretsmanager://name; bedrock://foundation-model/id "
                    "or bedrock://inference-profile/id. One trailing * is the only wildcard."
                ),
                max_length=512,
            ),
        ],
        justification: Annotated[
            str,
            Field(description="Why, in one sentence, for the human audit log.", min_length=1, max_length=500),
        ],
        ttl_seconds: Annotated[
            int, Field(description="How long you need it. The broker may shorten it.", ge=1, le=43200)
        ] = 900,
    ) -> dict[str, Any]:
        return await tools.request_grant(headers_of(ctx), action, resource, justification, ttl_seconds)

    @server.tool(
        name="acb_get_grant",
        description="Check one of your grants: pending, approved, issued, denied or revoked. Returns no credentials.",
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=True),
    )
    async def acb_get_grant(ctx: Context, grant_id: GrantId) -> dict[str, Any]:
        return await tools.get_grant(headers_of(ctx), grant_id)

    @server.tool(
        name="acb_pickup_credentials",
        description=(
            "Collect the credential for a grant a person has approved. Works once. Returns 'not_ready' while "
            "the grant is still pending or after it has been collected."
        ),
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True),
    )
    async def acb_pickup_credentials(ctx: Context, grant_id: GrantId) -> dict[str, Any]:
        return await tools.pickup_credentials(headers_of(ctx), grant_id)

    @server.tool(
        name="acb_revoke_grant",
        description=(
            "Give a grant back when the task is done, or cancel a pending request. Removes the local credential file."
        ),
        annotations=ToolAnnotations(
            read_only_hint=False, destructive_hint=False, idempotent_hint=True, open_world_hint=True
        ),
    )
    async def acb_revoke_grant(ctx: Context, grant_id: GrantId) -> dict[str, Any]:
        return await tools.revoke_grant(headers_of(ctx), grant_id)

    return server


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m acb.mcp_server", description="MCP server for the credential broker.")
    ap.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args(argv)
    try:
        settings = Settings.from_env()
    except ValueError as e:
        print(f"acb.mcp_server: {e}", file=sys.stderr)
        return 2
    if args.http and settings.delivery != "inline":
        print(
            "acb.mcp_server: over HTTP, credentials can only be returned inside the tool result, where the model "
            "and its transcript can see them. Set ACB_MCP_DELIVERY=inline to accept that, or run over stdio.",
            file=sys.stderr,
        )
        return 2
    server = build_server(BrokerTools(settings))
    if args.http:
        import uvicorn

        app = server.streamable_http_app(stateless_http=True, json_response=True, host=args.host)
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    else:
        server.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
