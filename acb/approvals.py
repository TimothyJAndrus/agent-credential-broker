"""Approval links: decide a pending grant from a chat message instead of with an API key.

When a grant becomes ``pending`` the broker mints one link per configured notifier and
sends it there. A link is ``{public_url}/approve/{token}``; the token is an Ed25519 JWT
signed with the broker's key under its own audience (``acb-approval``), so a credential
the broker issued to an agent can never pass as one. It names the grant, the channel it
was sent to and a random id, and expires when the grant's approval window closes.

- ``GET`` shows the request and two forms. It changes nothing: chat apps fetch URLs to
  build previews, and a preview must not be a decision.
- ``POST`` decides. The link's id is consumed first (one atomic insert), then the same
  ``decide`` the ``X-Approver-Key`` endpoints use runs, with its compare-and-set state
  change and its audit events.
- With ``approvals.require_sso: true`` the POST also needs a signed-in approver (see
  ``sso.py``, including the optional multi-factor requirement) and a CSRF token. A signed-in
  approver can sign out (``POST /approve/sso/logout``); the session is then dead on the
  broker too, not just deleted from that browser. Without it, holding the link is the whole authority,
  and the audit record says ``by: link:<channel>``.

Buttons. Each message has two buttons, Approve and Deny. In ``url`` mode (the default) each
opens its own link whose token also names the one decision it can make (``act``); its page
shows the request and a single confirm button, because opening a URL must never decide.
Two optional modes need the chat service to call the broker back:

- Telegram ``callback``: the buttons carry ``callback_data`` (decision, grant and a MAC under
  the broker's key, 64 bytes at most) and Telegram posts each press to
  ``/approve/telegram/{channel}/webhook`` with the secret token set by ``setWebhook``. Setting
  a webhook turns off ``getUpdates`` for that bot, so callback mode needs a dedicated bot.
- Slack ``interactive``: the buttons carry an approval token in ``value`` and Slack posts each
  press to ``/approve/slack/{channel}/interactive``, signed with the app's signing secret.

In both, the person is identified by their chat account (``approvers.<name>.telegram`` or
``.slack``), so neither mode is allowed with ``require_sso: true``. Each message decides once:
the press consumes a single-use id before the same ``decide`` runs.

The link is never returned to the agent, never logged and never written to the audit
log; audit records carry only the link's random id.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from . import notify
from .backends.jwt_backend import ISSUER
from .notify import Ask, Buttons, NotifierConfig, NotifyError
from .sso import MATCH_CLAIMS, OidcClient, SsoConfig, SsoError, loopback_http, match_approver

log = logging.getLogger("acb.approvals")

LINK_AUD = "acb-approval"
SESSION_AUD = "acb-approver-session"
FLOW_AUD = "acb-sso-flow"
SESSION_COOKIE = "acb_approver"
FLOW_COOKIE = "acb_sso_flow"
COOKIE_PATH = "/approve"
FLOW_SECONDS = 600
SKEW_SECONDS = 60  # kept past a session's expiry when recording it as ended
MAX_FORM = 8192
MAX_CALLBACK = 65536  # bytes of a Telegram update or a Slack interaction payload
SLACK_SKEW = 300  # seconds a Slack request timestamp may differ from the broker's clock
VERDICTS = ("approve", "deny")

_ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
_PUBLIC_URL = re.compile(r"^(https?)://([A-Za-z0-9.-]+)(:\d{1,5})?$")
_CHANNEL = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_CHAT_ID = re.compile(r"^(-?\d{1,20}|@[A-Za-z0-9_]{1,64})$")
# A claim name: "groups", "roles", or a namespaced one such as "https://example.com/groups" (Auth0).
_CLAIM_NAME = re.compile(r"^[A-Za-z0-9_:/.-]{1,200}$")
# Keys that would hold a secret itself. The policy file only ever names an environment variable.
_SECRET_KEYS = (
    "bot_token",
    "token",
    "webhook_url",
    "webhook",
    "client_secret",
    "secret",
    "signing_secret",
    "webhook_secret",
)
_CHAT_USER = {"telegram": re.compile(r"^\d{1,20}$"), "slack": re.compile(r"^[UW][A-Z0-9]{2,20}$")}
_NOTIFY_KEYS = {
    "telegram": {"type", "name", "chat_id", "bot_token_env", "mode", "webhook_secret_env"},
    "slack": {"type", "name", "webhook_url_env", "mode", "signing_secret_env"},
}


class ApprovalConfigError(ValueError):
    """The ``approvals`` part of a policy is wrong. ``policy.load`` re-raises it as PolicyError."""


@dataclass(frozen=True)
class ApprovalsConfig:
    public_url: str
    require_sso: bool = False
    sso: SsoConfig | None = None
    sso_approvers: tuple[tuple[str, str, str], ...] = ()  # (approver, claim, exact value)
    notifiers: tuple[NotifierConfig, ...] = ()
    chat_approvers: tuple[tuple[str, str, str], ...] = ()  # (approver, "telegram" | "slack", user id)


# ---------- policy ----------


def _env_name(raw: dict, key: str, where: str, required: bool = True) -> str:
    """Read the NAME of an environment variable. Error messages never repeat what was written."""
    for bad in _SECRET_KEYS:
        if bad in raw:
            raise ApprovalConfigError(
                f"{where}.{bad}: secrets do not go in the policy file. Put the value in an environment "
                f"variable and name that variable in {where}.{key}"
            )
    v = raw.get(key)
    if v is None and not required:
        return ""
    if not isinstance(v, str) or not _ENV_NAME.match(v):
        raise ApprovalConfigError(
            f"{where}.{key} must be the NAME of an environment variable (A-Z, 0-9, _), not the secret itself"
        )
    return v


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def parse_config(doc: dict, oidc_rules=(), warnings: list[str] | None = None) -> ApprovalsConfig | None:
    """Read ``approvals:`` and each approver's ``sso:`` entry from a policy document."""
    warnings = warnings if warnings is not None else []
    approvers = doc.get("approvers") or {}
    for name in [*approvers, *(doc.get("agents") or {})]:
        if str(name).startswith("link:"):
            raise ApprovalConfigError(f"{name}: names starting with 'link:' are reserved for approval-link decisions")
    raw = doc.get("approvals")
    with_sso = [n for n, a in approvers.items() if isinstance(a, dict) and a.get("sso")]
    chat_approvers: list[tuple[str, str, str]] = []
    for name, a in approvers.items():
        for service in ("telegram", "slack"):
            if not isinstance(a, dict) or a.get(service) is None:
                continue
            ident = a[service]
            uid = ident.get("user_id") if isinstance(ident, dict) and set(ident) == {"user_id"} else None
            uid = str(uid) if isinstance(uid, int | str) and not isinstance(uid, bool) else None
            if uid is None or not _CHAT_USER[service].match(uid):
                raise ApprovalConfigError(
                    f"approvers.{name}.{service} must be {{user_id: ...}} with the person's {service} user id"
                )
            if any((service, uid) == (s, u) for _, s, u in chat_approvers):
                raise ApprovalConfigError(
                    f"approvers.{name}.{service}: that user is already mapped to another approver"
                )
            chat_approvers.append((str(name), service, uid))
    if raw is None:
        if with_sso:
            raise ApprovalConfigError(f"approvers.{with_sso[0]}.sso needs an approvals.sso provider")
        if chat_approvers:
            raise ApprovalConfigError(f"approvers.{chat_approvers[0][0]}.{chat_approvers[0][1]} needs approvals.notify")
        return None
    if not isinstance(raw, dict):
        raise ApprovalConfigError("approvals must be a mapping")
    unknown = set(raw) - {"public_url", "require_sso", "sso", "notify"}
    if unknown:
        raise ApprovalConfigError(f"approvals: unknown key(s) {sorted(unknown)}")
    url = str(raw.get("public_url", "")).rstrip("/")
    m = _PUBLIC_URL.match(url)
    if not m:
        raise ApprovalConfigError("approvals.public_url must be http(s)://host[:port] with no path")
    plain_http = m.group(1) == "http" and not _loopback(m.group(2))
    require_sso = raw.get("require_sso", False)
    if not isinstance(require_sso, bool):
        raise ApprovalConfigError("approvals.require_sso must be true or false")

    sso = None
    if raw.get("sso") is not None:
        s = raw["sso"]
        if not isinstance(s, dict):
            raise ApprovalConfigError("approvals.sso must be a mapping")
        unknown = set(s) - {
            "issuer",
            "client_id",
            "client_secret_env",
            "scopes",
            "session_seconds",
            "groups_claim",
            "require_acr",
            "require_amr",
            "max_auth_age",
            *_SECRET_KEYS,  # reported by _env_name below, with the right message
        }
        if unknown:
            raise ApprovalConfigError(f"approvals.sso: unknown key(s) {sorted(unknown)}")
        issuer, client_id = s.get("issuer"), s.get("client_id")
        if not isinstance(issuer, str) or not (issuer.startswith("https://") or loopback_http(issuer)):
            raise ApprovalConfigError(
                "approvals.sso.issuer must be an https URL (plain http only for a provider on a loopback address)"
            )
        if loopback_http(issuer):
            warnings.append("approvals.sso.issuer is plain http on a loopback address: for development and tests only")
        if not isinstance(client_id, str) or not client_id:
            raise ApprovalConfigError("approvals.sso.client_id is required")
        scopes = s.get("scopes", ["openid", "email"])
        if not isinstance(scopes, list) or "openid" not in scopes or not all(isinstance(x, str) for x in scopes):
            raise ApprovalConfigError("approvals.sso.scopes must be a list that includes openid")
        session = s.get("session_seconds", 600)
        if not isinstance(session, int) or not 60 <= session <= 3600:
            raise ApprovalConfigError("approvals.sso.session_seconds must be between 60 and 3600")
        groups_claim = s.get("groups_claim", "groups")
        if not isinstance(groups_claim, str) or not _CLAIM_NAME.match(groups_claim):
            raise ApprovalConfigError("approvals.sso.groups_claim must be a claim name such as groups")
        secret_env = _env_name(s, "client_secret_env", "approvals.sso", required=False)
        mfa = {}
        for key in ("require_acr", "require_amr"):
            vals = s.get(key, [])
            if not isinstance(vals, list) or not all(isinstance(v, str) and v and v.strip() == v for v in vals):
                raise ApprovalConfigError(f"approvals.sso.{key} must be a list of exact, non-empty strings")
            if any(" " in v for v in vals):
                raise ApprovalConfigError(f"approvals.sso.{key} values must not contain spaces")
            mfa[key] = tuple(vals)
        max_auth_age = s.get("max_auth_age", 0)
        if (
            isinstance(max_auth_age, bool)
            or not isinstance(max_auth_age, int)
            or not (max_auth_age == 0 or 60 <= max_auth_age <= 86400)
        ):
            raise ApprovalConfigError("approvals.sso.max_auth_age must be 0 (off) or between 60 and 86400 seconds")
        sso = SsoConfig(
            issuer, client_id, secret_env, tuple(scopes), session, groups_claim, **mfa, max_auth_age=max_auth_age
        )
        if require_sso and not sso.requires_mfa:
            warnings.append(
                "approvals.sso sets neither require_acr nor require_amr: approvers need only their provider "
                "password, not a second factor"
            )
        if plain_http:
            raise ApprovalConfigError("approvals.public_url must be https when approvals.sso is set")
        for agent, rule in oidc_rules:
            if rule.issuer == issuer and rule.audience == client_id:
                raise ApprovalConfigError(
                    f"agents.{agent}.oidc uses the approver sign-in client ({client_id}) as its audience; "
                    "agent tokens and approver sign-in must not share an audience"
                )
    elif with_sso:
        raise ApprovalConfigError(f"approvers.{with_sso[0]}.sso needs an approvals.sso provider")

    identities: list[tuple[str, str, str]] = []
    for name in with_sso:
        ident = approvers[name]["sso"]
        if not isinstance(ident, dict) or len(ident) != 1 or next(iter(ident)) not in MATCH_CLAIMS:
            raise ApprovalConfigError(f"approvers.{name}.sso must have exactly one of {MATCH_CLAIMS}")
        claim, value = next(iter(ident.items()))
        if not isinstance(value, str) or not value or "*" in value:
            raise ApprovalConfigError(f"approvers.{name}.sso.{claim} must be an exact, non-empty string")
        if claim == "group" and value.strip() != value:
            raise ApprovalConfigError(f"approvers.{name}.sso.group must not start or end with a space")
        if any((claim, value) == (c, v) for _, c, v in identities):
            raise ApprovalConfigError(f"approvers.{name}.sso: that identity is already mapped to another approver")
        identities.append((str(name), claim, value))
    if require_sso and (sso is None or not identities):
        raise ApprovalConfigError(
            "approvals.require_sso needs approvals.sso and at least one approver with an sso identity"
        )

    notifiers: list[NotifierConfig] = []
    entries = raw.get("notify") or []
    if not isinstance(entries, list):
        raise ApprovalConfigError("approvals.notify must be a list")
    for i, n in enumerate(entries):
        where = f"approvals.notify[{i}]"
        if not isinstance(n, dict) or n.get("type") not in notify.KINDS:
            raise ApprovalConfigError(f"{where}.type must be one of {notify.KINDS}")
        kind = n["type"]
        extra = set(n) - _NOTIFY_KEYS[kind] - set(_SECRET_KEYS)
        if extra:
            raise ApprovalConfigError(f"{where}: unknown key(s) {sorted(extra)}")
        mode = n.get("mode", "url")
        if mode not in notify.MODES[kind]:
            raise ApprovalConfigError(f"{where}.mode must be one of {notify.MODES[kind]}")
        channel = n.get("name", kind)
        if not isinstance(channel, str) or not _CHANNEL.match(channel):
            raise ApprovalConfigError(f"{where}.name must be lowercase letters, digits, '-' or '_' (max 32)")
        if any(x.name == channel for x in notifiers):
            raise ApprovalConfigError(f"{where}: channel name {channel!r} is used twice; set a distinct name")
        verify_key = {"telegram": "webhook_secret_env", "slack": "signing_secret_env"}[kind]
        if mode == "url":
            if n.get(verify_key) is not None:
                raise ApprovalConfigError(f"{where}.{verify_key} is only used with mode: {notify.MODES[kind][1]}")
            verify_env = ""
        else:
            if require_sso:
                raise ApprovalConfigError(
                    f"{where}.mode: {mode} identifies the approver by their {kind} account, not your identity "
                    "provider, so it cannot be used with approvals.require_sso: true"
                )
            if not any(svc == kind for _, svc, _ in chat_approvers):
                raise ApprovalConfigError(
                    f"{where}.mode: {mode} needs at least one approver with {{{kind}: {{user_id: ...}}}}"
                )
            verify_env = _env_name(n, verify_key, where)
        if kind == "telegram":
            chat = str(n.get("chat_id", ""))
            if not _CHAT_ID.match(chat):
                raise ApprovalConfigError(f"{where}.chat_id must be a numeric chat id or @channelname")
            if mode == "callback" and chat.startswith("@"):
                raise ApprovalConfigError(f"{where}.chat_id must be numeric with mode: callback")
            notifiers.append(
                NotifierConfig(kind, channel, _env_name(n, "bot_token_env", where), chat, mode, verify_env)
            )
        else:
            notifiers.append(
                NotifierConfig(kind, channel, _env_name(n, "webhook_url_env", where), "", mode, verify_env)
            )
    if plain_http:
        warnings.append("approvals.public_url is plain http: approval links cross the network unencrypted")
    if any(n.mode == "url" for n in notifiers) and not require_sso:
        warnings.append(
            "approvals.require_sso is false: anyone who can read an approval link can decide the request it names"
        )
    unused = {svc for _, svc, _ in chat_approvers} - {n.kind for n in notifiers if n.mode != "url"}
    if unused:
        warnings.append(
            f"approvers list {sorted(unused)} accounts, but no {sorted(unused)} notifier uses callback or interactive"
            " mode, so those accounts are never asked"
        )
    return ApprovalsConfig(url, require_sso, sso, tuple(identities), tuple(notifiers), tuple(chat_approvers))


# ---------- signing ----------


class Signer:
    """Signs and checks the broker's own short-lived tokens. Each kind has its own audience."""

    def __init__(self, private_key, clock=time.time):
        self._key = private_key
        self._pub = private_key.public_key()
        self.clock = clock
        raw = private_key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        # A separate MAC key, derived one-way from the signing key, for values that must be
        # recomputable by the broker and unguessable by anyone else (PKCE verifier, nonce).
        self._mac = hashlib.sha256(b"acb-approvals-mac-v1\x00" + raw).digest()

    def sign(self, aud: str, exp: float, **claims) -> str:
        body = {"iss": ISSUER, "aud": aud, "iat": int(self.clock()), "exp": int(exp), **claims}
        return jwt.encode(body, self._key, algorithm="EdDSA")

    def verify(self, aud: str, token: str, require: tuple[str, ...] = ()) -> dict:
        """Signature, issuer, audience and required claims, then expiry on the broker's clock.

        Raises jwt.InvalidTokenError; an expired token raises its subclass ExpiredSignatureError.
        """
        claims = jwt.decode(
            token,
            self._pub,
            algorithms=["EdDSA"],
            audience=aud,
            issuer=ISSUER,
            options={"require": ["exp", *require], "verify_exp": False, "verify_iat": False, "verify_nbf": False},
        )
        if any(not isinstance(claims[k], str) or not claims[k] for k in require):
            raise jwt.InvalidTokenError("claim has the wrong type")
        if self.clock() >= claims["exp"]:
            raise jwt.ExpiredSignatureError("expired")
        return claims

    def derive(self, label: str, value: str) -> str:
        return hmac.new(self._mac, f"{label}\x00{value}".encode(), hashlib.sha256).hexdigest()


# ---------- pages ----------

_STYLE = (
    "body{font:16px/1.45 system-ui,sans-serif;max-width:42rem;margin:2rem auto;padding:0 1rem;color:#111}"
    "dt{font-weight:600;margin-top:.7rem}dd{margin:0;overflow-wrap:anywhere}"
    ".agent{border-left:4px solid #b45309;background:#fef3c7;padding:.6rem .8rem;margin:1rem 0}"
    ".agent pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:.4rem 0 0;font:inherit}"
    "button{font:inherit;padding:.5rem 1.1rem;margin:.6rem .6rem 0 0}input[type=text]{font:inherit;width:100%}"
    "code{overflow-wrap:anywhere}"
)
_HEADERS = {
    "Cache-Control": "no-store",
    # same-origin: the token in this page's URL is never sent to another site as a Referer.
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "X-Robots-Tag": "noindex, nofollow",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
}


def _page(status: int, title: str, body: str) -> HTMLResponse:
    """``body`` is trusted HTML assembled here; every dynamic value in it has been through html.escape."""
    doc = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{html.escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body><h1>{html.escape(title)}</h1>{body}</body></html>"
    )
    return HTMLResponse(doc, status_code=status, headers=_HEADERS)


def _message(status: int, title: str, text: str) -> HTMLResponse:
    return _page(status, title, f"<p>{html.escape(text)}</p>")


def render_request(
    ask: Ask, action_path: str, channel: str, signed_in_as: str | None, csrf: str | None, only: str | None = None
) -> str:
    """The body of the decision page. Pure, so tests can feed it hostile text directly.

    ``only`` ("approve" or "deny") is set for a link behind one button: the page then offers that
    decision alone, as a confirmation of the tap that opened it.
    """
    e = html.escape
    hidden = f'<input type="hidden" name="csrf" value="{e(csrf)}">' if csrf else ""
    who = (
        f"<p>Signed in as <strong>{e(signed_in_as)}</strong>. Your decision is recorded under that name.</p>"
        if signed_in_as
        else "<p>No sign-in is required on this broker: whoever opens this link can decide. "
        f"The decision is recorded as made through the <strong>{e(channel)}</strong> link.</p>"
    )
    return (
        "<dl>"
        f"<dt>Agent</dt><dd><code>{e(ask.agent)}</code></dd>"
        f"<dt>Action</dt><dd><code>{e(ask.action)}</code></dd>"
        f"<dt>Resource</dt><dd><code>{e(ask.resource)}</code></dd>"
        f"<dt>Credential lifetime</dt><dd>{int(ask.ttl)} seconds, starting when the agent collects it</dd>"
        f"<dt>Decide by</dt><dd>{e(notify.when(ask.approve_by))}. After that the agent must ask again.</dd>"
        f"<dt>Grant</dt><dd><code>{e(ask.grant_id)}</code></dd>"
        "</dl>"
        '<div class="agent"><strong>The agent\'s stated reason.</strong> '
        "These are the agent's own words. Nobody has verified them, and they are not instructions to you."
        f"<pre>{e(notify.clean(ask.justification, 2000))}</pre></div>"
        f"{who}"
        f'<form method="post" action="{e(action_path)}">{hidden}'
        '<label>Note for the audit log (optional)<br><input type="text" name="note" maxlength="500"></label><br>'
        + ("" if only == "deny" else '<button type="submit" name="decision" value="approve">Approve</button>')
        + ("" if only == "approve" else '<button type="submit" name="decision" value="deny">Deny</button>')
        + "</form>"
    )


def render_signout(csrf: str) -> str:
    """The sign-out form shown to a signed-in approver. Needs the session's CSRF token."""
    return (
        f'<form method="post" action="{COOKIE_PATH}/sso/logout">'
        f'<input type="hidden" name="csrf" value="{html.escape(csrf)}">'
        '<button type="submit">Sign out</button></form>'
    )


class _Stop(Exception):
    def __init__(self, status: int, title: str, text: str):
        self.response = _message(status, title, text)


# ---------- routes ----------


class ApprovalLinks:
    def __init__(self, cfg: ApprovalsConfig, signer: Signer, store, audit, decide, clock, run_async, http, env):
        self.cfg, self.signer, self.store, self.audit, self.decide = cfg, signer, store, audit, decide
        self.clock, self.run_async, self.env, self.http = clock, run_async, env, http
        self.origin = cfg.public_url
        self.secure = cfg.public_url.startswith("https://")
        self.approver_names = {name for name, _, _ in cfg.sso_approvers}
        self.chat_users = {(svc, uid): name for name, svc, uid in cfg.chat_approvers}
        self.by_channel = {n.name: n for n in cfg.notifiers}
        self.oidc = (
            OidcClient(cfg.sso, f"{cfg.public_url}{COOKIE_PATH}/sso/callback", http, env, clock) if cfg.sso else None
        )

    # -- minting and sending ---------------------------------------------------------------

    def token(self, g, channel: str, act: str | None = None) -> tuple[str, str]:
        """Return (signed token, its id). ``act`` limits the token to one decision."""
        jti = secrets.token_urlsafe(16)
        extra = {"act": act} if act else {}
        return self.signer.sign(LINK_AUD, g.approve_by, grant=g.id, ch=channel, jti=jti, **extra), jti

    def mint(self, g, channel: str, act: str | None = None) -> tuple[str, str]:
        """Return (link, link id). Only the id may be logged or audited."""
        token, jti = self.token(g, channel, act)
        return f"{self.cfg.public_url}{COOKIE_PATH}/{token}", jti

    def callback_data(self, verdict: str, grant_id: str, channel: str) -> str:
        """Telegram callback_data: ``a|<grant>|<mac>`` or ``d|...``. 61 bytes for a broker grant id."""
        mac = self.signer.derive("telegram-callback", f"{verdict}|{grant_id}|{channel}")[:32]
        return f"{verdict[0]}|{grant_id}|{mac}"

    def buttons(self, g, n: NotifierConfig) -> tuple[Buttons, dict]:
        """What this notifier's two buttons carry, and the ids the audit record may name."""
        if n.mode == "callback":
            return Buttons(*(self.callback_data(v, g.id, n.name) for v in VERDICTS)), {"mode": "callback"}
        (a, a_id), (d, d_id) = (
            (self.token(g, n.name, v) if n.mode == "interactive" else self.mint(g, n.name, v)) for v in VERDICTS
        )
        return Buttons(a, d), {"mode": n.mode, "links": {"approve": a_id, "deny": d_id}}

    def announce(self, g) -> None:
        """Send one message per notifier, each with fresh buttons. Never raises: the grant stays pending."""
        if not self.cfg.notifiers or g.approve_by is None:
            return
        action, _, resource = g.scope.partition(":")
        ask = Ask(g.id, g.agent, action, resource, g.ttl, g.approve_by, g.justification)

        def work():
            for n in self.cfg.notifiers:
                ids: dict = {}
                try:
                    buttons, ids = self.buttons(g, n)
                    notify.send(n, self.http, self.env, ask, buttons)
                except NotifyError as e:
                    reason = str(e)
                except Exception as e:  # noqa: BLE001 (str(e) may hold the request URL, which is the secret)
                    reason = f"unexpected error ({type(e).__name__})"
                else:
                    self.audit.write("approval.link_sent", grant=g.id, channel=n.name, **ids)
                    continue
                log.warning("approval notification for %s via %s failed: %s", g.id, n.name, reason)
                self.audit.write("approval.notify_failed", grant=g.id, channel=n.name, error=reason, **ids)

        try:
            self.run_async(work)
        except Exception as e:  # noqa: BLE001
            log.warning("approval notifications for %s could not start (%s)", g.id, type(e).__name__)

    # -- checks ----------------------------------------------------------------------------

    def _link(self, token: str, audit_failure: bool = False):
        """Return (claims, grant) for a live link, or stop with 404 (not ours) / 410 (dead)."""
        try:
            claims = self.signer.verify(LINK_AUD, token, require=("grant", "ch", "jti"))
        except jwt.ExpiredSignatureError:
            if audit_failure:
                self.audit.write("approval.link_rejected", reason="expired")
            raise _Stop(410, "Link expired", "The approval window has closed. The agent must ask again.") from None
        except jwt.InvalidTokenError as e:
            if audit_failure:
                self.audit.write("approval.link_rejected", reason=type(e).__name__)
            raise _Stop(404, "Not found", "This is not a valid approval link.") from None
        if claims.get("act") not in (None, *VERDICTS):
            raise _Stop(404, "Not found", "This is not a valid approval link.")
        g = self.store.get(claims["grant"])
        if g is None:
            raise _Stop(404, "Not found", "This is not a valid approval link.")
        return claims, g

    def _session(self, request: Request) -> dict | None:
        raw = request.cookies.get(SESSION_COOKIE)
        if not raw or self.oidc is None:
            return None
        try:
            claims = self.signer.verify(SESSION_AUD, raw, require=("sub", "csrf", "sid"))
        except jwt.InvalidTokenError:
            return None
        # The name must still be an approver with an SSO identity in the policy loaded now.
        if claims["sub"] not in self.approver_names:
            return None
        # A session whose MFA evidence no longer meets the policy loaded now (MFA was turned on
        # after this person signed in) must sign in again.
        if self.oidc.cfg.requires_mfa and not claims.get("mfa"):
            return None
        # Signed out: the cookie may still exist somewhere (another tab, a copy), but it is dead.
        if self.store.nonce_active(f"sso-session-ended:{claims['sid']}"):
            return None
        return claims

    def _cookie(self, resp, name: str, value: str, max_age: int) -> None:
        resp.set_cookie(
            name, value, max_age=max_age, path=COOKIE_PATH, secure=self.secure, httponly=True, samesite="lax"
        )

    # -- handlers --------------------------------------------------------------------------

    def show(self, request: Request, token: str):
        """GET: read-only by construction. Nothing in here writes to the store or the audit log."""
        claims, g = self._link(token)
        if g.state != "pending":
            return _message(410, "Already decided", f"This request is {g.state}. The link no longer works.")
        session = self._session(request)
        if self.cfg.require_sso and session is None:
            login = html.escape(f"{COOKIE_PATH}/{token}/login")
            return _page(
                401,
                "Sign in to review this request",
                "<p>This broker shows and decides requests only for signed-in approvers.</p>"
                f'<p><a href="{login}">Sign in</a></p>',
            )
        action, _, resource = g.scope.partition(":")
        ask = Ask(g.id, g.agent, action, resource, g.ttl, g.approve_by, g.justification)
        body = render_request(
            ask,
            f"{COOKIE_PATH}/{token}",
            claims["ch"],
            session["sub"] if session else None,
            session["csrf"] if session else None,
            only=claims.get("act"),
        )
        if self.oidc and session is None:
            login = html.escape(f"{COOKIE_PATH}/{token}/login")
            body += f'<p><a href="{login}">Sign in</a> first to have the decision recorded under your name.</p>'
        if session is not None:
            body += render_signout(session["csrf"])
        return _page(200, "Approval needed", body)

    def post(self, request: Request, token: str, form: dict[str, str]):
        claims, g = self._link(token, audit_failure=True)
        channel, jti = claims["ch"], claims["jti"]
        seen = {"grant": g.id, "channel": channel, "link": jti}
        origin = request.headers.get("origin")
        # Browsers send Origin on every form POST; a cross-site or sandboxed page sends another origin or "null".
        if origin and origin != self.origin:
            self.audit.write("approval.link_rejected", reason="cross-origin POST", **seen)
            return _message(403, "Refused", "This form was not sent from the broker's own page.")
        verdict = form.get("decision")
        if verdict not in VERDICTS:
            return _message(400, "Bad request", "Choose Approve or Deny on the request page.")
        if claims.get("act") not in (None, verdict):
            # The link behind the Approve button cannot deny, and the other way round. Nothing is consumed.
            return _message(400, "Bad request", f"This link can only {claims['act']}.")
        session = self._session(request)
        if self.cfg.require_sso and session is None:
            self.audit.write("approval.link_rejected", reason="not signed in", **seen)
            return _message(401, "Sign in first", "Open the link again and sign in before deciding.")
        if session is not None:
            # A session cookie is sent by the browser on its own, so the form must also prove it came from our page.
            if not hmac.compare_digest(form.get("csrf", "").encode(), session["csrf"].encode()):
                self.audit.write("approval.link_rejected", reason="CSRF token mismatch", by=session["sub"], **seen)
                return _message(403, "Refused", "This form was not sent from the broker's own page.")
            who, how = session["sub"], "sso"
            person = {"user": session["user"]} if isinstance(session.get("user"), str) and session["user"] else {}
            person.update(session=session["sid"], mfa=bool(session.get("mfa")))
        else:
            # No sign-in configured: possession of the link is the authority, and the record says so.
            who, how, person = f"link:{channel}", "link", {}
        # Consume the link before deciding. The insert is atomic, so of two simultaneous POSTs one loses here.
        if not self.store.use_nonce(f"approval-link:{jti}", max(claims["exp"] - self.clock(), 0) + 3600):
            self.audit.write("approval.link_replayed", by=who, **seen)
            return _message(410, "Link already used", "This link has been used. It works once.")
        try:
            self.decide(
                g.id, verdict, who, form.get("note", "")[:500], via=f"link:{channel}", link=jti, auth=how, **person
            )
        except HTTPException as e:
            status = e.status_code if e.status_code in (404, 410) else 410
            return _message(status, "Not decided", f"Nothing was changed: {e.detail}.")
        done = "Approved" if verdict == "approve" else "Denied"
        return _message(200, done, f"{done}. The decision is in the audit log. This link no longer works.")

    def login(self, token: str):
        """Start sign-in. The only thing remembered is a signed cookie in this browser."""
        if self.oidc is None:
            raise _Stop(404, "Not found", "Sign-in is not configured on this broker.")
        self._link(token)
        state = secrets.token_urlsafe(24)
        try:
            url = self.oidc.authorize_url(state, self.signer.derive("nonce", state), self.signer.derive("pkce", state))
        except SsoError as e:
            raise _Stop(502, "Sign-in unavailable", str(e)) from None
        resp = RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store"})
        flow = self.signer.sign(FLOW_AUD, self.clock() + FLOW_SECONDS, state=state, link=token)
        self._cookie(resp, FLOW_COOKIE, flow, FLOW_SECONDS)
        return resp

    def callback(self, request: Request):
        if self.oidc is None:
            raise _Stop(404, "Not found", "Sign-in is not configured on this broker.")
        try:
            flow = self.signer.verify(FLOW_AUD, request.cookies.get(FLOW_COOKIE, ""), require=("state", "link"))
        except jwt.InvalidTokenError:
            raise _Stop(400, "Sign-in expired", "Open the approval link again and sign in.") from None
        q = request.query_params
        state = flow["state"]
        try:
            if not hmac.compare_digest(q.get("state", "").encode(), state.encode()):
                raise SsoError("state mismatch: this answer does not belong to the sign-in this browser started")
            if q.get("error") or not q.get("code"):
                raise SsoError("the provider did not complete the sign-in")
            # One sign-in, one callback. The state (and so the nonce derived from it) is spent here,
            # before the code is redeemed, so a replayed callback fails even at a provider that
            # would accept a code twice, and a replayed ID token never meets a live nonce.
            if not self.store.use_nonce(f"sso-state:{state}", FLOW_SECONDS + 60):
                raise SsoError("this sign-in has already been completed; open the approval link again")
            # The verifier and nonce are recomputed from the state in the signed cookie; neither is
            # taken from the request, so a code obtained in another sign-in cannot be finished here.
            claims = self.oidc.exchange(
                q["code"], self.signer.derive("pkce", state), self.signer.derive("nonce", state)
            )
        except SsoError as e:
            self.audit.write("approval.sso_failed", reason=str(e))
            resp = _message(403, "Sign-in failed", str(e))
            resp.delete_cookie(FLOW_COOKIE, path=COOKIE_PATH)
            return resp
        name = match_approver(claims, self.cfg.sso_approvers, self.oidc.cfg.groups_claim)
        ident = {k: str(claims[k])[:200] for k in ("sub", "email") if claims.get(k) is not None}
        # The person behind the approver name, for the decision record. Only a verified address names them.
        user = ident["email"] if "email" in ident and claims.get("email_verified") is True else ident.get("sub", "")
        if name is None:
            self.audit.write("approval.sso_denied", reason="signed-in user is not an approver", **ident)
            resp = _message(403, "Not an approver", "You are signed in, but the policy does not list you.")
            resp.delete_cookie(FLOW_COOKIE, path=COOKIE_PATH)
            return resp
        try:
            assurance = self.oidc.check_assurance(claims)
        except SsoError as e:
            self.audit.write("approval.sso_mfa_refused", reason=str(e), by=name, **ident)
            resp = _message(403, "Multi-factor sign-in required", str(e))
            resp.delete_cookie(FLOW_COOKIE, path=COOKIE_PATH)
            return resp
        sid = secrets.token_urlsafe(16)
        mfa = self.oidc.cfg.requires_mfa
        self.audit.write("approval.sso_login", by=name, session=sid, mfa=mfa, **ident, **assurance)
        # The destination comes from the signed cookie this broker set, never from the request.
        resp = RedirectResponse(f"{self.cfg.public_url}{COOKIE_PATH}/{flow['link']}", status_code=303)
        resp.headers["Cache-Control"] = "no-store"
        ttl = self.oidc.cfg.session_seconds
        session = self.signer.sign(
            SESSION_AUD, self.clock() + ttl, sub=name, user=user, csrf=secrets.token_urlsafe(24), sid=sid, mfa=mfa
        )
        self._cookie(resp, SESSION_COOKIE, session, ttl)
        resp.delete_cookie(FLOW_COOKIE, path=COOKIE_PATH)
        return resp

    def logout(self, request: Request, form: dict[str, str]):
        """End this browser's approver session, on the broker as well as in the browser.

        The session cookie is a signed token, so deleting it from one browser would leave any copy
        working until it expires. Its id is recorded as ended instead, and ``_session`` refuses it.
        """
        if self.oidc is None:
            raise _Stop(404, "Not found", "Sign-in is not configured on this broker.")
        origin = request.headers.get("origin")
        if origin and origin != self.origin:
            self.audit.write("approval.sso_logout_rejected", reason="cross-origin POST")
            return _message(403, "Refused", "This form was not sent from the broker's own page.")
        session = self._session(request)
        if session is not None:
            if not hmac.compare_digest(form.get("csrf", "").encode(), session["csrf"].encode()):
                self.audit.write("approval.sso_logout_rejected", reason="CSRF token mismatch", by=session["sub"])
                return _message(403, "Refused", "This form was not sent from the broker's own page.")
            left = max(float(session["exp"]) - self.clock(), 0) + SKEW_SECONDS
            self.store.use_nonce(f"sso-session-ended:{session['sid']}", left)
            self.audit.write("approval.sso_logout", by=session["sub"], session=session["sid"])
        body = "<p>You are signed out of the broker. Approval links need a new sign-in.</p>"
        end = self.oidc.end_session_url()
        if end:
            body += (
                f'<p>You may still be signed in at your identity provider. <a href="{html.escape(end)}">'
                "Sign out there too</a>.</p>"
            )
        resp = _page(200, "Signed out", body)
        resp.delete_cookie(SESSION_COOKIE, path=COOKIE_PATH, secure=self.secure, httponly=True, samesite="lax")
        return resp

    # -- button presses delivered by the chat service --------------------------------------

    def _notifier(self, channel: str, kind: str, mode: str) -> NotifierConfig:
        n = self.by_channel.get(channel)
        if n is None or n.kind != kind or n.mode != mode:
            raise _Stop(404, "Not found", "No such endpoint.")
        return n

    def _ask(self, g) -> Ask:
        action, _, resource = g.scope.partition(":")
        return Ask(g.id, g.agent, action, resource, g.ttl, g.approve_by, g.justification)

    def _press(self, g, verdict: str, who: str, user: str, n: NotifierConfig, once: str, **extra) -> str:
        """Decide after a button press from a known person. Returns the text to show them."""
        seen = {"grant": g.id, "channel": n.name, "user": user, **extra}
        window = max((g.approve_by or self.clock()) - self.clock(), 0) + 3600
        if not self.store.use_nonce(once, window):
            self.audit.write("approval.button_replayed", by=who, **seen)
            return "Already decided from this message."
        try:
            self.decide(g.id, verdict, who, "", via=f"{n.mode}:{n.name}", auth=n.kind, user=user, **extra)
        except HTTPException as e:
            return f"Nothing was changed: {e.detail}."
        return f"{'Approved' if verdict == 'approve' else 'Denied'} by {who}."

    def telegram_update(self, channel: str, headers, body: bytes):
        """POST /approve/telegram/{channel}/webhook. Telegram signs nothing; the secret token set with
        setWebhook comes back in a header, and only Telegram and the operator know it."""
        n = self._notifier(channel, "telegram", "callback")
        expected = self.env.get(n.verify_env, "")
        got = headers.get("x-telegram-bot-api-secret-token", "")
        if not expected or not hmac.compare_digest(got.encode(), expected.encode()):
            self.audit.write("approval.button_rejected", channel=channel, reason="webhook secret token mismatch")
            return Response(status_code=401)
        try:
            update = json.loads(body)
        except ValueError:
            update = None
        cq = update.get("callback_query") if isinstance(update, dict) else None
        if not isinstance(cq, dict):
            return JSONResponse({})  # not a button press; acknowledged so Telegram does not resend it
        token = notify.bot_token(n, self.env)

        def answer(text: str) -> None:
            try:
                notify.telegram_call(
                    self.http,
                    token,
                    "answerCallbackQuery",
                    {"callback_query_id": str(cq.get("id"))[:64], "text": text[:200]},
                )
            except NotifyError as e:
                log.warning("telegram answerCallbackQuery failed: %s", e)

        data = str(cq.get("data", ""))
        verdict = {"a": "approve", "d": "deny"}.get(data[:1])
        parts = data.split("|")
        msg = cq.get("message") if isinstance(cq.get("message"), dict) else {}
        chat = str((msg.get("chat") or {}).get("id", ""))
        user = str((cq.get("from") or {}).get("id", ""))
        if (
            verdict is None
            or len(parts) != 3
            or not hmac.compare_digest(data.encode(), self.callback_data(verdict, parts[1], channel).encode())
        ):
            self.audit.write("approval.button_rejected", channel=channel, user=user[:32], reason="bad callback data")
            answer("This button is not valid.")
            return JSONResponse({})
        if chat != n.chat_id:
            self.audit.write(
                "approval.button_rejected", channel=channel, user=user[:32], reason="pressed in another chat"
            )
            answer("This button is not valid here.")
            return JSONResponse({})
        g = self.store.get(parts[1])
        who = self.chat_users.get(("telegram", user))
        if g is None:
            answer("No such request.")
            return JSONResponse({})
        if who is None:
            self.audit.write(
                "approval.button_denied", grant=g.id, channel=channel, user=user[:32], reason="not an approver"
            )
            answer("You are not an approver on this broker.")
            return JSONResponse({})
        text = self._press(g, verdict, who, user, n, f"telegram-callback:{g.id}:{channel}")
        answer(text)
        try:  # remove the buttons and say what happened; a failure here changes nothing
            original = notify.telegram_payload(n.chat_id, self._ask(g), Buttons("", ""), "callback")["text"]
            notify.telegram_call(
                self.http,
                token,
                "editMessageText",
                {
                    "chat_id": n.chat_id,
                    "message_id": msg.get("message_id"),
                    "text": original + "\n\n<b>" + html.escape(text) + "</b>",
                    "parse_mode": "HTML",
                    "link_preview_options": {"is_disabled": True},
                },
            )
        except NotifyError as e:
            log.warning("telegram editMessageText failed: %s", e)
        return JSONResponse({})

    def slack_interaction(self, channel: str, headers, body: bytes):
        """POST /approve/slack/{channel}/interactive, signed by Slack with the app's signing secret."""
        n = self._notifier(channel, "slack", "interactive")
        secret = self.env.get(n.verify_env, "")
        ts = headers.get("x-slack-request-timestamp", "")
        sig = headers.get("x-slack-signature", "")
        try:
            fresh = abs(self.clock() - int(ts)) <= SLACK_SKEW
        except ValueError:
            fresh = False
        want = "v0=" + hmac.new(secret.encode(), b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()
        if not secret or not fresh or not hmac.compare_digest(sig.encode(), want.encode()):
            reason = "stale or missing timestamp" if secret and not fresh else "signature mismatch"
            self.audit.write("approval.button_rejected", channel=channel, reason=reason)
            return Response(status_code=401)
        try:
            fields = parse_qs(body.decode("utf-8"), max_num_fields=5)
            payload = json.loads(fields["payload"][0])
            action = payload["actions"][0]
            user = str(payload["user"]["id"])
            team = str((payload.get("team") or {}).get("id", ""))
            response_url = str(payload.get("response_url", ""))
            action_id, value = str(action["action_id"]), str(action["value"])
        except (KeyError, IndexError, TypeError, ValueError, UnicodeDecodeError):
            return Response(status_code=200)  # well signed but not a button press we sent; nothing to do
        verdict = {v: k for k, v in notify.SLACK_ACTIONS.items()}.get(action_id)

        def reply(text: str, replace: bool, ask: Ask | None = None) -> None:
            u = urlsplit(response_url)
            if u.scheme != "https" or u.hostname != "hooks.slack.com":  # never post anywhere else
                return
            msg: dict = {"replace_original": replace, "text": text}
            if ask is not None:
                msg["text"] = notify.slack_text(ask) + "\n*" + notify.slack_escape(text, 200) + "*"
            else:
                msg["response_type"] = "ephemeral"
            try:
                self.http.post(response_url, json=msg)
            except Exception as e:  # noqa: BLE001
                log.warning("slack response_url failed (%s)", type(e).__name__)

        try:
            claims = self.signer.verify(LINK_AUD, value, require=("grant", "ch", "jti", "act"))
        except jwt.InvalidTokenError as e:
            claims = None
            why = type(e).__name__
        if claims is None or verdict is None or claims["ch"] != channel or claims["act"] != verdict:
            why = why if claims is None else "button does not match its token"
            self.audit.write("approval.button_rejected", channel=channel, user=user[:32], reason=why)
            reply(
                "This button no longer works." if why == "ExpiredSignatureError" else "This button is not valid.", False
            )
            return Response(status_code=200)
        g = self.store.get(claims["grant"])
        who = self.chat_users.get(("slack", user))
        if g is None:
            return Response(status_code=200)
        if who is None:
            self.audit.write(
                "approval.button_denied",
                grant=g.id,
                channel=channel,
                user=user[:32],
                team=team[:32],
                reason="not an approver",
            )
            reply("You are not an approver on this broker.", False)
            return Response(status_code=200)
        text = self._press(g, verdict, who, user, n, f"approval-link:{claims['jti']}", link=claims["jti"])
        reply(text, True, self._ask(g))
        return Response(status_code=200)


async def _read_body(request: Request) -> bytes:
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_CALLBACK:
            raise _Stop(413, "Bad request", "Too large.")
    return body


async def _read_form(request: Request) -> dict[str, str]:
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
        raise _Stop(415, "Bad request", "Send the form from the request page.")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_FORM:
            raise _Stop(413, "Bad request", "The form is too large.")
    try:
        fields = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True, max_num_fields=20)
    except ValueError:
        raise _Stop(400, "Bad request", "The form could not be read.") from None
    return {k: v[-1] for k, v in fields.items()}


def install(app, policy, store, audit, jwt_backend, decide, clock, run_async, http=None, env=None):
    """Add the approval-link routes to ``app``. Returns the object whose ``announce(grant)`` sends links,
    or None when the policy has no ``approvals`` section (then nothing is added)."""
    cfg = getattr(policy, "approvals", None)
    if cfg is None:
        return None
    env = os.environ if env is None else env
    if http is None:
        import httpx2

        http = httpx2.Client(timeout=5.0, follow_redirects=False)
    names = [n.secret_env for n in cfg.notifiers] + [n.verify_env for n in cfg.notifiers if n.verify_env]
    for name in names + ([cfg.sso.client_secret_env] if cfg.sso else []):
        if name and not env.get(name):
            log.warning("approvals: environment variable %s is not set", name)
    links = ApprovalLinks(
        cfg, Signer(jwt_backend.private_key, clock), store, audit, decide, clock, run_async, http, env
    )

    app.state.approval_links = links

    def guarded(fn, *args):
        try:
            return fn(*args)
        except _Stop as s:
            return s.response

    @app.post(COOKIE_PATH + "/telegram/{channel}/webhook", include_in_schema=False)
    async def approval_telegram_webhook(channel: str, request: Request):
        try:
            body = await _read_body(request)
        except _Stop as s:
            return s.response
        return await run_in_threadpool(guarded, links.telegram_update, channel, request.headers, body)

    @app.post(COOKIE_PATH + "/slack/{channel}/interactive", include_in_schema=False)
    async def approval_slack_interactive(channel: str, request: Request):
        try:
            body = await _read_body(request)
        except _Stop as s:
            return s.response
        return await run_in_threadpool(guarded, links.slack_interaction, channel, request.headers, body)

    # Registered before /approve/{token} so "sso" is never read as a token.
    @app.get(f"{COOKIE_PATH}/sso/callback", include_in_schema=False)
    def approval_sso_callback(request: Request):
        return guarded(links.callback, request)

    @app.post(f"{COOKIE_PATH}/sso/logout", include_in_schema=False)
    async def approval_sso_logout(request: Request):
        try:
            form = await _read_form(request)
        except _Stop as s:
            return s.response
        return await run_in_threadpool(guarded, links.logout, request, form)

    @app.get(COOKIE_PATH + "/{token}/login", include_in_schema=False)
    def approval_login(token: str):
        return guarded(links.login, token)

    @app.get(COOKIE_PATH + "/{token}", include_in_schema=False)
    def approval_page(token: str, request: Request):
        return guarded(links.show, request, token)

    @app.post(COOKIE_PATH + "/{token}", include_in_schema=False)
    async def approval_decide(token: str, request: Request):
        try:
            form = await _read_form(request)
        except _Stop as s:
            return s.response
        return await run_in_threadpool(guarded, links.post, request, token, form)

    return links


__all__ = ["ApprovalConfigError", "ApprovalLinks", "ApprovalsConfig", "Signer", "install", "parse_config"]
