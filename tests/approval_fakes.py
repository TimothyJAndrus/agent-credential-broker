"""In-process fakes for the approval-link tests: Telegram, Slack and an OIDC provider.

Nothing here opens a socket. The broker's outbound HTTP client is an httpx2.Client on a
MockTransport, so the real request-building code runs and the fakes see real requests.
"""

import base64
import hashlib
import html
import json
import re
import secrets
import textwrap
from urllib.parse import parse_qs, urlsplit

import httpx2
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from acb.app import create_app
from acb.approvals import Signer
from acb.audit import AuditLog
from acb.backends.jwt_backend import JwtBackend
from acb.policy import load
from acb.store import Store
from tests.conftest import KEYS, POLICY, Clock, FakeSts, sha

PUBLIC = "https://broker.example"
BOT_TOKEN = "123456789:AAH-fake_bot_token_DoNotLeak"
SLACK_URL = "https://hooks.slack.com/services/T0000/B0000/SlackSecretDoNotLeak"
CLIENT_SECRET = "oidc-client-secret-DoNotLeak"
TG_HOOK_SECRET = "tg-webhook-secret-DoNotLeak"
SLACK_SIGNING = "slack-signing-secret-DoNotLeak"
SECRETS = (BOT_TOKEN, SLACK_URL, "SlackSecretDoNotLeak", CLIENT_SECRET, TG_HOOK_SECRET, SLACK_SIGNING)
ENV = {
    "TEST_TG_TOKEN": BOT_TOKEN,
    "TEST_SLACK_URL": SLACK_URL,
    "TEST_OIDC_SECRET": CLIENT_SECRET,
    "TEST_TG_HOOK": TG_HOOK_SECRET,
    "TEST_SLACK_SIGNING": SLACK_SIGNING,
}
ISSUER = "https://idp.example"
CLIENT_ID = "acb-approvals-client"

NOTIFY = """
  notify:
    - {type: telegram, bot_token_env: TEST_TG_TOKEN, chat_id: "7000001"}
    - {type: slack, webhook_url_env: TEST_SLACK_URL}
"""
LINKS = f"approvals:\n  public_url: {PUBLIC}{NOTIFY}"
SSO = f"""approvals:
  public_url: {PUBLIC}
  require_sso: true
  sso: {{issuer: "{ISSUER}", client_id: {CLIENT_ID}, client_secret_env: TEST_OIDC_SECRET}}{NOTIFY}"""
SSO_APPROVERS = f"""approvers:
  tim: {{key_sha256: {sha(KEYS["tim"])}, sso: {{email: tim@example.com}}}}
  ana: {{sso: {{sub: idp-user-ana}}}}
"""
TOKEN_IN_URL = re.compile(r"/approve/([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class FakeIdp:
    """An OIDC provider: discovery, JWKS, an authorization step and a token endpoint that checks PKCE."""

    def __init__(self, clock):
        self.clock = clock
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "idp-key-1"
        self.user = {"sub": "idp-user-tim", "email": "tim@example.com", "email_verified": True}
        self.codes: dict[str, dict] = {}
        self.token_requests: list[httpx2.Request] = []
        self.break_token: str | None = None  # see id_token() for the ways a token can be wrong
        self.discovery_override: dict = {}
        self.reuse_codes = False  # a provider that (wrongly) lets a code be redeemed twice

    def discovery(self) -> dict:
        return {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/jwks",
            **self.discovery_override,
        }

    def jwks(self) -> dict:
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        return {"keys": [{**jwk, "kid": self.kid, "alg": "RS256", "use": "sig"}]}

    def authorize(self, url: str) -> str:
        """What the browser does at the provider: the user signs in, and is sent back with a code."""
        u = urlsplit(url)
        assert f"{u.scheme}://{u.netloc}{u.path}" == f"{ISSUER}/authorize"
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        assert q["response_type"] == "code" and q["client_id"] == CLIENT_ID and "openid" in q["scope"].split()
        assert q["code_challenge_method"] == "S256" and len(q["code_challenge"]) == 43
        assert len(q["state"]) >= 20 and len(q["nonce"]) >= 20
        assert q["redirect_uri"] == f"{PUBLIC}/approve/sso/callback"
        self.last_authorize = q
        code = secrets.token_urlsafe(16)
        self.codes[code] = {"challenge": q["code_challenge"], "nonce": q["nonce"], "user": dict(self.user)}
        return f"{q['redirect_uri']}?code={code}&state={q['state']}"

    def id_token(self, nonce: str, user: dict) -> str:
        now = int(self.clock())
        claims = {"iss": ISSUER, "aud": CLIENT_ID, "iat": now, "exp": now + 300, "nonce": nonce, **user}
        key, alg, headers = self.key, "RS256", {"kid": self.kid}
        match self.break_token:
            case "nonce":
                claims["nonce"] = "someone-elses-nonce-0123456789"
            case "aud":
                claims["aud"] = "another-client"
            case "iss":
                claims["iss"] = "https://evil.example"
            case "expired":
                claims["iat"], claims["exp"] = now - 600, now - 300
            case "future":
                claims["iat"], claims["exp"] = now + 3600, now + 7200
            case "azp":  # a token minted for another client that merely lists ours among its audiences
                claims["aud"], claims["azp"] = [CLIENT_ID, "another-client"], "another-client"
            case "no_nonce":
                del claims["nonce"]
            case "wrong_key":
                key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            case "none":
                return jwt.encode(claims, key=None, algorithm="none", headers=headers)
            case "hs256":  # signed with something public, hoping the verifier uses it as an HMAC key
                return jwt.encode(claims, self.jwks()["keys"][0]["n"], algorithm="HS256", headers=headers)
        return jwt.encode(claims, key, algorithm=alg, headers=headers)

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx2.Response(200, json=self.discovery())
        if path == "/jwks":
            return httpx2.Response(200, json=self.jwks())
        if path == "/token" and request.method == "POST":
            self.token_requests.append(request)
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            basic = "Basic " + base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
            if request.headers.get("authorization") != basic:
                return httpx2.Response(401, json={"error": "invalid_client"})
            code = form.get("code", "")
            entry = self.codes.get(code) if self.reuse_codes else self.codes.pop(code, None)  # a code works once
            if entry is None or form.get("grant_type") != "authorization_code":
                return httpx2.Response(400, json={"error": "invalid_grant"})
            if form.get("redirect_uri") != f"{PUBLIC}/approve/sso/callback" or form.get("client_id") != CLIENT_ID:
                return httpx2.Response(400, json={"error": "invalid_grant"})
            verifier = form.get("code_verifier", "")
            if b64(hashlib.sha256(verifier.encode()).digest()) != entry["challenge"]:
                return httpx2.Response(400, json={"error": "invalid_grant", "error_description": "PKCE"})
            token = self.id_token(entry["nonce"], entry["user"])
            return httpx2.Response(200, json={"id_token": token, "access_token": "unused", "token_type": "Bearer"})
        return httpx2.Response(404)


class Outbound:
    """Everything the broker sends out. ``fail`` makes one host raise or answer an error."""

    def __init__(self, idp: FakeIdp):
        self.idp = idp
        self.telegram: list[dict] = []  # sendMessage bodies
        self.telegram_calls: list[tuple[str, dict]] = []  # every Bot API call: (method, body)
        self.slack: list[dict] = []  # incoming-webhook bodies
        self.slack_responses: list[tuple[str, dict]] = []  # posts to an interaction's response_url
        self.requests: list[httpx2.Request] = []
        self.fail: dict[str, object] = {}  # host -> Exception class or int status

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        host = request.url.host
        how = self.fail.get(host)
        if isinstance(how, type):
            # Real transports put the full URL, secret included, in the message.
            raise how(f"connection to {request.url} failed", request=request)
        if how == "not ok":  # Telegram's way of saying no to a well-formed request
            return httpx2.Response(200, json={"ok": False, "error_code": 400, "description": "chat not found"})
        if isinstance(how, int):
            return httpx2.Response(how, json={"ok": False, "description": f"error for {request.url}"})
        if host == "api.telegram.org":
            prefix, _, method = request.url.path.rpartition("/")
            assert prefix == f"/bot{BOT_TOKEN}"
            body = json.loads(request.content)
            self.telegram_calls.append((method, body))
            if method == "sendMessage":
                self.telegram.append(body)
                return httpx2.Response(200, json={"ok": True, "result": {"message_id": len(self.telegram)}})
            return httpx2.Response(200, json={"ok": True, "result": True})
        if host == "hooks.slack.com":
            if str(request.url) == SLACK_URL:
                self.slack.append(json.loads(request.content))
            else:
                assert request.url.path.startswith("/actions/")
                self.slack_responses.append((str(request.url), json.loads(request.content)))
            return httpx2.Response(200, text="ok")
        if host == "idp.example":
            return self.idp.handle(request)
        return httpx2.Response(404)

    def links(self, which: str = "approve") -> dict[str, list[str]]:
        """Full URLs behind the Approve (or Deny) button, by channel, in the order they were sent."""
        i = {"approve": 0, "deny": 1}[which]
        out = {"telegram": [], "slack": []}
        for m in self.telegram:
            if "reply_markup" in m:
                b = m["reply_markup"]["inline_keyboard"][0][i]
                if "url" in b:
                    out["telegram"].append(b["url"])
            else:
                label = "Approve: " if which == "approve" else "Deny: "
                out["telegram"].append(html.unescape(m["text"].split(label, 1)[1].split("\n", 1)[0].strip()))
        for m in self.slack:
            b = m["blocks"][1]["elements"][i]
            if "url" in b:
                out["slack"].append(b["url"])
        return out

    def tokens(self, which: str = "approve") -> list[str]:
        return [TOKEN_IN_URL.search(u).group(1) for urls in self.links(which).values() for u in urls]


def build(tmp_path, approvals: str = LINKS, approvers: str | None = None, environ=None, base_url: str = PUBLIC):
    """The conftest broker plus an ``approvals:`` section, fake outbound HTTP and a fake clock."""
    text = textwrap.dedent(POLICY)
    if approvers:
        head, _, rest = text.partition("approvers:\n")
        text = head + approvers + rest.split("\n", 1)[1]
    p = tmp_path / "policy.yaml"
    p.write_text(text + "\n" + approvals + "\n")
    clock = Clock()
    policy = load(p)
    jb = JwtBackend.generate(clock=clock)
    audit = AuditLog(tmp_path / "audit.jsonl", clock=clock)
    store = Store(":memory:", clock=clock)
    idp = FakeIdp(clock)
    out = Outbound(idp)
    http = httpx2.Client(transport=httpx2.MockTransport(out.handler))
    app = create_app(
        policy,
        store,
        audit,
        jb,
        FakeSts(),
        clock=clock,
        approval_window=900,
        run_async=lambda fn: fn(),
        outbound_http=http,
        environ=ENV if environ is None else environ,
    )

    class Env:
        pass

    e = Env()
    e.app, e.clock, e.jwt, e.audit, e.store, e.policy, e.policy_path = app, clock, jb, audit, store, policy, p
    e.out, e.idp, e.signer = out, idp, Signer(jb.private_key, clock)
    e.new_client = lambda: TestClient(app, base_url=base_url, follow_redirects=False)
    e.client = e.new_client()  # the approver's browser (keeps cookies)
    e.api = TestClient(app)  # agents and API-key approvers
    e.agent = lambda name="reporter": {"X-Agent-Key": KEYS[name]}
    e.approver = {"X-Approver-Key": KEYS["tim"]}

    def ask(why="send the reply", resource="s3://acme-data/outbox/reply-42.json", who="reporter"):
        return e.api.post(
            "/v1/grants",
            headers=e.agent(who),
            json={"action": "write", "resource": resource, "ttl_seconds": 600, "justification": why},
        )

    def pending(why="send the reply", n=0, which="approve"):
        """Ask for something that needs approval; return (grant id, {channel: path of its Approve link}).

        ``e.deny_paths`` then holds the paths behind the Deny buttons of the same messages."""
        before = {k: len(v) for k, v in out.links().items()}
        r = ask(why, resource=f"s3://acme-data/outbox/reply-{n}.json")
        assert r.status_code == 202, r.text

        def new(w):
            return {k: urlsplit(v[before[k]]).path for k, v in out.links(w).items() if len(v) > before[k]}

        e.deny_paths = new("deny")
        return r.json()["grant"]["id"], new(which)

    def sign_in(client=None, link_path=None):
        """Drive the whole sign-in in one browser. Returns the final response of the callback."""
        client = client or e.client
        start = client.get(f"{link_path}/login")
        assert start.status_code == 302, start.text
        back = urlsplit(idp.authorize(start.headers["location"]))
        return client.get(f"{back.path}?{back.query}")

    e.ask, e.pending, e.sign_in = ask, pending, sign_in
    e.records = lambda: [json.loads(x) for x in audit.path.read_text().splitlines()]
    e.events = lambda: [r["event"] for r in e.records()]
    e.state = lambda gid: store.get(gid).state
    return e


def csrf_of(page: str) -> str:
    return html.unescape(re.search(r'name="csrf" value="([^"]+)"', page).group(1))
