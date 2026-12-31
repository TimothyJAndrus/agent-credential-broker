"""Approver sign-in against a real OpenID Connect provider: Dex, in Docker, on this machine.

    ACB_OIDC_LIVE=1 pytest tests/test_oidc_live.py -v

Skipped unless ACB_OIDC_LIVE=1. Needs Docker. Each run writes a fresh Dex config with a
random client secret and random passwords, starts ``ghcr.io/dexidp/dex`` on a free loopback
port, and runs the broker under uvicorn on another. Every HTTP request here is real: the
"browser" is an HTTP client that follows the same redirects a browser would, fills in Dex's
own login form, and posts the broker's decision form with the CSRF token from the page.

Dex signs ID tokens with RS256 keys it generates at start-up, so nothing here can mint a
token the broker would accept; the only way in is the real sign-in.
"""

import base64
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import textwrap
import threading
import time
from html import unescape
from urllib.parse import parse_qs, urljoin, urlsplit

import pytest

pytestmark = [
    pytest.mark.oidc_live,
    pytest.mark.skipif(os.environ.get("ACB_OIDC_LIVE") != "1", reason="set ACB_OIDC_LIVE=1 (needs Docker)"),
]

DEX_IMAGE = os.environ.get("ACB_DEX_IMAGE", "ghcr.io/dexidp/dex:v2.46.1")
CLIENT_ID = "acb-approvals"
APPROVER = "approver@example.com"
STRANGER = "stranger@example.com"
APPROVER_ID = "08a8684b-db88-4b73-90a9-3cd1661f5466"
STRANGER_ID = "41331323-6f44-45e6-b3b9-2c4b60c02be5"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def dex_sub(user_id: str, connector: str) -> str:
    """Dex's ``sub``: the protobuf {1: user id, 2: connector id}, base64url without padding."""
    msg = b"\x0a" + bytes([len(user_id)]) + user_id.encode() + b"\x12" + bytes([len(connector)]) + connector.encode()
    return base64.urlsafe_b64encode(msg).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def dex(tmp_path_factory):
    import bcrypt
    import httpx2

    docker = shutil.which("docker")
    if docker is None:
        pytest.fail("ACB_OIDC_LIVE=1 but docker is not on PATH")
    d = tmp_path_factory.mktemp("dex")
    port, broker_port = free_port(), free_port()
    issuer = f"http://127.0.0.1:{port}/dex"
    secret = secrets.token_urlsafe(24)
    pw = {APPROVER: secrets.token_urlsafe(12), STRANGER: secrets.token_urlsafe(12)}

    def h(p):
        return bcrypt.hashpw(p.encode(), bcrypt.gensalt(rounds=10)).decode()

    (d / "config.yaml").write_text(
        textwrap.dedent(f"""\
        issuer: {issuer}
        storage: {{type: memory}}
        web: {{http: 0.0.0.0:5556}}
        oauth2: {{skipApprovalScreen: true}}
        expiry: {{idTokens: 10m}}
        enablePasswordDB: true
        staticClients:
          - id: {CLIENT_ID}
            name: agent-credential-broker
            secret: {secret}
            redirectURIs: ["http://127.0.0.1:{broker_port}/approve/sso/callback"]
        staticPasswords:
          - {{email: {APPROVER}, hash: "{h(pw[APPROVER])}", username: approver, userID: {APPROVER_ID}}}
          - {{email: {STRANGER}, hash: "{h(pw[STRANGER])}", username: stranger, userID: {STRANGER_ID}}}
        connectors:
          - {{type: mockCallback, id: mock, name: Mock}}
        """)
    )
    (d / "config.yaml").chmod(0o644)
    name = f"acb-dex-test-{secrets.token_hex(4)}"
    subprocess.run(  # noqa: S603 (fixed arguments; the only variables are generated here)
        [
            docker,
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "-p",
            f"127.0.0.1:{port}:5556",
            "-v",
            f"{d}/config.yaml:/etc/dex/acb.yaml:ro",
            DEX_IMAGE,
            "dex",
            "serve",
            "/etc/dex/acb.yaml",
        ],
        check=True,
        capture_output=True,
    )
    try:
        deadline = time.time() + 60
        while True:
            try:
                if httpx2.get(f"{issuer}/.well-known/openid-configuration", timeout=2).status_code == 200:
                    break
            except httpx2.HTTPError:
                pass
            if time.time() > deadline:
                logs = subprocess.run([docker, "logs", name], capture_output=True, text=True)  # noqa: S603
                pytest.fail(f"Dex did not start:\n{logs.stdout}{logs.stderr}")
            time.sleep(0.5)
        yield {"issuer": issuer, "secret": secret, "passwords": pw, "broker_port": broker_port, "container": name}
    finally:
        subprocess.run([docker, "rm", "-f", name], capture_output=True)  # noqa: S603


def run_broker(tmp_path, dex, approvers: str):
    """The broker as a real HTTP server, with the conftest policy plus approver sign-in through Dex."""
    import uvicorn

    from acb.app import create_app
    from acb.audit import AuditLog
    from acb.backends.jwt_backend import JwtBackend
    from acb.policy import load
    from acb.store import Store
    from tests.conftest import POLICY, FakeSts

    public = f"http://127.0.0.1:{dex['broker_port']}"
    text = textwrap.dedent(POLICY)
    head, _, rest = text.partition("approvers:\n")
    text = head + approvers + rest.split("\n", 1)[1]
    text += textwrap.dedent(f"""
        approvals:
          public_url: {public}
          require_sso: true
          sso:
            issuer: {dex["issuer"]}
            client_id: {CLIENT_ID}
            client_secret_env: ACB_LIVE_OIDC_SECRET
            scopes: [openid, email, groups]
        """)
    p = tmp_path / "policy.yaml"
    p.write_text(text)
    policy = load(p)
    audit = AuditLog(tmp_path / "audit.jsonl")
    store = Store(str(tmp_path / "grants.db"))
    app = create_app(
        policy,
        store,
        audit,
        JwtBackend.generate(),
        FakeSts(),
        run_async=lambda fn: fn(),
        environ={"ACB_LIVE_OIDC_SECRET": dex["secret"]},
    )
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=dex["broker_port"], log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    deadline = time.time() + 10
    while not server.started:
        assert time.time() < deadline, "broker did not start"
        time.sleep(0.05)

    class B:
        pass

    b = B()
    b.public, b.app, b.store, b.audit, b.server, b.thread = public, app, store, audit, server, t
    b.records = lambda: [json.loads(x) for x in audit.path.read_text().splitlines()]
    return b


@pytest.fixture
def broker(tmp_path, dex, request):
    b = run_broker(tmp_path, dex, request.param)
    yield b
    b.server.should_exit = True
    b.thread.join(10)


APPROVERS = f"""approvers:
  tim: {{sso: {{email: {APPROVER}}}}}
  authors: {{sso: {{group: authors}}}}
"""
BY_SUB = f"""approvers:
  tim: {{sso: {{sub: {dex_sub(APPROVER_ID, "local")}}}}}
"""


def pending_link(b) -> tuple[str, str]:
    """An agent asks for something that needs approval; return (grant id, link path) as a notifier would send it."""
    import httpx2

    from tests.conftest import KEYS

    r = httpx2.post(
        f"{b.public}/v1/grants",
        headers={"X-Agent-Key": KEYS["reporter"]},
        json={
            "action": "write",
            "resource": "s3://acme-data/outbox/live.json",
            "ttl_seconds": 600,
            "justification": "x",
        },
    )
    assert r.status_code == 202, r.text
    gid = r.json()["grant"]["id"]
    link, _ = b.app.state.approval_links.mint(b.store.get(gid), "live")
    return gid, urlsplit(link).path


def browser():
    import httpx2

    return httpx2.Client(follow_redirects=False, timeout=10)


def sign_in(b, dex, link_path: str, connector: str, email: str | None = None, password: str | None = None):
    """Drive the sign-in as a browser would. Returns the broker's answer on the callback."""
    br = browser()
    start = br.get(f"{b.public}{link_path}/login")
    assert start.status_code == 302, start.text
    url = start.headers["location"]
    assert url.startswith(f"{dex['issuer']}/auth?")
    q = parse_qs(urlsplit(url).query)
    assert q["code_challenge_method"] == ["S256"] and q["state"] and q["nonce"]
    r = br.get(url)
    # Two connectors: Dex shows a chooser. Follow the link for the one we want, as a person would click it.
    if r.status_code == 200:
        hrefs = [unescape(h) for h in re.findall(r'href="([^"]+)"', r.text)]
        pick = next(h for h in hrefs if f"/auth/{connector}" in h)
        r = br.get(urljoin(url, pick))
    for _ in range(10):  # follow Dex's own redirects until it shows a form or sends us back to the broker
        if r.status_code in (302, 303) and not r.headers["location"].startswith(b.public):
            r = br.get(urljoin(str(r.url), r.headers["location"]))
        else:
            break
    if connector == "local":
        assert r.status_code == 200 and 'name="password"' in r.text, r.text[:500]
        action = unescape(re.search(r'<form[^>]*action="([^"]*)"', r.text).group(1)) or str(r.url)
        r = br.post(urljoin(str(r.url), action), data={"login": email, "password": password})
        for _ in range(10):
            if r.status_code in (302, 303) and not r.headers["location"].startswith(b.public):
                r = br.get(urljoin(str(r.url), r.headers["location"]))
            else:
                break
    assert r.status_code in (302, 303), (r.status_code, r.text[:500])
    back = r.headers["location"]
    assert back.startswith(f"{b.public}/approve/sso/callback?code="), back
    done = br.get(back)
    return br, done


def page_csrf(text: str) -> str:
    return unescape(re.search(r'name="csrf" value="([^"]+)"', text).group(1))


@pytest.mark.parametrize("broker", [APPROVERS], indirect=True)
def test_real_password_sign_in_then_approve(broker, dex):
    gid, link = pending_link(broker)
    br, done = sign_in(broker, dex, link, "local", APPROVER, dex["passwords"][APPROVER])
    assert done.status_code == 303 and done.headers["location"] == f"{broker.public}{link}"
    page = br.get(f"{broker.public}{link}")
    assert page.status_code == 200 and "Signed in as <strong>tim</strong>" in page.text
    r = br.post(
        f"{broker.public}{link}",
        data={"decision": "approve", "csrf": page_csrf(page.text), "note": "live Dex"},
        headers={"Origin": broker.public},
    )
    assert r.status_code == 200, r.text
    assert broker.store.get(gid).state == "approved"
    login = next(x for x in broker.records() if x["event"] == "approval.sso_login")
    assert login["email"] == APPROVER and login["sub"] == dex_sub(APPROVER_ID, "local")
    rec = broker.records()[-1]
    assert (rec["event"], rec["by"], rec["user"], rec["auth"]) == ("grant.approved", "tim", APPROVER, "sso")
    # The link is spent.
    again = br.post(f"{broker.public}{link}", data={"decision": "deny", "csrf": page_csrf(page.text)})
    assert again.status_code == 410


@pytest.mark.parametrize("broker", [APPROVERS], indirect=True)
def test_real_user_who_is_not_listed_is_refused(broker, dex):
    gid, link = pending_link(broker)
    br, done = sign_in(broker, dex, link, "local", STRANGER, dex["passwords"][STRANGER])
    assert done.status_code == 403 and "does not list you" in done.text
    assert br.get(f"{broker.public}{link}").status_code == 401
    rec = broker.records()[-1]
    assert rec["event"] == "approval.sso_denied" and rec["email"] == STRANGER
    assert broker.store.get(gid).state == "pending"


@pytest.mark.parametrize("broker", [APPROVERS], indirect=True)
def test_wrong_password_never_reaches_the_broker(broker, dex):
    _, link = pending_link(broker)
    with pytest.raises(AssertionError):
        sign_in(broker, dex, link, "local", APPROVER, "not-the-password")
    assert not any(x["event"].startswith("approval.sso") for x in broker.records())


@pytest.mark.parametrize("broker", [APPROVERS], indirect=True)
def test_real_group_claim_signs_in_under_the_group_approver(broker, dex):
    """Dex's mock connector signs in Kilgore Trout, a verified address and member of the group 'authors'."""
    gid, link = pending_link(broker)
    br, done = sign_in(broker, dex, link, "mock")
    assert done.status_code == 303
    page = br.get(f"{broker.public}{link}")
    assert "Signed in as <strong>authors</strong>" in page.text
    r = br.post(
        f"{broker.public}{link}",
        data={"decision": "deny", "csrf": page_csrf(page.text)},
        headers={"Origin": broker.public},
    )
    assert r.status_code == 200 and broker.store.get(gid).state == "denied"
    rec = broker.records()[-1]
    assert (rec["event"], rec["by"], rec["auth"]) == ("grant.denied_by_human", "authors", "sso")
    assert rec["user"] == "kilgore@kilgore.trout"


@pytest.mark.parametrize("broker", [BY_SUB], indirect=True)
def test_real_sub_claim_matches_exactly(broker, dex):
    _, link = pending_link(broker)
    br, done = sign_in(broker, dex, link, "local", APPROVER, dex["passwords"][APPROVER])
    assert done.status_code == 303
    assert "Signed in as <strong>tim</strong>" in br.get(f"{broker.public}{link}").text
    # Same provider, same password database, another user: no entry for that sub.
    _, link2 = pending_link(broker)
    _, refused = sign_in(broker, dex, link2, "local", STRANGER, dex["passwords"][STRANGER])
    assert refused.status_code == 403


@pytest.mark.parametrize("broker", [APPROVERS], indirect=True)
def test_replayed_callback_is_refused_by_the_broker_and_the_provider(broker, dex):
    _, link = pending_link(broker)
    br, done = sign_in(broker, dex, link, "local", APPROVER, dex["passwords"][APPROVER])
    assert done.status_code == 303
    callback = str(done.request.url)
    replay = br.get(callback)  # same browser, so it may still hold the flow cookie it was given
    assert replay.status_code in (400, 403)


@pytest.mark.parametrize("broker", [APPROVERS], indirect=True)
def test_real_browser_sign_in_then_approve(broker, dex):
    """Headless Chromium through Dex's own pages. Skipped when Playwright is not installed."""
    sync_api = pytest.importorskip("playwright.sync_api")
    gid, link = pending_link(broker)
    with sync_api.sync_playwright() as pw:
        chromium = pw.chromium.launch()
        try:
            page = chromium.new_page()
            page.goto(f"{broker.public}{link}")
            assert "Sign in to review this request" in page.content()
            page.click('a[href$="/login"]')
            page.click('a[href*="/auth/local"]')  # Dex's connector chooser: email and password
            page.fill('input[name="login"]', APPROVER)
            page.fill('input[name="password"]', dex["passwords"][APPROVER])
            page.click('button[type="submit"]')
            page.wait_for_url(f"{broker.public}{link}")
            assert "Signed in as tim." in page.inner_text("body")
            cookies = {c["name"]: c for c in page.context.cookies()}
            assert cookies["acb_approver"]["httpOnly"] and cookies["acb_approver"]["path"] == "/approve"
            page.click("button[value=approve]")
            page.wait_for_load_state()
            assert "Approved." in page.content()
        finally:
            chromium.close()
    assert broker.store.get(gid).state == "approved"
    rec = broker.records()[-1]
    assert (rec["event"], rec["by"], rec["user"]) == ("grant.approved", "tim", APPROVER)


def test_real_id_tokens_with_the_wrong_nonce_or_audience_are_refused(dex):
    """The broker's OIDC client against Dex directly: a genuine Dex token, checked against the wrong values."""
    import httpx2

    from acb.sso import OidcClient, SsoConfig, SsoError

    redirect = f"http://127.0.0.1:{dex['broker_port']}/approve/sso/callback"
    http = httpx2.Client(timeout=10)
    env = {"S": dex["secret"]}
    good = OidcClient(SsoConfig(dex["issuer"], CLIENT_ID, "S", ("openid", "email")), redirect, http, env)

    def code_for(client, nonce, verifier):
        br = browser()
        r = br.get(client.authorize_url("st-" + secrets.token_hex(8), nonce, verifier))
        hrefs = [unescape(h) for h in re.findall(r'href="([^"]+)"', r.text)]
        r = br.get(urljoin(str(r.url), next(h for h in hrefs if "/auth/mock" in h)))
        while not r.headers["location"].startswith(redirect):
            r = br.get(urljoin(str(r.url), r.headers["location"]))
        return parse_qs(urlsplit(r.headers["location"]).query)["code"][0]

    verifier = secrets.token_urlsafe(48)
    claims = good.exchange(code_for(good, "n-right-0123456789", verifier), verifier, "n-right-0123456789")
    assert claims["iss"] == dex["issuer"] and claims["aud"] == CLIENT_ID and claims["email_verified"] is True

    with pytest.raises(SsoError, match="nonce mismatch"):
        good.exchange(code_for(good, "n-one-0123456789", verifier), verifier, "n-another-0123456789")
    with pytest.raises(SsoError, match="refused the sign-in code"):  # PKCE: Dex checks the verifier
        good.exchange(code_for(good, "n-x-0123456789", verifier), secrets.token_urlsafe(48), "n-x-0123456789")

    # A broker configured with another client id: Dex refuses the code, so no token for us to misread.
    other = OidcClient(SsoConfig(dex["issuer"], "someone-else", "S", ("openid",)), redirect, http, env)
    with pytest.raises(SsoError):
        other.exchange(code_for(good, "n-y-0123456789", verifier), verifier, "n-y-0123456789")

    # A genuine Dex token presented to a verifier expecting another audience.
    token_claims = {}

    class Grab(OidcClient):
        def verify_id_token(self, token, nonce):
            token_claims["raw"] = token
            return super().verify_id_token(token, nonce)

    grab = Grab(good.cfg, redirect, http, env)
    grab.exchange(code_for(grab, "n-z-0123456789", verifier), verifier, "n-z-0123456789")
    wrong_aud = OidcClient(SsoConfig(dex["issuer"], "another-client", "S"), redirect, http, env)
    with pytest.raises(SsoError, match="InvalidAudienceError"):
        wrong_aud.verify_id_token(token_claims["raw"], "n-z-0123456789")
    # Re-signed with our own key under Dex's kid: the signature check refuses it.
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    payload = jwt.decode(token_claims["raw"], options={"verify_signature": False})
    kid = jwt.get_unverified_header(token_claims["raw"])["kid"]
    forged = jwt.encode(payload, rsa.generate_private_key(public_exponent=65537, key_size=2048), "RS256", {"kid": kid})
    with pytest.raises(SsoError, match="InvalidSignatureError"):
        good.verify_id_token(forged, "n-z-0123456789")
    # Expired: the same genuine token, checked by a broker whose clock is 11 minutes later.
    late = OidcClient(good.cfg, redirect, http, env, clock=lambda: time.time() + 660)
    with pytest.raises(SsoError, match="expired"):
        late.verify_id_token(token_claims["raw"], "n-z-0123456789")
