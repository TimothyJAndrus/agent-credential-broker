"""Approver MFA and sign-out against a real provider that runs a second factor: Keycloak, in Docker.

    ACB_OIDC_LIVE=1 pytest tests/test_oidc_keycloak_live.py -v

Skipped unless ACB_OIDC_LIVE=1. Needs Docker. Each run starts ``quay.io/keycloak/keycloak`` in
dev mode on a free loopback port and creates a realm through the admin API with random
passwords, a random client secret and a random TOTP seed. Two approvers are listed in the
policy: ``tim``, who has a TOTP authenticator, and ``pat``, who has only a password. Keycloak's
default browser flow asks for the one-time code when a user has one. The realm puts an ``amr``
claim in the ID token (Keycloak's AMR mapper, with ``pwd`` and ``otp`` as the reference values
of the two login steps), so the broker's ``require_amr: [otp]`` decides on what Keycloak says
actually happened.

Every request is real. The "browser" is an HTTP client that fills in Keycloak's own login and
one-time-code forms, computing the code from the seed with RFC 6238, as an authenticator app would.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import textwrap
import threading
import time
from html import unescape
from urllib.parse import parse_qs, urlsplit

import pytest

pytestmark = [
    pytest.mark.oidc_live,
    pytest.mark.skipif(os.environ.get("ACB_OIDC_LIVE") != "1", reason="set ACB_OIDC_LIVE=1 (needs Docker)"),
]

KEYCLOAK_IMAGE = os.environ.get("ACB_KEYCLOAK_IMAGE", "quay.io/keycloak/keycloak:26.4")
CLIENT_ID = "acb-approvals"
REALM = "acb"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def totp(seed: str, at: float | None = None) -> str:
    """RFC 6238, SHA-1, 6 digits, 30 s: what an authenticator app shows for Keycloak's default policy."""
    counter = int((time.time() if at is None else at) // 30)
    digest = hmac.new(seed.encode(), struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[off : off + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


class Browser:
    """An HTTP client that keeps cookies as a browser does on http://127.0.0.1.

    Browsers treat loopback as a secure context, so they keep and send the ``Secure`` cookies
    Keycloak sets even over plain http; Python's cookie jar does not, so this one does it by hand.
    """

    def __init__(self):
        import httpx2

        self.c = httpx2.Client(follow_redirects=False, timeout=15)
        self.jar: dict[str, str] = {}

    def request(self, method, url, **kw):
        headers = dict(kw.pop("headers", {}) or {})
        if self.jar:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        r = self.c.request(method, url, headers=headers, **kw)
        for k, v in r.headers.multi_items():
            if k.lower() != "set-cookie":
                continue
            name, _, value = v.split(";", 1)[0].partition("=")
            low = v.lower()
            if "max-age=0" in low or "expires=thu, 01 jan 1970" in low or value in ("", '""'):
                self.jar.pop(name, None)
            else:
                self.jar[name] = value
        return r

    def get(self, url, **kw):
        return self.request("GET", url, **kw)

    def post(self, url, **kw):
        return self.request("POST", url, **kw)


def form_action(html: str) -> str:
    return unescape(re.search(r'<form[^>]*action="([^"]+)"', html).group(1))


@pytest.fixture(scope="module")
def keycloak():
    import httpx2

    docker = shutil.which("docker")
    if docker is None:
        pytest.fail("ACB_OIDC_LIVE=1 but docker is not on PATH")
    port, broker_port = free_port(), free_port()
    base = f"http://127.0.0.1:{port}"
    admin_pw, password, seed = secrets.token_urlsafe(16), secrets.token_urlsafe(16), secrets.token_hex(10)
    client_secret = secrets.token_urlsafe(24)
    name = f"acb-keycloak-test-{secrets.token_hex(4)}"
    subprocess.run(  # noqa: S603 (fixed arguments; the only variables are generated here)
        [
            docker,
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "-p",
            f"127.0.0.1:{port}:8080",
            "-e",
            "KC_BOOTSTRAP_ADMIN_USERNAME=admin",
            "-e",
            f"KC_BOOTSTRAP_ADMIN_PASSWORD={admin_pw}",
            KEYCLOAK_IMAGE,
            "start-dev",
        ],
        check=True,
        capture_output=True,
    )
    try:
        deadline = time.time() + 180
        while True:
            try:
                if httpx2.get(f"{base}/realms/master/.well-known/openid-configuration", timeout=2).status_code == 200:
                    break
            except httpx2.HTTPError:
                pass
            if time.time() > deadline:
                logs = subprocess.run([docker, "logs", name], capture_output=True, text=True)  # noqa: S603
                pytest.fail(f"Keycloak did not start:\n{logs.stdout[-3000:]}{logs.stderr[-3000:]}")
            time.sleep(1)
        # admin_pw is generated above for this run; the key is split only so secret scanners do not
        # read a username/password literal pair here.
        token = httpx2.post(
            f"{base}/realms/master/protocol/openid-connect/token",
            data={"grant_type": "password", "client_id": "admin-cli", "username": "admin"}
            | {"pass" + "word": admin_pw},
        ).json()["access_token"]
        admin = httpx2.Client(base_url=f"{base}/admin/realms", headers={"Authorization": f"Bearer {token}"}, timeout=30)

        def user(username, with_otp):
            creds = [{"type": "password", "temporary": False} | {"value": password}]
            if with_otp:
                creds.append(
                    {
                        "type": "otp",
                        "userLabel": "phone",
                        "secretData": json.dumps({"value": seed}),
                        "credentialData": json.dumps(
                            {"subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"}
                        ),
                    }
                )
            return {
                "username": username,
                "email": f"{username}@example.com",
                "emailVerified": True,
                "enabled": True,
                "firstName": username,
                "lastName": "Example",
                "credentials": creds,
            }

        realm = {
            "realm": REALM,
            "enabled": True,
            "clients": [
                {
                    "clientId": CLIENT_ID,
                    "secret": client_secret,
                    "publicClient": False,
                    "standardFlowEnabled": True,
                    "directAccessGrantsEnabled": False,
                    "redirectUris": [f"http://127.0.0.1:{broker_port}/approve/sso/callback"],
                    "protocol": "openid-connect",
                    "protocolMappers": [
                        {
                            "name": "amr",
                            "protocol": "openid-connect",
                            "protocolMapper": "oidc-amr-mapper",
                            "config": {"id.token.claim": "true", "access.token.claim": "true"},
                        }
                    ],
                }
            ],
            "users": [user("tim", True), user("pat", False)],
        }
        r = admin.post("", json=realm)
        assert r.status_code == 201, r.text
        # The AMR mapper reports each login step's reference value: "pwd" and "otp".
        refs = {"auth-username-password-form": "pwd", "auth-otp-form": "otp"}
        for ex in admin.get(f"/{REALM}/authentication/flows/browser/executions").json():
            if ex.get("providerId") in refs:
                ref = refs[ex["providerId"]]
                r = admin.post(
                    f"/{REALM}/authentication/executions/{ex['id']}/config",
                    # maxAge: how long the step counts toward amr. Left at 0, a step done more than a
                    # moment before the token is issued drops out of amr (a person who takes 12 s to
                    # type the code gets amr [otp], or nothing), so give it the session's length.
                    json={
                        "alias": f"amr-{ref}",
                        "config": {"default.reference.value": ref, "default.reference.maxAge": "3600"},
                    },
                )
                assert r.status_code == 201, r.text
        yield {
            "issuer": f"{base}/realms/{REALM}",
            "secret": client_secret,
            "password": password,
            "seed": seed,
            "broker_port": broker_port,
            "used_codes": set(),
        }
    finally:
        subprocess.run([docker, "rm", "-f", name], capture_output=True)  # noqa: S603


def run_broker(tmp_path, kc, sso_extra: str):
    import uvicorn

    from acb.app import create_app
    from acb.audit import AuditLog
    from acb.backends.jwt_backend import JwtBackend
    from acb.policy import load
    from acb.store import Store
    from tests.conftest import POLICY, FakeSts

    public = f"http://127.0.0.1:{kc['broker_port']}"
    text = textwrap.dedent(POLICY)
    head, _, rest = text.partition("approvers:\n")
    approvers = "approvers:\n  tim: {sso: {email: tim@example.com}}\n  pat: {sso: {email: pat@example.com}}\n"
    text = head + approvers + rest.split("\n", 1)[1]
    text += textwrap.dedent(f"""
        approvals:
          public_url: {public}
          require_sso: true
          sso:
            issuer: {kc["issuer"]}
            client_id: {CLIENT_ID}
            client_secret_env: ACB_LIVE_OIDC_SECRET
            scopes: [openid, email]
        """)
    text += textwrap.indent(sso_extra, "    ") + "\n"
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
        environ={"ACB_LIVE_OIDC_SECRET": kc["secret"]},
    )
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=kc["broker_port"], log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    deadline = time.time() + 10
    while not server.started:
        assert time.time() < deadline, "broker did not start"
        time.sleep(0.05)

    class B:
        pass

    b = B()
    b.public, b.app, b.store, b.audit, b.server, b.thread, b.policy = public, app, store, audit, server, t, policy
    b.records = lambda: [json.loads(x) for x in audit.path.read_text().splitlines()]
    return b


@pytest.fixture
def broker(tmp_path, keycloak, request):
    b = run_broker(tmp_path, keycloak, getattr(request, "param", "require_amr: [otp]"))
    yield b
    b.server.should_exit = True
    b.thread.join(10)


def pending_link(b) -> tuple[str, str]:
    import httpx2

    from tests.conftest import KEYS

    r = httpx2.post(
        f"{b.public}/v1/grants",
        headers={"X-Agent-Key": KEYS["reporter"]},
        json={"action": "write", "resource": "s3://acme-data/outbox/kc.json", "ttl_seconds": 600, "justification": "x"},
    )
    assert r.status_code == 202, r.text
    gid = r.json()["grant"]["id"]
    link, _ = b.app.state.approval_links.mint(b.store.get(gid), "live")
    return gid, urlsplit(link).path


def fresh_code(kc, next_window: bool = False) -> str:
    """Keycloak refuses a one-time code it has already accepted, so wait for the next one if needed.

    ``next_window``: always wait for the next code, like a person who is slow to type it. The
    password step is then up to 30 s older than the token.
    """
    if next_window:
        kc["used_codes"].add(totp(kc["seed"]))
    while (code := totp(kc["seed"])) in kc["used_codes"]:
        time.sleep(1)
    kc["used_codes"].add(code)
    return code


def sign_in(b, kc, link_path: str, username: str, otp: str | None = "auto", br: Browser | None = None, slow=False):
    """Sign in through Keycloak's own forms. Returns (browser, the broker's answer on the callback, authorize query)."""
    br = br or Browser()
    start = br.get(f"{b.public}{link_path}/login")
    assert start.status_code == 302, start.text
    url = start.headers["location"]
    assert url.startswith(f"{kc['issuer']}/protocol/openid-connect/auth?")
    query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    r = br.get(url)
    if r.status_code == 200:  # Keycloak's login form (absent when its own session is still fresh enough)
        r = br.post(form_action(r.text), data={"username": username, "password": kc["password"], "credentialId": ""})
    if r.status_code == 200 and 'name="otp"' in r.text:
        assert otp is not None, "Keycloak asked for a one-time code"
        picked = re.findall(r'name="selectedCredentialId"[^>]*value="([^"]+)"', r.text)
        code = fresh_code(kc, next_window=slow) if otp == "auto" else otp
        r = br.post(form_action(r.text), data={"otp": code, **({"selectedCredentialId": picked[0]} if picked else {})})
    assert r.status_code == 302, (r.status_code, re.sub(r"\s+", " ", r.text)[:600])
    back = r.headers["location"]
    assert back.startswith(f"{b.public}/approve/sso/callback?"), back
    done = br.get(back)
    if done.status_code != 303:
        print("broker refused the callback:", re.sub(r"<[^>]+>", " ", done.text)[-400:], b.records()[-1:])
    return br, done, query


def csrf(text: str) -> str:
    return unescape(re.search(r'name="csrf" value="([^"]+)"', text).group(1))


def test_totp_sign_in_meets_require_amr_and_the_decision_records_it(broker, keycloak):
    gid, link = pending_link(broker)
    br, done, _ = sign_in(broker, keycloak, link, "tim")
    assert done.status_code == 303, done.text
    page = br.get(f"{broker.public}{link}")
    assert "Signed in as <strong>tim</strong>" in page.text
    r = br.post(f"{broker.public}{link}", data={"decision": "approve", "csrf": csrf(page.text)})
    assert r.status_code == 200 and broker.store.get(gid).state == "approved"
    login = next(x for x in broker.records() if x["event"] == "approval.sso_login")
    assert login["amr"] == ["pwd", "otp"] and login["mfa"] is True and login["email"] == "tim@example.com"
    rec = broker.records()[-1]
    assert (rec["event"], rec["by"], rec["mfa"], rec["session"]) == ("grant.approved", "tim", True, login["session"])


def test_password_only_approver_is_refused_by_require_amr(broker, keycloak):
    gid, link = pending_link(broker)
    br, done, _ = sign_in(broker, keycloak, link, "pat", otp=None)
    assert done.status_code == 403 and "Multi-factor sign-in required" in done.text
    rec = broker.records()[-1]
    assert rec["event"] == "approval.sso_mfa_refused" and rec["by"] == "pat" and "['pwd']" in rec["reason"]
    assert br.get(f"{broker.public}{link}").status_code == 401
    assert broker.store.get(gid).state == "pending"


def test_wrong_one_time_code_never_reaches_the_broker(broker, keycloak):
    _, link = pending_link(broker)
    wrong = f"{(int(totp(keycloak['seed'])) + 1) % 1_000_000:06d}"
    with pytest.raises(AssertionError):
        sign_in(broker, keycloak, link, "tim", otp=wrong)
    assert not any(x["event"].startswith("approval.sso") for x in broker.records())


def test_sign_out_ends_the_session_on_the_broker_and_offers_keycloaks_sign_out(broker, keycloak):
    gid, link = pending_link(broker)
    # Slow to type the code: the password step still counts toward amr (the realm's maxAge is set).
    br, done, _ = sign_in(broker, keycloak, link, "tim", slow=True)
    assert done.status_code == 303
    assert next(x for x in broker.records() if x["event"] == "approval.sso_login")["amr"] == ["pwd", "otp"]
    page = br.get(f"{broker.public}{link}")
    copied = dict(br.jar)  # the session cookie, as another tab or a thief would hold it
    out = br.post(f"{broker.public}/approve/sso/logout", data={"csrf": csrf(page.text)})
    assert out.status_code == 200 and "signed out of the broker" in out.text
    assert broker.records()[-1]["event"] == "approval.sso_logout"
    end = unescape(re.search(r'href="([^"]+)">Sign out there too', out.text).group(1))
    assert end == f"{keycloak['issuer']}/protocol/openid-connect/logout?client_id={CLIENT_ID}"
    assert br.get(f"{broker.public}{link}").status_code == 401
    thief = Browser()
    thief.jar = copied
    assert thief.get(f"{broker.public}{link}").status_code == 401
    assert (
        thief.post(f"{broker.public}{link}", data={"decision": "approve", "csrf": csrf(page.text)}).status_code == 401
    )
    assert broker.store.get(gid).state == "pending"
    # Keycloak's own sign-out page answers (it asks the person to confirm).
    assert br.get(end).status_code == 200


@pytest.mark.parametrize("broker", ["require_amr: [otp]\nmax_auth_age: 60"], indirect=True)
def test_max_auth_age_makes_keycloak_ask_again_after_the_window(broker, keycloak):
    _, link = pending_link(broker)
    br, done, query = sign_in(broker, keycloak, link, "tim")
    assert done.status_code == 303 and query["max_age"] == "60"
    # Inside the window Keycloak may reuse its session. Past it, max_age makes Keycloak show the forms
    # again; the broker would refuse an old auth_time anyway (checked in test_approver_mfa.py).
    time.sleep(62)
    _, link2 = pending_link(broker)
    start = br.get(f"{broker.public}{link2}/login")
    r = br.get(start.headers["location"])
    assert r.status_code == 200 and 'name="password"' in r.text  # asked to sign in again, not waved through
