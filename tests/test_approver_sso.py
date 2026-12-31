"""Approver sign-in (OIDC code flow with PKCE), written as attacks.

With ``approvals.require_sso: true`` a link alone decides nothing: the person must sign in
and be a named approver. The provider here is an in-process fake that signs real ID tokens
and checks PKCE the way a real one does.
"""

import base64
import logging
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from acb.approvals import FLOW_AUD, FLOW_COOKIE, LINK_AUD, SESSION_AUD, SESSION_COOKIE
from acb.policy import PolicyError, load
from acb.sso import match_approver
from tests.approval_fakes import CLIENT_ID, CLIENT_SECRET, ISSUER, LINKS, PUBLIC, SSO, SSO_APPROVERS, build, csrf_of
from tests.conftest import KEYS

HOST = urlsplit(PUBLIC).hostname

# Shaped like the real header (base64 of a JSON object), built here so no secret-looking literal is committed.
FAKE_AWS_AUTH = base64.b64encode(b'{"region": "us-west-2", "headers": {}}').decode()


@pytest.fixture
def sso(tmp_path):
    return build(tmp_path, SSO, approvers=SSO_APPROVERS)


def decide(env, path, decision="approve", client=None, **form):
    return (client or env.client).post(path, data={"decision": decision, **form})


def signed_in_page(env, path, client=None):
    r = (client or env.client).get(path)
    assert r.status_code == 200, r.text
    return r.text


def set_cookie(client, name, value):
    client.cookies.set(name, value, domain=HOST, path="/approve")


def cookie_line(resp, name) -> str:
    return next(v for k, v in resp.headers.multi_items() if k == "set-cookie" and v.startswith(name + "="))


# ---------- the working path ----------


def test_signed_in_approver_decides_and_is_recorded_by_name(sso):
    gid, paths = sso.pending(why="customer asked for a copy")
    link = paths["telegram"]
    # Before sign-in the page shows nothing about the request, only a sign-in link.
    first = sso.client.get(link)
    assert first.status_code == 401 and f'href="{link}/login"' in first.text
    assert "customer asked" not in first.text and "reporter" not in first.text and "<form" not in first.text

    start = sso.client.get(f"{link}/login")
    assert start.status_code == 302 and start.headers["location"].startswith(f"{ISSUER}/authorize?")
    flow = cookie_line(start, FLOW_COOKIE)
    assert "HttpOnly" in flow and "SameSite=lax" in flow and "Secure" in flow and "Path=/approve" in flow

    back = urlsplit(sso.idp.authorize(start.headers["location"]))  # asserts PKCE S256, state, nonce, redirect_uri
    done = sso.client.get(f"{back.path}?{back.query}")
    assert done.status_code == 303 and done.headers["location"] == f"{PUBLIC}{link}"
    session = cookie_line(done, SESSION_COOKIE)
    assert "HttpOnly" in session and "SameSite=lax" in session and "Secure" in session and "Max-Age=600" in session
    assert sso.state(gid) == "pending"  # signing in decides nothing

    page = signed_in_page(sso, link)
    assert "Signed in as <strong>tim</strong>" in page and "customer asked for a copy" in page
    r = decide(sso, link, csrf=csrf_of(page), note="ticket 4411")
    assert r.status_code == 200 and sso.store.get(gid).decided_by == "tim"
    rec = sso.records()[-1]
    assert (rec["event"], rec["by"], rec["auth"], rec["via"]) == ("grant.approved", "tim", "sso", "link:telegram")
    assert rec["note"] == "ticket 4411" and sso.events().count("approval.sso_login") == 1
    assert sso.api.post(f"/v1/grants/{gid}/credentials", headers=sso.agent()).status_code == 200
    assert sso.audit.verify()[0]


def test_a_different_approver_is_recorded_under_their_own_name(sso):
    """ana has no API key at all; she is matched by ``sub``. Her decision must not be attributed to tim."""
    gid, _ = sso.pending()
    paths = sso.deny_paths
    sso.idp.user = {"sub": "idp-user-ana", "email": "ana@elsewhere.example", "email_verified": True}
    assert sso.sign_in(link_path=paths["slack"]).status_code == 303
    page = signed_in_page(sso, paths["slack"])
    assert "Signed in as <strong>ana</strong>" in page
    assert decide(sso, paths["slack"], "deny", csrf=csrf_of(page)).status_code == 200
    rec = sso.records()[-1]
    assert (rec["event"], rec["by"], rec["via"]) == ("grant.denied_by_human", "ana", "link:slack")
    assert sso.store.get(gid).decided_by == "ana"
    login = next(r for r in sso.records() if r["event"] == "approval.sso_login")
    assert login["by"] == "ana" and login["sub"] == "idp-user-ana"
    assert sso.api.post(f"/v1/approvals/{gid}/approve", headers={"X-Approver-Key": ""}).status_code == 401


def test_cookie_is_not_marked_secure_only_on_a_loopback_http_broker(tmp_path):
    local = SSO.replace(PUBLIC, "http://127.0.0.1:8791")
    env = build(tmp_path, local, approvers=SSO_APPROVERS, base_url="http://127.0.0.1:8791")
    _, paths = env.pending()
    assert "Approve: http://127.0.0.1:8791/approve/" in env.out.telegram[0]["text"]  # no buttons for loopback
    assert "Deny: http://127.0.0.1:8791/approve/" in env.out.telegram[0]["text"]
    start = env.client.get(f"{paths['telegram']}/login")
    assert start.status_code == 302 and "Secure" not in cookie_line(start, FLOW_COOKIE)
    with pytest.raises(PolicyError, match="must be https"):
        build(tmp_path, SSO.replace(PUBLIC, "http://broker.example"), approvers=SSO_APPROVERS)


# ---------- who may decide ----------


def test_link_without_sign_in_decides_nothing(sso):
    gid, paths = sso.pending()
    for extra in ({}, {"csrf": "guess"}, {"csrf": ""}):
        r = decide(sso, paths["telegram"], **extra)
        assert r.status_code == 401
    assert sso.state(gid) == "pending" and sso.events()[-1] == "approval.link_rejected"
    assert sso.records()[-1]["reason"] == "not signed in"
    # The refused attempts did not use the link up: the real approver can still decide with it.
    sso.sign_in(link_path=paths["telegram"])
    assert decide(sso, paths["telegram"], csrf=csrf_of(signed_in_page(sso, paths["telegram"]))).status_code == 200


@pytest.mark.parametrize(
    "user",
    [
        {"sub": "idp-user-mallory", "email": "mallory@example.com", "email_verified": True},
        {"sub": "idp-user-mallory", "email": "tim@example.com", "email_verified": False},  # unverified address
        {"sub": "idp-user-mallory", "email": "tim@example.com", "email_verified": "true"},  # a string is not True
        {"sub": "idp-user-mallory", "email": "tim@example.com"},
        {"sub": "idp-user-mallory", "email": "Tim@example.com", "email_verified": True},  # not an exact match
        {"sub": "idp-user-mallory", "email": "tim@example.com.evil.example", "email_verified": True},
        {"sub": "tim@example.com", "email": "x@evil.example", "email_verified": True},  # tim's email in another claim
        {"sub": "idp-user-ana ", "email": "idp-user-ana", "email_verified": True},  # ana's sub, in the wrong places
        {"sub": "reporter", "email": "reporter", "email_verified": True},  # an agent's name
    ],
)
def test_signed_in_user_who_is_not_an_approver_gets_403_and_an_audit_line(sso, user):
    gid, paths = sso.pending()
    sso.idp.user = user
    r = sso.sign_in(link_path=paths["telegram"])
    assert r.status_code == 403 and "set-cookie" in r.headers and SESSION_COOKIE + "=" not in str(r.headers.raw)
    rec = sso.records()[-1]
    assert rec["event"] == "approval.sso_denied" and rec["sub"] == user["sub"] and rec["email"] == user["email"]
    assert sso.client.get(paths["telegram"]).status_code == 401
    assert decide(sso, paths["telegram"]).status_code == 401 and sso.state(gid) == "pending"


def test_match_is_exact_and_needs_a_verified_email():
    ids = (("tim", "email", "tim@example.com"), ("ana", "sub", "u-ana"))
    assert match_approver({"email": "tim@example.com", "email_verified": True, "sub": "x"}, ids) == "tim"
    assert match_approver({"email": "tim@example.com", "sub": "u-ana"}, ids) == "ana"  # sub needs no email
    assert match_approver({"email": ["tim@example.com"], "email_verified": True}, ids) is None
    assert match_approver({"email": "tim@example.com", "email_verified": 1}, ids) is None
    assert match_approver({"sub": "u-ana2"}, ids) is None and match_approver({}, ids) is None


def test_forged_and_borrowed_session_cookies_are_refused(sso):
    """Every token here is well-formed; none was issued as a session for a current approver."""
    gid, paths = sso.pending()
    link_token = paths["telegram"].rsplit("/", 1)[1]
    cred = sso.api.post(
        "/v1/grants",
        headers=sso.agent(),
        json={"action": "read", "resource": "s3://acme-data/reports/q3.csv", "justification": "x"},
    ).json()["credentials"]["token"]
    claims = {"iss": "agent-credential-broker", "aud": SESSION_AUD, "sub": "tim", "csrf": "c", "exp": sso.clock.t + 600}
    forged = {
        "signed with the attacker's key": jwt.encode(claims, Ed25519PrivateKey.generate(), algorithm="EdDSA"),
        "alg none": jwt.encode(claims, key=None, algorithm="none"),
        "the approval link itself": link_token,
        "the agent's own broker-signed credential": cred,
        "a sign-in flow cookie": sso.signer.sign(FLOW_AUD, sso.clock.t + 600, state="s", link="l", sub="tim", csrf="c"),
        "an approval-audience token naming tim": sso.signer.sign(LINK_AUD, sso.clock.t + 600, sub="tim", csrf="c"),
        # Correctly signed, but for names the policy does not list as SSO approvers:
        "session for an agent name": sso.signer.sign(SESSION_AUD, sso.clock.t + 600, sub="reporter", csrf="c"),
        "session for a link pseudo-name": sso.signer.sign(
            SESSION_AUD, sso.clock.t + 600, sub="link:telegram", csrf="c"
        ),
        "session without a csrf value": sso.signer.sign(SESSION_AUD, sso.clock.t + 600, sub="tim"),
    }
    for what, cookie in forged.items():
        c = sso.new_client()
        set_cookie(c, SESSION_COOKIE, cookie)
        assert c.get(paths["telegram"]).status_code == 401, what
        assert decide(sso, paths["telegram"], client=c, csrf="c").status_code == 401, what
    assert sso.state(gid) == "pending"


def test_session_expires_and_a_removed_approver_loses_it_at_once(sso):
    gid, paths = sso.pending()
    sso.sign_in(link_path=paths["telegram"])
    csrf = csrf_of(signed_in_page(sso, paths["telegram"]))
    # The broker restarts with a policy that no longer lists tim. His cookie is still validly signed.
    owner = sso.app.state.approval_links
    owner.approver_names.discard("tim")
    assert decide(sso, paths["telegram"], csrf=csrf).status_code == 401 and sso.state(gid) == "pending"
    owner.approver_names.add("tim")
    sso.clock.t += 601  # past session_seconds (the link itself is still inside its 900 s window)
    assert sso.client.get(paths["telegram"]).status_code == 401
    assert decide(sso, paths["telegram"], csrf=csrf).status_code == 401 and sso.state(gid) == "pending"


def test_agent_credentials_cannot_act_as_an_approver_with_sso(sso):
    gid, paths = sso.pending()
    agent = {**sso.agent(), "X-Approver-Key": KEYS["reporter"], "Authorization": f"Bearer {KEYS['reporter']}"}
    agent["X-Agent-AWS-Auth"] = FAKE_AWS_AUTH
    c = sso.new_client()
    # Even holding the link (which the agent is never sent), agent headers are not a sign-in.
    assert c.get(paths["telegram"], headers=agent).status_code == 401
    assert c.post(paths["telegram"], headers=agent, data={"decision": "approve"}).status_code == 401
    # The callback takes nothing from agent headers either.
    assert c.get("/approve/sso/callback?code=x&state=y", headers=agent).status_code == 400
    assert sso.state(gid) == "pending" and "approval.sso_login" not in sso.events()


def test_agent_oidc_identity_cannot_share_the_approver_sign_in_audience(tmp_path):
    """If an agent's workload tokens were minted for the approver client, an agent token would look like a sign-in."""
    env = build(tmp_path, SSO, approvers=SSO_APPROVERS)
    text = env.policy_path.read_text().replace(
        "  intruder:\n",
        f'  intruder:\n    oidc: [{{issuer: "{ISSUER}", audience: {CLIENT_ID}, subject: "idp-user-ana"}}]\n',
    )
    env.policy_path.write_text(text)
    with pytest.raises(PolicyError, match="must not share an audience"):
        load(env.policy_path)


def test_sso_configured_but_not_required_records_a_name_only_for_a_real_session(tmp_path):
    """require_sso: false with a provider set up. The link still decides alone; a session changes who is named."""
    env = build(tmp_path, SSO.replace("require_sso: true", "require_sso: false"), approvers=SSO_APPROVERS)
    gid, paths = env.pending(n=1)
    page = env.client.get(paths["telegram"])
    assert (
        page.status_code == 200 and f'href="{paths["telegram"]}/login"' in page.text and 'name="csrf"' not in page.text
    )
    assert decide(env, paths["telegram"]).status_code == 200 and env.store.get(gid).decided_by == "link:telegram"
    gid2, paths2 = env.pending(n=2)
    env.sign_in(link_path=paths2["slack"])
    assert decide(env, paths2["slack"]).status_code == 403  # a session is present, so the CSRF token is required
    assert decide(env, paths2["slack"], csrf=csrf_of(env.client.get(paths2["slack"]).text)).status_code == 200
    assert env.store.get(gid2).decided_by == "tim" and env.records()[-1]["auth"] == "sso"


# ---------- CSRF ----------


def test_post_riding_the_approvers_cookie_without_the_csrf_token_is_refused(sso):
    """Someone who saw the link in the channel gets a signed-in approver's browser to submit the form."""
    gid, paths = sso.pending()
    sso.sign_in(link_path=paths["telegram"])
    real = csrf_of(signed_in_page(sso, paths["telegram"]))
    for form in ({}, {"csrf": ""}, {"csrf": "x" * len(real)}, {"csrf": real[:-1]}):
        r = decide(sso, paths["telegram"], **form)
        assert r.status_code == 403, form
        assert sso.records()[-1]["reason"] == "CSRF token mismatch" and sso.records()[-1]["by"] == "tim"
    form, origin = {"decision": "approve", "csrf": real}, {"Origin": "https://evil.example"}
    evil = sso.client.post(paths["telegram"], data=form, headers=origin)
    assert evil.status_code == 403 and sso.state(gid) == "pending"
    # A different approver's token does not work in tim's session.
    other = sso.new_client()
    sso.idp.user = {"sub": "idp-user-ana"}
    sso.sign_in(client=other, link_path=paths["telegram"])
    assert (
        decide(sso, paths["telegram"], csrf=csrf_of(signed_in_page(sso, paths["telegram"], other))).status_code == 403
    )
    assert sso.state(gid) == "pending"
    assert decide(sso, paths["telegram"], csrf=real).status_code == 200 and sso.store.get(gid).decided_by == "tim"


# ---------- the OIDC flow ----------


def test_state_mismatch_login_csrf_is_refused(sso):
    """The attacker finishes their own sign-in up to the code, then feeds that answer to the victim's browser."""
    gid, paths = sso.pending()
    attacker = sso.new_client()
    sso.idp.user = {"sub": "idp-user-ana"}
    theirs = urlsplit(sso.idp.authorize(attacker.get(f"{paths['telegram']}/login").headers["location"]))
    sso.client.get(f"{paths['telegram']}/login")  # the victim has a sign-in of their own in progress
    r = sso.client.get(f"{theirs.path}?{theirs.query}")
    assert r.status_code == 403 and "state mismatch" in sso.records()[-1]["reason"]
    assert sso.idp.token_requests == []  # refused before the code was even sent to the provider
    assert sso.client.get(paths["telegram"]).status_code == 401
    # No sign-in in progress at all in this browser:
    assert sso.new_client().get(f"{theirs.path}?{theirs.query}").status_code == 400
    assert sso.new_client().get("/approve/sso/callback").status_code == 400


def test_code_from_another_sign_in_fails_pkce(sso):
    """An intercepted code is injected into a browser whose own state matches. The verifier belongs to another flow."""
    gid, paths = sso.pending()
    other = sso.new_client()
    stolen = parse_qs(urlsplit(sso.idp.authorize(other.get(f"{paths['telegram']}/login").headers["location"])).query)
    mine = parse_qs(urlsplit(sso.idp.authorize(sso.client.get(f"{paths['telegram']}/login").headers["location"])).query)
    r = sso.client.get(f"/approve/sso/callback?code={stolen['code'][0]}&state={mine['state'][0]}")
    assert r.status_code == 403 and len(sso.idp.token_requests) == 1
    assert "HTTP 400" in sso.records()[-1]["reason"] and sso.records()[-1]["event"] == "approval.sso_failed"
    assert sso.client.get(paths["telegram"]).status_code == 401
    sent = parse_qs(sso.idp.token_requests[0].content.decode())
    assert len(sent["code_verifier"][0]) >= 43 and sent["grant_type"] == ["authorization_code"]


def test_each_sign_in_uses_fresh_state_nonce_and_challenge(sso):
    _, paths = sso.pending()
    seen = []
    for _ in range(3):
        q = parse_qs(urlsplit(sso.new_client().get(f"{paths['telegram']}/login").headers["location"]).query)
        seen.append((q["state"][0], q["nonce"][0], q["code_challenge"][0]))
    assert len({x for row in seen for x in row}) == 9


@pytest.mark.parametrize(
    "broken", ["nonce", "no_nonce", "aud", "azp", "iss", "expired", "future", "wrong_key", "none", "hs256"]
)
def test_bad_id_tokens_are_refused(sso, broken):
    gid, paths = sso.pending()
    sso.idp.break_token = broken
    r = sso.sign_in(link_path=paths["telegram"])
    assert r.status_code == 403, broken
    assert sso.records()[-1]["event"] == "approval.sso_failed" and "approval.sso_login" not in sso.events()
    assert SESSION_COOKIE not in sso.client.cookies
    assert sso.client.get(paths["telegram"]).status_code == 401 and sso.state(gid) == "pending"


def test_replayed_callback_does_not_sign_in_twice(sso):
    _, paths = sso.pending()
    start = sso.client.get(f"{paths['telegram']}/login")
    back = urlsplit(sso.idp.authorize(start.headers["location"]))
    flow_cookie = sso.client.cookies.get(FLOW_COOKIE)
    assert sso.client.get(f"{back.path}?{back.query}").status_code == 303
    thief = sso.new_client()  # has the callback URL and even the flow cookie; the code is spent
    set_cookie(thief, FLOW_COOKIE, flow_cookie)
    assert thief.get(f"{back.path}?{back.query}").status_code == 403
    assert thief.get(paths["telegram"]).status_code == 401


@pytest.mark.parametrize(
    "override,why",
    [
        ({"issuer": "https://evil.example"}, "different issuer"),
        ({"token_endpoint": "http://idp.example/token"}, "must be https"),
        ({"jwks_uri": "http://idp.example/jwks"}, "must be https"),
        ({"authorization_endpoint": "javascript:alert(1)"}, "must be https"),
    ],
)
def test_discovery_that_points_somewhere_else_is_refused(sso, override, why):
    _, paths = sso.pending()
    sso.idp.discovery_override = override
    r = sso.client.get(f"{paths['telegram']}/login")
    assert r.status_code == 502 and why in r.text and "location" not in r.headers


# ---------- open redirect ----------


def test_callback_cannot_be_used_as_an_open_redirect(sso):
    gid, paths = sso.pending()
    evil = "https://evil.example/phish"
    junk = f"next={evil}&redirect_uri={evil}&return_to={evil}&url={evil}&redirect={evil}&link={evil}"
    start = sso.client.get(f"{paths['telegram']}/login?{junk}")
    assert (
        start.headers["location"].startswith(f"{ISSUER}/authorize?") and "evil.example" not in start.headers["location"]
    )
    back = urlsplit(sso.idp.authorize(start.headers["location"]))
    done = sso.client.get(f"{back.path}?{back.query}&{junk}", headers={"Referer": evil, "Host": HOST})
    assert done.status_code == 303 and done.headers["location"] == f"{PUBLIC}{paths['telegram']}"
    # Failure paths answer with a page, never a redirect.
    for q in (f"error=access_denied&{junk}", f"code=x&state=y&{junk}", junk):
        r = sso.new_client().get(f"/approve/sso/callback?{q}")
        assert r.status_code in (400, 403) and "location" not in r.headers
    # A flow cookie the broker did not sign cannot choose the destination.
    c = sso.new_client()
    fake = jwt.encode(
        {
            "iss": "agent-credential-broker",
            "aud": FLOW_AUD,
            "exp": sso.clock.t + 600,
            "state": "s",
            "link": "/evil.example",
        },
        Ed25519PrivateKey.generate(),
        algorithm="EdDSA",
    )
    set_cookie(c, FLOW_COOKIE, fake)
    r = c.get("/approve/sso/callback?code=x&state=s")
    assert r.status_code == 400 and "location" not in r.headers


# ---------- the client secret ----------


def test_client_secret_goes_only_to_the_token_endpoint(sso, caplog):
    caplog.set_level(logging.DEBUG)
    gid, paths = sso.pending()
    assert sso.sign_in(link_path=paths["telegram"]).status_code == 303
    carrying = [r for r in sso.out.requests if CLIENT_SECRET in r.content.decode() or "authorization" in r.headers]
    assert [str(r.url) for r in carrying] == [f"{ISSUER}/token"]
    page = signed_in_page(sso, paths["telegram"])
    for text in (caplog.text, sso.audit.path.read_text(), page, sso.policy_path.read_text()):
        assert CLIENT_SECRET not in text


def test_missing_client_secret_fails_sign_in_without_leaking_or_crashing(tmp_path):
    env = build(tmp_path, SSO, approvers=SSO_APPROVERS, environ={})
    gid, _ = env.pending()  # notifiers have no secrets either: the grant is still pending
    assert env.state(gid) == "pending" and env.events().count("approval.notify_failed") == 2
    link, _ = env.app.state.approval_links.mint(env.store.get(gid), "telegram")  # as the notifier would have
    path = urlsplit(link).path
    r = env.sign_in(link_path=path)
    assert r.status_code == 403 and env.records()[-1]["reason"] == "environment variable TEST_OIDC_SECRET is not set"
    assert env.idp.token_requests == []


# ---------- policy ----------


@pytest.mark.parametrize(
    "approvals,approvers,error",
    [
        (LINKS.replace("approvals:", "approvals:\n  require_sso: true"), SSO_APPROVERS, "needs an approvals.sso"),
        (SSO, "approvers:\n  tim: {key_sha256: " + "a" * 64 + "}\n", "at least one approver with an sso identity"),
        (SSO.replace(ISSUER, "http://idp.example"), SSO_APPROVERS, "issuer must be an https URL"),
        (
            SSO.replace("client_secret_env: TEST_OIDC_SECRET", f"client_secret: {CLIENT_SECRET}"),
            SSO_APPROVERS,
            "secrets do not go",
        ),
        (
            SSO.replace("client_secret_env: TEST_OIDC_SECRET", f"client_secret_env: {CLIENT_SECRET}"),
            SSO_APPROVERS,
            "NAME of",
        ),
        (SSO, "approvers:\n  tim: {sso: {email: tim@example.com, sub: x}}\n", "exactly one of"),
        (SSO, "approvers:\n  tim: {sso: {groups: admins}}\n", "exactly one of"),
        (SSO, "approvers:\n  tim: {sso: {email: '*@example.com'}}\n", "exact"),
        (SSO, "approvers:\n  tim: {sso: {sub: a}}\n  ana: {sso: {sub: a}}\n", "already mapped"),
        (SSO, "approvers:\n  tim: {}\n", "key_sha256"),
    ],
)
def test_policy_rejects_unsafe_sso_settings(tmp_path, approvals, approvers, error):
    with pytest.raises(PolicyError, match=error) as e:
        build(tmp_path, approvals, approvers=approvers)
    assert CLIENT_SECRET not in str(e.value)


# ---------- groups, replay, and a provider on this machine ----------

GROUP_APPROVERS = f"""approvers:
  tim: {{key_sha256: {"a" * 64}, sso: {{email: tim@example.com}}}}
  oncall: {{sso: {{group: acb-approvers}}}}
"""


def test_group_member_decides_under_the_group_approver_name_and_the_person_is_recorded(tmp_path):
    env = build(tmp_path, SSO, approvers=GROUP_APPROVERS)
    env.idp.user = {
        "sub": "idp-user-ola",
        "email": "ola@example.com",
        "email_verified": True,
        "groups": ["acb-approvers"],
    }
    gid, paths = env.pending()
    assert env.sign_in(link_path=paths["slack"]).status_code == 303
    page = signed_in_page(env, paths["slack"])
    assert "Signed in as <strong>oncall</strong>" in page
    assert decide(env, paths["slack"], csrf=csrf_of(page)).status_code == 200
    rec = env.records()[-1]
    assert (rec["event"], rec["by"], rec["user"], rec["auth"]) == ("grant.approved", "oncall", "ola@example.com", "sso")


def test_a_person_listed_by_name_keeps_their_name_even_when_also_in_a_group(tmp_path):
    env = build(tmp_path, SSO, approvers=GROUP_APPROVERS)
    env.idp.user = {**env.idp.user, "groups": ["acb-approvers"]}
    gid, paths = env.pending()
    env.sign_in(link_path=paths["telegram"])
    assert "Signed in as <strong>tim</strong>" in signed_in_page(env, paths["telegram"])


@pytest.mark.parametrize(
    "groups",
    [["acb-approvers-old"], ["ACB-APPROVERS"], "acb-approvers", None, [["acb-approvers"]], {"acb-approvers": True}],
)
def test_group_match_is_exact_and_needs_a_list(tmp_path, groups):
    env = build(tmp_path, SSO, approvers=GROUP_APPROVERS)
    env.idp.user = {"sub": "idp-user-x", "email": "x@example.com", "email_verified": True}
    if groups is not None:
        env.idp.user["groups"] = groups
    gid, paths = env.pending()
    r = env.sign_in(link_path=paths["telegram"])
    assert r.status_code == 403 and env.records()[-1]["event"] == "approval.sso_denied"
    assert env.client.get(paths["telegram"]).status_code == 401 and env.state(gid) == "pending"


def test_groups_claim_name_is_configurable(tmp_path):
    approvals = SSO.replace(
        "client_secret_env: TEST_OIDC_SECRET", "client_secret_env: TEST_OIDC_SECRET, groups_claim: roles"
    )
    env = build(tmp_path, approvals, approvers=GROUP_APPROVERS)
    env.idp.user = {"sub": "s", "groups": ["acb-approvers"], "roles": ["viewer"]}
    _, paths = env.pending()
    assert env.sign_in(link_path=paths["telegram"]).status_code == 403  # "groups" is not the configured claim
    env.idp.user = {"sub": "s", "roles": ["acb-approvers"]}
    assert env.sign_in(client=env.new_client(), link_path=paths["telegram"]).status_code == 303


def test_match_approver_groups_unit():
    ids = (("tim", "sub", "u-1"), ("oncall", "group", "g1"), ("leads", "group", "g2"))
    assert match_approver({"sub": "u-2", "groups": ["g2", "g1"]}, ids) == "oncall"  # policy order, not claim order
    assert match_approver({"sub": "u-1", "groups": ["g1"]}, ids) == "tim"
    assert match_approver({"sub": "u-2", "groups": ["g1 "]}, ids) is None
    assert match_approver({"sub": "u-2", "grp": ["g1"]}, ids, groups_claim="grp") == "oncall"
    assert match_approver({"sub": "u-2", "groups": ["g1"]}, ids, groups_claim="grp") is None


def test_replayed_callback_fails_even_when_the_provider_accepts_a_code_twice(sso):
    """The broker spends the sign-in's state before redeeming the code, so the nonce it derives is single-use."""
    sso.idp.reuse_codes = True
    _, paths = sso.pending()
    start = sso.client.get(f"{paths['telegram']}/login")
    back = urlsplit(sso.idp.authorize(start.headers["location"]))
    flow_cookie = sso.client.cookies.get(FLOW_COOKIE)
    assert sso.client.get(f"{back.path}?{back.query}").status_code == 303
    thief = sso.new_client()
    set_cookie(thief, FLOW_COOKIE, flow_cookie)
    r = thief.get(f"{back.path}?{back.query}")
    assert r.status_code == 403 and "already been completed" in r.text
    assert len(sso.idp.token_requests) == 1  # refused before the code was sent to the provider again
    assert thief.get(paths["telegram"]).status_code == 401


def test_a_failed_sign_in_spends_its_state_too(sso):
    _, paths = sso.pending()
    sso.idp.break_token = "aud"
    start = sso.client.get(f"{paths['telegram']}/login")
    back = urlsplit(sso.idp.authorize(start.headers["location"]))
    flow_cookie = sso.client.cookies.get(FLOW_COOKIE)
    assert sso.client.get(f"{back.path}?{back.query}").status_code == 403
    sso.idp.break_token = None
    retry = sso.new_client()
    set_cookie(retry, FLOW_COOKIE, flow_cookie)
    assert retry.get(f"{back.path}?{back.query}").status_code == 403


def _client_for(issuer, discovery):
    import httpx2

    from acb.sso import OidcClient, SsoConfig

    http = httpx2.Client(transport=httpx2.MockTransport(lambda req: httpx2.Response(200, json=discovery)))
    return OidcClient(SsoConfig(issuer, CLIENT_ID), "http://127.0.0.1:8000/approve/sso/callback", http, {})


def test_loopback_http_provider_is_allowed_only_on_its_own_origin():
    from acb.sso import SsoError

    iss = "http://127.0.0.1:5556/dex"
    good = {
        "issuer": iss,
        "authorization_endpoint": f"{iss}/auth",
        "token_endpoint": f"{iss}/token",
        "jwks_uri": f"{iss}/keys",
    }
    assert _client_for(iss, good).discovery()["token_endpoint"] == f"{iss}/token"
    for k, v in [
        ("token_endpoint", "http://evil.example/token"),
        ("jwks_uri", "http://127.0.0.1:9999/keys"),
        ("authorization_endpoint", "https://127.0.0.1:5556/dex/auth"),
    ]:
        with pytest.raises(SsoError, match="own origin"):
            _client_for(iss, {**good, k: v}).discovery()
    # A non-loopback http issuer gets no such exception.
    remote = {k: v.replace("127.0.0.1:5556", "idp.example") for k, v in good.items()}
    with pytest.raises(SsoError, match="must be https"):
        _client_for("http://idp.example/dex", remote).discovery()


def test_policy_accepts_a_loopback_http_issuer_with_a_warning(tmp_path):
    approvals = SSO.replace(ISSUER, "http://127.0.0.1:5556/dex").replace(PUBLIC, "http://127.0.0.1:8000")
    env = build(tmp_path, approvals, approvers=SSO_APPROVERS, base_url="http://127.0.0.1:8000")
    assert any("loopback" in w for w in env.policy.warnings)


@pytest.mark.parametrize(
    "approvals,approvers,error",
    [
        (SSO.replace(ISSUER, "http://10.0.0.5/dex"), SSO_APPROVERS, "issuer must be an https URL"),
        (SSO.replace(ISSUER, "http://localhost.evil.example"), SSO_APPROVERS, "issuer must be an https URL"),
        (SSO.replace("client_id: ", "groups_claim: 'a b', client_id: "), SSO_APPROVERS, "groups_claim"),
        (SSO.replace("client_id: ", "group_claim: groups, client_id: "), SSO_APPROVERS, "unknown key"),
        (SSO, "approvers:\n  oncall: {sso: {group: ' admins'}}\n", "space"),
        (SSO, "approvers:\n  oncall: {sso: {group: ''}}\n", "exact, non-empty"),
        (SSO, "approvers:\n  a: {sso: {group: g}}\n  b: {sso: {group: g}}\n", "already mapped"),
    ],
)
def test_policy_rejects_bad_group_and_issuer_settings(tmp_path, approvals, approvers, error):
    with pytest.raises(PolicyError, match=error):
        build(tmp_path, approvals, approvers=approvers)
