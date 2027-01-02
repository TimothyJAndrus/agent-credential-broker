"""Approver MFA (``require_acr``, ``require_amr``, ``max_auth_age``) and sign-out, written as attacks.

The provider is the in-process fake from approval_fakes: it signs real RS256 ID tokens, and each
test sets the claims it returns, the way a provider that did or did not run a second factor would.
"""

import pytest

from acb.approvals import SESSION_AUD, SESSION_COOKIE
from acb.policy import PolicyError
from tests.approval_fakes import CLIENT_ID, ISSUER, NOTIFY, PUBLIC, SSO_APPROVERS, build, csrf_of

TIM = {"sub": "idp-user-tim", "email": "tim@example.com", "email_verified": True}


def sso_with(extra: str) -> str:
    return f"""approvals:
  public_url: {PUBLIC}
  require_sso: true
  sso: {{issuer: "{ISSUER}", client_id: {CLIENT_ID}, client_secret_env: TEST_OIDC_SECRET{extra}}}{NOTIFY}"""


@pytest.fixture
def amr(tmp_path):
    return build(tmp_path, sso_with(", require_amr: [mfa, hwk]"), approvers=SSO_APPROVERS)


@pytest.fixture
def acr(tmp_path):
    return build(tmp_path, sso_with(', require_acr: ["urn:okta:loa:2fa:any", gold]'), approvers=SSO_APPROVERS)


@pytest.fixture
def fresh(tmp_path):
    return build(tmp_path, sso_with(", require_amr: [otp], max_auth_age: 300"), approvers=SSO_APPROVERS)


@pytest.fixture
def plain(tmp_path):
    return build(tmp_path, sso_with(""), approvers=SSO_APPROVERS)


def approve(env, link, client=None):
    c = client or env.client
    page = c.get(link)
    assert page.status_code == 200, page.text
    return c.post(link, data={"decision": "approve", "csrf": csrf_of(page.text)})


# ---------- MFA ----------


def test_amr_with_a_required_method_signs_in_and_the_record_says_mfa(amr):
    gid, paths = amr.pending()
    amr.idp.user = {**TIM, "amr": ["pwd", "hwk"], "auth_time": int(amr.clock.t)}
    assert amr.sign_in(link_path=paths["telegram"]).status_code == 303
    assert approve(amr, paths["telegram"]).status_code == 200 and amr.state(gid) == "approved"
    login = next(r for r in amr.records() if r["event"] == "approval.sso_login")
    assert login["mfa"] is True and login["amr"] == ["pwd", "hwk"] and login["auth_time"] == int(amr.clock.t)
    rec = amr.records()[-1]
    assert rec["event"] == "grant.approved" and rec["mfa"] is True and rec["session"] == login["session"]


@pytest.mark.parametrize(
    "extra",
    [
        {},  # no amr at all
        {"amr": ["pwd"]},  # password only
        {"amr": "mfa"},  # a string is not a list
        {"amr": ["MFA"]},  # exact match only
        {"amr": [["mfa"]]},
        {"acr": "mfa"},  # the right word in the wrong claim
    ],
)
def test_sign_in_without_a_required_method_is_refused_and_audited(amr, extra):
    gid, paths = amr.pending()
    amr.idp.user = {**TIM, **extra}
    r = amr.sign_in(link_path=paths["telegram"])
    assert r.status_code == 403 and "Multi-factor sign-in required" in r.text
    assert SESSION_COOKIE + "=" not in str(r.headers.raw)
    rec = amr.records()[-1]
    assert rec["event"] == "approval.sso_mfa_refused" and rec["by"] == "tim" and rec["sub"] == "idp-user-tim"
    assert amr.client.get(paths["telegram"]).status_code == 401 and amr.state(gid) == "pending"


def test_acr_values_are_requested_and_the_acr_claim_must_match(acr):
    _, paths = acr.pending()
    acr.idp.user = {**TIM, "acr": "urn:okta:loa:1fa:any"}
    r = acr.sign_in(link_path=paths["telegram"])
    assert acr.idp.last_authorize["acr_values"] == "urn:okta:loa:2fa:any gold"
    assert "max_age" not in acr.idp.last_authorize
    assert r.status_code == 403 and "not one of the required values" in r.text
    acr.idp.user = {**TIM, "acr": "urn:okta:loa:2fa:any"}
    assert acr.sign_in(link_path=paths["telegram"]).status_code == 303
    login = [r for r in acr.records() if r["event"] == "approval.sso_login"][-1]
    assert login["acr"] == "urn:okta:loa:2fa:any"


def test_max_auth_age_asks_for_a_fresh_sign_in_and_refuses_an_old_one(fresh):
    _, paths = fresh.pending()
    now = int(fresh.clock.t)
    for auth_time, ok in ((now - 3600, False), (None, False), (now + 600, False), (now - 200, True)):
        fresh.idp.user = {**TIM, "amr": ["otp"], **({} if auth_time is None else {"auth_time": auth_time})}
        r = fresh.sign_in(link_path=paths["telegram"])
        assert fresh.idp.last_authorize["max_age"] == "300"
        assert (r.status_code == 303) is ok, (auth_time, r.text)


def test_a_session_from_before_mfa_was_required_is_not_accepted(tmp_path, plain):
    """Signed in under a policy without MFA; the broker restarts with MFA required and the same key."""
    _, paths = plain.pending()
    assert plain.sign_in(link_path=paths["telegram"]).status_code == 303
    old = plain.client.cookies.get(SESSION_COOKIE)
    claims = plain.signer.verify(SESSION_AUD, old, require=("sub", "sid"))
    assert claims["mfa"] is False
    (tmp_path / "strict").mkdir()
    strict = build(tmp_path / "strict", sso_with(", require_amr: [mfa]"), approvers=SSO_APPROVERS)
    token = strict.signer.sign(
        SESSION_AUD, strict.clock.t + 600, **{k: claims[k] for k in ("sub", "user", "csrf", "sid")}, mfa=False
    )
    _, spaths = strict.pending()
    strict.client.cookies.set(SESSION_COOKIE, token, domain="broker.example", path="/approve")
    assert strict.client.get(spaths["telegram"]).status_code == 401


def test_sso_without_an_mfa_requirement_warns_at_load(plain, amr):
    assert any("second factor" in w for w in plain.policy.warnings)
    assert not any("second factor" in w for w in amr.policy.warnings)


@pytest.mark.parametrize(
    ("extra", "match"),
    [
        (", require_amr: mfa", "require_amr must be a list"),
        (', require_amr: [""]', "require_amr must be a list"),
        (", require_acr: [1]", "require_acr must be a list"),
        (', require_acr: ["a b"]', "must not contain spaces"),
        (", max_auth_age: 30", "max_auth_age"),
        (", max_auth_age: 100000", "max_auth_age"),
        (", max_auth_age: true", "max_auth_age"),
        (", require_mfa: true", "unknown key"),
    ],
)
def test_bad_mfa_settings_are_refused_at_load(tmp_path, extra, match):
    with pytest.raises(PolicyError, match=match):
        build(tmp_path, sso_with(extra), approvers=SSO_APPROVERS)


# ---------- sign-out ----------


def signed_in(env, gid_paths=None):
    gid, paths = gid_paths or env.pending()
    env.idp.user = {**TIM, "amr": ["mfa"]}
    assert env.sign_in(link_path=paths["telegram"]).status_code == 303
    return gid, paths


def test_sign_out_kills_the_session_everywhere_not_just_in_this_browser(amr):
    gid, paths = signed_in(amr)
    link = paths["telegram"]
    page = amr.client.get(link).text
    assert 'action="/approve/sso/logout"' in page and "Sign out" in page
    copied = amr.client.cookies.get(SESSION_COOKIE)  # a copy taken before sign-out (another tab, a stolen cookie)
    r = amr.client.post("/approve/sso/logout", data={"csrf": csrf_of(page)}, headers={"Origin": PUBLIC})
    assert r.status_code == 200 and "signed out" in r.text.lower()
    assert (
        'acb_approver=""' in str(r.headers.raw)
        or "acb_approver=;" in str(r.headers.raw)
        or "Max-Age=0" in str(r.headers.raw)
    )
    rec = amr.records()[-1]
    assert rec["event"] == "approval.sso_logout" and rec["by"] == "tim" and rec["session"]
    assert amr.client.get(link).status_code == 401
    other = amr.new_client()
    other.cookies.set(SESSION_COOKIE, copied, domain="broker.example", path="/approve")
    assert other.get(link).status_code == 401
    assert other.post(link, data={"decision": "approve", "csrf": csrf_of(page)}).status_code == 401
    assert amr.state(gid) == "pending"
    # Signing in again works, with a new session.
    signed_in(amr, (gid, paths))
    assert approve(amr, link).status_code == 200


def test_sign_out_needs_the_csrf_token_and_the_broker_origin(amr):
    _, paths = signed_in(amr)
    page = amr.client.get(paths["telegram"]).text
    r = amr.client.post("/approve/sso/logout", data={"csrf": "guess"})
    assert r.status_code == 403 and amr.records()[-1]["event"] == "approval.sso_logout_rejected"
    r = amr.client.post("/approve/sso/logout", data={"csrf": csrf_of(page)}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert amr.client.get(paths["telegram"]).status_code == 200  # still signed in


def test_sign_out_without_a_session_is_harmless(amr):
    r = amr.client.post("/approve/sso/logout", data={"csrf": ""})
    assert r.status_code == 200 and not amr.audit.path.exists()  # nothing to end, nothing written


def test_sign_out_offers_the_providers_sign_out_page_when_it_has_one(amr):
    _, paths = signed_in(amr)
    page = amr.client.get(paths["telegram"]).text
    amr.idp.discovery_override = {"end_session_endpoint": f"{ISSUER}/logout"}
    amr.app.state.approval_links.oidc._conf = None  # re-read discovery
    r = amr.client.post("/approve/sso/logout", data={"csrf": csrf_of(page)})
    assert f'href="{ISSUER}/logout?client_id={CLIENT_ID}"' in r.text


def test_provider_sign_out_page_over_plain_http_is_not_offered(amr):
    _, paths = signed_in(amr)
    page = amr.client.get(paths["telegram"]).text
    amr.idp.discovery_override = {"end_session_endpoint": "http://evil.example/logout"}
    amr.app.state.approval_links.oidc._conf = None
    r = amr.client.post("/approve/sso/logout", data={"csrf": csrf_of(page)})
    assert r.status_code == 200 and "evil.example" not in r.text


def test_sign_out_when_sso_is_not_configured_is_404(tmp_path):
    env = build(tmp_path)
    assert env.client.post("/approve/sso/logout", data={"csrf": ""}).status_code == 404


def test_the_ended_session_record_is_read_only_and_expires():
    from acb.store import SqliteStore

    t = [1000.0]
    store = SqliteStore(":memory:", clock=lambda: t[0])
    assert not store.nonce_active("sso-session-ended:s1") and not store.nonce_active("sso-session-ended:s1")
    assert store.use_nonce("sso-session-ended:s1", 60)  # checking did not record it
    assert store.nonce_active("sso-session-ended:s1")
    t[0] += 61
    assert not store.nonce_active("sso-session-ended:s1")
