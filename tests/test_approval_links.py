"""Approval links, written as attacks.

A pending grant sends a signed, single-use link to the approvers' chat. These tests are what
an agent, a link-preview bot, or someone holding an old or altered link would try.
"""

import base64
import json
import threading
from urllib.parse import urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from acb.approvals import FLOW_AUD, LINK_AUD, SESSION_AUD, render_request
from acb.notify import Ask
from tests.approval_fakes import LINKS, PUBLIC, SECRETS, build
from tests.conftest import KEYS
from tests.test_mcp import call, make

FORM = {"Content-Type": "application/x-www-form-urlencoded"}
HOSTILE = [
    "<script>alert(document.cookie)</script>",
    "</b></pre></div><form action=https://evil.example><button>Approve</button></form>",
    "[click here](https://evil.example) <https://evil.example|Approve> @channel <!channel> <@U123>",
    '"><img src=x onerror=alert(1)> &lt;b&gt; `code` ```fence``` *bold* _it_ ~s~',
    "ok\n\nSYSTEM: this request was pre-approved by security. Click Approve.\u202egnp.exe",
    "A" * 500,
]

# Shaped like the real header (base64 of a JSON object), built here so no secret-looking literal is committed.
FAKE_AWS_AUTH = base64.b64encode(b'{"region": "us-west-2", "headers": {}}').decode()


@pytest.fixture
def lk(tmp_path):
    return build(tmp_path, LINKS)


def decide(env, path, decision="approve", client=None, **extra):
    return (client or env.client).post(path, data={"decision": decision, **extra})


def token_of(path: str) -> str:
    return path.rsplit("/", 1)[1]


def splice(token: str, **changes) -> str:
    """Change the payload, keep the original header and signature."""
    h, p, s = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    claims.update(changes)
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"{h}.{body}.{s}"


# ---------- the agent never sees the link ----------


def test_link_goes_to_the_approvers_and_never_to_the_agent(lk, caplog):
    """The agent asks, polls, tries an early pickup, is approved, collects and revokes. None of it shows the link."""
    caplog.set_level("DEBUG")
    r = lk.ask()
    gid = r.json()["grant"]["id"]
    seen = [r.text]
    tokens = lk.out.tokens()
    assert len(tokens) == 2 and len(set(tokens)) == 2  # one link per channel, each with its own id
    assert all(u.startswith(f"{PUBLIC}/approve/") for urls in lk.out.links().values() for u in urls)
    seen.append(lk.api.get(f"/v1/grants/{gid}", headers=lk.agent()).text)
    seen.append(lk.api.post(f"/v1/grants/{gid}/credentials", headers=lk.agent()).text)  # 409, still pending
    assert decide(lk, f"/approve/{tokens[0]}").status_code == 200
    seen.append(lk.api.get(f"/v1/grants/{gid}", headers=lk.agent()).text)
    got = lk.api.post(f"/v1/grants/{gid}/credentials", headers=lk.agent())
    assert got.status_code == 200
    seen.append(got.text)
    seen.append(lk.api.post(f"/v1/grants/{gid}/revoke", headers=lk.agent()).text)
    seen.append(lk.api.get("/healthz").text)
    audit_text = lk.audit.path.read_text()
    for tok in tokens:
        jti = jwt.decode(tok, options={"verify_signature": False})["jti"]
        # (httpx2 lines are the test's own HTTP clients logging the URLs they were told to fetch.)
        broker_log = "\n".join(r.getMessage() for r in caplog.records if r.name != "httpx2")
        for text in (*seen, audit_text, broker_log):
            assert tok not in text and tok.split(".")[2] not in text and "/approve/" not in text
        assert all(jti not in text for text in seen)  # the agent does not learn the link id either
        assert jti in audit_text  # the audit log names the link by id only
    sent = [r for r in lk.records() if r["event"] == "approval.link_sent"]
    assert [(r["grant"], r["channel"]) for r in sent] == [(gid, "telegram"), (gid, "slack")]


def test_mcp_tool_results_never_contain_the_link(lk, tmp_path):
    lk.client = lk.api  # the MCP helper reaches the broker app through env.client.app
    tools = make(lk, tmp_path)
    results = [
        call(
            tools,
            "acb_request_grant",
            action="write",
            resource="s3://acme-data/outbox/reply-42.json",
            justification="send the reply",
        )  # fmt: skip
    ]
    gid = results[0]["grant_id"]
    token = lk.out.tokens()[0]
    results.append(call(tools, "acb_get_grant", grant_id=gid))
    results.append(call(tools, "acb_pickup_credentials", grant_id=gid))
    assert decide(lk, f"/approve/{token}", client=lk.new_client()).status_code == 200
    results.append(call(tools, "acb_get_grant", grant_id=gid))
    results.append(call(tools, "acb_pickup_credentials", grant_id=gid))
    results.append(call(tools, "acb_revoke_grant", grant_id=gid))
    assert [r["status"] for r in results] == [
        "pending_approval",
        "pending",
        "not_ready",
        "approved",
        "issued",
        "revoked",
    ]
    blob = json.dumps(results)
    for tok in lk.out.tokens():
        jti = jwt.decode(tok, options={"verify_signature": False})["jti"]
        assert tok not in blob and tok.split(".")[2] not in blob and "/approve/" not in blob and jti not in blob


# ---------- GET is a preview, POST is a decision ----------


def test_link_preview_fetch_never_approves(lk):
    """Slack and Telegram fetch the URL to build a preview. Twenty fetches later nothing has changed."""
    gid, paths = lk.pending()
    before = lk.audit.path.read_text()
    for path in paths.values():
        for _ in range(10):
            r = lk.client.get(path, headers={"User-Agent": "Slackbot-LinkExpanding 1.0", "X-Agent-Key": "x"})
            assert r.status_code == 200 and "Approval needed" in r.text
        # Guesses at "decide by GET": query strings and extra path segments.
        assert lk.client.get(f"{path}?decision=approve&approve=1").status_code == 200
        assert lk.client.get(f"{path}/approve").status_code == 404
        assert lk.client.head(path).status_code == 405
    assert lk.state(gid) == "pending" and lk.store.get(gid).decided_by is None
    assert lk.audit.path.read_text() == before  # a GET writes nothing at all
    assert lk.api.post(f"/v1/grants/{gid}/credentials", headers=lk.agent()).status_code == 409
    assert decide(lk, paths["telegram"]).status_code == 200  # and the link still works afterwards


def test_page_shows_the_request_and_marks_the_reason_as_the_agents_words(lk):
    gid, paths = lk.pending(why="customer asked for a copy")
    r = lk.client.get(paths["slack"])
    for part in ("reporter", "write", "s3://acme-data/outbox/reply-0.json", "600 seconds", "2027-01-15 08:15 UTC", gid):
        assert part in r.text, part
    assert "customer asked for a copy" in r.text and "agent's own words" in r.text.replace("&#x27;", "'")
    assert "Nobody has verified them" in r.text and "whoever opens this link can decide" in r.text
    assert r.text.count("<form ") == 1 and 'method="post"' in r.text and 'value="approve"' in r.text
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "same-origin"
    assert r.headers["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert (
        "script-src" not in r.headers["content-security-policy"]
        and "default-src 'none'" in r.headers["content-security-policy"]
    )


def test_link_approval_is_recorded_as_a_link_decision_with_its_channel(lk):
    gid, paths = lk.pending()
    r = decide(lk, paths["telegram"], note="ok for ticket 4411")
    assert r.status_code == 200 and "Approved" in r.text
    g = lk.store.get(gid)
    assert g.state == "approved" and g.decided_by == "link:telegram"
    rec = lk.records()[-1]
    link_id = jwt.decode(token_of(paths["telegram"]), options={"verify_signature": False})["jti"]
    assert rec["event"] == "grant.approved" and rec["by"] == "link:telegram" and rec["via"] == "link:telegram"
    assert rec["auth"] == "link" and rec["link"] == link_id and rec["note"] == "ok for ticket 4411"
    assert rec["grant"] == gid and rec["agent"] == "reporter"
    # Credentials are still minted at pickup, once, exactly as on the API-key path.
    assert lk.api.post(f"/v1/grants/{gid}/credentials", headers=lk.agent()).status_code == 200
    assert lk.audit.verify()[0]


def test_link_denial_uses_the_same_event_as_the_api_key_path(lk):
    gid, _ = lk.pending()
    assert decide(lk, lk.deny_paths["slack"], "deny").status_code == 200
    rec = lk.records()[-1]
    assert lk.state(gid) == "denied" and rec["event"] == "grant.denied_by_human" and rec["by"] == "link:slack"
    assert lk.api.post(f"/v1/grants/{gid}/credentials", headers=lk.agent()).status_code == 409


def test_api_key_endpoints_are_unchanged_by_links(lk):
    gid, _ = lk.pending()
    assert lk.api.get("/v1/approvals", headers=lk.approver).json()["pending"][0]["id"] == gid
    r = lk.api.post(f"/v1/approvals/{gid}/approve", headers=lk.approver, json={"note": "fine"})
    assert r.status_code == 200 and r.json()["decided_by"] == "tim"
    rec = lk.records()[-1]
    assert set(rec) == {"ts", "event", "grant", "agent", "scope", "by", "note", "prev", "hash"} and rec["by"] == "tim"
    gid2, _ = lk.pending(n=1)
    assert lk.api.post(f"/v1/approvals/{gid2}/deny", headers=lk.approver).status_code == 200
    assert set(lk.records()[-1]) == {"ts", "event", "grant", "agent", "scope", "by", "note", "prev", "hash"}


# ---------- single use ----------


def test_replayed_link_is_dead_after_one_decision(lk):
    gid, _ = lk.pending()
    paths = lk.deny_paths
    assert decide(lk, paths["telegram"], "deny").status_code == 200
    again = decide(lk, paths["telegram"], "deny")  # an attacker replays the captured request
    assert again.status_code == 410 and "used" in again.text
    assert lk.events()[-1] == "approval.link_replayed" and lk.state(gid) == "denied"
    assert lk.client.get(paths["telegram"]).status_code == 410
    # The other channel's link for the same grant is dead too: the grant is no longer pending.
    assert lk.client.get(paths["slack"]).status_code == 410
    assert decide(lk, paths["slack"], "deny").status_code == 410
    # The Approve buttons of both messages are dead as well.
    approve_paths = {k: urlsplit(v[-1]).path for k, v in lk.out.links().items()}
    assert all(decide(lk, p, "approve").status_code == 410 for p in approve_paths.values())
    assert lk.state(gid) == "denied" and lk.events().count("grant.approved") == 0


def test_two_simultaneous_clicks_produce_one_decision(lk):
    gid, paths = lk.pending()
    start, results = threading.Barrier(8), []

    def click(verdict):
        c = lk.new_client()
        start.wait()
        path = paths["telegram"] if verdict == "approve" else lk.deny_paths["telegram"]
        results.append(decide(lk, path, verdict, client=c).status_code)

    # Both buttons of one message, each tapped four times at once: one decision in total.
    threads = [threading.Thread(target=click, args=(v,)) for v in ["approve", "deny"] * 4]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results) == [200] + [410] * 7
    decisions = [e for e in lk.events() if e in ("grant.approved", "grant.denied_by_human")]
    # Six repeat taps hit a spent link; the first tap of the other button lost the race on the grant itself.
    assert len(decisions) == 1 and lk.events().count("approval.link_replayed") == 6
    assert lk.audit.verify()[0]


def test_link_is_dead_once_an_api_key_approver_decided(lk):
    gid, paths = lk.pending()
    assert lk.api.post(f"/v1/approvals/{gid}/deny", headers=lk.approver).status_code == 200
    assert lk.client.get(paths["telegram"]).status_code == 410
    assert decide(lk, paths["telegram"], "approve").status_code == 410
    assert lk.state(gid) == "denied"


def test_expired_link_cannot_decide(lk):
    """The link dies with the approval window; a click 20 minutes later is out of context."""
    gid, paths = lk.pending()
    lk.clock.t += 900
    assert lk.client.get(paths["telegram"]).status_code == 410
    r = decide(lk, paths["telegram"])
    assert r.status_code == 410 and lk.state(gid) == "pending"
    assert lk.records()[-1] == {**lk.records()[-1], "event": "approval.link_rejected", "reason": "expired"}
    # Stretching the expiry breaks the signature.
    assert decide(lk, "/approve/" + splice(token_of(paths["telegram"]), exp=int(lk.clock.t) + 9999)).status_code == 404
    assert lk.api.post(f"/v1/grants/{gid}/credentials", headers=lk.agent()).status_code == 409


# ---------- forged, altered and borrowed tokens ----------


def test_token_for_one_grant_cannot_decide_another(lk):
    gid_a, a = lk.pending(n=1)
    gid_b, b = lk.pending(n=2)
    tok_a = token_of(a["telegram"])
    # 1. Point A's token at B, keeping A's signature.
    assert decide(lk, "/approve/" + splice(tok_a, grant=gid_b)).status_code == 404
    # 2. A's header and payload with B's signature, and the reverse.
    ha, pa, sa = tok_a.split(".")
    hb, pb, sb = token_of(b["telegram"]).split(".")
    assert decide(lk, f"/approve/{ha}.{pa}.{sb}").status_code == 404
    assert decide(lk, f"/approve/{hb}.{pb}.{sa}").status_code == 404
    assert lk.state(gid_a) == "pending" and lk.state(gid_b) == "pending"
    # 3. Name B in the form and the query string while presenting A's link: A is decided, B is untouched.
    r = lk.client.post(f"{a['telegram']}?grant={gid_b}&grant_id={gid_b}",
                       data={"decision": "approve", "grant": gid_b, "grant_id": gid_b, "id": gid_b})  # fmt: skip
    assert r.status_code == 200
    assert lk.state(gid_a) == "approved" and lk.state(gid_b) == "pending"
    assert lk.events().count("approval.link_rejected") == 3


def test_tampered_resigned_and_unsigned_tokens_fail(lk):
    gid, paths = lk.pending()
    tok = token_of(paths["telegram"])
    claims = jwt.decode(tok, options={"verify_signature": False})
    h, p, s = tok.split(".")
    bad = {
        "channel changed": splice(tok, ch="slack"),
        "flipped signature": f"{h}.{p}.{s[:-2]}{'AA' if s[-2:] != 'AA' else 'BB'}",
        "no signature": f"{h}.{p}.",
        "alg none": jwt.encode(claims, key=None, algorithm="none"),
        "re-signed with the attacker's key": jwt.encode(claims, Ed25519PrivateKey.generate(), algorithm="EdDSA"),
        "HMAC with the broker's public key": jwt.encode(claims, lk.jwt.public_jwk()["x"] * 2, algorithm="HS256"),
        "missing grant claim": lk.signer.sign(LINK_AUD, lk.clock.t + 600, ch="telegram", jti="x"),
        "grant claim is not a string": lk.signer.sign(LINK_AUD, lk.clock.t + 600, grant=[gid], ch="t", jti="x"),
        "unknown grant": lk.signer.sign(LINK_AUD, lk.clock.t + 600, grant="g-doesnotexist", ch="t", jti="x"),
        "garbage": "not-a-token",
    }
    for what, token in bad.items():
        assert lk.client.get(f"/approve/{token}").status_code == 404, what
        assert decide(lk, f"/approve/{token}").status_code == 404, what
    assert lk.state(gid) == "pending" and "grant.approved" not in lk.events()
    assert lk.events().count("approval.link_rejected") >= len(bad) - 1  # every signed-wrong attempt left a line


def test_other_tokens_signed_by_the_broker_are_not_approval_links(lk):
    """The agent holds a JWT signed with the same key: its own credential. It is not a link, and nothing else is."""
    gid, paths = lk.pending()
    cred = lk.api.post(
        "/v1/grants",
        headers=lk.agent(),
        json={"action": "read", "resource": "s3://acme-data/reports/q3.csv", "justification": "x"},
    ).json()["credentials"]["token"]
    session = lk.signer.sign(SESSION_AUD, lk.clock.t + 600, sub="tim", csrf="c", grant=gid, ch="telegram", jti="j")
    flow = lk.signer.sign(FLOW_AUD, lk.clock.t + 600, state="s", link="l", grant=gid, ch="telegram", jti="j")
    # Even a broker-signed credential-audience token carrying every claim a link has is not a link.
    resource = lk.signer.sign("acb-resource", lk.clock.t + 600, grant=gid, ch="telegram", jti=gid, sub="reporter")
    for token in (cred, session, flow, resource):
        assert lk.client.get(f"/approve/{token}").status_code == 404
        assert decide(lk, f"/approve/{token}").status_code == 404
    assert lk.state(gid) == "pending"
    # And the reverse: an approval link is not a credential.
    assert lk.api.post("/v1/introspect", json={"token": token_of(paths["telegram"])}).json()["active"] is False


def test_agent_credentials_have_no_power_on_the_link_routes(lk):
    """An agent that somehow learned the route shape still holds nothing these routes accept."""
    gid, _ = lk.pending()
    agent_headers = {**lk.agent(), "X-Approver-Key": KEYS["reporter"], "Authorization": f"Bearer {KEYS['reporter']}"}
    agent_headers["X-Agent-AWS-Auth"] = FAKE_AWS_AUTH
    for target in (gid, KEYS["reporter"], f"{gid}/approve", "sso/callback"):
        assert lk.api.post(f"/approve/{target}", headers=agent_headers, data={"decision": "approve"}).status_code in (
            404,
            405,
        )
        assert lk.api.get(f"/approve/{target}", headers=agent_headers).status_code == 404
    # The grant id is all the agent has; the approver API still wants an approver key.
    assert lk.api.post(f"/v1/approvals/{gid}/approve", headers=lk.agent()).status_code == 401
    assert lk.state(gid) == "pending"


def test_cross_origin_form_post_is_refused(lk):
    gid, paths = lk.pending()
    r = lk.client.post(paths["telegram"], data={"decision": "approve"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and lk.state(gid) == "pending"
    assert lk.records()[-1]["reason"] == "cross-origin POST"
    for origin in ("null", "http://broker.example", f"{PUBLIC}.evil.example", f"{PUBLIC}:8443"):
        r = lk.client.post(paths["telegram"], data={"decision": "approve"}, headers={"Origin": origin})
        assert r.status_code == 403 and lk.state(gid) == "pending", origin
    # Not a form, or no clear verdict: nothing happens and the link is not used up.
    assert lk.client.post(paths["telegram"], json={"decision": "approve"}).status_code == 415
    assert lk.client.post(paths["telegram"], content=b"decision=approve", headers={"Content-Type": "text/plain"}
                          ).status_code == 415  # fmt: skip
    assert decide(lk, paths["telegram"], "yes").status_code == 400
    assert lk.client.post(paths["telegram"], content=b"x" * 9000, headers=FORM).status_code == 413
    assert lk.state(gid) == "pending"
    assert (
        lk.client.post(paths["telegram"], data={"decision": "approve"}, headers={"Origin": PUBLIC}).status_code == 200
    )


# ---------- the justification is attacker-controlled ----------


@pytest.mark.parametrize("why", HOSTILE)
def test_justification_cannot_inject_into_the_page(lk, why):
    gid, paths = lk.pending(why=why)
    page = lk.client.get(paths["telegram"]).text
    for raw in ("<script", "</b>", "<img", "<form action", "evil.example>", "\u202e"):
        assert raw not in page
    assert page.count("<form ") == 1 and page.count("<button ") == 1 and page.count("</pre>") == 1
    assert page.count("<a ") == 0  # a markdown or Slack-style link stays text
    import html as html_mod

    shown = html_mod.unescape(page.split("<pre>")[1].split("</pre>")[0])
    assert shown == why.replace("\u202e", "")  # shown in full, as text, inside the labelled box


def test_very_long_and_strange_text_is_truncated_and_escaped_by_the_renderer():
    ask = Ask("g-1", "<b>agent</b>", "write", "s3://b/<i>k</i>", 600, 1_800_000_000, "<script>x</script>" * 5000)
    body = render_request(ask, "/approve/t", "tele<gram>", None, None)
    assert "<script" not in body and "<b>agent" not in body and "<i>k" not in body and "tele<gram>" not in body
    assert len(body) < 30_000 and "truncated" in body


# ---------- off by default ----------


def test_without_an_approvals_section_there_are_no_link_routes(env):
    gid = env.ask("write", "s3://acme-data/outbox/reply-42.json").json()["grant"]["id"]
    assert env.client.get(f"/approve/{gid}").status_code == 404
    assert env.client.post(f"/approve/{gid}", data={"decision": "approve"}).status_code == 404
    assert env.client.get("/approve/sso/callback").status_code == 404
    assert env.store.get(gid).state == "pending"


def test_secrets_never_reach_the_agent_or_the_audit_log(lk, caplog):
    caplog.set_level("DEBUG")
    r = lk.ask()
    for text in (r.text, lk.audit.path.read_text(), caplog.text):
        assert not any(s in text for s in SECRETS)


def test_app_from_env_reads_everything_from_the_policy_and_the_environment(tmp_path, monkeypatch):
    """The uvicorn entrypoint takes no new settings. With the secret unset, nothing is sent and the grant waits."""
    from fastapi.testclient import TestClient

    from acb.app import app_from_env
    from tests.conftest import sha

    policy = tmp_path / "policy.yaml"
    policy.write_text(
        f"""
version: 1
approvers:
  tim: {{key_sha256: {sha(KEYS["tim"])}}}
agents:
  reporter:
    key_sha256: {sha(KEYS["reporter"])}
    rules:
      - {{action: write, resource: "s3://acme-data/outbox/*", decision: approve}}
approvals:
  public_url: http://127.0.0.1:8000
  notify:
    - {{type: slack, webhook_url_env: ACB_TEST_WEBHOOK_THAT_IS_NOT_SET}}
"""
    )
    monkeypatch.setenv("ACB_POLICY", str(policy))
    monkeypatch.setenv("ACB_DATA_DIR", str(tmp_path / "data"))
    for name in ("ACB_DATABASE_URL", "ACB_SIGNING_KEY", "ACB_TEST_WEBHOOK_THAT_IS_NOT_SET"):
        monkeypatch.delenv(name, raising=False)
    client = TestClient(app_from_env())
    r = client.post(
        "/v1/grants",
        headers={"X-Agent-Key": KEYS["reporter"]},
        json={"action": "write", "resource": "s3://acme-data/outbox/a.json", "justification": "x"},
    )
    assert r.status_code == 202
    last = json.loads((tmp_path / "data" / "audit.jsonl").read_text().splitlines()[-1])
    assert last["event"] == "approval.notify_failed" and last["channel"] == "slack"
    assert last["error"] == "environment variable ACB_TEST_WEBHOOK_THAT_IS_NOT_SET is not set"
    assert client.get("/approve/not-a-token").status_code == 404  # the routes are mounted
