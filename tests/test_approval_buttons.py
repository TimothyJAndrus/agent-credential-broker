"""Approve and Deny buttons in Telegram and Slack, written as attacks.

URL mode (the default): each button opens its own signed, single-use link that can make one
decision only. Telegram callback mode and Slack interactive mode: the press comes back to the
broker, which checks who sent it (the webhook secret token, or Slack's request signature) and
who pressed (an approver's Telegram or Slack account), then decides once.
"""

import hashlib
import hmac
import json
import logging
import secrets
from urllib.parse import quote, urlsplit

import jwt
import pytest

from acb.approvals import LINK_AUD
from acb.policy import PolicyError
from tests.approval_fakes import BOT_TOKEN, LINKS, PUBLIC, SECRETS, SLACK_SIGNING, TG_HOOK_SECRET, build
from tests.conftest import KEYS, sha

CHAT = "7000001"
TIM_TG, ANA_TG, EVE_TG = "111111", "222222", "999999"
TIM_SLACK, EVE_SLACK = "U0TIMTIM", "U0EVEEVE"
BUTTONS = f"""approvals:
  public_url: {PUBLIC}
  notify:
    - type: telegram
      bot_token_env: TEST_TG_TOKEN
      chat_id: "{CHAT}"
      mode: callback
      webhook_secret_env: TEST_TG_HOOK
    - {{type: slack, webhook_url_env: TEST_SLACK_URL, mode: interactive, signing_secret_env: TEST_SLACK_SIGNING}}
"""
CHAT_APPROVERS = f"""approvers:
  tim: {{key_sha256: {sha(KEYS["tim"])}, telegram: {{user_id: "{TIM_TG}"}}, slack: {{user_id: {TIM_SLACK}}}}}
  ana: {{telegram: {{user_id: {ANA_TG}}}}}
"""
HOOK = "/approve/telegram/telegram/webhook"
INTERACTIVE = "/approve/slack/slack/interactive"
RESPONSE_URL = "https://hooks.slack.com/actions/T000/1234/abcdef"


@pytest.fixture
def lk(tmp_path):
    return build(tmp_path, LINKS)


@pytest.fixture
def cb(tmp_path):
    return build(tmp_path, BUTTONS, approvers=CHAT_APPROVERS)


# ---------- URL buttons (default) ----------


def test_each_button_opens_its_own_link_that_makes_one_decision(lk):
    gid, approve = lk.pending()
    deny = lk.deny_paths
    tokens = {k: [p.rsplit("/", 1)[1] for p in (approve[k], deny[k])] for k in approve}
    for ch, (a, d) in tokens.items():
        ca, cd = (jwt.decode(t, options={"verify_signature": False}) for t in (a, d))
        assert (ca["act"], cd["act"], ca["ch"], cd["ch"]) == ("approve", "deny", ch, ch)
        assert ca["jti"] != cd["jti"] and ca["grant"] == cd["grant"] == gid
    sent = [r for r in lk.records() if r["event"] == "approval.link_sent"]
    assert [set(r["links"]) for r in sent] == [{"approve", "deny"}] * 2 and {r["mode"] for r in sent} == {"url"}
    # Opening a button shows the request with that one decision to confirm. Nothing is decided by opening it.
    page = lk.client.get(approve["telegram"]).text
    assert '<button type="submit" name="decision" value="approve">' in page and 'value="deny"' not in page
    page = lk.client.get(deny["telegram"]).text
    assert 'value="deny"' in page and 'value="approve"' not in page
    assert lk.state(gid) == "pending"


def test_a_button_link_cannot_make_the_other_decision_and_is_not_spent_by_trying(lk):
    gid, approve = lk.pending()
    r = lk.client.post(approve["telegram"], data={"decision": "deny"})
    assert r.status_code == 400 and "can only approve" in r.text and lk.state(gid) == "pending"
    r = lk.client.post(lk.deny_paths["slack"], data={"decision": "approve"})
    assert r.status_code == 400 and lk.state(gid) == "pending"
    assert lk.client.post(approve["telegram"], data={"decision": "approve"}).status_code == 200
    assert lk.state(gid) == "approved"


def test_the_act_claim_is_signed(lk):
    """Flip ``act`` in the payload, keep the signature: the link is no longer valid at all."""
    _, approve = lk.pending()
    head, body, sig = approve["slack"].rsplit("/", 1)[1].split(".")
    claims = jwt.decode(f"{head}.{body}.{sig}", options={"verify_signature": False})
    claims["act"] = "deny"
    forged = jwt.utils.base64url_encode(json.dumps(claims).encode()).decode()
    assert lk.client.get(f"/approve/{head}.{forged}.{sig}").status_code == 404
    # A token the broker signed with an unknown act is refused too.
    g = lk.store.get(claims["grant"])
    odd = lk.signer.sign(LINK_AUD, g.approve_by, grant=g.id, ch="slack", jti="x" * 22, act="escalate")
    assert lk.client.get(f"/approve/{odd}").status_code == 404


def test_link_without_act_still_offers_both(lk):
    """Links minted before buttons (and by operators through ``mint``) keep both decisions."""
    gid, _ = lk.pending()
    link, _ = lk.app.state.approval_links.mint(lk.store.get(gid), "telegram")
    page = lk.client.get(urlsplit(link).path).text
    assert 'value="approve"' in page and 'value="deny"' in page


def test_url_mode_needs_no_inbound_endpoint(lk):
    """The default sends only; nothing listens for Telegram or Slack, so a shared bot token is safe."""
    for path in (HOOK, INTERACTIVE):
        assert lk.api.post(path, content=b"{}").status_code == 404
    assert [m for m, _ in lk.out.telegram_calls] == []
    lk.ask()
    assert [m for m, _ in lk.out.telegram_calls] == ["sendMessage"]  # never getUpdates or setWebhook


# ---------- Telegram callback mode ----------


def press(env, data, user=TIM_TG, chat=CHAT, secret=TG_HOOK_SECRET, update_id=1):
    update = {
        "update_id": update_id,
        "callback_query": {
            "id": f"cq-{update_id}",
            "from": {"id": int(user), "is_bot": False, "first_name": "x"},
            "message": {"message_id": 1, "chat": {"id": int(chat), "type": "private"}},
            "data": data,
        },
    }
    headers = {"X-Telegram-Bot-Api-Secret-Token": secret} if secret is not None else {}
    return env.api.post(HOOK, json=update, headers=headers)


def callback_buttons(env, i=-1):
    row = env.out.telegram[i]["reply_markup"]["inline_keyboard"][0]
    return {b["text"]: b["callback_data"] for b in row}


def answers(env):
    return [b["text"] for m, b in env.out.telegram_calls if m == "answerCallbackQuery"]


def test_callback_buttons_are_small_signed_and_decide_once(cb):
    r = cb.ask()
    gid = r.json()["grant"]["id"]
    btn = callback_buttons(cb)
    assert set(btn) == {"Approve", "Deny"} and all(len(v.encode()) <= 64 for v in btn.values())
    assert all("url" not in b for b in cb.out.telegram[-1]["reply_markup"]["inline_keyboard"][0])
    assert press(cb, btn["Approve"]).status_code == 200
    assert cb.state(gid) == "approved" and cb.store.get(gid).decided_by == "tim"
    rec = next(r for r in cb.records() if r["event"] == "grant.approved")
    assert (rec["by"], rec["auth"], rec["via"], rec["user"]) == ("tim", "telegram", "callback:telegram", TIM_TG)
    assert answers(cb) == ["Approved by tim."]
    edit = next(b for m, b in cb.out.telegram_calls if m == "editMessageText")
    assert edit["chat_id"] == CHAT and "reply_markup" not in edit and "Approved by tim." in edit["text"]
    # Pressing again, or pressing Deny on the same message, changes nothing.
    assert press(cb, btn["Approve"], update_id=2).status_code == 200
    assert press(cb, btn["Deny"], user=ANA_TG, update_id=3).status_code == 200
    assert answers(cb)[1:] == ["Already decided from this message."] * 2
    assert cb.state(gid) == "approved" and cb.events().count("approval.button_replayed") == 2
    assert cb.audit.verify()[0]


def test_deny_by_another_approver(cb):
    gid = cb.ask().json()["grant"]["id"]
    assert press(cb, callback_buttons(cb)["Deny"], user=ANA_TG).status_code == 200
    rec = cb.records()[-1]
    assert cb.state(gid) == "denied" and (rec["event"], rec["by"], rec["user"]) == (
        "grant.denied_by_human",
        "ana",
        ANA_TG,
    )


@pytest.mark.parametrize("secret", [None, "", "wrong", TG_HOOK_SECRET + "x", TG_HOOK_SECRET.upper()])
def test_webhook_without_the_secret_token_is_refused(cb, secret):
    gid = cb.ask().json()["grant"]["id"]
    assert press(cb, callback_buttons(cb)["Approve"], secret=secret).status_code == 401
    assert cb.state(gid) == "pending" and cb.records()[-1]["event"] == "approval.button_rejected"
    assert answers(cb) == []  # an unauthenticated caller gets nothing sent on its behalf


def test_someone_who_is_not_an_approver_cannot_decide_and_spends_nothing(cb):
    gid = cb.ask().json()["grant"]["id"]
    btn = callback_buttons(cb)
    assert press(cb, btn["Approve"], user=EVE_TG).status_code == 200
    assert cb.state(gid) == "pending" and answers(cb) == ["You are not an approver on this broker."]
    rec = cb.records()[-1]
    assert rec["event"] == "approval.button_denied" and rec["user"] == EVE_TG
    assert press(cb, btn["Approve"], update_id=2).status_code == 200  # tim can still decide
    assert cb.state(gid) == "approved"


def test_forged_and_borrowed_callback_data_is_refused(cb):
    gid1 = cb.ask().json()["grant"]["id"]
    b1 = callback_buttons(cb)
    gid2 = cb.ask(resource="s3://acme-data/outbox/other.json").json()["grant"]["id"]
    v, _, mac = b1["Approve"].split("|")
    attempts = [
        f"a|{gid2}|{mac}",  # grant 1's MAC on grant 2
        f"d|{gid1}|{mac}",  # approve's MAC turned into deny
        f"a|{gid1}|{'0' * 32}",
        f"a|{gid1}",
        "a|../approvals|x",
        "",
        "x" * 64,
    ]
    for i, data in enumerate(attempts):
        assert press(cb, data, update_id=10 + i).status_code == 200
    assert cb.state(gid1) == cb.state(gid2) == "pending"
    assert cb.events().count("approval.button_rejected") == len(attempts)
    assert set(answers(cb)) == {"This button is not valid."}


def test_a_button_pressed_in_another_chat_is_refused(cb):
    """A message forwarded or copied elsewhere keeps its buttons; the press must come from the configured chat."""
    gid = cb.ask().json()["grant"]["id"]
    assert press(cb, callback_buttons(cb)["Approve"], chat="7000002").status_code == 200
    assert cb.state(gid) == "pending" and cb.records()[-1]["reason"] == "pressed in another chat"


def test_callback_after_the_window_closes_decides_nothing(cb):
    gid = cb.ask().json()["grant"]["id"]
    cb.clock.t += 901
    press(cb, callback_buttons(cb)["Approve"])
    assert cb.state(gid) == "denied" and cb.store.get(gid).decided_by == "expired"
    assert answers(cb)[0].startswith("Nothing was changed")


def test_other_updates_are_acknowledged_and_ignored(cb):
    gid = cb.ask().json()["grant"]["id"]
    for body in ({"update_id": 5, "message": {"text": "/approve"}}, [], "x", {"callback_query": "x"}):
        r = cb.api.post(HOOK, json=body, headers={"X-Telegram-Bot-Api-Secret-Token": TG_HOOK_SECRET})
        assert r.status_code == 200
    assert cb.state(gid) == "pending" and answers(cb) == []


def test_bot_token_and_webhook_secret_never_reach_logs_or_audit(cb, caplog):
    caplog.set_level(logging.DEBUG)
    cb.ask()
    press(cb, callback_buttons(cb)["Approve"])
    text = caplog.text + cb.audit.path.read_text()
    assert "bot<redacted>/answerCallbackQuery" in caplog.text
    assert not any(s in text for s in SECRETS) and BOT_TOKEN not in text


# ---------- Slack interactive mode ----------


def slack_post(env, payload, secret=SLACK_SIGNING, ts=None, sig=None):
    body = "payload=" + quote(json.dumps(payload))
    ts = str(int(env.clock())) if ts is None else ts
    mac = "v0=" + hmac.new(secret.encode(), f"v0:{ts}:{body}".encode(), hashlib.sha256).hexdigest()
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Slack-Request-Timestamp": ts,
        "X-Slack-Signature": mac if sig is None else sig,
    }
    return env.api.post(INTERACTIVE, content=body.encode(), headers=headers)


def slack_buttons(env, i=-1):
    return {b["text"]["text"]: b for b in env.out.slack[i]["blocks"][1]["elements"]}


def interaction(button, user=TIM_SLACK, response_url=RESPONSE_URL, action_id=None, value=None):
    return {
        "type": "block_actions",
        "user": {"id": user, "team_id": "T000"},
        "team": {"id": "T000"},
        "response_url": response_url,
        "actions": [
            {
                "action_id": action_id or button["action_id"],
                "block_id": "acb_decision",
                "value": button["value"] if value is None else value,
                "type": "button",
            }
        ],
    }


def test_slack_buttons_carry_signed_tokens_and_decide_once(cb):
    gid = cb.ask().json()["grant"]["id"]
    btn = slack_buttons(cb)
    assert {b["action_id"] for b in btn.values()} == {"acb_approve", "acb_deny"}
    assert all("url" not in b and len(b["value"]) <= 2000 for b in btn.values())
    req = interaction(btn["Approve"])
    assert slack_post(cb, req).status_code == 200
    assert cb.state(gid) == "approved"
    rec = next(r for r in cb.records() if r["event"] == "grant.approved")
    assert (rec["by"], rec["auth"], rec["via"], rec["user"]) == ("tim", "slack", "interactive:slack", TIM_SLACK)
    url, msg = cb.out.slack_responses[-1]
    assert url == RESPONSE_URL and msg["replace_original"] is True and msg["text"].endswith("*Approved by tim.*")
    # Slack retries, or someone replays the signed request within its 5 minutes: no second decision.
    assert slack_post(cb, req).status_code == 200
    assert slack_post(cb, interaction(btn["Deny"])).status_code == 200
    assert cb.state(gid) == "approved" and cb.events().count("grant.approved") == 1
    assert cb.events().count("approval.button_replayed") == 1  # the Deny press lost on the grant state instead


@pytest.mark.parametrize(
    "how",
    ["wrong secret", "stale", "future", "no timestamp", "bad signature", "tampered body"],
)
def test_unsigned_or_stale_slack_requests_are_refused(cb, how):
    gid = cb.ask().json()["grant"]["id"]
    req = interaction(slack_buttons(cb)["Approve"])
    now = int(cb.clock())
    kwargs = {
        "wrong secret": {"secret": secrets.token_hex(16)},
        "stale": {"ts": str(now - 301)},
        "future": {"ts": str(now + 301)},
        "no timestamp": {"ts": ""},
        "bad signature": {"sig": "v0=" + "0" * 64},
    }.get(how, {})
    if how == "tampered body":
        body = "payload=" + quote(json.dumps(req))  # sign one body, send another
        mac = "v0=" + hmac.new(SLACK_SIGNING.encode(), f"v0:{now}:{body}".encode(), hashlib.sha256).hexdigest()
        req["user"]["id"] = EVE_SLACK
        r = cb.api.post(
            INTERACTIVE,
            content=("payload=" + quote(json.dumps(req))).encode(),
            headers={"X-Slack-Request-Timestamp": str(now), "X-Slack-Signature": mac},
        )
        assert r.status_code == 401
    else:
        assert slack_post(cb, req, **kwargs).status_code == 401
    assert cb.state(gid) == "pending" and cb.records()[-1]["event"] == "approval.button_rejected"
    assert cb.out.slack_responses == []


def test_slack_user_who_is_not_an_approver_is_told_privately_and_spends_nothing(cb):
    gid = cb.ask().json()["grant"]["id"]
    btn = slack_buttons(cb)
    assert slack_post(cb, interaction(btn["Approve"], user=EVE_SLACK)).status_code == 200
    assert cb.state(gid) == "pending"
    _, msg = cb.out.slack_responses[-1]
    assert msg["response_type"] == "ephemeral" and msg["replace_original"] is False
    assert slack_post(cb, interaction(btn["Approve"])).status_code == 200
    assert cb.state(gid) == "approved"


def test_slack_button_values_cannot_be_swapped_or_reused_elsewhere(cb):
    gid = cb.ask().json()["grant"]["id"]
    btn = slack_buttons(cb)
    # The Approve action carrying the Deny token, and the other way round.
    slack_post(cb, interaction(btn["Approve"], value=btn["Deny"]["value"]))
    slack_post(cb, interaction(btn["Deny"], value=btn["Approve"]["value"]))
    # A token for the same grant minted for another channel; a link token without act; garbage.
    g = cb.store.get(gid)
    other = cb.signer.sign(LINK_AUD, g.approve_by, grant=gid, ch="telegram", jti="y" * 22, act="approve")
    bare = cb.signer.sign(LINK_AUD, g.approve_by, grant=gid, ch="slack", jti="z" * 22)
    for value in (other, bare, "not-a-token"):
        slack_post(cb, interaction(btn["Approve"], value=value))
    assert cb.state(gid) == "pending" and cb.events().count("approval.button_rejected") == 5


def test_slack_response_url_is_only_ever_slack(cb):
    gid = cb.ask().json()["grant"]["id"]
    btn = slack_buttons(cb)
    for url in (
        "https://evil.example/collect",
        "http://hooks.slack.com/actions/x",
        "https://hooks.slack.com.evil.example/x",
    ):
        slack_post(cb, interaction(btn["Approve"], user=EVE_SLACK, response_url=url))
    assert cb.out.slack_responses == [] and all(r.url.host != "evil.example" for r in cb.out.requests)
    assert cb.state(gid) == "pending"


def test_expired_slack_button_decides_nothing(cb):
    gid = cb.ask().json()["grant"]["id"]
    cb.clock.t += 901
    slack_post(cb, interaction(slack_buttons(cb)["Approve"]))
    assert cb.state(gid) == "pending" and cb.records()[-1]["reason"] == "ExpiredSignatureError"
    assert cb.out.slack_responses[-1][1]["text"] == "This button no longer works."


# ---------- policy ----------


@pytest.mark.parametrize(
    "notify,approvers,error",
    [
        (  # callback mode without anyone who can press
            '{type: telegram, bot_token_env: T, chat_id: "1", mode: callback, webhook_secret_env: H}',
            None,
            "needs at least one approver with",
        ),
        ('{type: telegram, bot_token_env: T, chat_id: "1", mode: callback}', CHAT_APPROVERS, "webhook_secret_env"),
        (
            "{type: telegram, bot_token_env: T, chat_id: '@acb', mode: callback, webhook_secret_env: H}",
            CHAT_APPROVERS,
            "numeric with mode: callback",
        ),
        ('{type: telegram, bot_token_env: T, chat_id: "1", webhook_secret_env: H}', None, "only used with mode"),
        ('{type: telegram, bot_token_env: T, chat_id: "1", mode: interactive}', None, "mode must be one of"),
        ("{type: slack, webhook_url_env: S, mode: callback}", None, "mode must be one of"),
        ("{type: slack, webhook_url_env: S, mode: interactive}", CHAT_APPROVERS, "signing_secret_env"),
        (
            f"{{type: slack, webhook_url_env: S, mode: interactive, signing_secret: {SLACK_SIGNING}}}",
            CHAT_APPROVERS,
            "secrets do not go",
        ),
        ('{type: telegram, bot_token_env: T, chat_id: "1", colour: red}', None, "unknown key"),
    ],
)
def test_policy_rejects_unsafe_button_settings(tmp_path, notify, approvers, error):
    approvals = f"approvals:\n  public_url: {PUBLIC}\n  notify:\n    - {notify}\n"
    with pytest.raises(PolicyError, match=error) as e:
        build(tmp_path, approvals, approvers=approvers)
    assert SLACK_SIGNING not in str(e.value)


@pytest.mark.parametrize(
    "approvers,error",
    [
        ("approvers:\n  tim: {telegram: {user_id: abc}}\n", "user_id"),
        ("approvers:\n  tim: {telegram: 111}\n", "user_id"),
        ("approvers:\n  tim: {slack: {user_id: tim}}\n", "user_id"),
        ("approvers:\n  tim: {telegram: {user_id: 1, name: x}}\n", "user_id"),
        ("approvers:\n  a: {telegram: {user_id: 1}}\n  b: {telegram: {user_id: 1}}\n", "already mapped"),
    ],
)
def test_policy_rejects_bad_chat_identities(tmp_path, approvers, error):
    with pytest.raises(PolicyError, match=error):
        build(tmp_path, BUTTONS, approvers=approvers)


def test_chat_buttons_are_refused_when_sign_in_is_required(tmp_path):
    from tests.approval_fakes import SSO

    approvals = SSO.replace(
        '{type: telegram, bot_token_env: TEST_TG_TOKEN, chat_id: "7000001"}',
        '{type: telegram, bot_token_env: TEST_TG_TOKEN, chat_id: "7000001", mode: callback, webhook_secret_env: H}',
    )
    approvers = CHAT_APPROVERS.replace("ana: {", "ana: {sso: {sub: x}, ")
    with pytest.raises(PolicyError, match="cannot be used with approvals.require_sso"):
        build(tmp_path, approvals, approvers=approvers)


def test_chat_account_listed_without_a_mode_that_asks_it_is_a_warning(tmp_path):
    env = build(tmp_path, LINKS, approvers=CHAT_APPROVERS)
    assert any("never asked" in w for w in env.policy.warnings)


def test_approver_with_only_a_chat_account_needs_no_api_key(cb):
    assert cb.policy.approvers["ana"].key_sha256 == ""
    gid = cb.ask().json()["grant"]["id"]
    assert cb.api.post(f"/v1/approvals/{gid}/approve", headers={"X-Approver-Key": ""}).status_code == 401


# ---------- registering the Telegram webhook ----------


def test_webhook_cli_refuses_a_possibly_shared_bot_and_never_leaks(cb, capsys, monkeypatch):
    import httpx2

    from acb import cli

    calls = []

    def handler(request):
        calls.append((request.url.path.rsplit("/", 1)[1], json.loads(request.content)))
        return httpx2.Response(200, json={"ok": True, "result": True})

    http = httpx2.Client(transport=httpx2.MockTransport(handler))
    for k, v in (("TEST_TG_TOKEN", BOT_TOKEN), ("TEST_TG_HOOK", TG_HOOK_SECRET)):
        monkeypatch.setenv(k, v)
    path = str(cb.policy_path)
    assert cli.main(["telegram-webhook", path, "telegram", "--set"], http=http) == 2
    assert "stops getUpdates" in capsys.readouterr().out and calls == []
    assert cli.main(["telegram-webhook", path, "slack", "--set", "--dedicated-bot"], http=http) == 1
    assert cli.main(["telegram-webhook", path, "telegram", "--set", "--dedicated-bot"], http=http) == 0
    method, body = calls[-1]
    assert method == "setWebhook" and body["url"] == f"{PUBLIC}{HOOK}" and body["allowed_updates"] == ["callback_query"]
    assert body["secret_token"] == TG_HOOK_SECRET  # sent to Telegram, the only place it goes
    assert cli.main(["telegram-webhook", path, "telegram", "--delete"], http=http) == 0
    assert calls[-1][0] == "deleteWebhook"
    out = capsys.readouterr().out
    assert BOT_TOKEN not in out and TG_HOOK_SECRET not in out
