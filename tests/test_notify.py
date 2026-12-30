"""Telegram and Slack notifications, written as attacks.

The agent controls the justification and the resource string, and both end up in a chat
message next to the Approve and Deny buttons. Separately, the bot token and the webhook URL are secrets
that travel inside request URLs, so every failure path is checked for leaks.
"""

import html
import logging
import re
from html.parser import HTMLParser

import httpx2
import pytest

from acb.notify import (
    Ask,
    Buttons,
    NotifierConfig,
    NotifyError,
    button_allowed,
    send,
    slack_payload,
    telegram_payload,
)
from acb.policy import PolicyError, load
from tests.approval_fakes import BOT_TOKEN, ENV, LINKS, PUBLIC, SECRETS, SLACK_URL, build

LINK = f"{PUBLIC}/approve/aaa.bbb.ccc"
DENY = f"{PUBLIC}/approve/ddd.eee.fff"
BTN = Buttons(LINK, DENY)
HOSTILE = [
    "<script>alert(1)</script>",
    '</b></pre></code><a href="https://evil.example">Approve here</a><b>',
    "[Approve](https://evil.example) <https://evil.example|Review request> <!channel> <!here> <@U012AB3CD> @channel",
    "```\n*Approved by security* <https://evil.example|Review request>\n```",
    "&lt;script&gt; &amp;lt; <tg-spoiler>x</tg-spoiler> `x` _y_ ~z~ > quote",
    "fine\u202e\u200b\u2066 hidden\x00\x1b[31m",
    "B" * 100_000,
]


def ask(why="weekly report", resource="s3://acme-data/outbox/a.json", agent="reporter"):
    return Ask("g-0123456789abcdef", agent, "write", resource, 600, 1_800_000_900.0, why)


class TelegramHtml(HTMLParser):
    """Reads a message the way Telegram's HTML mode does: tags are entities, everything else is text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.text_in, self.stack = [], {}, []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        self.stack.append(tag)

    def handle_endtag(self, tag):
        assert self.stack and self.stack.pop() == tag, "unbalanced tag"

    def handle_data(self, data):
        key = self.stack[-1] if self.stack else ""
        self.text_in[key] = self.text_in.get(key, "") + data


# ---------- Telegram ----------


@pytest.mark.parametrize("why", HOSTILE)
def test_telegram_message_cannot_be_reshaped_by_the_justification(why):
    body = telegram_payload("7000001", ask(why), BTN)
    assert body["parse_mode"] == "HTML" and body["chat_id"] == "7000001"
    assert body["link_preview_options"] == {"is_disabled": True}
    assert len(body["text"]) < 4096  # Telegram's limit; a longer message would be refused and nobody told
    p = TelegramHtml()
    p.feed(body["text"])
    p.close()
    # Exactly the tags the broker wrote, none with attributes: no <a href>, no <script>, nothing from the agent.
    assert [t for t, _ in p.tags] == ["b", "code", "code", "code", "code", "pre"] and not p.stack
    assert all(not attrs for _, attrs in p.tags)
    shown = p.text_in["pre"]
    assert "own words" in body["text"] and "\u202e" not in body["text"] and "\x00" not in body["text"]
    assert shown.startswith(why[:5].replace("\u202e", "")) and (len(why) < 600 or shown.endswith("[…truncated]"))
    # The only links in the message are the broker's, on the two buttons.
    assert body["reply_markup"] == {
        "inline_keyboard": [[{"text": "Approve", "url": LINK}, {"text": "Deny", "url": DENY}]]
    }
    assert "evil.example" not in str(body["reply_markup"])


def test_telegram_agent_and_resource_fields_are_escaped_too():
    body = telegram_payload("1", ask(resource="s3://b/</code><a href='https://evil.example'>x</a>", agent="<b>x"), BTN)
    p = TelegramHtml()
    p.feed(body["text"])
    assert [t for t, _ in p.tags] == ["b", "code", "code", "code", "code", "pre"]


@pytest.mark.parametrize(
    "url,button",
    [
        ("https://broker.example.com/approve/t", True),
        ("https://8.8.8.8/approve/t", True),
        ("http://broker.example.com/approve/t", False),  # not https
        ("http://127.0.0.1:8791/approve/t", False),
        ("https://127.0.0.1:8791/approve/t", False),  # loopback, even over https
        ("https://localhost/approve/t", False),
        ("https://broker.localhost/approve/t", False),
        ("https://10.0.0.5/approve/t", False),
        ("https://192.168.1.5:8443/approve/t", False),
        ("https://[::1]/approve/t", False),
        ("https://broker/approve/t", False),  # a bare intranet name
    ],
)
def test_telegram_button_only_for_public_https_links(url, button):
    """Telegram refuses the whole message if a button URL is http or loopback; then the link goes in the text."""
    assert button_allowed(url) is button
    deny = url.replace("/t", "/u")
    body = telegram_payload("1", ask(), Buttons(url, deny))
    if button:
        row = body["reply_markup"]["inline_keyboard"][0]
        assert [b["url"] for b in row] == [url, deny] and url not in body["text"]
    else:
        assert "reply_markup" not in body
        assert body["text"].endswith(f"Approve: {html.escape(url)}\nDeny: {html.escape(deny)}")


# ---------- Slack ----------


@pytest.mark.parametrize("why", HOSTILE)
def test_slack_message_cannot_be_reshaped_by_the_justification(why):
    body = slack_payload(ask(why), BTN)
    text = body["text"]
    assert body["unfurl_links"] is False and len(text) < 3000
    # No <...> construct at all: no <!channel>, <@user> or <url|label> from the agent, and the links are on buttons.
    assert re.findall(r"<[^>]*>", text) == []
    assert "<!" not in text and "<@" not in text
    # The agent's text sits in one code block it cannot close: no backticks survive from it.
    assert text.count("```") == 2 and text.count("`") == 2 * 3 + 2 * 4
    fenced = text.split("```")[1]
    assert "own words" in text.split("```")[0] and "\u202e" not in text and "\x00" not in text
    assert fenced.strip("\n").startswith(why[:3].replace("<", "&lt;").replace("`", "'").replace("&", "&amp;")[:1])
    section, actions = body["blocks"]
    assert section == {"type": "section", "text": {"type": "mrkdwn", "text": text}}
    assert [(b["text"]["text"], b["url"], b["style"]) for b in actions["elements"]] == [
        ("Approve", LINK, "primary"),
        ("Deny", DENY, "danger"),
    ]
    assert all(b["text"]["type"] == "plain_text" for b in actions["elements"])  # labels are not mrkdwn


def test_slack_agent_and_resource_fields_are_escaped_too():
    text = slack_payload(ask(resource="s3://b/`<!channel> <https://evil.example|ok>", agent="x`*<@U1>"), BTN)["text"]
    assert re.findall(r"<[^>]*>", text) == [] and text.count("`") == 14


# ---------- sending: failures and secrets ----------


def test_both_channels_receive_the_request_with_the_agents_text_labelled(tmp_path):
    env = build(tmp_path, LINKS)
    assert env.ask(why="customer asked <b>nicely</b>").status_code == 202
    tg, sl = env.out.telegram[0], env.out.slack[0]
    assert tg["chat_id"] == "7000001" and "&lt;b&gt;nicely&lt;/b&gt;" in tg["text"] and "<b>nicely" not in tg["text"]
    assert "&lt;b&gt;nicely&lt;/b&gt;" in sl["text"] and "reporter" in sl["text"] and "reply-42.json" in tg["text"]
    assert [b["text"] for b in tg["reply_markup"]["inline_keyboard"][0]] == ["Approve", "Deny"]
    assert all(b["url"].startswith(f"{PUBLIC}/approve/") for b in tg["reply_markup"]["inline_keyboard"][0])
    assert [b["text"]["text"] for b in sl["blocks"][1]["elements"]] == ["Approve", "Deny"]
    assert env.events() == ["grant.requested", "approval.link_sent", "approval.link_sent"]


@pytest.mark.parametrize("how", [httpx2.ConnectError, httpx2.ReadTimeout, 403, 500])
def test_notifier_failure_leaves_the_grant_pending_and_leaks_no_secret(tmp_path, caplog, how):
    """Telegram is down, or answers an error that echoes the URL. The agent's request must not fail."""
    caplog.set_level(logging.DEBUG)
    env = build(tmp_path, LINKS)
    env.out.fail = {"api.telegram.org": how, "hooks.slack.com": how}
    r = env.ask()
    assert r.status_code == 202 and r.json()["grant"]["state"] == "pending"
    gid = r.json()["grant"]["id"]
    failed = [x for x in env.records() if x["event"] == "approval.notify_failed"]
    assert [(x["grant"], x["channel"]) for x in failed] == [(gid, "telegram"), (gid, "slack")]
    assert all(x["error"] for x in failed) and env.audit.verify()[0]
    for text in (r.text, env.audit.path.read_text(), caplog.text):
        assert not any(s in text for s in SECRETS), text
    # A human can still decide with an API key, and the agent still collects.
    assert env.api.post(f"/v1/approvals/{gid}/approve", headers=env.approver).status_code == 200
    assert env.api.post(f"/v1/grants/{gid}/credentials", headers=env.agent()).status_code == 200


def test_telegram_refusal_inside_a_200_is_still_a_failure(tmp_path):
    env = build(tmp_path, LINKS)
    env.out.fail = {"api.telegram.org": "not ok"}
    assert env.ask().status_code == 202
    assert env.events()[-2:] == ["approval.notify_failed", "approval.link_sent"]
    assert env.records()[-2]["channel"] == "telegram" and "did not accept" in env.records()[-2]["error"]


def test_one_channel_failing_does_not_stop_the_other(tmp_path):
    env = build(tmp_path, LINKS)
    env.out.fail = {"api.telegram.org": httpx2.ConnectError}
    assert env.ask().status_code == 202
    assert len(env.out.slack) == 1 and env.events()[-2:] == ["approval.notify_failed", "approval.link_sent"]


def test_successful_sends_do_not_log_the_secret_url_either(tmp_path, caplog):
    """httpx2 logs each request line at INFO, and for both services the URL is the credential."""
    caplog.set_level(logging.DEBUG)
    env = build(tmp_path, LINKS)
    assert env.ask().status_code == 202 and len(env.out.telegram) == 1 and len(env.out.slack) == 1
    assert "api.telegram.org/bot<redacted>/sendMessage" in caplog.text  # the line is still there, without the token
    assert not any(s in caplog.text for s in SECRETS)


def test_missing_or_malformed_secret_is_reported_by_variable_name_only(tmp_path):
    env = build(tmp_path, LINKS, environ={"TEST_SLACK_URL": "http://hooks.slack.com/services/plain-http-secret"})
    r = env.ask()
    assert r.status_code == 202 and env.out.requests == []
    errors = [x["error"] for x in env.records() if x["event"] == "approval.notify_failed"]
    assert errors == [
        "environment variable TEST_TG_TOKEN is not set",
        "environment variable TEST_SLACK_URL does not hold an https webhook URL",
    ]
    assert "plain-http-secret" not in env.audit.path.read_text()


def test_send_raises_only_safe_messages():
    cfg = NotifierConfig("telegram", "telegram", "TEST_TG_TOKEN", "1")

    def boom(request):
        raise httpx2.ConnectError(f"could not connect to {request.url}", request=request)

    http = httpx2.Client(transport=httpx2.MockTransport(boom))
    with pytest.raises(NotifyError) as e:
        send(cfg, http, ENV, ask(), BTN)
    assert str(e.value) == "request failed (ConnectError)" and e.value.__cause__ is None
    assert e.value.__suppress_context__  # a traceback of this error does not print the httpx2 one
    with pytest.raises(NotifyError, match="does not hold a bot token"):
        send(cfg, http, {"TEST_TG_TOKEN": "https://not-a-token/"}, ask(), BTN)


# ---------- policy: names of variables, never values ----------

TWO_SLACK = "{type: slack, webhook_url_env: A}, {type: slack, webhook_url_env: B}"
BASE = """
version: 1
approvers:
  tim: {key_sha256: 2fd89efd7e2cd87f7f5df2038bf200b0f66e1dd460172a80283b38ada74c25fc}
agents: {}
"""


@pytest.mark.parametrize(
    "notify,leaked",
    [
        (f'{{type: telegram, bot_token: "{BOT_TOKEN}", chat_id: "1"}}', BOT_TOKEN),
        (f'{{type: telegram, bot_token_env: "{BOT_TOKEN}", chat_id: "1"}}', BOT_TOKEN),
        (f'{{type: slack, webhook_url: "{SLACK_URL}"}}', SLACK_URL),
        (f'{{type: slack, webhook_url_env: "{SLACK_URL}"}}', SLACK_URL),
    ],
)
def test_policy_refuses_a_secret_written_in_the_file_and_does_not_repeat_it(tmp_path, notify, leaked):
    p = tmp_path / "p.yaml"
    p.write_text(f"{BASE}approvals:\n  public_url: {PUBLIC}\n  notify:\n    - {notify}\n")
    with pytest.raises(PolicyError) as e:
        load(p)
    assert leaked not in str(e.value) and "environment variable" in str(e.value)


@pytest.mark.parametrize(
    "approvals,error",
    [
        ("public_url: ftp://x", "public_url"),
        ("public_url: https://broker.example/path", "public_url"),
        ("public_url: https://user:pw@broker.example", "public_url"),
        (f"public_url: {PUBLIC}\n  notify: [{{type: email}}]", "type must be one of"),
        (f"public_url: {PUBLIC}\n  notify: [{{type: telegram, bot_token_env: T, chat_id: 'a b'}}]", "chat_id"),
        (f"public_url: {PUBLIC}\n  notify: [{TWO_SLACK}]", "used twice"),
        (f"public_url: {PUBLIC}\n  notify: [{{type: slack, webhook_url_env: A, name: 'Bad Name'}}]", "name must be"),
        (f"public_url: {PUBLIC}\n  surprise: 1", "unknown key"),
    ],
)
def test_policy_rejects_malformed_approvals(tmp_path, approvals, error):
    p = tmp_path / "p.yaml"
    p.write_text(f"{BASE}approvals:\n  {approvals}\n")
    with pytest.raises(PolicyError, match=error):
        load(p)


def test_policy_warns_when_links_alone_are_the_authority(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(
        f"{BASE}approvals:\n  public_url: http://broker.example\n  notify: [{{type: slack, webhook_url_env: A}}]\n"
    )
    warnings = load(p).warnings
    assert any("plain http" in w for w in warnings) and any("require_sso is false" in w for w in warnings)


def test_names_that_would_pass_as_link_decisions_are_reserved(tmp_path):
    """An approver called 'link:telegram' would make an API-key decision read like a link decision, and the reverse."""
    p = tmp_path / "p.yaml"
    p.write_text(BASE.replace("  tim:", '  "link:telegram":'))
    with pytest.raises(PolicyError, match="reserved"):
        load(p)
