"""Tell a human that a grant is waiting: Telegram (Bot API) and Slack (incoming webhook).

Each message carries two buttons, Approve and Deny.

- ``url`` mode (the default, both services): each button opens its own signed, single-use
  approval link (see approvals.py). Nothing comes back from the chat service, so the bot
  needs no update polling and no webhook; a bot token shared with another program (one that
  long-polls ``getUpdates``) keeps working for both.
- Telegram ``callback`` mode: the buttons carry ``callback_data`` and Telegram delivers the
  press to the broker's webhook. Setting a webhook stops ``getUpdates`` for that bot, so this
  needs a bot of its own.
- Slack ``interactive`` mode: the buttons carry a signed token in ``value`` and Slack posts
  the press to the broker, signed with the app's signing secret.

Three rules shape this module:

- The bot token and the webhook URL are secrets, and both travel inside the request URL.
  The policy names the environment variable that holds each one. Nothing here puts the
  value into an exception, a log line or an audit record; failures are reported as an
  exception class name or an HTTP status and nothing else.
- Everything the agent wrote (justification, resource) is hostile input to a chat client.
  It is cleaned, truncated and escaped for the format it is sent in, and shown inside a
  code block so it cannot become a link, a mention or formatting.
- The HTTP client is passed in, so tests run against fakes.
"""

from __future__ import annotations

import html
import ipaddress
import logging
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

KINDS = ("telegram", "slack")
MODES = {"telegram": ("url", "callback"), "slack": ("url", "interactive")}
TELEGRAM_API = "https://api.telegram.org"
MAX_REASON = 600  # characters of the agent's text shown in a chat message
_BOT_TOKEN = re.compile(r"^\d+:[A-Za-z0-9_-]+$")
_BOT_URL = re.compile(r"(api\.telegram\.org/bot)[^/\s\"']+")


class _RedactSecrets(logging.Filter):
    """httpx2 logs every request line at INFO, URL included, and for both services the URL is the secret."""

    def __init__(self):
        super().__init__()
        self.secrets: set[str] = set()

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001 (a record that cannot be formatted is not ours to judge)
            return True
        clean_msg = _BOT_URL.sub(r"\1<redacted>", msg)
        for s in tuple(self.secrets):
            clean_msg = clean_msg.replace(s, "<redacted>")
        if clean_msg != msg:
            record.msg, record.args = clean_msg, ()
        return True


_redact = _RedactSecrets()
logging.getLogger("httpx2").addFilter(_redact)


class NotifyError(Exception):
    """A notification could not be sent. The message never contains a secret."""


@dataclass(frozen=True)
class NotifierConfig:
    kind: str  # telegram | slack
    name: str  # the channel name written to the audit log, e.g. "telegram"
    secret_env: str  # NAME of the env var holding the bot token / webhook URL
    chat_id: str = ""  # telegram only
    mode: str = "url"  # url | callback (telegram) | interactive (slack)
    # NAME of the env var holding the Telegram webhook secret token (callback mode) or the
    # Slack app's signing secret (interactive mode). Empty in url mode.
    verify_env: str = ""


@dataclass(frozen=True)
class Buttons:
    """What the Approve and Deny buttons carry: two URLs (url mode), two ``callback_data``
    strings (Telegram callback mode) or two signed tokens (Slack interactive mode)."""

    approve: str
    deny: str


@dataclass(frozen=True)
class Ask:
    """What a human is asked to decide. ``justification`` and ``resource`` come from the agent."""

    grant_id: str
    agent: str
    action: str
    resource: str
    ttl: int
    approve_by: float
    justification: str


def when(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M UTC")


def clean(text: str, limit: int) -> str:
    """Drop control and invisible format characters (bidi overrides, zero-width), then truncate."""
    kept = "".join(c for c in str(text) if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Co", "Cs"))
    return kept if len(kept) <= limit else kept[:limit] + " […truncated]"


def button_allowed(url: str) -> bool:
    """Telegram refuses inline URL buttons that are not public https (http://, localhost, private IPs)."""
    u = urlsplit(url)
    host = u.hostname or ""
    if u.scheme != "https" or not host:
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return "." in host and host != "localhost" and not host.endswith((".localhost", ".local", ".internal"))


def telegram_payload(chat_id: str, ask: Ask, buttons: Buttons, mode: str = "url") -> dict:
    """sendMessage body. parse_mode HTML, every dynamic value escaped; agent text sits in <pre>."""

    def e(s, limit=MAX_REASON):
        return html.escape(clean(s, limit), quote=True)

    lines = [
        "<b>Approval needed</b>",
        f"Agent: <code>{e(ask.agent, 100)}</code>",
        f"Wants: <code>{e(ask.action, 40)}</code> on <code>{e(ask.resource, 520)}</code>",
        f"For {int(ask.ttl)} s once collected. Decide by {e(when(ask.approve_by))}.",
        f"Grant: <code>{e(ask.grant_id, 80)}</code>",
        "",
        "The agent's stated reason. These are the agent's own words; nobody has checked them:",
        f"<pre>{e(ask.justification)}</pre>",
    ]
    body: dict = {
        "chat_id": chat_id,
        "parse_mode": "HTML",
        "link_preview_options": {"is_disabled": True},
    }
    if mode == "callback":
        row = [
            {"text": "Approve", "callback_data": buttons.approve},
            {"text": "Deny", "callback_data": buttons.deny},
        ]
        body["reply_markup"] = {"inline_keyboard": [row]}
    elif button_allowed(buttons.approve) and button_allowed(buttons.deny):
        row = [{"text": "Approve", "url": buttons.approve}, {"text": "Deny", "url": buttons.deny}]
        body["reply_markup"] = {"inline_keyboard": [row]}
    else:
        lines += [
            "",
            f"Approve: {html.escape(buttons.approve, quote=True)}",
            f"Deny: {html.escape(buttons.deny, quote=True)}",
        ]
    body["text"] = "\n".join(lines)
    return body


def slack_escape(text: str, limit: int = MAX_REASON) -> str:
    """Escape Slack's control characters. ``<`` is what starts a link, ``<!channel>`` or ``<@user>``.

    Backticks are replaced because the text is placed in a code span or block, which must not be closed early.
    """
    return clean(text, limit).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")


def slack_text(ask: Ask) -> str:
    """The request as mrkdwn. Agent text is escaped and fenced, so mrkdwn inside it is not rendered."""
    e = slack_escape
    return "\n".join(
        [
            "*Approval needed*",
            f"Agent: `{e(ask.agent, 100)}`",
            f"Wants: `{e(ask.action, 40)}` on `{e(ask.resource, 520)}`",
            f"For {int(ask.ttl)} s once collected. Decide by {e(when(ask.approve_by))}.",
            f"Grant: `{e(ask.grant_id, 80)}`",
            "The agent's stated reason. These are the agent's own words; nobody has checked them:",
            f"```\n{e(ask.justification)}\n```",
        ]
    )


SLACK_ACTIONS = {"approve": "acb_approve", "deny": "acb_deny"}


def slack_payload(ask: Ask, buttons: Buttons, mode: str = "url") -> dict:
    """Incoming-webhook body: the request in a section block, then an actions block with two buttons.

    url mode: each button opens its link. interactive mode: each button carries a signed token in
    ``value`` and Slack posts the press to the broker. ``text`` is the notification fallback and holds
    no link.
    """
    text = slack_text(ask)
    elements = []
    for verdict, label, style in (("approve", "Approve", "primary"), ("deny", "Deny", "danger")):
        b = {
            "type": "button",
            "text": {"type": "plain_text", "text": label},
            "style": style,
            "action_id": SLACK_ACTIONS[verdict] + ("" if mode == "interactive" else "_link"),
        }
        if mode == "interactive":
            b["value"] = getattr(buttons, verdict)
        else:
            b["url"] = getattr(buttons, verdict)
        elements.append(b)
    return {
        "text": text,
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": text}},
            {"type": "actions", "block_id": "acb_decision", "elements": elements},
        ],
        "unfurl_links": False,
        "unfurl_media": False,
    }


def bot_token(cfg: NotifierConfig, env: Mapping[str, str]) -> str:
    secret = env.get(cfg.secret_env, "")
    if not secret:
        raise NotifyError(f"environment variable {cfg.secret_env} is not set")
    if not _BOT_TOKEN.match(secret):
        raise NotifyError(f"environment variable {cfg.secret_env} does not hold a bot token")
    _redact.secrets.add(secret)
    return secret


def telegram_call(http, token: str, method: str, body: dict) -> dict:
    """One Bot API call. Raises NotifyError (never with the token in it); returns ``result``."""
    try:
        r = http.post(f"{TELEGRAM_API}/bot{token}/{method}", json=body)
    except Exception as e:  # noqa: BLE001 (the message can contain the URL, which holds the token)
        raise NotifyError(f"telegram {method} failed ({type(e).__name__})") from None
    try:
        doc = r.json()
    except ValueError:
        doc = None
    if r.status_code != 200 or not isinstance(doc, dict) or doc.get("ok") is not True:
        raise NotifyError(f"telegram {method} answered HTTP {r.status_code} without ok")
    return doc.get("result")


def send(cfg: NotifierConfig, http, env: Mapping[str, str], ask: Ask, buttons: Buttons) -> None:
    """POST one notification. Raises NotifyError with a message that is safe to log and audit."""
    if cfg.kind == "telegram":
        secret = bot_token(cfg, env)
        url, body = f"{TELEGRAM_API}/bot{secret}/sendMessage", telegram_payload(cfg.chat_id, ask, buttons, cfg.mode)
    else:
        secret = env.get(cfg.secret_env, "")
        if not secret:
            raise NotifyError(f"environment variable {cfg.secret_env} is not set")
        if not secret.startswith("https://") or any(c.isspace() for c in secret):
            raise NotifyError(f"environment variable {cfg.secret_env} does not hold an https webhook URL")
        url, body = secret, slack_payload(ask, buttons, cfg.mode)
    _redact.secrets.add(secret)
    try:
        r = http.post(url, json=body)
    except Exception as e:  # noqa: BLE001 (the original message can contain the URL, which is the secret)
        raise NotifyError(f"request failed ({type(e).__name__})") from None
    if r.status_code != 200:
        raise NotifyError(f"{cfg.kind} answered HTTP {r.status_code}")
    if cfg.kind == "telegram":
        try:
            accepted = r.json().get("ok") is True
        except (ValueError, AttributeError):
            accepted = False
        if not accepted:  # the description is not repeated: it is the service's text, not ours
            raise NotifyError("telegram answered 200 but did not accept the message")
