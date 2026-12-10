"""Tell a human that a grant is waiting: Telegram (Bot API) and Slack (incoming webhook).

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


def telegram_payload(chat_id: str, ask: Ask, link: str) -> dict:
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
    if button_allowed(link):
        body["reply_markup"] = {"inline_keyboard": [[{"text": "Review request", "url": link}]]}
    else:
        lines += ["", f"Review: {html.escape(link, quote=True)}"]
    body["text"] = "\n".join(lines)
    return body


def slack_escape(text: str, limit: int = MAX_REASON) -> str:
    """Escape Slack's control characters. ``<`` is what starts a link, ``<!channel>`` or ``<@user>``.

    Backticks are replaced because the text is placed in a code span or block, which must not be closed early.
    """
    return clean(text, limit).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")


def slack_payload(ask: Ask, link: str) -> dict:
    """Incoming-webhook body. Agent text is escaped and fenced, so mrkdwn inside it is not rendered."""
    e = slack_escape
    text = "\n".join(
        [
            "*Approval needed*",
            f"Agent: `{e(ask.agent, 100)}`",
            f"Wants: `{e(ask.action, 40)}` on `{e(ask.resource, 520)}`",
            f"For {int(ask.ttl)} s once collected. Decide by {e(when(ask.approve_by))}.",
            f"Grant: `{e(ask.grant_id, 80)}`",
            "The agent's stated reason. These are the agent's own words; nobody has checked them:",
            f"```\n{e(ask.justification)}\n```",
            f"<{link}|Review request>",
        ]
    )
    return {"text": text, "unfurl_links": False, "unfurl_media": False}


def send(cfg: NotifierConfig, http, env: Mapping[str, str], ask: Ask, link: str) -> None:
    """POST one notification. Raises NotifyError with a message that is safe to log and audit."""
    secret = env.get(cfg.secret_env, "")
    if not secret:
        raise NotifyError(f"environment variable {cfg.secret_env} is not set")
    if cfg.kind == "telegram":
        if not _BOT_TOKEN.match(secret):
            raise NotifyError(f"environment variable {cfg.secret_env} does not hold a bot token")
        url, body = f"{TELEGRAM_API}/bot{secret}/sendMessage", telegram_payload(cfg.chat_id, ask, link)
    else:
        if not secret.startswith("https://") or any(c.isspace() for c in secret):
            raise NotifyError(f"environment variable {cfg.secret_env} does not hold an https webhook URL")
        url, body = secret, slack_payload(ask, link)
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
