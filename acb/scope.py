"""Scope grammar: one action on one resource, with an optional trailing wildcard.

A scope is the unit of permission an agent asks for, e.g. ``read`` on
``s3://acme-data/reports/*``. Four resource types are understood:

    s3://bucket/key              read, write, list   (object key or key prefix)
    dynamodb://table/pk          read, write         (partition key value or prefix)
    secretsmanager://name        read                (secret name or name prefix)
    bedrock://foundation-model/id        invoke      (model id or id prefix)
    bedrock://inference-profile/id       invoke      (inference profile id or prefix)

The grammar is deliberately narrow so that containment ("is this request
inside what the policy allows?") is a prefix check that can be proven correct,
and so that a resource string can never smuggle IAM syntax
(``${aws:username}``, ``?``, mid-string ``*``) into a session policy. Every
type has the same shape (a container, a name, one optional trailing ``*``), so
one containment rule covers them all.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_S3_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
# S3 "safe characters" only. No '$', '{', '?', '[', '*' except one at the end.
_S3_KEY = re.compile(r"^[A-Za-z0-9!_.'()/-]*$")
_DDB_TABLE = re.compile(r"^[A-Za-z0-9_.-]{3,255}$")
# Partition key values as they appear in single-table designs (TENANT#42#ORDER#7).
_DDB_KEY = re.compile(r"^[A-Za-z0-9_.:#@=+/-]*$")
# The characters Secrets Manager allows in a secret name.
_SECRET_NAME = re.compile(r"^[A-Za-z0-9/_+=.@-]*$")
_BEDROCK_KINDS = ("foundation-model", "inference-profile")
_BEDROCK_ID = re.compile(r"^([a-z0-9][a-z0-9.:-]*)?$")

SERVICE_ACTIONS = {
    "s3": ("read", "write", "list"),
    "dynamodb": ("read", "write"),
    "secretsmanager": ("read",),
    "bedrock": ("invoke",),
}
ACTIONS = tuple(dict.fromkeys(a for acts in SERVICE_ACTIONS.values() for a in acts))
_EXAMPLES = "s3://bucket/key, dynamodb://table/partition-key, secretsmanager://name or bedrock://foundation-model/id"


class ScopeError(ValueError):
    """The requested scope is malformed. The message is safe to return to the caller."""


@dataclass(frozen=True)
class Scope:
    action: str
    service: str  # s3 | dynamodb | secretsmanager | bedrock
    container: str  # bucket, table, bedrock resource kind; "" for secretsmanager
    prefix: str  # the name (key, partition key value, secret name, model id), or its prefix when wildcard is True
    wildcard: bool

    @property
    def bucket(self) -> str:
        return self.container

    @property
    def resource(self) -> str:
        path = f"{self.container}/{self.prefix}" if self.container else self.prefix
        return f"{self.service}://{path}{'*' if self.wildcard else ''}"

    def __str__(self) -> str:
        return f"{self.action}:{self.resource}"

    def _same_place(self, other: Scope) -> bool:
        return (self.action, self.service, self.container) == (other.action, other.service, other.container)

    def within(self, allowed: Scope) -> bool:
        """True if everything this scope can touch is also covered by ``allowed``."""
        if not self._same_place(allowed):
            return False
        if allowed.wildcard:
            return self.prefix.startswith(allowed.prefix)
        return not self.wildcard and self.prefix == allowed.prefix

    def overlaps(self, other: Scope) -> bool:
        """True if something is reachable through both scopes (same action, service and container)."""
        if not self._same_place(other):
            return False
        if self.wildcard and other.wildcard:
            return self.prefix.startswith(other.prefix) or other.prefix.startswith(self.prefix)
        if self.wildcard:
            return other.prefix.startswith(self.prefix)
        if other.wildcard:
            return self.prefix.startswith(other.prefix)
        return self.prefix == other.prefix

    def sibling_hint(self) -> str | None:
        """For a prefix that stops mid-name, an example of something else it also matches."""
        if not self.wildcard or not self.prefix:
            return None
        if self.service in ("s3", "secretsmanager") and not self.prefix.endswith("/"):
            return f"{self.prefix}-archive/; end the prefix with '/' if you mean a folder"
        if self.service == "dynamodb" and self.prefix[-1].isalnum():
            return f"{self.prefix}0; end the prefix with your key delimiter (such as '#') if you mean one tenant"
        return None


def _split_container(rest: str, what: str, example: str) -> tuple[str, str]:
    container, sep, name = rest.partition("/")
    if not sep:
        raise ScopeError(f"resource needs a {what} after the {example}")
    return container, name


def _strip_wildcard(name: str) -> tuple[str, bool]:
    return (name[:-1], True) if name.endswith("*") else (name, False)


def _parse_s3(action: str, rest: str) -> Scope:
    bucket, key = _split_container(rest, "key or prefix", "bucket, e.g. s3://bucket/*")
    if not _S3_BUCKET.match(bucket) or ".." in bucket:
        raise ScopeError("invalid bucket name")
    key, wildcard = _strip_wildcard(key)
    if not _S3_KEY.match(key):
        raise ScopeError("key may only use S3 safe characters, with '*' allowed only at the end")
    if key.startswith("/") or "//" in key:
        raise ScopeError("key may not start with '/' or contain empty segments")
    if any(seg in (".", "..") for seg in key.split("/")):
        raise ScopeError("key may not contain '.' or '..' segments")
    if not wildcard and (key == "" or key.endswith("/")):
        raise ScopeError("an exact key cannot be empty or end in '/'; use a trailing '*' for a prefix")
    if action == "list" and not wildcard:
        raise ScopeError("list needs a prefix, e.g. s3://bucket/reports/*")
    return Scope(action, "s3", bucket, key, wildcard)


def _parse_dynamodb(action: str, rest: str) -> Scope:
    table, key = _split_container(rest, "partition key value or prefix", "table, e.g. dynamodb://orders/tenant-42#*")
    if not _DDB_TABLE.match(table):
        raise ScopeError("invalid table name")
    key, wildcard = _strip_wildcard(key)
    if not _DDB_KEY.match(key):
        raise ScopeError("partition key may only use letters, digits and _.:#@=+/- with '*' allowed only at the end")
    if not wildcard and key == "":
        raise ScopeError("an exact partition key cannot be empty; use a trailing '*' for a prefix")
    return Scope(action, "dynamodb", table, key, wildcard)


def _parse_secretsmanager(action: str, rest: str) -> Scope:
    name, wildcard = _strip_wildcard(rest)
    if not _SECRET_NAME.match(name):
        raise ScopeError("secret name may only use letters, digits and /_+=.@- with '*' allowed only at the end")
    if not wildcard and name == "":
        raise ScopeError("an exact secret name cannot be empty; use a trailing '*' for a prefix")
    return Scope(action, "secretsmanager", "", name, wildcard)


def _parse_bedrock(action: str, rest: str) -> Scope:
    kind, model = _split_container(
        rest, "model id", "kind, e.g. bedrock://foundation-model/amazon.titan-embed-text-v2:0"
    )
    if kind not in _BEDROCK_KINDS:
        raise ScopeError(f"bedrock resource must start with one of {', '.join(_BEDROCK_KINDS)}")
    model, wildcard = _strip_wildcard(model)
    if not _BEDROCK_ID.match(model):
        raise ScopeError("model id may only use lowercase letters, digits and .:- with '*' allowed only at the end")
    if not wildcard and model == "":
        raise ScopeError("an exact model id cannot be empty; use a trailing '*' for a prefix")
    return Scope(action, "bedrock", kind, model, wildcard)


_PARSERS = {
    "s3": _parse_s3,
    "dynamodb": _parse_dynamodb,
    "secretsmanager": _parse_secretsmanager,
    "bedrock": _parse_bedrock,
}


def parse(action: str, resource: str) -> Scope:
    if action not in ACTIONS:
        raise ScopeError(f"unknown action {action!r}; expected one of {', '.join(ACTIONS)}")
    if not isinstance(resource, str):
        raise ScopeError(f"resource must look like {_EXAMPLES}")
    if len(resource) > 512:
        raise ScopeError("resource too long")
    service, sep, rest = resource.partition("://")
    if not sep or service not in _PARSERS:
        raise ScopeError(f"resource must look like {_EXAMPLES}")
    if action not in SERVICE_ACTIONS[service]:
        raise ScopeError(f"{service} resources support {', '.join(SERVICE_ACTIONS[service])}; not {action}")
    return _PARSERS[service](action, rest)
