"""Approver sign-in: the OIDC authorization-code flow with PKCE, state and nonce.

This is how a *person* proves who they are before deciding through an approval link.
Agents never come through here; they authenticate on ``/v1/grants`` (see ``auth.py``).

The broker is the OIDC client. It redirects the browser to the provider, receives a
one-time code on the callback, swaps it (with the PKCE verifier and, if configured, the
client secret) for an ID token over a back channel, and checks the ID token's signature
against the provider's JWKS, plus ``iss``, ``aud``, ``exp`` and ``nonce``.

A signed-in user is an approver only if a policy entry matches a claim exactly:
``email`` (and the provider must say ``email_verified: true``), ``sub``, or ``group``
(one exact entry in the provider's groups claim, ``groups`` unless configured). A person
listed by ``email`` or ``sub`` is matched before any group, so they keep their own name.

The issuer must be https. The one exception is an issuer on a loopback address over
plain http (a provider running on this machine for development and tests); then every
endpoint in its discovery document must be on that same origin.

The client secret is read from the environment variable the policy names. It is sent to
the provider's token endpoint and appears nowhere else.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import time
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import quote, urlencode, urlsplit

import jwt

ID_TOKEN_ALGS = ("RS256", "ES256", "EdDSA")
MATCH_CLAIMS = ("email", "sub", "group")
SKEW = 60  # seconds of clock difference tolerated between the provider and the broker


class SsoError(Exception):
    """Sign-in failed. The message is safe to show and to audit."""


@dataclass(frozen=True)
class SsoConfig:
    issuer: str
    client_id: str
    client_secret_env: str = ""  # NAME of an env var; empty for a public client (PKCE only)
    scopes: tuple[str, ...] = ("openid", "email")
    session_seconds: int = 600
    groups_claim: str = "groups"  # where ``group`` identities are looked up in the ID token


def origin(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}".lower()


def loopback_http(url: str) -> bool:
    """True for http://localhost or an http URL on a loopback IP: a provider on this machine."""
    u = urlsplit(url)
    host = u.hostname or ""
    if u.scheme != "http" or not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()


def match_approver(claims: Mapping, identities, groups_claim: str = "groups") -> str | None:
    """``identities`` is ((approver, claim, value), ...). Exact, case-sensitive match only.

    People named by ``email`` or ``sub`` are tried first, then groups, in policy order.
    """
    for name, claim, value in identities:
        if claim == "group":
            continue
        got = claims.get(claim)
        if not isinstance(got, str) or not hmac.compare_digest(got.encode(), value.encode()):
            continue
        # An address the provider has not verified proves nothing about who is signed in.
        if claim == "email" and claims.get("email_verified") is not True:
            continue
        return name
    groups = claims.get(groups_claim)
    # A single string is not accepted as a one-item list: a provider that sends one has a
    # different claim shape from the one the policy was written for, so fail closed.
    if not isinstance(groups, list):
        return None
    member = {g for g in groups if isinstance(g, str)}
    for name, claim, value in identities:
        if claim == "group" and value in member:
            return name
    return None


class OidcClient:
    def __init__(self, cfg: SsoConfig, redirect_uri: str, http, env: Mapping[str, str], clock=time.time):
        self.cfg = cfg
        self.redirect_uri = redirect_uri
        self.http = http
        self.env = env
        self.clock = clock
        self._conf: tuple[float, dict] | None = None
        self._jwks: tuple[float, jwt.PyJWKSet] | None = None

    def _json(self, what: str, url: str) -> dict:
        try:
            r = self.http.get(url)
        except Exception as e:  # noqa: BLE001
            raise SsoError(f"could not fetch the provider's {what} ({type(e).__name__})") from None
        if r.status_code != 200:
            raise SsoError(f"the provider's {what} answered HTTP {r.status_code}")
        try:
            doc = r.json()
        except ValueError:
            doc = None
        if not isinstance(doc, dict):
            raise SsoError(f"the provider's {what} is not a JSON object")
        return doc

    def discovery(self) -> dict:
        now = self.clock()
        if self._conf and now - self._conf[0] < 3600:
            return self._conf[1]
        doc = self._json("discovery document", self.cfg.issuer.rstrip("/") + "/.well-known/openid-configuration")
        if doc.get("issuer") != self.cfg.issuer:
            raise SsoError("the discovery document names a different issuer")
        local = loopback_http(self.cfg.issuer)
        for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            v = str(doc.get(k, ""))
            if local:
                # A development provider on this machine: plain http, but only to the issuer's own origin.
                if origin(v) != origin(self.cfg.issuer) or not v.startswith("http://"):
                    raise SsoError(f"the provider's {k} must be on the issuer's own origin")
            elif not v.startswith("https://"):
                raise SsoError(f"the provider's {k} must be https")
        self._conf = (now, doc)
        return doc

    def _keys(self, refresh: bool = False) -> jwt.PyJWKSet:
        now = self.clock()
        if not refresh and self._jwks and now - self._jwks[0] < 300:
            return self._jwks[1]
        try:
            keys = jwt.PyJWKSet.from_dict(self._json("JWKS", self.discovery()["jwks_uri"]))
        except jwt.PyJWTError as e:
            raise SsoError("the provider's JWKS has no usable key") from e
        self._jwks = (now, keys)
        return keys

    def authorize_url(self, state: str, nonce: str, verifier: str) -> str:
        q = {
            "response_type": "code",
            "client_id": self.cfg.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": " ".join(self.cfg.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": pkce_challenge(verifier),
            "code_challenge_method": "S256",
        }
        endpoint = self.discovery()["authorization_endpoint"]
        return endpoint + ("&" if "?" in endpoint else "?") + urlencode(q)

    def exchange(self, code: str, verifier: str, nonce: str) -> dict:
        """Swap the code for an ID token and return its verified claims."""
        conf = self.discovery()
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "client_id": self.cfg.client_id,
            "code_verifier": verifier,
        }
        headers = {"Accept": "application/json"}
        if self.cfg.client_secret_env:
            secret = self.env.get(self.cfg.client_secret_env, "")
            if not secret:
                raise SsoError(f"environment variable {self.cfg.client_secret_env} is not set")
            methods = conf.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
            if "client_secret_basic" in methods:
                pair = f"{quote(self.cfg.client_id, safe='')}:{quote(secret, safe='')}"
                headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
            else:
                form["client_secret"] = secret
        try:
            r = self.http.post(conf["token_endpoint"], data=form, headers=headers)
        except Exception as e:  # noqa: BLE001
            raise SsoError(f"the token request failed ({type(e).__name__})") from None
        if r.status_code != 200:
            raise SsoError(f"the provider refused the sign-in code (HTTP {r.status_code})")
        try:
            id_token = r.json()["id_token"]
        except (ValueError, KeyError, TypeError):
            id_token = None
        if not isinstance(id_token, str):
            raise SsoError("the provider returned no ID token")
        return self.verify_id_token(id_token, nonce)

    def verify_id_token(self, token: str, nonce: str) -> dict:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            raise SsoError("malformed ID token") from e
        alg, kid = header.get("alg"), header.get("kid")
        if alg not in ID_TOKEN_ALGS:
            raise SsoError("unsupported ID token algorithm")
        key = self._pick(self._keys(), kid) or self._pick(self._keys(refresh=True), kid)
        if key is None:
            raise SsoError("the ID token is signed with a key the provider does not publish")
        try:
            claims = jwt.decode(
                token,
                key.key,
                algorithms=[alg],
                audience=self.cfg.client_id,
                issuer=self.cfg.issuer,
                options={
                    "require": ["exp", "iat", "sub", "nonce"],
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                },
            )
        except jwt.PyJWTError as e:
            raise SsoError(f"invalid ID token ({type(e).__name__})") from e
        now = self.clock()
        try:
            fresh = now < float(claims["exp"]) and float(claims["iat"]) <= now + SKEW
        except (TypeError, ValueError):
            fresh = False
        if not fresh:
            raise SsoError("the ID token is expired or not yet valid")
        aud = claims.get("aud")
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != self.cfg.client_id:
            raise SsoError("the ID token was issued to a different client")
        got = claims.get("nonce")
        if not isinstance(got, str) or not hmac.compare_digest(got.encode(), nonce.encode()):
            raise SsoError("the ID token does not belong to this sign-in (nonce mismatch)")
        return claims

    @staticmethod
    def _pick(keys: jwt.PyJWKSet, kid):
        if kid is None:
            return keys.keys[0] if len(keys.keys) == 1 else None
        return next((k for k in keys.keys if k.key_id == kid), None)
