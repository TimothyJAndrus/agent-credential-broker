"""Configuration that arrives as environment variables instead of files.

Container platforms (ECS, Kubernetes) inject secrets as environment variables, so the
policy and the signing key can each come either from a file path or from the text itself:

  ACB_POLICY=path          or  ACB_POLICY_YAML=<the YAML>
  ACB_SIGNING_KEY=path     or  ACB_SIGNING_KEY_PEM=<the PEM>

Setting both forms of one setting is refused: the broker must not guess which one wins.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from .policy import Policy, load


class ConfigError(ValueError):
    pass


def _one_of(environ, path_var: str, text_var: str) -> tuple[str, str]:
    path, text = environ.get(path_var, ""), environ.get(text_var, "")
    if path and text.strip():
        raise ConfigError(f"set {path_var} or {text_var}, not both")
    return path, text if text.strip() else ""


def load_policy(environ, scratch_dir: str | Path) -> Policy:
    """Policy from ACB_POLICY_YAML, else from the file ACB_POLICY names (default policy.yaml).

    ``policy.load`` reads a file, so the text is written to a private file in
    ``scratch_dir`` (the data dir: the only place that is writable when the root
    filesystem is read-only) and removed again once parsed.
    """
    path, text = _one_of(environ, "ACB_POLICY", "ACB_POLICY_YAML")
    if not text:
        return load(path or "policy.yaml")
    fd, tmp = tempfile.mkstemp(dir=str(scratch_dir), prefix=".policy-", suffix=".yaml")  # created 0600
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        return load(tmp)
    finally:
        os.unlink(tmp)


def signing_key_pem(environ) -> bytes | None:
    """PEM bytes from ACB_SIGNING_KEY_PEM or the file ACB_SIGNING_KEY names; None if neither is set."""
    path, text = _one_of(environ, "ACB_SIGNING_KEY", "ACB_SIGNING_KEY_PEM")
    if text:
        if "\n" not in text.strip() and "\\n" in text:
            text = text.replace("\\n", "\n")  # a PEM pasted on one line with literal \n
        return text.strip().encode() + b"\n"
    if path:
        return Path(path).read_bytes()
    return None
