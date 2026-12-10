"""Create the broker's signing key directly in AWS Secrets Manager.

The key is generated in this process and sent to Secrets Manager over TLS. It is never
written to disk, printed, or put on a command line (where ``ps`` would show it).
An existing secret is left alone: replacing it would invalidate every token already issued.
"""

from __future__ import annotations


def ensure_signing_key_secret(client, name: str) -> tuple[str, bool]:
    """Returns (secret ARN, created). ``client`` is a Secrets Manager client."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    try:
        found = client.describe_secret(SecretId=name)
    except Exception as e:
        code = (getattr(e, "response", None) or {}).get("Error", {}).get("Code")
        if code != "ResourceNotFoundException":
            raise
    else:
        if found.get("DeletedDate"):
            raise RuntimeError(f"secret {name} is scheduled for deletion; restore it or pick another name")
        return found["ARN"], False
    pem = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    made = client.create_secret(
        Name=name,
        Description="agent-credential-broker Ed25519 signing key (PKCS8 PEM)",
        SecretString=pem.decode(),
    )
    return made["ARN"], True
