"""Generate local secrets: RS256 keypair (./secrets) and base64 KEK / HMAC key lines for .env.

Usage:  python -m scripts.gen_secrets [output_dir]
"""
import base64
import os
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "../secrets").resolve()
    out.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    priv = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    (out / "jwt_private.pem").write_bytes(priv)
    (out / "jwt_public.pem").write_bytes(pub)
    try:
        os.chmod(out / "jwt_private.pem", 0o600)
    except OSError:
        pass
    print(f"# RS256 keypair written to {out}")
    print(f"MASTER_KEK_B64={base64.b64encode(secrets.token_bytes(32)).decode()}")
    print(f"SERVER_HMAC_KEY_B64={base64.b64encode(secrets.token_bytes(32)).decode()}")


if __name__ == "__main__":
    main()
