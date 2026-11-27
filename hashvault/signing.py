"""Ed25519 逐行签名器——把「谁写的」从可伪造的身份升级为可验证的不可否认.

依赖可选包 cryptography；未安装时 HashVault 仍可无签名运行。
"""

from __future__ import annotations

import base64
from typing import Optional


class Ed25519Signer:
    def __init__(self, private_key_b64: Optional[str] = None):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives import serialization
        if private_key_b64:
            raw = base64.b64decode(private_key_b64)
            self._priv = Ed25519PrivateKey.from_private_bytes(raw)
        else:
            self._priv = Ed25519PrivateKey.generate()
        self._pb = self._priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def public_key_b64(self) -> str:
        return base64.b64encode(self._pb).decode()

    def sign(self, msg: bytes) -> str:
        return base64.b64encode(self._priv.sign(msg)).decode()

    def verify(self, msg_hash_hex: str, sig_b64: str) -> bool:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
        try:
            pub = Ed25519PublicKey.from_public_bytes(self._pb)
            pub.verify(base64.b64decode(sig_b64), msg_hash_hex.encode())
            return True
        except InvalidSignature:
            return False
