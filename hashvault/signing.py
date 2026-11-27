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
        """返回原始公钥的 base64 编码，可对外分发用于验签。"""
        return base64.b64encode(self._pb).decode()

    def sign(self, msg_hash_hex: str) -> str:
        """对消息哈希的 hex 字符串签名，返回 base64 签名.

        注意：入参是 hex 字符串（如 digest(b"...") 的返回值），
        与 verify 保持一致——签的是 msg_hash_hex.encode()。
        """
        return base64.b64encode(
            self._priv.sign(msg_hash_hex.encode())
        ).decode()

    def verify(self, msg_hash_hex: str, sig_b64: str) -> bool:
        """验证 msg_hash_hex 的签名 sig_b64 是否由本密钥对签名.

        与 sign 对齐：验的同样是 msg_hash_hex.encode()。
        """
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
        try:
            pub = Ed25519PublicKey.from_public_bytes(self._pb)
            pub.verify(base64.b64decode(sig_b64), msg_hash_hex.encode())
            return True
        except InvalidSignature:
            return False
