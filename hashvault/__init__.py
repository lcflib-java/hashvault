"""hashvault — 一体化可验证溯源内核（完全开源 · MIT）.

设计纪律
--------
1. 原语不原创：摘要/签名/KDF 全部委托给 hashlib / cryptography / argon2-cffi，
   本库只做「算 → 存 → 签 → 锚 → 验」的编排，绝不自己实现压缩函数或签名方案。
2. 只承诺「可检测篡改」，不吹「防篡改」：哈希链事后能发现被改；
   要证明「没被改过」必须把链头锚定到外部（anchor）。
3. 默认安全：定长比较用 hmac.compare_digest；序列化 sort_keys；链头固定 GENESIS。

三层验证
--------
- 完整性 (integrity)  : 链内每行 hash 与 prev_hash 咬合，改/插/删/乱序会被抓。
- 完备性 (completeness): 配合外部锚点，证明尾部没被整段截断。
- 独立性 (independence): 链头是否锚定到本系统之外，避免「自签自证」。

快速开始
--------
>>> import hashvault as hv
>>> log = hv.open("audit.jsonl", create=True)
>>> log.append({"event": "deploy", "by": "alice"})
>>> log.append({"event": "rotate-key"})
>>> ok = log.verify()                     # 完整性
>>> head = log.head()                     # 链头，拿去外部锚定
>>> log.anchor(head, store="local")       # 记录锚点
>>> rep = log.verify(anchored=True)       # 三层全验
"""

from ._core import (
    HashVault,
    open,
    digest,
    hash_file,
    hash_stream,
    cid,
    verify_password,
    hash_password,
    DEFAULT_ALGO,
    GENESIS,
    supported_algorithms,
    suggest_algo,
)
from ._errors import (
    HashVaultError,
    IntegrityError,
    AnchorError,
    UnsupportedAlgorithm,
)
from ._version import __version__

__all__ = [
    "HashVault",
    "open",
    "digest",
    "hash_file",
    "hash_stream",
    "cid",
    "hash_password",
    "verify_password",
    "DEFAULT_ALGO",
    "GENESIS",
    "supported_algorithms",
    "suggest_algo",
    "HashVaultError",
    "IntegrityError",
    "AnchorError",
    "UnsupportedAlgorithm",
    "__version__",
]
