from .signing import Ed25519Signer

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
