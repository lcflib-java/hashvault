"""hashvault 内核：多算法摘要 + 内容寻址 + 哈希链 + Ed25519 签名 + 外部锚定 + 三层校验.

只依赖标准库；签名/密码哈希在无对应可选依赖时优雅降级。
"""

from __future__ import annotations

import builtins
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Iterator, Optional

from ._errors import AnchorError, IntegrityError, UnsupportedAlgorithm

GENESIS = "0" * 64          # 链头约定值
DEFAULT_ALGO = "sha256"

# ---------------------------------------------------------------- 算法注册表
# hashlib 保证存在、且适合安全用途的算法
_STDLIB = {
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
    "sha3_224": hashlib.sha3_224,
    "sha3_256": hashlib.sha3_256,
    "sha3_384": hashlib.sha3_384,
    "sha3_512": hashlib.sha3_512,
    "shake_128": hashlib.shake_128,
    "shake_256": hashlib.shake_256,
    "blake2b": hashlib.blake2b,
    "blake2s": hashlib.blake2s,
}


def _blake3(data: bytes) -> str:
    from blake3 import blake3  # 可选依赖
    return blake3(data).hexdigest()


def _xxhash(data: bytes) -> str:
    import xxhash  # 可选依赖（非加密，仅校验/去重）
    return xxhash.xxh3_64_hexdigest(data)


_OPTIONAL = {"blake3": _blake3, "xxhash": _xxhash}

_SCENARIO = {
    "integrity": "sha256",
    "file": "sha256",
    "fast": "blake3",
    "dedup": "xxhash",
    "password": "argon2id",
    "fips": "sha3_256",
    "token": "sha256",
}


def supported_algorithms() -> list[str]:
    """返回当前环境可用的全部算法名。"""
    algs = list(_STDLIB)
    for name, fn in _OPTIONAL.items():
        try:
            fn(b"probe")
            algs.append(name)
        except Exception:
            pass
    return algs


def suggest_algo(scenario: str) -> str:
    """按使用场景推荐算法，防新手用错。"""
    if scenario not in _SCENARIO:
        raise UnsupportedAlgorithm(
            f"未知场景 {scenario!r}，可选: {sorted(_SCENARIO)}"
        )
    return _SCENARIO[scenario]


def digest(data: bytes, algo: str = DEFAULT_ALGO) -> str:
    """计算字节串摘要。str 需先 .encode()，这里对 str 直接报错以免编码歧义。"""
    if isinstance(data, str):
        raise TypeError("digest() 只接受 bytes；请先 .encode('utf-8') 明确编码")
    if algo in _STDLIB:
        h = _STDLIB[algo](data)
        if algo.startswith("shake"):
            return h.hexdigest(32)
        return h.hexdigest()
    if algo in _OPTIONAL:
        return _OPTIONAL[algo](data)
    raise UnsupportedAlgorithm(f"不支持的算法: {algo}")


def hash_file(path: str, algo: str = DEFAULT_ALGO, chunk: int = 1 << 16) -> str:
    """分块哈希大文件，内存恒定。"""
    h = hashlib.new(algo) if algo in hashlib.algorithms_available else None
    if h is None:
        # 非 hashlib 算法退化为整体读入（可选算法一般也够用）
        with open(path, "rb") as f:
            return digest(f.read(), algo)
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def hash_stream(read: Callable[[int], bytes], algo: str = DEFAULT_ALGO,
                chunk: int = 1 << 16) -> str:
    """对任意 read(size)->bytes 的流式源做哈希。"""
    h = hashlib.new(algo)
    while True:
        block = read(chunk)
        if not block:
            break
        h.update(block)
    return h.hexdigest()


def cid(data: bytes, algo: str = DEFAULT_ALGO) -> str:
    """内容寻址标识：algo:hexdigest。"""
    return f"{algo}:{digest(data, algo)}"


# ---------------------------------------------------------------- 密码专用通道
def hash_password(password: str) -> str:
    """argon2id 慢哈希存密码；无 argon2-cffi 时退化到 pbkdf2_hmac（仍安全）。"""
    try:
        from argon2 import PasswordHasher
        return "argon2id$" + PasswordHasher().hash(password)
    except Exception:
        import base64
        salt = os.urandom(16)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
        return "pbkdf2$" + base64.b64encode(salt).decode() + "$" + dk.hex()


def verify_password(stored: str, password: str) -> bool:
    try:
        if stored.startswith("argon2id$"):
            from argon2 import PasswordHasher
            from argon2.exceptions import VerifyMismatchError
            try:
                PasswordHasher().verify(stored[len("argon2id$"):], password)
                return True
            except VerifyMismatchError:
                return False
        if stored.startswith("pbkdf2$"):
            import base64
            _, sb, hx = stored.split("$")
            salt = base64.b64decode(sb)
            dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
            return hmac.compare_digest(dk.hex(), hx)
    except Exception:
        pass
    return False


# ---------------------------------------------------------------- 记录结构
@dataclass
class Record:
    seq: int
    ts: float
    prev: str
    entry: Any
    algo: str
    sig: Optional[str] = None
    hash: str = field(default="")


def _canonical(obj: Any) -> bytes:
    """稳定序列化：键排序、紧凑分隔符、保留中文——同一对象永远同一字节。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), default=str).encode("utf-8")


def _entry_hash(seq: int, ts: float, prev: str, entry: Any, algo: str) -> str:
    body = _canonical({"seq": seq, "ts": ts, "prev": prev, "entry": entry})
    return digest(seq.to_bytes(8, "big") + prev.encode() + body, algo)


# ---------------------------------------------------------------- 校验结果
@dataclass
class VerifyResult:
    ok: bool
    count: int = 0
    head: Optional[str] = None
    broken_seq: Optional[int] = None
    reason: Optional[str] = None
    integrity: bool = False
    completeness: Optional[bool] = None
    independence: Optional[bool] = None


# ---------------------------------------------------------------- 主类
class HashVault:
    """追加式、哈希链式、可签名、可锚定的可验证日志。"""

    def __init__(self, path: str, key: Optional[bytes] = None,
                 algo: str = DEFAULT_ALGO, signer: Any = None):
        self.path = path
        self.algo = algo
        self.key = key                    # 若给定，用 HMAC 封印（无密钥无法伪造链）
        self.signer = signer              # 可选：有 sign()/verify() 的对象（如 Ed25519）
        self._records: list[Record] = []
        if os.path.exists(path):
            self._load()

    # ------------------------------------------------------------ 生命周期
    @classmethod
    def open(cls, path: str, create: bool = False, **kw) -> "HashVault":
        if not os.path.exists(path):
            if not create:
                raise FileNotFoundError(path)
            # 建空文件即落盘，后续 append 追加
            builtins.open(path, "wb").close()
        return cls(path, **kw)

    def _load(self) -> None:
        with builtins.open(self.path, "rb") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                d = json.loads(line)
                self._records.append(Record(**d))

    def _flush_one(self, rec: Record) -> None:
        with builtins.open(self.path, "ab") as f:
            f.write(_canonical(asdict(rec)) + b"\n")

    # ------------------------------------------------------------ 写入
    def append(self, entry: Any) -> Record:
        seq = len(self._records) + 1
        prev = self._records[-1].hash if self._records else GENESIS
        ts = time.time()
        h = _entry_hash(seq, ts, prev, entry, self.algo)
        if self.key is not None:
            h = hmac.new(self.key, h.encode(), hashlib.sha256).hexdigest()
        sig = None
        if self.signer is not None:
            sig = self.signer.sign(h.encode())
        rec = Record(seq=seq, ts=ts, prev=prev, entry=entry,
                     algo=self.algo, sig=sig, hash=h)
        self._records.append(rec)
        self._flush_one(rec)
        return rec

    # ------------------------------------------------------------ 读取
    def head(self) -> Optional[str]:
        return self._records[-1].hash if self._records else None

    def records(self) -> Iterator[Record]:
        yield from self._records

    def __len__(self) -> int:
        return len(self._records)

    # ------------------------------------------------------------ 校验（三层）
    def verify(self, anchored: bool = False) -> VerifyResult:
        # --- 完整性：逐行重算 hash 与 prev 咬合
        prev = GENESIS
        for i, rec in enumerate(self._records, 1):
            expect = _entry_hash(rec.seq, rec.ts, rec.prev, rec.entry, rec.algo)
            if self.key is not None:
                expect = hmac.new(self.key, expect.encode(), hashlib.sha256).hexdigest()
            if rec.seq != i or rec.prev != prev:
                return VerifyResult(ok=False, count=i - 1, broken_seq=i,
                                    reason="断链：seq/prev 不匹配",
                                    integrity=False)
            if not hmac.compare_digest(rec.hash, expect):
                return VerifyResult(ok=False, count=i, broken_seq=i,
                                    reason="篡改：第 %d 行内容哈希不匹配" % i,
                                    integrity=False)
            if self.signer is not None:
                if rec.sig is None or not self.signer.verify(rec.hash, rec.sig):
                    return VerifyResult(ok=False, count=i, broken_seq=i,
                                        reason="签名校验失败：第 %d 行" % i,
                                        integrity=False)
            prev = rec.hash
        integrity = True
        head = self.head()

        # --- 完备性 + 独立性：需要外部锚点
        completeness: Optional[bool] = None
        independence: Optional[bool] = None
        if anchored:
            anchor_path = self.path + ".anchor"
            if not os.path.exists(anchor_path):
                raise AnchorError("无锚点文件：无法做完备性/独立性校验")
            a = json.loads(builtins.open(anchor_path, encoding="utf-8").read())
            completeness = a.get("count") == len(self._records)
            independence = hmac.compare_digest(a.get("head", ""), head or "")
            if not (completeness and independence):
                return VerifyResult(ok=False, count=len(self._records), head=head,
                                    integrity=True, completeness=completeness,
                                    independence=independence,
                                    reason="锚点不匹配：链可能被截断或重写")

        return VerifyResult(ok=True, count=len(self._records), head=head,
                            integrity=integrity, completeness=completeness,
                            independence=independence)

    # ------------------------------------------------------------ 锚定
    def anchor(self, head: str, store: str = "local", **kw) -> dict:
        """把当前 (count, head) 记录到外部，作为完备性/独立性的对照。

        store="local" 写到 <path>.anchor（演示用；生产中应换成远程/TSA）。
        """
        if head != self.head():
            raise AnchorError("head 与当前链头不一致")
        payload = {"count": len(self._records), "head": head,
                   "at": time.time(), "store": store, **kw}
        if store == "local":
            with builtins.open(self.path + ".anchor", "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False)
        else:
            raise AnchorError(f"未知锚定后端: {store}")
        return payload


# ---------------------------------------------------------------- 模块级快捷函数
def open(path: str, create: bool = False, **kw) -> HashVault:   # noqa: A001
    return HashVault.open(path, create=create, **kw)
