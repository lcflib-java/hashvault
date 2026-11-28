from __future__ import annotations

import builtins
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import (Any, Callable, Iterator, Optional, Protocol, Union,
                    runtime_checkable)

from ._errors import AnchorError, IntegrityError, UnsupportedAlgorithm

GENESIS: str = "0" * 64          # 链头约定值
DEFAULT_ALGO: str = "sha256"

# ---------------------------------------------------------------- 算法注册表
# hashlib 保证存在、且适合安全用途的算法
_STDLIB: dict[str, Callable[[bytes], Any]] = {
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
    return str(blake3(data).hexdigest())


def _xxhash(data: bytes) -> str:
    import xxhash  # 可选依赖（非加密，仅校验/去重）
    return str(xxhash.xxh3_64_hexdigest(data))


_OPTIONAL: dict[str, Callable[[bytes], str]] = {"blake3": _blake3, "xxhash": _xxhash}

_SCENARIO: dict[str, str] = {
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
            return str(h.hexdigest(32))
        return str(h.hexdigest())
    if algo in _OPTIONAL:
        return _OPTIONAL[algo](data)
    raise UnsupportedAlgorithm(f"不支持的算法: {algo}")


def hash_file(path: str, algo: str = DEFAULT_ALGO, chunk: int = 1 << 16) -> str:
    """分块哈希大文件，内存恒定。"""
    h = hashlib.new(algo) if algo in hashlib.algorithms_available else None
    if h is None:
        # 非 hashlib 算法退化为整体读入（可选算法一般也够用）
        with builtins.open(path, "rb") as f:          # ← 避免被模块级 open 覆盖
            return digest(f.read(), algo)
    with builtins.open(path, "rb") as f:              # ← 避免被模块级 open 覆盖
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
@runtime_checkable
class Signer(Protocol):
    """可选签名器协议：任何有 sign/verify 的对象均可（如 Ed25519 封装）。"""
    def sign(self, message: bytes) -> str: ...
    def verify(self, message: bytes, signature: str) -> bool: ...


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


# ---------------------------------------------------------------- 结构化校验原因
class ReasonCode(str, Enum):
    """校验失败的机器可判读原因码。继承 str，value 可直接落 JSON。"""
    BROKEN_SEQ = "broken_seq"          # seq 不连续
    BROKEN_PREV = "broken_prev"        # prev 哈希链断裂
    HASH_MISMATCH = "hash_mismatch"    # 内容哈希不匹配（篡改）
    SIG_MISSING = "sig_missing"        # 缺签名
    SIG_INVALID = "sig_invalid"        # 签名校验失败
    ANCHOR_MISMATCH = "anchor_mismatch"  # 锚点不匹配（完备性/独立性）


@dataclass(frozen=True)
class VerifyIssue:
    """一条结构化问题：机器读 code，人读 render，上下文进 detail。"""
    code: ReasonCode
    index: int                                    # 出问题的行号（0 表示非行级）
    detail: dict[str, Any] = field(default_factory=dict)

    def render(self, lang: str = "zh") -> str:
        """只在要展示给人看的最后一刻才变成字符串。"""
        d = self.detail
        i = self.index
        if lang == "zh":
            table = {
                ReasonCode.BROKEN_SEQ:
                    f"断链：seq 不连续（期望 {d.get('expect')}，实际 {d.get('actual')}）",
                ReasonCode.BROKEN_PREV:
                    f"断链：prev 不匹配（第 {i} 行，期望 {d.get('expect')}，实际 {d.get('actual')}）",
                ReasonCode.HASH_MISMATCH:
                    f"篡改：第 {i} 行内容哈希不匹配（期望 {d.get('expect')}，实际 {d.get('actual')}）",
                ReasonCode.SIG_MISSING: f"缺签名：第 {i} 行",
                ReasonCode.SIG_INVALID: f"签名校验失败：第 {i} 行",
                ReasonCode.ANCHOR_MISMATCH:
                    f"锚点不匹配：链可能被截断或重写"
                    f"（完备性={d.get('completeness')}，独立性={d.get('independence')}）",
            }
            return table[self.code]
        # 英文 / 兜底：机器码 + 行号
        return f"{self.code.value}@{i}"

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code.value, "index": self.index,
                "detail": self.detail}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "VerifyIssue":
        return cls(code=ReasonCode(d["code"]), index=d["index"],
                   detail=dict(d.get("detail", {})))


# ---------------------------------------------------------------- 校验结果
@dataclass
class VerifyResult:
    ok: bool
    count: int = 0
    head: Optional[str] = None
    integrity: bool = False
    completeness: Optional[bool] = None
    independence: Optional[bool] = None
    issues: list[VerifyIssue] = field(default_factory=list)
    _broken_seq: Optional[int] = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        # 兼容旧字段：broken_seq 自动从首条 issue 补出
        if self._broken_seq is None and self.issues:
            self._broken_seq = self.issues[0].index

    @property
    def broken_seq(self) -> Optional[int]:
        return self._broken_seq

    @property
    def reason(self) -> Optional[str]:
        """向后兼容：老代码读 result.reason 仍拿到一句话（首条 issue 的渲染）。"""
        return self.issues[0].render() if self.issues else None

    def has(self, code: ReasonCode) -> bool:
        return any(x.code == code for x in self.issues)

    def render_all(self, lang: str = "zh") -> list[str]:
        return [x.render(lang) for x in self.issues]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "count": self.count,
            "head": self.head,
            "integrity": self.integrity,
            "completeness": self.completeness,
            "independence": self.independence,
            "issues": [x.to_dict() for x in self.issues],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "VerifyResult":
        obj = cls(
            ok=d["ok"], count=d.get("count", 0), head=d.get("head"),
            integrity=d.get("integrity", False),
            completeness=d.get("completeness"),
            independence=d.get("independence"),
            issues=[VerifyIssue.from_dict(x) for x in d.get("issues", [])],
        )
        return obj


# ---------------------------------------------------------------- 主类
class HashVault:
    """追加式、哈希链式、可签名、可锚定的可验证日志。"""

    def __init__(self, path: str, key: Optional[bytes] = None,
                 algo: str = DEFAULT_ALGO, signer: Optional[Signer] = None):
        self.path: str = path
        self.algo: str = algo
        self.key: Optional[bytes] = key   # 若给定，用 HMAC 封印（无密钥无法伪造链）
        self.signer: Optional[Signer] = signer  # 可选签名器（如 Ed25519 封装）
        self._records: list[Record] = []
        if os.path.exists(path):
            self._load()

    # ------------------------------------------------------------ 生命周期
    @classmethod
    def open(cls, path: str, create: bool = False, **kw: Any) -> "HashVault":
        if not os.path.exists(path):
            if not create:
                raise FileNotFoundError(path)
            # 建空文件即落盘，后续 append 追加
            builtins.open(path, "wb").close()
        return cls(path, **kw)

    def _load(self) -> None:
        with builtins.open(self.path, "rb") as f:
            for raw in f:
                raw = raw.strip()
                if not raw:
                    continue
                d: dict[str, Any] = json.loads(raw)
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
        sig: Optional[str] = None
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
                # 细分：seq 断了 vs prev 链断了
                code = ReasonCode.BROKEN_PREV if rec.seq == i else ReasonCode.BROKEN_SEQ
                return VerifyResult(ok=False, count=i - 1, integrity=False,
                                    issues=[VerifyIssue(code, i,
                                        {"expect": prev, "actual": rec.prev})])
            if not hmac.compare_digest(rec.hash, expect):
                return VerifyResult(ok=False, count=i, integrity=False,
                                    issues=[VerifyIssue(ReasonCode.HASH_MISMATCH, i,
                                        {"expect": expect, "actual": rec.hash})])
            if self.signer is not None:
                if rec.sig is None:
                    return VerifyResult(ok=False, count=i, integrity=False,
                                        issues=[VerifyIssue(ReasonCode.SIG_MISSING, i)])
                if not self.signer.verify(rec.hash.encode(), rec.sig):
                    return VerifyResult(ok=False, count=i, integrity=False,
                                        issues=[VerifyIssue(ReasonCode.SIG_INVALID, i)])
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
            try:
                with builtins.open(anchor_path, encoding="utf-8") as f:
                    a = json.load(f)                 # 自动关闭句柄，一步解析
            except (OSError, json.JSONDecodeError) as e:
                raise AnchorError(f"锚点文件无法读取或已损坏: {e}") from e
            if not isinstance(a, dict):              # 别信文件结构
                raise AnchorError("锚点文件格式非法：顶层不是对象")

            stored_head = a.get("head")
            if not isinstance(stored_head, str):     # 防 compare_digest 类型崩
                stored_head = ""
            completeness = a.get("count") == len(self._records)
            independence = hmac.compare_digest(stored_head, head or "")
            if not (completeness and independence):
                return VerifyResult(ok=False, count=len(self._records), head=head,
                                    integrity=True, completeness=completeness,
                                    independence=independence,
                                    issues=[VerifyIssue(ReasonCode.ANCHOR_MISMATCH, 0,
                                        {"expect_head": stored_head, "actual_head": head,
                                         "expect_count": a.get("count"),
                                         "actual_count": len(self._records),
                                         "completeness": completeness,
                                         "independence": independence})])

        return VerifyResult(ok=True, count=len(self._records), head=head,
                            integrity=integrity, completeness=completeness,
                            independence=independence)

    # ------------------------------------------------------------ 锚定
    def anchor(self, head: str, store: str = "local", **kw: Any) -> dict[str, Any]:
        """把当前 (count, head) 记录到外部，作为完备性/独立性的对照。

        store="local" 写到 <path>.anchor（演示用；生产中应换成远程/TSA）。
        """
        if head != self.head():
            raise AnchorError("head 与当前链头不一致")
        payload: dict[str, Any] = {"count": len(self._records), "head": head,
                                   "at": time.time(), "store": store, **kw}
        if store == "local":
            self._write_anchor_atomic(self.path + ".anchor", payload)
        else:
            raise AnchorError(f"未知锚定后端: {store}")
        return payload

    @staticmethod
    def _write_anchor_atomic(anchor_path: str, payload: dict[str, Any]) -> None:
        """原子写：先写同目录 .tmp 并 fsync，再 os.replace 覆盖。

        断电/崩溃只会留下完整的旧文件或新文件，绝不会是写一半的损坏锚点。
        """
        tmp_path = anchor_path + ".tmp"
        try:
            with builtins.open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())       # 确保数据真正落盘，而非停在页缓存
            os.replace(tmp_path, anchor_path)  # 同文件系统内原子替换
        except OSError as e:
            # 清理可能残留的临时文件，避免脏数据累积
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            finally:
                raise AnchorError(f"锚点写入失败: {e}") from e


# ---------------------------------------------------------------- 模块级快捷函数
def open(path: str, create: bool = False, **kw: Any) -> HashVault:   # noqa: A001
    return HashVault.open(path, create=create, **kw)
