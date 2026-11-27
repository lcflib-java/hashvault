# API 手册

每个公开函数固定四块：**干嘛的 / 参数 / 返回 / 例子**。签名与源码一致，可直接对照 `hashvault/_core.py`、`hashvault/signing.py` 阅读。

---

## 模块级函数

### `digest(data, algo="sha256") -> str`

计算字节串摘要，所有算法的统一入口。

- `data`：`bytes`。传 `str` 会抛 `TypeError`，请先自行 `.encode("utf-8")`。
- `algo`：算法名。标准库自带 `sha256` / `sha384` / `sha512` / `sha3_224` / `sha3_256` / `sha3_384` / `sha3_512` / `shake_128` / `shake_256` / `blake2b` / `blake2s`；可选 `blake3`（需装 blake3）、`xxhash`（需装 xxhash，非加密）。
- 返回：十六进制摘要字符串。`shake` 系列固定输出 32 字节（64 位十六进制）。
- 抛错：不支持的算法抛 `UnsupportedAlgorithm`。

```python
hv.digest(b"hello")
hv.digest(b"hello", algo="blake3")
```

### `hash_file(path, algo="sha256", chunk=65536) -> str`

分块哈希大文件，内存占用恒定。`chunk` 是每次读取字节数，默认 64 KiB。

```python
hv.hash_file("big.iso")
hv.hash_file("big.iso", algo="blake3", chunk=1 << 20)
```

### `hash_stream(read, algo="sha256", chunk=65536) -> str`

对任意流式源做哈希。`read` 是 `read(size)->bytes` 的可调用对象，返回空 bytes 表示结束。

```python
import io
hv.hash_stream(io.BytesIO(b"hello").read)
```

### `cid(data, algo="sha256") -> str`

内容寻址标识，格式为 `algo:hexdigest`。

```python
hv.cid(b"hello")   # -> 'sha256:2cf24dba...'
```

### `supported_algorithms() -> list[str]`

返回当前环境真正可用的算法名（没装的可选算法不会出现）。

### `suggest_algo(scenario) -> str`

按场景推荐算法。可选场景：`integrity` / `file` / `fast` / `dedup` / `password` / `fips` / `token`。未知场景抛 `UnsupportedAlgorithm`。

```python
hv.suggest_algo("fast")      # 'blake3'
hv.suggest_algo("password")  # 'argon2id'
```

### `hash_password(password) -> str` / `verify_password(stored, password) -> bool`

 argon2id 慢哈希存密码，装了 argon2-cffi 走 argon2id（返回值带 `argon2id$` 前缀），否则退化到 pbkdf2_hmac（60 万轮，`pbkdf2$` 前缀）。校验用定长比较，扛时序攻击。

```python
stored = hv.hash_password("s3cret")
hv.verify_password(stored, "s3cret")   # True
```

### `open(path, create=False, **kw) -> HashVault`

打开（或创建）一个日志。模块级快捷函数，等价于 `HashVault.open`。

- `path`：日志文件路径。
- `create`：文件不存在时是否创建。`False`（默认）且文件不存在会抛 `FileNotFoundError`。
- `**kw`：透传给 `HashVault`，可传 `key` / `algo` / `signer`。

```python
log = hv.open("audit.jsonl", create=True)
```

---

## `HashVault` 类

追加式、哈希链式、可签名、可锚定的可验证日志。

### 构造 `HashVault(path, key=None, algo="sha256", signer=None)`

一般不经由构造直接用 `hv.open`。

- `key`：`bytes`。给定后每行用 HMAC-SHA256 封印，无密钥无法伪造链。
- `algo`：本日志使用的哈希算法。
- `signer`：带 `sign(msg: bytes) -> str` 与 `verify(msg_hash_hex: str, sig_b64: str) -> bool` 的对象，例如 `Ed25519Signer`。

### `HashVault.open(path, create=False, **kw) -> HashVault`

类方法。文件不存在且 `create=True` 时先建空文件再返回实例。

### `append(entry) -> Record`

追加一条记录，返回落盘后的 `Record`。自动接上前一条哈希、打时间戳、算哈希；配了 `key` 做 HMAC 封印，配了 `signer` 逐条签名。

- `entry`：任意可 JSON 序列化的对象。

```python
log.append({"event": "deploy", "by": "alice"})
```

### `verify(anchored=False) -> VerifyResult`

校验。`anchored=False` 只验完整性；`anchored=True` 额外验完备性和独立性，需要存在 `<path>.anchor` 锚点文件，没有则抛 `AnchorError`。

### `anchor(head, store="local", **kw) -> dict`

把当前 `(count, head)` 记录到外部作为对照。`head` 必须等于当前链头，否则抛 `AnchorError`。`store="local"` 写到 `<path>.anchor`；其他后端未实现会抛 `AnchorError`。返回写入的 payload。

```python
log.anchor(log.head(), store="local")
```

### `head() -> str | None`

返回最新链头哈希；空日志返回 `None`。

### `records() -> Iterator[Record]`

按序产出全部 `Record`。

### `__len__() -> int`

记录条数，`len(log)`。

---

## `Ed25519Signer`

Ed25519 逐行签名器，依赖 `cryptography`。

### `Ed25519Signer(private_key_b64=None)`

- 不传参：现生成一对密钥。
- 传 `private_key_b64`：从 base64 编码的 32 字节原始私钥导入。

### `public_key_b64() -> str`

导出 base64 编码的原始公钥，验录方拿去验签。

### `sign(msg: bytes) -> str`

对消息签名，返回 base64 编码的签名。

### `verify(msg_hash_hex: str, sig_b64: str) -> bool`

验签。签名无效返回 `False`，不抛异常。

```python
from hashvault import Ed25519Signer
signer = Ed25519Signer()
log = hv.open("audit.jsonl", create=True, signer=signer)
log.append({"event": "deploy"})
```

---

## 数据结构

### `Record`

| 字段 | 含义 |
|---|---|
| `seq` | 序号，从 1 递增 |
| `ts` | 时间戳（`time.time()`） |
| `prev` | 上一条哈希；首条为 `GENESIS`（64 个 0） |
| `entry` | 你写入的原始内容 |
| `algo` | 本条所用算法 |
| `sig` | 签名（未签名时为 `None`） |
| `hash` | 本条哈希 |

### `VerifyResult`

| 字段 | 含义 |
|---|---|
| `ok` | 总体是否通过 |
| `count` | 已校验条数 |
| `head` | 链头 |
| `broken_seq` | 从第几条开始断 |
| `reason` | 失败原因描述 |
| `integrity` | 完整性 |
| `completeness` | 完备性（需锚点，否则 `None`） |
| `independence` | 独立性（需锚点，否则 `None`） |

---

## 常量

- `GENESIS`：链头约定值，`"0" * 64`。
- `DEFAULT_ALGO`：默认算法 `"sha256"`。
- `__version__`：当前版本号。

---

## 异常

都继承自 `HashVaultError`：

- `IntegrityError`：链完整性校验失败。
- `AnchorError`：锚定相关错误（无锚点文件、head 不一致、未知后端）。
- `UnsupportedAlgorithm`：算法或场景名不支持。
