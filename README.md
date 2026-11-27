# hashvault

给数据留一份“能被验证”的记录。

你往里 append 一条内容，它给你算哈希、串成链、可选签名、可往外锚定；过几天再回来，一个 `verify()` 就能告诉你这段记录有没有被动过、被改在哪一行。就这么一件事，做全做稳。

## 为什么写它

审计日志、配置变更、数据血缘这些场景，光“存下来”是不够的，还得能证明“存下来的东西没被偷偷改过”。hashvault 把这条链路封装成几个调用：摘要、内容寻址、哈希链、签名、外部锚定、分层校验，一次装齐，不用你东拼西凑。

几个用起来顺手的地方：

- **一条链串到底**：每次 append 都把上一行的哈希咬进来，改一行、插一行、删一行、调顺序，验证时都会暴露。
- **摘要算法随便挑**：sha256 / sha384 / sha512 / sha3 系列 / blake2b / blake2s / shake 走标准库开箱即用，装了 blake3、xxhash 还能再快一点，统一一个 `digest()` 入口。
- **可选签名**：挂上 Ed25519 签名器，每行都带签名，谁能写、写的什么，事后可核验、不可抵赖。
- **能往外锚定**：把链头和条数记到外部，`verify(anchored=True)` 会连“尾部有没有被整段截断”一起查。
- **默认安全**：定长比较用 `hmac.compare_digest`，序列化固定键序，链头固定常量——这些坑替你踩好了。

## 装

```bash
pip install hashvault
```

Python 3.8到3.12即可，纯 Python，不用编译。

## 三十秒上手

```python
import hashvault as hv

log = hv.open("audit.jsonl", create=True)
log.append({"event": "deploy", "by": "alice"})
log.append({"event": "rotate-key"})

print(log.verify().ok)          # True
print(log.head())               # 链头哈希，拿去别处存一份
```

被人改过之后：

```python
rep = log.verify()
print(rep.ok)                   # False
print(rep.reason)               # 篡改：第 2 行内容哈希不匹配
```

## 它到底怎么实现的

下面的都是从源码里摘出来的真实片段，看完你大概就知道它靠不靠谱。

**哈希链的核心**：每一行的哈希，是把「序号 + 上一行哈希 + 本行内容」拼起来算的。上一行变了，这一行就对不上，链就这么咬死了。

```python
def _entry_hash(seq, ts, prev, entry, algo):
    body = _canonical({"seq": seq, "ts": ts, "prev": prev, "entry": entry})
    return digest(seq.to_bytes(8, "big") + prev.encode() + body, algo)

def append(self, entry):
    seq = len(self._records) + 1
    prev = self._records[-1].hash if self._records else GENESIS
    h = _entry_hash(seq, time.time(), prev, entry, self.algo)
    if self.key is not None:                    # 给了密钥就用 HMAC 封印
        h = hmac.new(self.key, h.encode(), hashlib.sha256).hexdigest()
    ...
```

**稳定序列化**是哈希能对得上的前提：键排序、紧凑分隔符、保留中文，同一个对象无论何时序列化出来都是同一串字节，否则换个机器、换个 Python 版本哈希就飘了。

```python
def _canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), default=str).encode("utf-8")
```

**校验是逐行重算**，不是只看最后一行。哪一行断了，就定位到哪一行：

```python
prev = GENESIS
for i, rec in enumerate(self._records, 1):
    expect = _entry_hash(rec.seq, rec.ts, rec.prev, rec.entry, rec.algo)
    if rec.seq != i or rec.prev != prev:
        return VerifyResult(ok=False, reason="断链：seq/prev 不匹配", ...)
    if not hmac.compare_digest(rec.hash, expect):
        return VerifyResult(ok=False, reason=f"篡改：第 {i} 行内容哈希不匹配", ...)
    prev = rec.hash
```

**签名器**（可选）用 Ed25519，密钥可以现生成也可以从已有字节导入：

```python
from hashvault import Ed25519Signer

signer = Ed25519Signer()                    # 现生成一对
log = hv.open("audit.jsonl", create=True, signer=signer)
log.append({"event": "deploy"})
print(log.verify().ok)                      # 签名一并校验
```

**摘要入口**统一，装了可选算法才用得上，没装也不影响标准库算法：

```python
def digest(data, algo="sha256"):
    if algo in _STDLIB:
        ...                                  # hashlib 自带
    if algo in _OPTIONAL:                    # blake3 / xxhash，用到才 import
        return _OPTIONAL[algo](data)
```

## 三层校验，各管一件事

| 层级 | 查什么 | 靠什么 |
|---|---|---|
| 完整性 integrity | 行内有没有被改、插、删、乱序 | 哈希链逐行重算 |
| 完备性 completeness | 尾部有没有被整段截断 | 外部锚点的 count |
| 独立性 independence | 链头是不是只在自己手里 | 外部锚点的 head |

前一层不依赖外部，后两层要配合 `anchor()` 把链头记到外面才成立：

```python
log.anchor(log.head(), store="local")        # 演示写本地；生产可换远程/TSA
rep = log.verify(anchored=True)              # 三层一起验
print(rep.integrity, rep.completeness, rep.independence)
```

## 密码别用上面的摘要

存密码走专用慢哈希通道，默认 argon2id，没装 argon2 时退到 pbkdf2，都不是能一秒跑完的快哈希：

```python
stored = hv.hash_password("correct horse")   # argon2id$...
hv.verify_password(stored, "correct horse")  # True
```

## 一句实话

哈希链只能**事后发现**被改，防不住“拿到文件的人改完重算整条链”。要真证明“没被改过”，得把链头锚定到本系统之外（时间戳服务、链上、另一套存储的锚点都行）。hashvault 把锚定接口留好了，但锚点存哪儿由你定——这件事我们不替你解决。

## 许可

MIT许可，可以自己修改再发布，但不能商用。

## 联系

**个人QQ：** 422736168  
**官方交流群名称** hashvault官方交流群   
**交流群群号** 788541297

## 更多详情请看docs目录里面三个介绍文件和examples

## 如果可以请给一个star，谢谢
