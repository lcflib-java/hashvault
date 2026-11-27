# 使用指南

这份文档按「你想干什么」来组织，不是按类名罗列。先挑场景照着抄，跑通了再回头看原理。

装依赖（核心没人用不到的才放进来）：

```bash
pip install hashvault[all]
```

不带 `[all]` 也能用，只是 blake3 / xxhash / argon2 / cryptography 那几个加速和签名能力会缺失，用到时才报错提醒你装。

---

## 场景一：只想算个哈希

最常见需求，一行搞定：

```python
import hashvault as hv

hv.digest(b"hello")                    # 默认 sha256
hv.digest(b"hello", algo="blake3")     # 想快就用 blake3
hv.digest(b"hello", algo="sha3_256")   # 要 FIPS 家族用 sha3
```

注意 `digest` 只吃 bytes。传 str 会直接报 TypeError，逼你先 `.encode("utf-8")`——这是故意的，省得编码歧义埋雷。

不知道选哪个算法，让库替你挑：

```python
hv.suggest_algo("file")      # -> 'sha256'
hv.suggest_algo("fast")      # -> 'blake3'
hv.suggest_algo("password")  # -> 'argon2id'
```

当前环境到底能用哪些算法（`blake3`/`xxhash` 没装就不会出现）：

```python
hv.supported_algorithms()
```

### 大文件别一次性读进内存

```python
hv.hash_file("big.iso")                    # 分块读，内存恒定
hv.hash_file("big.iso", algo="blake3", chunk=1 << 20)
```

手里是流式数据源（比如网络流、生成器）就用 `hash_stream`，给它一个 `read(size)->bytes` 的可调用对象即可。

---

## 场景二：按内容寻址（像 git 那样按哈希存东西）

```python
cid = hv.cid(b"hello")   # -> 'sha256:2cf24dba...'
```

前面那段 `sha256:` 是算法名，换算法它跟着变。做去重、做缓存 key、做内容指纹都靠它。

---

## 场景三：存密码（千万别用 digest）

密码和「算摘要」是两码事，走专用通道：

```python
stored = hv.hash_password("correct horse battery staple")  # argon2id 慢哈希
ok = hv.verify_password(stored, "correct horse battery staple")
```

装了 argon2-cffi 走 argon2id；没装会自动退化到 pbkdf2_hmac（60 万轮），仍然安全，不会崩。

---

## 场景四：写一条改不掉的审计日志（核心用法）

这是这个库真正想解决的事。

```python
import hashvault as hv

log = hv.open("audit.jsonl", create=True)
log.append({"event": "deploy", "by": "alice"})
log.append({"event": "rotate-key"})
log.append({"event": "deploy", "by": "bob"})

print(log.head())   # 当前链头哈希，拿去外部存一份
```

每条记录都把上一条的哈希咬进来（`prev` 字段），改中间任意一条，后面全部对不上。数据落在 `audit.jsonl`，一行一条 JSON，可以直接 `cat` 看。

### 加一把密钥，别人连伪造都伪造不了

```python
log = hv.open("audit.jsonl", create=True, key=b"a-32-bytes-secret-key!!!!!!!!")
```

给了 `key` 之后每行用 HMAC-SHA256 封印，没有这把密钥的人就算拿到文件也重算不出合法哈希。

### 想证明「是我写的」，加签名

```python
from hashvault import Ed25519Signer

signer = Ed25519Signer()                       # 现生成一对密钥
log = hv.open("audit.jsonl", create=True, signer=signer)
log.append({"event": "deploy"})
print(signer.public_key_b64())                 # 把公钥存好，验录用
```

也可以从已有私钥导入：`Ed25519Signer(private_key_b64="...")`。

---

## 场景五：校验，并定位到第几行被改

```python
log = hv.open("audit.jsonl")
rep = log.verify()

print(rep.ok)           # True / False
print(rep.reason)       # 出问题时告诉你哪一行、什么原因
print(rep.broken_seq)   # 第几条开始断的
```

`verify` 是逐行重算的，不是只看最后一行——谁被改了直接定位到谁。

---

## 场景六：把链头锚到外部，防止「整条被重写」

哈希链有个天生短板：拿到文件的人可以把整条删掉重算，链内依然自洽。补法是把链头和条数存到本系统之外：

```python
head = log.head()
log.anchor(head, store="local")     # 演示用，落到 audit.jsonl.anchor

rep = log.verify(anchored=True)     # 三层全验
print(rep.integrity)      # 链内咬合
print(rep.completeness)   # 条数没被截
print(rep.independence)   # 链头没被换
```

`store="local"` 只是本地演示，生产上应该换成远程服务或 RFC 3161 时间戳服务——接口留好了，换后端即可。

---

## 读回记录

```python
log = hv.open("audit.jsonl")
for rec in log.records():
    print(rec.seq, rec.ts, rec.entry)

len(log)          # 记录条数
log.head()        # 最新链头
```

---

## 一张速查表

| 想干什么 | 用什么 |
|---|---|
| 算摘要 | `hv.digest` |
| 大文件 | `hv.hash_file` |
| 内容指纹 / 去重 | `hv.cid` |
| 存密码 | `hv.hash_password` / `hv.verify_password` |
| 写审计日志 | `hv.open` + `append` |
| 校验 | `log.verify()` |
| 防整条重写 | `log.anchor` + `verify(anchored=True)` |

想知道**函数每个参数的细节**，看同目录下api.md；**自定义锚点后端、Merkle 证明**这类进阶玩法，看同目录下advanced.md。
