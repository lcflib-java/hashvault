# 进阶

看完 `guide.md`、查过 `api.md` 再来这儿。这里讲的是「默认用法不够用时怎么改」。

---

## 为什么是三层校验

很多日志库只做一件事：把每行哈希串起来，改了能发现。这在「文件没被整体换掉」的前提下够用，但挡不住两种攻击：

1. 攻击者拿到文件，把尾部若干条删掉，链内依然自洽——因为链是自证的。
2. 攻击者整条重写，哈希全部合法——因为身份若只用 MAC，密钥泄了就能伪造。

hashvault 把校验拆成三层，就是对着这两个洞去的：

- **完整性（integrity）**：逐行重算哈希、检查 `seq` 连续和 `prev` 咬合。能抓改、插、删、乱序。
- **完备性（completeness）**：拿外部锚点里的 `count` 对比当前条数，抓尾部截断。
- **独立性（independence）**：拿外部锚点里的 `head` 对比当前链头，证明不是自签自证。

前一层不用任何外部依赖，后两层必须配 `anchor`。所以有句话得说明白：**哈希链只能「可检测篡改」，不能「防篡改」；要「证明没被改过」，必须把链头锚到本系统之外。**

---

## 加密钥：让链无法被伪造

不签名的情况下，拿到文件的人理论上能重算哈希让链自洽。给日志配一把密钥，每行哈希再用 HMAC-SHA256 封一层：

```python
import os
key = os.urandom(32)
log = hv.open("audit.jsonl", create=True, key=key)
log.append({"event": "deploy"})
```

校验时也得用同一把 key 打开，否则哈希对不上：

```python
log = hv.open("audit.jsonl", key=key)
log.verify()
```

密钥管理不在本库职责内，请接你自己的 KMS 或密钥文件。

---

## 加签名：不可否认

HMAC 的问题是密钥共享，谁有密钥都能签。要「能证明是某一方写的」，用 Ed25519：

```python
from hashvault import Ed25519Signer

signer = Ed25519Signer()                    # 现生成
log = hv.open("audit.jsonl", create=True, signer=signer)
log.append({"event": "deploy"})

pub = signer.public_key_b64()               # 公钥交给验录方
```

从已有私钥导入：

```python
signer = Ed25519Signer(private_key_b64="...32字节原始私钥的base64...")
```

验录方拿到公钥后重建 signer 即可验签：

```python
from hashvault import Ed25519Signer, open as hv_open
verifier = Ed25519Signer(private_key_b64=my_priv_b64)
log = hv_open("audit.jsonl", signer=verifier)
log.verify()    # 签名不过会在对应行报「签名校验失败」
```

签名是在每行哈希上做的，所以改动任意一条历史，签名和链哈希同时失效。

---

## 锚定：把链头存到外面去

`store="local"` 只是把 `(count, head)` 写到 `<path>.anchor`，方便你跑通流程、理解语义。生产环境应该换成真正的外部服务：

```python
head = log.head()
log.anchor(head, store="local")   # 演示
log.verify(anchored=True)
```

`anchor` 在 head 与当前链头不一致时会抛 `AnchorError`，写完再追加新记录再想用旧 head 锚定会失败——这是对的，锚点必须锚在「当下这一刻的链头」上。

接 RFC 3161 时间戳服务或链上存证时，做法是：实现你自己的锚定逻辑，把 `count` 和 `head` 写到那个外部系统；校验时把外部读回来的值塞进 `<path>.anchor` 再调 `verify(anchored=True)`，或者直接比对。接口是留好的，换后端不改校验代码。

---

## 算法怎么选

- 要通用、要兼容：`sha256`（默认）。
- 要大文件 / 高频哈希、在乎速度：`blake3`，比 sha256 快一个量级。
- 要 FIPS 合规：`sha3_256`。
- 只要去重 / 缓存 key，不需要抗碰撞：`xxhash`，最快，但**绝不用于安全场景**。
- 存密码：`hash_password`，别用 `digest`。

不确定就 `hv.suggest_algo("fast")` 让库替你决定。

---

## 性能要点

- 大文件用 `hash_file`，流式源用 `hash_stream`，别自己 `read()` 全量进内存。
- 签名是逐条做的，条数很多时签名开销线性增长；批量场景可以只对「每 N 条」或「每个检查点」签名，自行在 `entry` 里标注。
- `verify` 是 O(n) 全量重算。日志很长的场景，可以只验「上次锚点之后」的新增部分，锚点之前的信任交给外部锚定。
- `blake3` 支持流式分块，量大时收益明显。

---

## 自己扩签名器

`signer` 只要满足一个鸭子类型就能塞进 `HashVault`：

```python
class MySigner:
    def sign(self, msg: bytes) -> str: ...
    def verify(self, msg_hash_hex: str, sig_b64: str) -> bool: ...

log = hv.open("audit.jsonl", create=True, signer=MySigner())
```

想接 HSM、接 KMS、接别的签名算法，按这个接口包一层即可，不用改库。

---

## 线程与进程

`append` 内部是「读内存列表算 seq → 追加写文件」，不是原子操作。多线程多进程并发写同一个文件请自己加锁，或者一个进程独占写、其他进程只读。读（`verify` / `records`）是安全的。
