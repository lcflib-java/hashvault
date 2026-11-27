import os
import tempfile
import hashvault as hv

d = tempfile.mkdtemp()
p = os.path.join(d, "demo.jsonl")

# 1) 摘要 / 内容寻址
print("sha256 :", hv.digest(b"hello"))
print("cid    :", hv.cid(b"hello"))
print("推荐   :", hv.suggest_algo("fast"), "/", hv.suggest_algo("password"))

# 2) 溯源链
log = hv.open(p, create=True)
log.append({"event": "deploy", "by": "alice"})
log.append({"event": "rotate-key", "by": "ops"})
print("现在链头:", log.head()[:16], "...")

# 3) 完整性校验
r = log.verify()
print("完整性 :", r.ok, "记录数:", r.count)

# 4) 外部锚定 + 三层校验
log.anchor(log.head(), store="local")
r2 = log.verify(anchored=True)
print("三层   : 完整=%s 完备=%s 独立=%s" % (r2.integrity, r2.completeness, r2.independence))

# 5) 篡改检测
import json
lines = open(p, encoding="utf-8").read().splitlines()
obj = json.loads(lines[0]); obj["entry"] = {"event": "TAMPERED"}
lines[0] = json.dumps(obj)
open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
r3 = hv.open(p).verify()
print("篡改后 :", "检出 ->", r3.reason)
