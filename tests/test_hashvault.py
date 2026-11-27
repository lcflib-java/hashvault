import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import hashvault as hv


def test_digest_and_cid():
    assert hv.digest(b"hello") == hv.digest(b"hello")
    assert hv.digest(b"a") != hv.digest(b"b")
    assert hv.digest(b"x", algo="sha512") != hv.digest(b"x", algo="sha256")
    assert hv.cid(b"hi").startswith("sha256:")
    try:
        hv.digest("str not bytes")
        raise AssertionError("应拒绝 str")
    except TypeError:
        pass


def test_chain_append_verify():
    d = tempfile.mkdtemp()
    log = hv.open(os.path.join(d, "a.jsonl"), create=True)
    log.append({"event": "deploy", "by": "alice"})
    log.append({"event": "rotate-key"})
    r = log.verify()
    assert r.ok and r.count == 2 and r.integrity


def test_tamper_detected():
    d = tempfile.mkdtemp()
    p = os.path.join(d, "b.jsonl")
    log = hv.open(p, create=True)
    log.append({"event": "x"})
    log.append({"event": "y"})
    import json
    lines = open(p, encoding="utf-8").read().splitlines()
    obj = json.loads(lines[0])
    obj["entry"] = {"event": "TAMPERED"}
    lines[0] = json.dumps(obj)
    open(p, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    log2 = hv.open(p)
    r = log2.verify()
    assert not r.ok and r.broken_seq == 1


def test_keyed_seal():
    d = tempfile.mkdtemp()
    p = os.path.join(d, "c.jsonl")
    log = hv.open(p, create=True, key=b"secret")
    log.append({"e": 1})
    assert log.verify().ok


def test_anchor_three_layer():
    d = tempfile.mkdtemp()
    p = os.path.join(d, "d.jsonl")
    log = hv.open(p, create=True)
    log.append({"e": 1})
    log.append({"e": 2})
    log.anchor(log.head(), store="local")
    r = log.verify(anchored=True)
    assert r.ok and r.integrity and r.completeness and r.independence


def test_password():
    h = hv.hash_password("correct horse")
    assert hv.verify_password(h, "correct horse")
    assert not hv.verify_password(h, "wrong")


def test_signing_if_available():
    try:
        from hashvault.signing import Ed25519Signer
    except Exception:
        return  # cryptography 未装则跳过
    d = tempfile.mkdtemp()
    p = os.path.join(d, "e.jsonl")
    log = hv.open(p, create=True, signer=Ed25519Signer())
    log.append({"e": 1})
    assert log.verify().ok


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed = 0
    for fn in fns:
        try:
            fn()
            print("PASS", fn.__name__)
            passed += 1
        except Exception as e:
            print("FAIL", fn.__name__, "->", repr(e))
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)
