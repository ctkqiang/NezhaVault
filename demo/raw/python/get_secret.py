#!/usr/bin/env python3
"""NezhaVault 零依赖 Python 3 原始二进制帧客户端示例。
仅使用 Python 标准库（内置纯 Python SM3 回退，兼容任意 OpenSSL 版本）。

用法：
  python3 demo/python/get_secret.py testing
  python3 demo/python/get_secret.py testing.1
  NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> python3 demo/python/get_secret.py prod_api.1 --raw
"""

import hashlib
import os
import socket
import struct
import sys
import time

REQ_MAGIC = 0x4E5A5631
RESP_MAGIC = 0x4E5A5231
OP_SECRET_GET = 0x11
TAG_NAME = 0x0001
TAG_VALUE = 0x0002
TAG_VERSION = 0x0003
FLAG_EXPLICIT_VERSION = 0x0001
MASK32 = 0xFFFFFFFF


def _rotl(x: int, n: int) -> int:
    n &= 31
    return ((x << n) | (x >> (32 - n))) & MASK32


def sm3(data: bytes) -> bytes:
    try:
        return hashlib.new("sm3", data).digest()
    except ValueError:
        pass
    h = [
        0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
        0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
    ]
    bit_len = len(data) * 8
    msg = bytearray(data)
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg.extend(struct.pack(">Q", bit_len))
    for off in range(0, len(msg), 64):
        w = list(struct.unpack(">16I", msg[off : off + 64]))
        for j in range(16, 68):
            x = (w[j - 16] ^ w[j - 9] ^ _rotl(w[j - 3], 15)) & MASK32
            p1 = (x ^ _rotl(x, 15) ^ _rotl(x, 23)) & MASK32
            w.append((p1 ^ _rotl(w[j - 13], 7) ^ w[j - 6]) & MASK32)
        a, b, c, d, e, f, g, hh = h
        for j in range(64):
            tj = 0x79CC4519 if j < 16 else 0x7A879D8A
            ss1 = _rotl((_rotl(a, 12) + e + _rotl(tj, j)) & MASK32, 7)
            ss2 = (ss1 ^ _rotl(a, 12)) & MASK32
            ff = (a ^ b ^ c) if j < 16 else ((a & b) | (a & c) | (b & c))
            gg = (e ^ f ^ g) if j < 16 else ((e & f) | ((~e & MASK32) & g))
            tt1 = (ff + d + ss2 + (w[j] ^ w[j + 4])) & MASK32
            tt2 = (gg + hh + ss1 + w[j]) & MASK32
            d = c
            c = _rotl(b, 9)
            b = a
            a = tt1
            hh = g
            g = _rotl(f, 19)
            f = e
            e = (tt2 ^ _rotl(tt2, 9) ^ _rotl(tt2, 17)) & MASK32
        h = [(x ^ y) & MASK32 for x, y in zip(h, (a, b, c, d, e, f, g, hh))]
    return struct.pack(">8I", *h)


def hmac_sm3(key: bytes, data: bytes) -> bytes:
    k = sm3(key) if len(key) > 64 else key
    k = k.ljust(64, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    return sm3(opad + sm3(ipad + data))


def _load_env_file(path: str) -> dict:
    out = {}
    if not path or not os.path.isfile(path):
        return out
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if line.startswith("export "):
                line = line[7:].strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def load_config() -> dict:
    home = os.path.expanduser("~")
    env_file = os.environ.get("NEZHA_ENV") or os.path.join(home, ".nezha", "admin.env")
    fcfg = _load_env_file(env_file)

    def pick(k: str, fb: str = "") -> str:
        return os.environ.get(k) or fcfg.get(k) or fb

    sock = pick("NEZHA_SOCKET", os.path.join(home, ".nezha", "nezha.sock"))
    dev = pick("NEZHA_DEV_ID")
    cap_id = pick("NEZHA_CAP_ID", pick("NEZHA_ADMIN_ID"))
    cap_key_hex = pick("NEZHA_CAP_KEY", pick("NEZHA_ADMIN_KEY"))
    if not cap_id or not cap_key_hex:
        raise RuntimeError("missing NEZHA_CAP_ID/NEZHA_CAP_KEY (or ~/.nezha/admin.env)")
    return {
        "socket": sock,
        "auth_type": 2 if dev else 1,
        "principal": (dev or "admin").encode("utf-8"),
        "cap_id": cap_id.encode("utf-8"),
        "cap_key": bytes.fromhex(cap_key_hex),
    }


def _tlv(tag: int, val: bytes) -> bytes:
    return struct.pack(">HH", tag, len(val)) + val


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF from vault")
        buf.extend(chunk)
    return bytes(buf)


def get_secret(key_spec: str, cfg: dict | None = None) -> tuple[bytes, int]:
    cfg = cfg or load_config()
    name = key_spec
    version = None
    if "." in key_spec:
        name, vs = key_spec.rsplit(".", 1)
        vs = vs[1:] if vs.startswith("v") else vs
        if not name or not vs.isdigit() or int(vs) <= 0:
            raise ValueError(f"invalid key.version: {key_spec}")
        version = int(vs)

    body = _tlv(TAG_NAME, name.encode("utf-8"))
    flags = 0
    if version is not None:
        flags = FLAG_EXPLICIT_VERSION
        body += _tlv(TAG_VERSION, struct.pack(">I", version))

    principal = cfg["principal"]
    cap_id = cfg["cap_id"]
    auth_len = 40 + len(principal) + len(cap_id)
    header = (
        struct.pack(
            ">IBBHIIQQ",
            REQ_MAGIC,
            1,
            OP_SECRET_GET,
            flags,
            len(body),
            auth_len,
            1,
            int(time.time()),
        )
        + os.urandom(16)
    )
    prefix = struct.pack(">BBHHH", cfg["auth_type"], 1, len(principal), len(cap_id), 0)
    mac = hmac_sm3(cfg["cap_key"], header + prefix + principal + cap_id + body)
    frame = header + prefix + mac + principal + cap_id + body

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(cfg["socket"])
        s.sendall(frame)
        rh = _recv_exact(s, 32)
        magic, _proto, status, _rf, blen, _resv, _rid, _aseq = struct.unpack(">IBBHIIQQ", rh)
        if magic != RESP_MAGIC:
            raise RuntimeError("bad response magic")
        if status != 0:
            raise RuntimeError(f"vault error status={status}")
        rbody = _recv_exact(s, blen)

    val = None
    ver = 0
    off = 0
    while off + 4 <= len(rbody):
        tag, ln = struct.unpack(">HH", rbody[off : off + 4])
        sl = rbody[off + 4 : off + 4 + ln]
        if tag == TAG_VALUE:
            val = sl
        elif tag == TAG_VERSION and ln == 4:
            ver = struct.unpack(">I", sl)[0]
        off += 4 + ln
    if val is None:
        raise RuntimeError("missing TAG_VALUE in response")
    return val, ver


def main() -> int:
    raw = "--raw" in sys.argv[1:]
    key_spec = next((a for a in sys.argv[1:] if not a.startswith("-")), "testing")
    try:
        val, ver = get_secret(key_spec)
        if raw:
            sys.stdout.buffer.write(val)
        else:
            print(f"[python] {key_spec} (v{ver}) = {val.decode('utf-8', errors='replace')}")
        return 0
    except Exception as e:
        print(f"[python] error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
