#!/usr/bin/env python3
# NezhaVault 原始套接字集成测试与离线存储、审计校验套件。
# 测试不依赖任何语言 SDK，直接按 NZV1 协议构造二进制帧并验证初始化、认证、秘密版本状态机、能力管理、审计链和持久化行为。
import hashlib
import hmac
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "nezha-vault")
PASS = b"correct horse battery staple"

REQ_MAGIC = 0x4E5A5631
RESP_MAGIC = 0x4E5A5231
AUDIT_MAGIC = b"NZAL"
NZS2_MAGIC = b"NZS2"
NZS2_HDR = 192
NZS2_PAD = 4096

OP_HELLO = 0x01
OP_SECRET_PUT = 0x10
OP_SECRET_GET = 0x11
OP_SECRET_INSPECT = 0x12
OP_SECRET_LIST = 0x13
OP_SECRET_DEPRECATE = 0x14
OP_SECRET_ACTIVATE = 0x15
OP_SECRET_REVOKE = 0x16
OP_SECRET_DESTROY = 0x17
OP_CAP_ISSUE = 0x20
OP_CAP_LIST = 0x21
OP_CAP_REVOKE = 0x22
OP_CAP_ROTATE = 0x23
OP_CAP_INSPECT = 0x24
OP_AUDIT_VERIFY = 0x30
OP_AUDIT_TAIL = 0x31
OP_AUDIT_HEAD = 0x32
OP_SHUTDOWN = 0x7F

T_NAME = 0x0001
T_VALUE = 0x0002
T_VERSION = 0x0003
T_STATE = 0x0004
T_LAST4 = 0x0005
T_DIGEST = 0x0006
T_TIMESTAMP = 0x0007
T_DEV_ID = 0x0008
T_SCOPES = 0x0009
T_EXPIRES = 0x000A
T_CAP_SECRET = 0x000B
T_CAP_ID = 0x000C
T_MSG = 0x000D
T_COUNT = 0x000E
T_RECORD = 0x000F
T_AUDIT_SEQ = 0x0010
T_AUDIT_HASH = 0x0011
T_NAME_PREFIX = 0x0012
T_PROTO_VER = 0x0013
T_VAULT_ID = 0x0014
T_SUITE = 0x0015
T_MAX_FRAME = 0x0016
T_MAX_VALUE = 0x0017
T_ITERATIONS = 0x0018
T_CAP_KIND = 0x0019
T_CREATED = 0x001A
T_CHANGED = 0x001B
T_ACTIVE_VERSION = 0x001C
T_OPCODE = 0x001D
T_DECISION = 0x001E
T_REASON = 0x001F
T_WHO = 0x0020
T_FP = 0x0021
T_CAP_STATE = 0x0022

SCOPE_READ = 0x0001
SCOPE_INSPECT = 0x0002
SCOPE_LIST = 0x0004
SCOPE_WRITE = 0x0008
SCOPE_DEPRECATE = 0x0010
SCOPE_ACTIVATE = 0x0020
SCOPE_REVOKE = 0x0040
SCOPE_DESTROY = 0x0080
SCOPE_DEPRECATED_OK = 0x0100
SCOPE_CAP_MANAGE = 0x0200
SCOPE_AUDIT_READ = 0x0400
SCOPE_ALL = 0x07FF

E_OK = 0
E_PROTO = 1
E_AUTH = 2
E_SCOPE = 3
E_NOT_FOUND = 4
E_VERSION_CONFLICT = 5
E_EXPLICIT_REQUIRED = 6
E_DEPRECATED_FORBIDDEN = 7
E_REVOKED = 8
E_DESTROYED = 9
E_INVALID_ARG = 10
E_INTERNAL = 12
E_REPLAY = 13
E_EXPIRED = 14
E_FRAME_TOO_LARGE = 15
E_UNSUPPORTED = 16
E_CAP_REVOKED = 18
E_LIMIT = 19
E_STATE = 20

FLAG_EXPLICIT_VERSION = 0x0001
FLAG_CAS = 0x0002
FLAG_DESTROY_ALL = 0x0004

ST_ACTIVE = 1
ST_DEPRECATED = 2
ST_REVOKED = 3
ST_DESTROYED = 4


# 计算输入字节的 SM3 哈希摘要。
# 该函数作为测试端独立参考实现，用于验证协议摘要字段与存储中的 sm3 文本。
def sm3(data: bytes) -> bytes:
    return hashlib.new("sm3", data).digest()


# 使用 Python 标准库 hmac 配合 SM3 构造消息认证码。
# 该函数用于模拟客户端能力鉴权签名和审计记录 MAC 校验。
def hmac_sm3(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, lambda d=b"": hashlib.new("sm3", d)).digest()


# 计算 NezhaVault 约定的键值摘要 SM3(hex(key):hex(value))。
# 十六进制编码使用小写形式，与汇编核心和 store.nezha 字段保持一致。
def kv_digest(key: bytes, value: bytes) -> bytes:
    return sm3(key.hex().encode() + b":" + value.hex().encode())


# 把标签与值编码为 4 字节头加载荷的 TLV 字节串。
# 标签与长度按大端序写入，用于构造测试请求体。
def tlv(tag: int, val: bytes) -> bytes:
    return struct.pack(">HH", tag, len(val)) + val


# 把 32 位整数按大端序编码后包装成 TLV。
# 用于请求中的版本号、权限位与计数等字段。
def tlv_u32(tag: int, val: int) -> bytes:
    return tlv(tag, struct.pack(">I", val))


# 把 64 位整数按大端序编码后包装成 TLV。
# 用于能力有效期与审计起始序号等字段。
def tlv_u64(tag: int, val: int) -> bytes:
    return tlv(tag, struct.pack(">Q", val))


# 解析响应或嵌套记录中的 TLV 字节序列。
# 同时检查头部与值长度边界，返回标签和值元组列表。
def parse_tlvs(data: bytes):
    out = []
    i = 0
    while i < len(data):
        assert i + 4 <= len(data), "truncated tlv"
        tag, ln = struct.unpack(">HH", data[i : i + 4])
        i += 4
        assert i + ln <= len(data), "truncated tlv value"
        out.append((tag, data[i : i + ln]))
        i += ln
    return out


# 把 TLV 序列转换为按标签索引的字典。
# 同一标签出现多次时保留所有值，便于测试嵌套记录和重复字段。
def to_dict(items):
    d = {}
    for k, v in items:
        d.setdefault(k, []).append(v)
    return d


# 直接通过 Unix 套接字收发 NZV1 二进制帧的测试客户端。
# 提供原始帧发送、响应头解析、TLV 解析与管理员能力 HMAC-SM3 签名构造功能。
class Client:
    # 连接指定 Unix 套接字并设置测试读取超时。
    # 同时初始化自增请求编号，供每个协议请求回显与匹配使用。
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(5.0)
        self.s.connect(path)
        self.rid = 0

    # 关闭底层套接字。
    # 捕获重复关闭或已关闭套接字产生的异常，避免测试清理阶段失败。
    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    # 发送原始帧并读取 32 字节响应头与完整响应体。
    # 返回解析后的响应字段与 TLV 列表，连接提前关闭时抛出 EOFError。
    def raw(self, frame: bytes, expect_header=True):
        self.s.sendall(frame)
        if not expect_header:
            return b""
        hdr = b""
        while len(hdr) < 32:
            c = self.s.recv(32 - len(hdr))
            if not c:
                raise EOFError("connection closed before response header")
            hdr += c
        magic, proto, status, flags, blen, resv, rid, aseq = struct.unpack(
            ">IBBHIIQQ", hdr
        )
        body = b""
        while len(body) < blen:
            c = self.s.recv(blen - len(body))
            if not c:
                raise EOFError("connection closed before response body")
            body += c
        return {
            "magic": magic,
            "proto": proto,
            "status": status,
            "flags": flags,
            "body": body,
            "tlvs": parse_tlvs(body),
            "td": to_dict(parse_tlvs(body)),
            "request_id": rid,
            "audit_seq": aseq,
        }

    # 构造并发送一个完整请求，支持无认证 HELLO 与管理员能力认证。
    # 函数生成随机数与时间戳，按协议拼接请求头、认证块与 TLV 请求体，并校验响应魔数、协议版本和请求编号回显。
    def call(
        self,
        op,
        body=b"",
        auth=None,
        flags=0,
        ts=None,
        nonce=None,
        request_id=None,
        expect_header=True,
    ):
        if request_id is None:
            self.rid += 1
            request_id = self.rid
        ts = int(time.time()) if ts is None else ts
        nonce = os.urandom(16) if nonce is None else nonce
        auth_len = 0
        auth_block = b""
        if auth is not None:
            typ, principal, key_id, key = auth
            prefix = struct.pack(">BBHHH", typ, 1, len(principal), len(key_id), 0)
            auth_len = 40 + len(principal) + len(key_id)
            header = (
                struct.pack(
                    ">IBBHIIQQ",
                    REQ_MAGIC,
                    1,
                    op,
                    flags,
                    len(body),
                    auth_len,
                    request_id,
                    ts,
                )
                + nonce
            )
            mac = hmac_sm3(key, header + prefix + principal + key_id + body)
            auth_block = prefix + mac + principal + key_id
        else:
            header = (
                struct.pack(
                    ">IBBHIIQQ",
                    REQ_MAGIC,
                    1,
                    op,
                    flags,
                    len(body),
                    auth_len,
                    request_id,
                    ts,
                )
                + nonce
            )
        frame = header + auth_block + body
        res = self.raw(frame, expect_header=expect_header)
        if expect_header:
            assert res["magic"] == RESP_MAGIC
            assert res["proto"] == 1
            assert res["request_id"] == request_id
            assert res["flags"] & 1 == 1, "response not marked audited"
        return res


# 测试用仓库进程管理器：封装 init、serve、stop 与管理员凭据。
# 每个实例使用独立临时目录、存储文件、套接字路径与口令文件。
class Vault:
    # 保存仓库目录、存储路径、套接字路径、口令文件路径与迭代次数配置。
    # 这些路径在 init、start 与离线存储校验阶段重复使用。
    def __init__(self, basedir, iterations=1000):
        self.dir = basedir
        self.store = os.path.join(basedir, "store.nezha")
        self.sock = os.path.join(basedir, "nezha.sock")
        self.pwfile = os.path.join(basedir, "pw.txt")
        self.iterations = iterations
        self.admin_id = None
        self.admin_key = None
        self.proc = None

    # 执行 nezha-vault init 子命令并解析输出中的管理员能力编号与密钥。
    # 同时断言初始化输出格式并保存十六进制解码后的 32 字节原始管理员密钥。
    def init(self, passphrase=PASS):
        r = subprocess.run(
            [
                BIN,
                "init",
                "--store",
                self.store,
                "--iterations",
                str(self.iterations),
                "--passphrase-fd",
                "0",
            ],
            input=passphrase + b"\n",
            capture_output=True,
            timeout=30,
        )
        assert r.returncode == 0, (
            f"init failed rc={r.returncode} out={r.stdout} err={r.stderr}"
        )
        vals = dict(line.split(b"=", 1) for line in r.stdout.strip().split(b"\n"))
        assert vals[b"vault"] == b"default"
        self.admin_id = vals[b"admin_cap_id"].decode()
        self.admin_key = bytes.fromhex(vals[b"admin_cap_key"].decode())
        assert len(self.admin_id) == 16
        assert len(self.admin_key) == 32
        return r.stdout

    # 启动 nezha-vault serve 子进程并等待 Unix 套接字出现。
    # 支持通过文件描述符或标准输入传递测试口令，服务提前退出时抛出包含标准错误输出的异常。
    def start(self, passphrase=PASS, stdin_mode="file", extra_args=None):
        with open(self.pwfile, "wb") as f:
            f.write(passphrase + b"\n")
        args = [
            BIN,
            "serve",
            "--store",
            self.store,
            "--socket",
            self.sock,
        ] + (extra_args or [])
        if stdin_mode == "file":
            cmd = (
                f"exec 3<{self.pwfile}; exec {args[0]} serve --store {self.store} "
                f"--socket {self.sock}"
                + (" " + " ".join(extra_args) if extra_args else "")
                + " --passphrase-fd 3"
            )
            self.proc = subprocess.Popen(
                ["bash", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
        else:
            self.proc = subprocess.Popen(
                args + ["--passphrase-fd", "0"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.proc.stdin.write(passphrase + b"\n")
            self.proc.stdin.flush()
        for _ in range(200):
            if os.path.exists(self.sock):
                return
            if self.proc.poll() is not None:
                out, err = self.proc.communicate()
                raise RuntimeError(
                    f"server exited early rc={self.proc.returncode} out={out} err={err}"
                )
            time.sleep(0.02)
        raise RuntimeError("server did not create socket")

    # 终止服务进程、回收子进程并删除可能残留的套接字文件。
    # 该函数可重复调用，用于测试结束或异常清理阶段。
    def stop(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
            try:
                self.proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.communicate()
            self.proc = None
        if os.path.exists(self.sock):
            os.unlink(self.sock)

    # 构造管理员能力认证元组。
    # 返回类型、主体、能力编号与原始密钥，供 Client.call 的认证参数使用。
    def admin(self, name=b"admin"):
        return (1, name, self.admin_id.encode(), self.admin_key)

    # 创建并返回连接到当前仓库套接字的新测试客户端。
    # 调用前必须已通过 start 启动服务并创建套接字文件。
    def client(self):
        return Client(self.sock)


# 创建临时目录、初始化仓库并返回可启动的 Vault 测试实例。
# 测试可传入较小迭代次数以缩短密码派生时间。
def make_vault(iterations=1000):
    d = tempfile.mkdtemp(prefix="nezha-test-")
    v = Vault(d, iterations=iterations)
    v.init()
    return v


# 按大端序把字节串解析为无符号整数。
# 用于读取响应 TLV 中的 32 位和 64 位整数字段。
def parseInt(b):
    return int.from_bytes(b, "big")


# 验证内置 selftest 命令返回成功。
# 同时检查标准输出包含 selftest=ok，确保 SM3、AES 与 GCM 自检向量通过。
def test_selftest():
    r = subprocess.run([BIN, "selftest"], capture_output=True, timeout=10)
    assert r.returncode == 0, r.stdout + r.stderr
    assert b"selftest=ok" in r.stdout


# 独立解析并验证 NZS2 全文件加密存储：校验 192 字节大端头、口令校验值、pepper、
# 主密钥指纹、外层 AES-256-GCM 认证标签、4096 字节全零填充及内层 meta.mac。
def decrypt_nzs2_store(raw: bytes, passphrase: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    assert len(raw) >= NZS2_HDR + NZS2_PAD + 16, f"nzs2 too short: {len(raw)}"
    assert raw[:4] == NZS2_MAGIC, f"bad nzs2 magic: {raw[:4]!r}"
    ct_len = len(raw) - NZS2_HDR - 16
    assert ct_len > 0 and ct_len % NZS2_PAD == 0, f"unaligned ct_len: {ct_len}"
    hdr = raw[:NZS2_HDR]
    magic, ver, iters, flags = struct.unpack(">4sIII", hdr[0:16])
    assert magic == NZS2_MAGIC and ver == 2 and flags == 0
    assert hdr[184:192] == b"\x00" * 8
    salt = hdr[16:48]
    verifier = hdr[48:80]
    master_fp = hdr[80:112]
    pnonce = hdr[112:124]
    pct = hdr[124:156]
    ptag = hdr[156:172]
    ononce = hdr[172:184]
    kpw = hashlib.pbkdf2_hmac("sm3", passphrase, salt, iters, 32)
    assert sm3(b"nezha-verify-v1" + salt + kpw) == verifier
    pepper = AESGCM(kpw).decrypt(pnonce, pct + ptag, b"nezha-pepper-v1")
    kmaster = hmac_sm3(kpw, b"nezha-master-v1" + salt + pepper)
    assert sm3(b"nezha-master-fp-v1" + kmaster) == master_fp
    kwrap = hmac_sm3(kmaster, b"nezha-wrap-v1")
    kaudit = hmac_sm3(kmaster, b"nezha-audit-v1")
    kmeta = hmac_sm3(kmaster, b"nezha-meta-v1")
    kstore = hmac_sm3(kmaster, b"nezha-store-v2")
    padded = AESGCM(kstore).decrypt(ononce, raw[NZS2_HDR:], hdr)
    assert len(padded) == ct_len
    inner_len = struct.unpack(">I", padded[:4])[0]
    assert 0 < inner_len <= ct_len - 4
    assert padded[4 + inner_len :] == b"\x00" * (ct_len - 4 - inner_len)
    inner = padded[4 : 4 + inner_len]
    assert inner.endswith(b"\n")
    idx = inner.rfind(b"meta.mac=")
    assert idx > 0
    assert hmac_sm3(kmeta, inner[:idx]) == bytes.fromhex(
        inner[idx + 9 :].strip().decode()
    )
    return inner, {
        "iters": iters,
        "salt": salt,
        "kmaster": kmaster,
        "kwrap": kwrap,
        "kaudit": kaudit,
        "kmeta": kmeta,
        "kstore": kstore,
        "outer_nonce": ononce,
    }


# 验证初始化生成的 NZS2 密封存储格式、文件权限、零元数据明文泄漏与离线密码学关系。
# 检查外层 192 字节二进制头、4096 字节分桶填充、内层管理员能力记录、指纹、口令校验值、
# pepper 解密、主密钥派生、外层与内层完整性认证以及能力密钥包裹。
def test_init_store_format_and_crypto():
    v = make_vault()
    try:
        raw = open(v.store, "rb").read()
        assert (os.stat(v.store).st_mode & 0o777) == 0o600
        assert (os.stat(v.store + ".audit").st_mode & 0o777) == 0o600
        assert raw[:4] == NZS2_MAGIC
        assert len(raw) == NZS2_HDR + NZS2_PAD + 16
        # 磁盘原始字节不得泄漏任何元数据关键字或标识符。
        for forbidden in (
            b"format=",
            b"vault=",
            b"default",
            b"admin",
            b"cap.",
            b"secret.",
            b"meta.mac",
            v.admin_id.encode(),
        ):
            assert forbidden not in raw, f"plaintext metadata leaked on disk: {forbidden!r}"
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception:
            return
        text, keys = decrypt_nzs2_store(raw, PASS)
        assert b"format=nezha-store/1\n" in text
        assert b"secret." not in text
        kv = {}
        for line in text.split(b"\n"):
            if b"=" in line:
                k, val = line.split(b"=", 1)
                kv[k.decode()] = val.decode()
        assert kv["vault"] == "default"
        assert kv["kdf"] == "pbkdf2-hmac-sm3"
        assert int(kv["iter"]) == 1000
        assert bytes.fromhex(kv["salt"]) == keys["salt"]
        assert len(bytes.fromhex(kv["verifier"])) == 32
        assert kv["pepper_nonce"] and kv["pepper_ct"] and kv["pepper_tag"]
        capid = v.admin_id
        assert kv[f"cap.{capid}.dev"] == "admin"
        assert kv[f"cap.{capid}.kind"] == "admin"
        assert kv[f"cap.{capid}.state"] == "active"
        assert kv[f"cap.{capid}.scopes"] == "000007ff"
        assert kv[f"cap.{capid}.prefix"] == ""
        assert kv[f"cap.{capid}.expires"] == "0"
        fp = sm3(b"nezha-cap-fp-v1" + v.admin_key)
        assert kv[f"cap.{capid}.fp"] == fp.hex()
        wrapped = bytes.fromhex(kv[f"cap.{capid}.wrapped"])
        secret = AESGCM(keys["kwrap"]).decrypt(
            wrapped[:12],
            wrapped[12:44] + wrapped[44:60],
            b"nezha-cap-wrap-v1" + capid.encode() + b"admin",
        )
        assert secret == v.admin_key
        v._kaudit_for_test = keys["kaudit"]
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 验证错误口令与 NZS2 存储篡改都会被启动流程拒绝。
# 错误口令应返回退出码 2；修改 NZS2 头部、密文、认证标签或追加多余字节均应返回退出码 4。
def test_wrong_passphrase_and_tamper():
    v = make_vault()
    try:
        with open(v.pwfile, "wb") as f:
            f.write(b"wrong passphrase value\n")
        cmd = f"exec 3<{v.pwfile}; exec {BIN} serve --store {v.store} --socket {v.sock} --passphrase-fd 3"
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=10)
        assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
        raw = open(v.store, "rb").read()
        with open(v.pwfile, "wb") as f:
            f.write(PASS + b"\n")
        # 1. 篡改外层头部保留字节（AAD 校验）。
        mut = bytearray(raw)
        mut[184] ^= 0x01
        open(v.store, "wb").write(mut)
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=10)
        assert r.returncode == 4, (r.returncode, r.stdout, r.stderr)
        # 2. 篡改外层密文字节。
        mut = bytearray(raw)
        mut[NZS2_HDR + 16] ^= 0x80
        open(v.store, "wb").write(mut)
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=10)
        assert r.returncode == 4, (r.returncode, r.stdout, r.stderr)
        # 3. 篡改外层 16 字节 GCM 标签。
        mut = bytearray(raw)
        mut[-1] ^= 0x01
        open(v.store, "wb").write(mut)
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=10)
        assert r.returncode == 4, (r.returncode, r.stdout, r.stderr)
        # 4. 在文件末尾追加多余字节（破坏 4096 对齐与长度校验）。
        open(v.store, "wb").write(raw + b"extra=1\n")
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=10)
        assert r.returncode == 4, (r.returncode, r.stdout, r.stderr)
        open(v.store, "wb").write(raw)
    finally:
        shutil.rmtree(v.dir, ignore_errors=True)


# 验证 HELLO 响应内容、审计序号递增以及协议错误处理。
# 同时检查未知操作码、错误魔数导致的协议错误响应、连接关闭行为与套接字权限。
def test_hello_and_protocol_errors():
    v = make_vault()
    v.start()
    try:
        assert (os.stat(v.sock).st_mode & 0o777) == 0o600
        c = v.client()
        r = c.call(OP_HELLO)
        assert r["status"] == E_OK
        td = r["td"]
        assert td[T_PROTO_VER][0] == b"\x01"
        assert td[T_VAULT_ID][0] == b"default"
        assert td[T_SUITE][0] == b"SM3/AES-256-GCM/HMAC-SM3/PBKDF2-SM3"
        assert parseInt(td[T_MAX_FRAME][0]) == 8192
        assert parseInt(td[T_MAX_VALUE][0]) == 4096
        assert parseInt(td[T_ITERATIONS][0]) == 1000
        r2 = c.call(OP_HELLO)
        assert r2["audit_seq"] == r["audit_seq"] + 1
        r3 = c.call(0x55)
        assert r3["status"] == E_AUTH
        assert r3["audit_seq"] > r2["audit_seq"]
        r4 = c.call(0x55, auth=v.admin())
        assert r4["status"] == E_UNSUPPORTED
        bad = (
            struct.pack(
                ">IBBHIIQQ", 0xDEADBEEF, 1, OP_HELLO, 0, 0, 0, 999, int(time.time())
            )
            + b"\0" * 16
        )
        rb = c.raw(bad)
        assert rb["status"] == E_PROTO
        assert rb["request_id"] == 999
        try:
            c.raw(b"\0" * 48)
            raise AssertionError("expected connection close")
        except (EOFError, BrokenPipeError, ConnectionResetError, OSError):
            pass
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 验证时间戳过期、错误 MAC、错误主体与随机数重放检测。
# 确保有效管理员请求成功，而重放相同随机数即使时间戳变化也会返回重放错误。
def test_auth_security():
    v = make_vault()
    v.start()
    try:
        c = v.client()
        issue_body = tlv(T_DEV_ID, b"dev1") + tlv_u32(T_SCOPES, SCOPE_READ)
        r = c.call(OP_CAP_ISSUE, issue_body, auth=v.admin(), ts=int(time.time()) - 1000)
        assert r["status"] == E_EXPIRED
        r = c.call(
            OP_CAP_ISSUE,
            issue_body,
            auth=(1, b"admin", v.admin_id.encode(), bytes(32)),
        )
        assert r["status"] == E_AUTH
        r = c.call(OP_CAP_ISSUE, issue_body, auth=v.admin(name=b"root"))
        assert r["status"] == E_AUTH
        nonce = os.urandom(16)
        r = c.call(OP_CAP_ISSUE, issue_body, auth=v.admin(), nonce=nonce)
        assert r["status"] == E_OK
        r2 = c.call(
            OP_CAP_ISSUE,
            issue_body,
            auth=v.admin(),
            nonce=nonce,
            ts=int(time.time()) - 10,
        )
        assert r2["status"] == E_REPLAY
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 验证秘密版本生命周期、权限限制、CAS 写入与元数据检查。
# 覆盖 v1/v2/v3 轮换、默认读取活跃版本、显式弃用读取权限、摘要公式、末四位、二进制值往返以及明文不落盘。
def test_secret_lifecycle_and_inspect():
    v = make_vault()
    v.start()
    try:
        c = v.client()
        admin = v.admin()
        dev_scopes = SCOPE_READ | SCOPE_INSPECT | SCOPE_LIST | SCOPE_DEPRECATED_OK
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"alice") + tlv_u32(T_SCOPES, dev_scopes),
            auth=admin,
        )
        assert r["status"] == E_OK, r
        cap_id = r["td"][T_CAP_ID][0]
        cap_key = r["td"][T_CAP_SECRET][0]
        assert len(cap_id) == 16 and len(cap_key) == 32
        dev = (2, b"alice", cap_id, cap_key)

        val1 = b"s3cr3t-value-1234"
        r = c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"api_key") + tlv(T_VALUE, val1),
            auth=dev,
        )
        assert r["status"] == E_SCOPE
        r = c.call(
            OP_SECRET_PUT, tlv(T_NAME, b"api_key") + tlv(T_VALUE, val1), auth=admin
        )
        assert r["status"] == E_OK, r
        td = r["td"]
        assert parseInt(td[T_VERSION][0]) == 1
        assert td[T_STATE][0] == b"\x01"
        assert td[T_LAST4][0] == val1[-4:]
        assert td[T_DIGEST][0] == kv_digest(b"api_key", val1)
        assert parseInt(td[T_CREATED][0]) == parseInt(td[T_CHANGED][0])
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"api_key"), auth=dev)
        assert r["status"] == E_OK, r
        assert r["td"][T_VERSION][0] == struct.pack(">I", 1)
        assert r["td"][T_VALUE][0] == val1
        assert r["td"][T_LAST4][0] == val1[-4:]
        assert r["td"][T_DIGEST][0] == kv_digest(b"api_key", val1)
        r = c.call(OP_SECRET_INSPECT, tlv(T_NAME, b"api_key"), auth=dev)
        assert r["status"] == E_OK
        assert T_VALUE not in r["td"]
        assert parseInt(r["td"][T_ACTIVE_VERSION][0]) == 1
        assert parseInt(r["td"][T_COUNT][0]) == 1
        records = [parse_tlvs(v) for k, v in r["tlvs"] if k == T_RECORD]
        assert len(records) == 1
        rec = to_dict(records[0])
        assert parseInt(rec[T_VERSION][0]) == 1
        assert rec[T_STATE][0] == b"\x01"
        assert rec[T_LAST4][0] == val1[-4:]
        assert rec[T_DIGEST][0] == kv_digest(b"api_key", val1)
        assert T_VALUE not in rec
        val2 = b"second-version-secret-9876"
        r = c.call(
            OP_SECRET_PUT, tlv(T_NAME, b"api_key") + tlv(T_VALUE, val2), auth=admin
        )
        assert r["status"] == E_OK
        assert parseInt(r["td"][T_VERSION][0]) == 2
        assert r["td"][T_DIGEST][0] == kv_digest(b"api_key", val2)
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"api_key"), auth=dev)
        assert r["status"] == E_OK
        assert r["td"][T_VALUE][0] == val2
        assert r["td"][T_VERSION][0] == struct.pack(">I", 2)
        r = c.call(
            OP_SECRET_GET,
            tlv(T_NAME, b"api_key") + tlv_u32(T_VERSION, 1),
            auth=dev,
            flags=FLAG_EXPLICIT_VERSION,
        )
        assert r["status"] == E_OK
        assert r["td"][T_VALUE][0] == val1
        assert r["td"][T_STATE][0] == bytes([ST_DEPRECATED])
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"bob") + tlv_u32(T_SCOPES, SCOPE_READ | SCOPE_INSPECT),
            auth=admin,
        )
        assert r["status"] == E_OK
        dev2 = (2, b"bob", r["td"][T_CAP_ID][0], r["td"][T_CAP_SECRET][0])
        r = c.call(
            OP_SECRET_GET,
            tlv(T_NAME, b"api_key") + tlv_u32(T_VERSION, 1),
            auth=dev2,
            flags=FLAG_EXPLICIT_VERSION,
        )
        assert r["status"] == E_DEPRECATED_FORBIDDEN
        r = c.call(
            OP_SECRET_GET, tlv(T_NAME, b"api_key") + tlv_u32(T_VERSION, 1), auth=dev
        )
        assert r["status"] == E_INVALID_ARG
        r = c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"api_key") + tlv(T_VALUE, b"x") + tlv_u32(T_VERSION, 1),
            auth=admin,
            flags=FLAG_CAS,
        )
        assert r["status"] == E_VERSION_CONFLICT
        r = c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"api_key")
            + tlv(T_VALUE, b"v3-secret-value-0003")
            + tlv_u32(T_VERSION, 2),
            auth=admin,
            flags=FLAG_CAS,
        )
        assert r["status"] == E_OK
        assert parseInt(r["td"][T_VERSION][0]) == 3
        r = c.call(OP_SECRET_INSPECT, tlv(T_NAME, b"api_key"), auth=dev)
        records = [to_dict(parse_tlvs(v)) for k, v in r["tlvs"] if k == T_RECORD]
        assert [parseInt(rec[T_VERSION][0]) for rec in records] == [1, 2, 3]
        assert [rec[T_STATE][0][0] for rec in records] == [
            ST_DEPRECATED,
            ST_DEPRECATED,
            ST_ACTIVE,
        ]
        r = c.call(OP_SECRET_LIST, auth=dev)
        assert r["status"] == E_OK
        assert parseInt(r["td"][T_COUNT][0]) == 1
        r = c.call(OP_SECRET_INSPECT, tlv(T_NAME, b"api_key"), auth=admin)
        assert r["status"] == E_OK
        r = c.call(
            OP_SECRET_PUT, tlv(T_NAME, b"short") + tlv(T_VALUE, b"abc"), auth=admin
        )
        assert r["status"] == E_OK
        assert r["td"][T_LAST4][0] == b"****"
        assert r["td"][T_DIGEST][0] == kv_digest(b"short", b"abc")
        binval = b"\x00\n=\xff\x01binary\x80value"
        r = c.call(
            OP_SECRET_PUT, tlv(T_NAME, b"binary") + tlv(T_VALUE, binval), auth=admin
        )
        assert r["status"] == E_OK
        assert r["td"][T_LAST4][0] == binval[-4:]
        assert r["td"][T_DIGEST][0] == kv_digest(b"binary", binval)
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"binary"), auth=dev)
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == binval
        raw_store = open(v.store, "rb").read()
        assert raw_store[:4] == NZS2_MAGIC
        assert (len(raw_store) - NZS2_HDR - 16) % NZS2_PAD == 0
        for leak in (
            binval,
            val1,
            val2,
            b"api_key",
            b"short",
            b"binary",
            b"alice",
            b"bob",
            b"secret.",
            b"cap.",
            b"1234",
            b"9876",
        ):
            assert leak not in raw_store, f"leaked on disk: {leak!r}"
        nonce_before = raw_store[172:184]
        r = c.call(
            OP_SECRET_PUT, tlv(T_NAME, b"short") + tlv(T_VALUE, b"def"), auth=admin
        )
        assert r["status"] == E_OK
        nonce_after = open(v.store, "rb").read()[172:184]
        assert nonce_after != nonce_before, "outer_nonce did not rotate across saves"
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"nope"), auth=dev)
        assert r["status"] == E_NOT_FOUND
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 验证弃用、激活、吊销、销毁及状态机错误语义。
# 同时验证吊销和销毁后密文字段被清空、活跃版本切换正确、store 中不包含明文以及销毁全部版本返回计数。
def test_state_transitions_and_zeroization():
    v = make_vault()
    v.start()
    try:
        c = v.client()
        admin = v.admin()
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"ops") + tlv_u32(T_SCOPES, SCOPE_READ | SCOPE_DEPRECATED_OK),
            auth=admin,
        )
        ops = (2, b"ops", r["td"][T_CAP_ID][0], r["td"][T_CAP_SECRET][0])
        val = b"transition-secret-ABCD"
        c.call(OP_SECRET_PUT, tlv(T_NAME, b"db_pass") + tlv(T_VALUE, val), auth=admin)
        r = c.call(
            OP_SECRET_DEPRECATE,
            tlv(T_NAME, b"db_pass") + tlv_u32(T_VERSION, 1),
            auth=admin,
        )
        assert r["status"] == E_OK
        assert r["td"][T_STATE][0] == bytes([ST_DEPRECATED])
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"db_pass"), auth=ops)
        assert r["status"] == E_EXPLICIT_REQUIRED
        r = c.call(
            OP_SECRET_GET,
            tlv(T_NAME, b"db_pass") + tlv_u32(T_VERSION, 1),
            auth=ops,
            flags=FLAG_EXPLICIT_VERSION,
        )
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == val
        r = c.call(
            OP_SECRET_ACTIVATE,
            tlv(T_NAME, b"db_pass") + tlv_u32(T_VERSION, 1),
            auth=admin,
        )
        assert r["status"] == E_OK
        assert r["td"][T_STATE][0] == bytes([ST_ACTIVE])
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"db_pass"), auth=ops)
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == val
        c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"db_pass") + tlv(T_VALUE, b"v2-secret-XYZW"),
            auth=admin,
        )
        r = c.call(
            OP_SECRET_ACTIVATE,
            tlv(T_NAME, b"db_pass") + tlv_u32(T_VERSION, 1),
            auth=admin,
        )
        assert r["status"] == E_OK
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"db_pass"), auth=ops)
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == val
        r = c.call(
            OP_SECRET_REVOKE,
            tlv(T_NAME, b"db_pass") + tlv_u32(T_VERSION, 1),
            auth=admin,
        )
        assert r["status"] == E_OK and r["td"][T_STATE][0] == bytes([ST_REVOKED])
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"db_pass"), auth=ops)
        assert r["status"] == E_EXPLICIT_REQUIRED
        r = c.call(
            OP_SECRET_GET,
            tlv(T_NAME, b"db_pass") + tlv_u32(T_VERSION, 1),
            auth=ops,
            flags=FLAG_EXPLICIT_VERSION,
        )
        assert r["status"] == E_REVOKED
        r = c.call(
            OP_SECRET_DESTROY,
            tlv(T_NAME, b"db_pass") + tlv_u32(T_VERSION, 1),
            auth=admin,
        )
        assert r["status"] == E_OK and r["td"][T_STATE][0] == bytes([ST_DESTROYED])
        r = c.call(
            OP_SECRET_DESTROY,
            tlv(T_NAME, b"db_pass") + tlv_u32(T_VERSION, 2),
            auth=admin,
        )
        assert r["status"] == E_OK and r["td"][T_STATE][0] == bytes([ST_DESTROYED])
        r = c.call(
            OP_SECRET_GET,
            tlv(T_NAME, b"db_pass") + tlv_u32(T_VERSION, 2),
            auth=ops,
            flags=FLAG_EXPLICIT_VERSION,
        )
        assert r["status"] == E_DESTROYED
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"reader") + tlv_u32(T_SCOPES, SCOPE_READ),
            auth=admin,
        )
        reader = (2, b"reader", r["td"][T_CAP_ID][0], r["td"][T_CAP_SECRET][0])
        c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"db_pass") + tlv(T_VALUE, b"v3-value-WXYZ"),
            auth=admin,
        )
        r = c.call(
            OP_SECRET_GET,
            tlv(T_NAME, b"db_pass") + tlv_u32(T_VERSION, 2),
            auth=reader,
            flags=FLAG_EXPLICIT_VERSION,
        )
        assert r["status"] == E_DESTROYED
        r = c.call(OP_SECRET_DESTROY, tlv(T_NAME, b"db_pass"), auth=admin)
        assert r["status"] == E_OK
        assert parseInt(r["td"][T_COUNT][0]) == 1
        text = open(v.store, "rb").read()
        assert b"v2-secret-XYZW" not in text
        assert b"transition-secret-ABCD" not in text
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 验证能力签发、权限位检查、名称前缀限制、能力列表与检查以及轮换吊销。
# 覆盖前缀隔离、旧能力轮换后失效、吊销能力拒绝访问以及管理员能力不可通过接口吊销。
def test_capabilities_scope_prefix_rotate_revoke():
    v = make_vault()
    v.start()
    try:
        c = v.client()
        admin = v.admin()
        c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"prod_key") + tlv(T_VALUE, b"p1-value-aaaa"),
            auth=admin,
        )
        c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"prod_key") + tlv(T_VALUE, b"p2-value-bbbb"),
            auth=admin,
        )
        c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"dev_key") + tlv(T_VALUE, b"d1-value-cccc"),
            auth=admin,
        )
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"scoped")
            + tlv_u32(T_SCOPES, SCOPE_READ | SCOPE_INSPECT | SCOPE_LIST)
            + tlv(T_NAME_PREFIX, b"prod_"),
            auth=admin,
        )
        assert r["status"] == E_OK, r
        assert r["td"][T_NAME_PREFIX][0] == b"prod_"
        cap_id = r["td"][T_CAP_ID][0]
        cap_key = r["td"][T_CAP_SECRET][0]
        scoped = (2, b"scoped", cap_id, cap_key)
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"prod_key"), auth=scoped)
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == b"p2-value-bbbb"
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"dev_key"), auth=scoped)
        assert r["status"] == E_SCOPE
        r = c.call(OP_SECRET_LIST, auth=scoped)
        assert r["status"] == E_OK
        assert parseInt(r["td"][T_COUNT][0]) == 1
        r = c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"prod_key") + tlv(T_VALUE, b"x"),
            auth=scoped,
        )
        assert r["status"] == E_SCOPE
        r = c.call(OP_CAP_LIST, auth=admin)
        assert r["status"] == E_OK
        assert parseInt(r["td"][T_COUNT][0]) == 2
        r = c.call(OP_CAP_INSPECT, tlv(T_CAP_ID, cap_id), auth=admin)
        assert r["status"] == E_OK
        meta = r["td"]
        assert meta[T_CAP_KIND][0] == b"\x01"
        assert parseInt(meta[T_SCOPES][0]) == SCOPE_READ | SCOPE_INSPECT | SCOPE_LIST
        assert T_CAP_SECRET not in meta
        r = c.call(OP_CAP_ROTATE, tlv(T_CAP_ID, cap_id), auth=admin)
        assert r["status"] == E_OK, r
        new_id = r["td"][T_CAP_ID][0]
        new_key = r["td"][T_CAP_SECRET][0]
        assert new_id != cap_id
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"prod_key"), auth=scoped)
        assert r["status"] == E_CAP_REVOKED
        rotated = (2, b"scoped", new_id, new_key)
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"prod_key"), auth=rotated)
        assert r["status"] == E_OK
        r = c.call(OP_CAP_REVOKE, tlv(T_CAP_ID, new_id), auth=admin)
        assert r["status"] == E_OK
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"prod_key"), auth=rotated)
        assert r["status"] == E_CAP_REVOKED
        r = c.call(OP_CAP_REVOKE, tlv(T_CAP_ID, v.admin_id.encode()), auth=admin)
        assert r["status"] == E_INVALID_ARG
        r = c.call(OP_CAP_INSPECT, tlv(T_CAP_ID, b"0123456789abcdef"), auth=admin)
        assert r["status"] == E_NOT_FOUND
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"x") + tlv_u32(T_SCOPES, SCOPE_READ),
            auth=rotated,
        )
        assert r["status"] == E_CAP_REVOKED
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 验证能力过期检查以及非法名称、空值、非法权限位与过去有效期等输入校验。
# 测试先签发短有效期能力并等待其过期，再逐项提交非法参数验证错误码。
def test_cap_expiry_and_input_validation():
    v = make_vault()
    v.start()
    try:
        c = v.client()
        admin = v.admin()
        now = int(time.time())
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"temp")
            + tlv_u32(T_SCOPES, SCOPE_READ)
            + tlv_u64(T_EXPIRES, now + 1),
            auth=admin,
        )
        assert r["status"] == E_OK
        temp = (2, b"temp", r["td"][T_CAP_ID][0], r["td"][T_CAP_SECRET][0])
        c.call(
            OP_SECRET_PUT, tlv(T_NAME, b"k1") + tlv(T_VALUE, b"value-1111"), auth=admin
        )
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"k1"), auth=temp)
        assert r["status"] == E_OK
        time.sleep(2.1)
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"k1"), auth=temp)
        assert r["status"] == E_EXPIRED
        r = c.call(
            OP_SECRET_PUT, tlv(T_NAME, b"bad name!") + tlv(T_VALUE, b"x"), auth=admin
        )
        assert r["status"] == E_INVALID_ARG
        r = c.call(OP_SECRET_PUT, tlv(T_NAME, b"k2") + tlv(T_VALUE, b""), auth=admin)
        assert r["status"] == E_INVALID_ARG
        r = c.call(OP_CAP_ISSUE, tlv(T_DEV_ID, b"d") + tlv_u32(T_SCOPES, 0), auth=admin)
        assert r["status"] == E_INVALID_ARG
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"d") + tlv_u32(T_SCOPES, 0x8FFF),
            auth=admin,
        )
        assert r["status"] == E_INVALID_ARG
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"d")
            + tlv_u32(T_SCOPES, SCOPE_READ)
            + tlv_u64(T_EXPIRES, now - 5),
            auth=admin,
        )
        assert r["status"] == E_INVALID_ARG
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 读取二进制审计文件并独立验证哈希链结构。
# 逐条检查魔数、字段长度、序列号、前驱哈希、entry_hash 重算结果与记录偏移，返回解析结果和最终链头。
def read_audit_records(path):
    data = open(path, "rb").read()
    recs = []
    off = 0
    prev = b"\0" * 32
    while off < len(data):
        assert off + 136 <= len(data)
        rec = data[off : off + 136]
        magic = rec[0:4]
        assert magic == AUDIT_MAGIC, magic
        ver, op, dec, reason = rec[4], rec[5], rec[6], rec[7]
        seq = struct.unpack(">Q", rec[8:16])[0]
        ts = struct.unpack(">Q", rec[16:24])[0]
        reqid = struct.unpack(">Q", rec[24:32])[0]
        vnum = struct.unpack(">I", rec[32:36])[0]
        nlen = struct.unpack(">H", rec[36:38])[0]
        wlen = struct.unpack(">H", rec[38:40])[0]
        ph = rec[40:72]
        entry = rec[72:104]
        mac = rec[104:136]
        assert ph == prev, f"broken chain at seq {seq}"
        payload = data[off + 136 : off + 136 + nlen + wlen]
        assert len(payload) == nlen + wlen
        name = payload[:nlen]
        who = payload[nlen:]
        computed = sm3(rec[0:72] + name + who)
        assert computed == entry, f"bad entry hash seq {seq}"
        recs.append(
            {
                "seq": seq,
                "ts": ts,
                "op": op,
                "decision": dec,
                "reason": reason,
                "reqid": reqid,
                "version": vnum,
                "name": name,
                "who": who,
                "prev": ph,
                "entry": entry,
                "mac": mac,
                "offset": off,
                "who_offset": off + 136 + nlen,
            }
        )
        off += 136 + nlen + wlen
        prev = entry
    return recs, prev


# 验证预回复审计记录内容、哈希链、AUDIT_VERIFY/HEAD/TAIL 查询以及审计权限控制。
# 检查允许与拒绝操作都记录 who、what、version、when、status，同时确认审计与存储文件不包含秘密明文。
def test_audit_pipeline_and_tail():
    v = make_vault()
    v.start()
    try:
        audit_path = v.store + ".audit"
        c = v.client()
        admin = v.admin()
        r = c.call(OP_HELLO)
        hello_seq = r["audit_seq"]
        recs, head = read_audit_records(audit_path)
        assert recs[hello_seq - 1]["seq"] == hello_seq
        assert recs[hello_seq - 1]["decision"] == 0
        assert recs[hello_seq - 1]["op"] == OP_HELLO
        assert recs[hello_seq - 1]["who"] == b"anon"
        r = c.call(OP_CAP_ISSUE, tlv(T_DEV_ID, b"dev1") + tlv_u32(T_SCOPES, SCOPE_READ))
        assert r["status"] == E_AUTH
        seq = r["audit_seq"]
        recs, _ = read_audit_records(audit_path)
        rec = recs[seq - 1]
        assert rec["decision"] == 1 and rec["reason"] == E_AUTH
        assert rec["op"] == OP_CAP_ISSUE
        assert rec["who"] == b"anon"
        r = c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"audited") + tlv(T_VALUE, b"audit-secret-9999"),
            auth=admin,
        )
        assert r["status"] == E_OK
        seq = r["audit_seq"]
        recs, _ = read_audit_records(audit_path)
        rec = recs[seq - 1]
        assert rec["seq"] == seq
        assert rec["decision"] == 0 and rec["reason"] == 0
        assert rec["op"] == OP_SECRET_PUT
        assert rec["name"] == b"audited"
        assert rec["version"] == 1
        assert rec["who"].startswith(b"admin:")
        assert rec["ts"] > 0
        # 独立离线派生 K_audit 并逐条验证所有审计记录的 HMAC-SM3 标签。
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception:
            AESGCM = None
        if AESGCM is not None:
            _, keys = decrypt_nzs2_store(open(v.store, "rb").read(), PASS)
            kaudit = keys["kaudit"]
            for rec_item in recs:
                assert rec_item["mac"] == hmac_sm3(kaudit, rec_item["entry"])
        r = c.call(OP_AUDIT_VERIFY, auth=admin)
        assert r["status"] == E_OK
        assert parseInt(r["td"][T_COUNT][0]) == len(recs)
        assert parseInt(r["td"][T_AUDIT_SEQ][0]) == len(recs)
        head_hash = r["td"][T_AUDIT_HASH][0]
        assert head_hash == recs[-1]["entry"]
        r = c.call(OP_AUDIT_HEAD, auth=admin)
        assert r["status"] == E_OK
        assert parseInt(r["td"][T_AUDIT_SEQ][0]) == len(recs) + 1
        # 验证 AUDIT_TAIL count=0 返回 E_INVALID_ARG，且 count=1 严格返回 1 条而非被钳制到 32。
        r_bad_cnt = c.call(
            OP_AUDIT_TAIL,
            tlv_u64(T_AUDIT_SEQ, 1) + tlv_u32(T_COUNT, 0),
            auth=admin,
        )
        assert r_bad_cnt["status"] == E_INVALID_ARG, r_bad_cnt
        r_one = c.call(
            OP_AUDIT_TAIL,
            tlv_u64(T_AUDIT_SEQ, 1) + tlv_u32(T_COUNT, 1),
            auth=admin,
        )
        assert r_one["status"] == E_OK, r_one
        assert parseInt(r_one["td"][T_COUNT][0]) == 1, r_one
        one_recs = [to_dict(parse_tlvs(vv)) for k, vv in r_one["tlvs"] if k == T_RECORD]
        assert len(one_recs) == 1
        assert parseInt(one_recs[0][T_AUDIT_SEQ][0]) == 1
        r = c.call(
            OP_AUDIT_TAIL,
            tlv_u64(T_AUDIT_SEQ, seq) + tlv_u32(T_COUNT, 5),
            auth=admin,
        )
        assert r["status"] == E_OK
        assert 1 <= parseInt(r["td"][T_COUNT][0]) <= 5
        tail_records = [to_dict(parse_tlvs(vv)) for k, vv in r["tlvs"] if k == T_RECORD]
        assert tail_records[0][T_AUDIT_SEQ][0] == struct.pack(">Q", seq)
        assert tail_records[0][T_NAME][0] == b"audited"
        assert tail_records[0][T_VERSION][0] == struct.pack(">I", 1)
        assert tail_records[0][T_OPCODE][0] == bytes([OP_SECRET_PUT])
        assert tail_records[0][T_DECISION][0] == b"\x00"
        assert tail_records[0][T_WHO][0].startswith(b"admin:")
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"dev2") + tlv_u32(T_SCOPES, SCOPE_READ),
            auth=admin,
        )
        dev2 = (2, b"dev2", r["td"][T_CAP_ID][0], r["td"][T_CAP_SECRET][0])
        r = c.call(OP_AUDIT_HEAD, auth=dev2)
        assert r["status"] == E_SCOPE
        raw = open(audit_path, "rb").read()
        assert b"audit-secret-9999" not in raw
        assert b"audit-secret-9999" not in open(v.store, "rb").read()
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 验证管理员优雅关闭、套接字清理、存储持久化与重启后审计链延续。
# 重启后应能读取历史版本、最新活跃版本，并确认审计记录序号保持连续。
def test_persistence_shutdown_and_restart():
    v = make_vault()
    v.start()
    try:
        c = v.client()
        admin = v.admin()
        val = b"persisted-secret-7777"
        c.call(OP_SECRET_PUT, tlv(T_NAME, b"persist") + tlv(T_VALUE, val), auth=admin)
        c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"persist") + tlv(T_VALUE, b"persisted-secret-8888"),
            auth=admin,
        )
        before_recs, _ = read_audit_records(v.store + ".audit")
        r = c.call(OP_SHUTDOWN, auth=admin)
        assert r["status"] == E_OK, r
        c.close()
        for _ in range(100):
            if v.proc.poll() is not None:
                break
            time.sleep(0.05)
        assert v.proc is not None and v.proc.poll() == 0, "server did not exit cleanly"
        v.proc.communicate()
        v.proc = None
        assert not os.path.exists(v.sock), "socket not unlinked on shutdown"
        assert os.path.exists(v.store)
        v.start()
        c = v.client()
        admin = v.admin()
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"persist"), auth=admin)
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == b"persisted-secret-8888"
        r = c.call(
            OP_SECRET_GET,
            tlv(T_NAME, b"persist") + tlv_u32(T_VERSION, 1),
            auth=admin,
            flags=FLAG_EXPLICIT_VERSION,
        )
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == val
        r = c.call(OP_AUDIT_VERIFY, auth=admin)
        assert r["status"] == E_OK
        total = parseInt(r["td"][T_COUNT][0])
        assert total > len(before_recs)
        recs, _ = read_audit_records(v.store + ".audit")
        assert [x["seq"] for x in recs] == list(range(1, len(recs) + 1))
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 验证多客户端并发读取与单连接流水线帧处理。
# 服务器应正确返回每个流水线请求的响应并保持并发连接状态隔离。
def test_concurrent_clients():
    v = make_vault()
    v.start()
    try:
        admin = v.admin()
        c0 = v.client()
        c0.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"conc") + tlv(T_VALUE, b"concurrent-secret-5555"),
            auth=admin,
        )
        clients = [v.client() for _ in range(16)]
        for i, c in enumerate(clients):
            r = c.call(OP_SECRET_GET, tlv(T_NAME, b"conc"), auth=v.admin())
            assert (
                r["status"] == E_OK and r["td"][T_VALUE][0] == b"concurrent-secret-5555"
            )
        c = clients[0]
        frames = []
        for rid in (7001, 7002):
            frames.append(
                struct.pack(
                    ">IBBHIIQQ", REQ_MAGIC, 1, OP_HELLO, 0, 0, 0, rid, int(time.time())
                )
                + os.urandom(16)
            )
        c.s.sendall(b"".join(frames))
        seen = []
        for _ in range(2):
            hdr = b""
            while len(hdr) < 32:
                hdr += c.s.recv(32 - len(hdr))
            m, pr, st, fl, bl, rv, rid, asq = struct.unpack(">IBBHIIQQ", hdr)
            body = b""
            while len(body) < bl:
                body += c.s.recv(bl - len(body))
            seen.append((st, rid))
        assert seen == [(E_OK, 7001), (E_OK, 7002)], seen
        for c in clients:
            c.close()
        c0.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 回归测试：64 字节极限秘密名、64 字节极限能力前缀、CAP_ROTATE 保留前缀及 4096 字节秘密值，
# 并验证重启后 store.nezha 可正常加载且不会发生 NUL 越界或指纹泄漏。
def test_boundary_64byte_names_and_prefixes():
    v = make_vault()
    v.start()
    try:
        c = v.client()
        admin = v.admin()
        name64 = b"a" * 64
        other64 = b"b" * 64
        val4096 = bytes([(i * 37) & 0xFF for i in range(4096)])
        r = c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, name64) + tlv(T_VALUE, val4096),
            auth=admin,
        )
        assert r["status"] == E_OK, r
        assert parseInt(r["td"][T_VERSION][0]) == 1
        r = c.call(OP_SECRET_GET, tlv(T_NAME, name64), auth=admin)
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == val4096
        r = c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, name64) + tlv(T_VALUE, b"second-64-val"),
            auth=admin,
        )
        assert r["status"] == E_OK and parseInt(r["td"][T_VERSION][0]) == 2
        r = c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, other64) + tlv(T_VALUE, b"other-val"),
            auth=admin,
        )
        assert r["status"] == E_OK
        # 64 字节精确前缀能力：签发、检查、读取、拒绝与轮换。
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"maxpref")
            + tlv_u32(T_SCOPES, SCOPE_READ | SCOPE_INSPECT | SCOPE_LIST)
            + tlv(T_NAME_PREFIX, name64),
            auth=admin,
        )
        assert r["status"] == E_OK, r
        assert r["td"][T_NAME_PREFIX][0] == name64
        cid = r["td"][T_CAP_ID][0]
        ckey = r["td"][T_CAP_SECRET][0]
        dev = (2, b"maxpref", cid, ckey)
        r = c.call(OP_CAP_INSPECT, tlv(T_CAP_ID, cid), auth=admin)
        assert r["status"] == E_OK and r["td"][T_NAME_PREFIX][0] == name64
        r = c.call(OP_SECRET_GET, tlv(T_NAME, name64), auth=dev)
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == b"second-64-val"
        r = c.call(OP_SECRET_GET, tlv(T_NAME, other64), auth=dev)
        assert r["status"] == E_SCOPE
        r = c.call(OP_CAP_ROTATE, tlv(T_CAP_ID, cid), auth=admin)
        assert r["status"] == E_OK and r["td"][T_NAME_PREFIX][0] == name64
        dev_rot = (2, b"maxpref", r["td"][T_CAP_ID][0], r["td"][T_CAP_SECRET][0])
        r = c.call(OP_SECRET_GET, tlv(T_NAME, name64), auth=dev_rot)
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == b"second-64-val"
        r = c.call(OP_SHUTDOWN, auth=admin)
        assert r["status"] == E_OK
        c.close()
        v.proc.wait(timeout=5)
        v.proc = None
        # 重启后 64 字节秘密与 64 字节前缀能力均应无损恢复。
        v.start()
        c = v.client()
        r = c.call(OP_SECRET_GET, tlv(T_NAME, name64), auth=dev_rot)
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == b"second-64-val"
        r = c.call(
            OP_SECRET_GET,
            tlv(T_NAME, name64) + tlv_u32(T_VERSION, 1),
            auth=v.admin(),
            flags=FLAG_EXPLICIT_VERSION,
        )
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == val4096
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 回归测试：协议输入校验、能力编号长度检查、防未认证枚举预言机、防 SCOPE_CAP_MANAGE 提权、
# 保留标志位与互斥参数拒绝以及超长帧 E_FRAME_TOO_LARGE。
def test_security_hardening_and_validation():
    v = make_vault()
    v.start()
    try:
        c = v.client()
        admin = v.admin()
        # 1. 空审计日志上的第一次 AUDIT_VERIFY 必须返回全零 32 字节哈希（无未初始化栈泄漏）。
        r0 = c.call(OP_AUDIT_VERIFY, auth=admin)
        assert r0["status"] == E_OK, r0
        assert parseInt(r0["td"][T_COUNT][0]) == 0
        assert r0["td"][T_AUDIT_HASH][0] == b"\x00" * 32

        # 2. TAG_CAP_ID 长度必须严格为 16 字节。
        r = c.call(OP_CAP_INSPECT, tlv(T_CAP_ID, b"0123"), auth=admin)
        assert r["status"] == E_INVALID_ARG, r
        r = c.call(OP_CAP_INSPECT, tlv(T_CAP_ID, b"0123456789abcdef00"), auth=admin)
        assert r["status"] == E_INVALID_ARG, r

        # 3. 错误 MAC + timestamp=0 必须返回 E_AUTH，不能泄露活跃能力存在的 E_EXPIRED。
        r = c.call(
            OP_AUDIT_HEAD,
            auth=(1, b"admin", v.admin_id.encode(), bytes(32)),
            ts=0,
        )
        assert r["status"] == E_AUTH, r

        # 4. 持有 SCOPE_CAP_MANAGE 的开发者能力不能签发/吊销/轮换能力或关闭服务。
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"deleg") + tlv_u32(T_SCOPES, SCOPE_CAP_MANAGE),
            auth=admin,
        )
        assert r["status"] == E_OK, r
        deleg_id = r["td"][T_CAP_ID][0]
        deleg = (2, b"deleg", deleg_id, r["td"][T_CAP_SECRET][0])
        r = c.call(
            OP_CAP_ISSUE,
            tlv(T_DEV_ID, b"escalated") + tlv_u32(T_SCOPES, SCOPE_ALL),
            auth=deleg,
        )
        assert r["status"] == E_SCOPE, r
        r = c.call(OP_CAP_REVOKE, tlv(T_CAP_ID, deleg_id), auth=deleg)
        assert r["status"] == E_SCOPE, r
        r = c.call(OP_CAP_ROTATE, tlv(T_CAP_ID, deleg_id), auth=deleg)
        assert r["status"] == E_SCOPE, r
        r = c.call(OP_SHUTDOWN, auth=deleg)
        assert r["status"] == E_SCOPE, r

        # 5. 保留标志位非零、HELLO 非空请求体、PUT 无 FLAG_CAS 带 VERSION、DESTROY 互斥标志均应返回 E_INVALID_ARG。
        assert c.call(OP_HELLO, flags=1)["status"] == E_INVALID_ARG
        assert c.call(OP_HELLO, tlv(T_NAME, b"x"))["status"] == E_INVALID_ARG
        assert c.call(OP_AUDIT_HEAD, auth=admin, flags=1)["status"] == E_INVALID_ARG
        assert (
            c.call(
                OP_SECRET_PUT,
                tlv(T_NAME, b"k_cas") + tlv(T_VALUE, b"v1") + tlv_u32(T_VERSION, 0),
                auth=admin,
            )["status"]
            == E_INVALID_ARG
        )
        assert (
            c.call(
                OP_SECRET_PUT,
                tlv(T_NAME, b"k_dst") + tlv(T_VALUE, b"v1"),
                auth=admin,
            )["status"]
            == E_OK
        )
        assert (
            c.call(
                OP_SECRET_DESTROY,
                tlv(T_NAME, b"k_dst") + tlv_u32(T_VERSION, 1),
                auth=admin,
                flags=FLAG_DESTROY_ALL,
            )["status"]
            == E_INVALID_ARG
        )

        # 6. 超长帧返回 E_FRAME_TOO_LARGE 并关闭连接。
        c2 = v.client()
        big_hdr = (
            struct.pack(
                ">IBBHIIQQ", REQ_MAGIC, 1, OP_HELLO, 0, 9000, 0, 888, int(time.time())
            )
            + b"\x00" * 16
        )
        rb = c2.raw(big_hdr)
        assert rb["status"] == E_FRAME_TOO_LARGE, rb
        assert rb["request_id"] == 888
        c2.close()
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 回归测试：0 字节存储、缺失必选头部、篡改 pepper_tag、审计文件截断/篡改检测以及 CLI 完整用法与错误输出。
def test_store_audit_corruption_and_cli_errors():
    # CLI 完整 usage 与 --passphrase-fd 溢出拒绝。
    u = subprocess.run([BIN], capture_output=True, timeout=5)
    assert u.returncode == 1
    assert b"[--passphrase-fd FD]\n" in u.stderr, u.stderr
    bad_fd = subprocess.run(
        [BIN, "selftest", "--passphrase-fd", "4294967296"],
        capture_output=True,
        timeout=5,
    )
    assert bad_fd.returncode == 1

    v = make_vault()
    try:
        # 1. 0 字节 store.nezha 不得 SIGSEGV，必须退出码 4 并输出完整错误信息。
        orig_store = open(v.store, "rb").read()
        open(v.store, "wb").write(b"")
        with open(v.pwfile, "wb") as f:
            f.write(PASS + b"\n")
        cmd = f'exec 3<"{v.pwfile}"; exec "{BIN}" serve --store "{v.store}" --socket "{v.sock}" --passphrase-fd 3'
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=10)
        assert r.returncode == 4, (r.returncode, r.stderr)
        assert r.stderr == b"error: store malformed\n", r.stderr

        # 2. 截断 NZS2 头部必须返回退出码 4。
        open(v.store, "wb").write(orig_store[:100])
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=10)
        assert r.returncode == 4, (r.returncode, r.stderr)

        # 3. 篡改 NZS2 二进制头中的 pepper_tag（偏移 156..171）必须返回退出码 4（error: integrity failed\n）。
        mut = bytearray(orig_store)
        mut[156] ^= 0x01
        open(v.store, "wb").write(mut)
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=10)
        assert r.returncode == 4, (r.returncode, r.stderr)
        assert r.stderr == b"error: integrity failed\n", r.stderr

        # 4. 恢复正常存储，启动服务后测试运行时审计截断检测与启动审计失败（退出码 5）。
        open(v.store, "wb").write(orig_store)
        v.start()
        c = v.client()
        admin = v.admin()
        assert c.call(OP_HELLO)["status"] == E_OK
        assert c.call(OP_HELLO)["status"] == E_OK
        audit_path = v.store + ".audit"
        orig_audit = open(audit_path, "rb").read()
        # 截断审计文件到 0 字节，运行时 AUDIT_VERIFY 必须检测出与内存链头不匹配并返回 E_INTERNAL。
        open(audit_path, "wb").truncate(0)
        r = c.call(OP_AUDIT_VERIFY, auth=admin)
        assert r["status"] == E_INTERNAL, r
        c.close()
        v.stop()

        # 写入半条损坏审计记录，重启必须以退出码 5 拒绝启动。
        open(audit_path, "wb").write(orig_audit[:-5])
        r = subprocess.run(["bash", "-c", cmd], capture_output=True, timeout=10)
        assert r.returncode == 5, (r.returncode, r.stderr)
        assert r.stderr == b"error: audit failed\n", r.stderr
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 回归测试：响应体超过 8160 字节（CAP_LIST 溢出）安全返回 E_LIMIT 且不破坏邻接连接，
# 并验证可选 Go 工具 nezha-admin 的 --version=1 等号参数语法不会误删所有版本。
def test_response_overflow_and_nezha_admin():
    v = make_vault()
    v.start()
    try:
        c = v.client()
        c_peer = v.client()
        admin = v.admin()
        # 签发 60 个能力，触发 CAP_LIST 响应体超过 MAX_FRAME - RESP_HDR (8160)。
        for i in range(60):
            r = c.call(
                OP_CAP_ISSUE,
                tlv(T_DEV_ID, f"dev_{i:02d}".encode())
                + tlv_u32(T_SCOPES, SCOPE_READ)
                + tlv(T_NAME_PREFIX, b"prefix_" + b"x" * 30),
                auth=admin,
            )
            assert r["status"] == E_OK, (i, r)
        r_ovf = c.call(OP_CAP_LIST, auth=admin)
        assert r_ovf["status"] == E_LIMIT, r_ovf
        # 确认同连接与相邻连接均未受损。
        assert c.call(OP_HELLO)["status"] == E_OK
        assert c_peer.call(OP_HELLO)["status"] == E_OK

        admin_bin = os.path.join(ROOT, "build", "nezha-admin")
        if os.path.isfile(admin_bin) and os.access(admin_bin, os.X_OK):
            env = os.environ.copy()
            env["NEZHA_ADMIN_ID"] = v.admin_id
            env["NEZHA_ADMIN_KEY"] = v.admin_key.hex()
            base = [admin_bin, "--socket", v.sock]
            p = subprocess.run(base + ["hello"], env=env, capture_output=True, timeout=5)
            assert p.returncode == 0, p.stderr
            p = subprocess.run(
                base + ["put", "--name", "cli_k", "--value", "v1_data"],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert p.returncode == 0, p.stderr
            p = subprocess.run(
                base + ["put", "--name", "cli_k", "--value", "v2_data", "--cas=1"],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert p.returncode == 0, p.stderr
            # 关键回归：--version=1 必须只销毁 v1，不能退化为销毁全部版本！
            p = subprocess.run(
                base + ["destroy", "--name", "cli_k", "--version=1"],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert p.returncode == 0, p.stderr
            p = subprocess.run(
                base + ["get", "--name=cli_k", "--raw"],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert p.returncode == 0 and p.stdout == b"v2_data", (
                p.returncode,
                p.stdout,
                p.stderr,
            )
            # 验证 all 默认同屏展示新旧所有版本（脱敏末四位 + 已销毁 <erased>），且绝不输出明文。
            p = subprocess.run(
                base + ["all", "--no-color"],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert p.returncode == 0, p.stderr
            assert b"cli_k.2" in p.stdout and b"cli_k.1" in p.stdout, p.stdout
            assert "••••••••data".encode("utf-8") in p.stdout and b"<erased>" in p.stdout, p.stdout
            assert b"v2_data" not in p.stdout, p.stdout
            p = subprocess.run(
                base + ["all", "--active", "--color"],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert p.returncode == 0, p.stderr
            assert b"\x1b[" in p.stdout and b"cli_k.2" in p.stdout
            assert b"cli_k.1" not in p.stdout and b"v2_data" not in p.stdout
            # 验证 key.version 语法（testing.1 / testing.2 / testing.3）。
            for idx, val in ((1, "old_val"), (2, "mid_val"), (3, "new_val")):
                p = subprocess.run(
                    base + ["put", "testing", val],
                    env=env,
                    capture_output=True,
                    timeout=5,
                )
                assert p.returncode == 0, p.stderr
            for selector, expected in (
                ("testing", b"new_val"),
                ("testing.1", b"old_val"),
                ("testing.2", b"mid_val"),
                ("testing.3", b"new_val"),
                ("testing.v2", b"mid_val"),
            ):
                p = subprocess.run(
                    base + ["get", selector, "--raw"],
                    env=env,
                    capture_output=True,
                    timeout=5,
                )
                assert p.returncode == 0 and p.stdout == expected, (
                    selector,
                    p.returncode,
                    p.stdout,
                    p.stderr,
                )
            p = subprocess.run(
                base + ["destroy", "testing.1"],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert p.returncode == 0, p.stderr
            p = subprocess.run(
                base + ["get", "testing.2", "--raw"],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert p.returncode == 0 and p.stdout == b"mid_val", p.stderr
            # 非法 key.version 语法与重复版本号应返回退出码 2。
            p = subprocess.run(
                base + ["get", "testing.0", "--raw"],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert p.returncode == 2, p.returncode
            p = subprocess.run(
                base + ["get", "testing.2", "3", "--raw"],
                env=env,
                capture_output=True,
                timeout=5,
            )
            assert p.returncode == 2, p.returncode
        c_peer.close()
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 回归测试：兼容加载旧版 v1 文本格式 store.nezha，并在下一次写入时自动透明升级为 NZS2 加密存储。
def test_v1_backward_compat_and_auto_upgrade():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
    except Exception:
        return
    v = make_vault()
    try:
        # 从刚初始化的 NZS2 文件解出标准 v1 文本载荷并写回磁盘，模拟旧版本留下的 store.nezha。
        v1_text, _ = decrypt_nzs2_store(open(v.store, "rb").read(), PASS)
        assert v1_text.startswith(b"format=nezha-store/1\n")
        open(v.store, "wb").write(v1_text)
        os.chmod(v.store, 0o600)

        # 守护进程必须能无损解锁旧版 v1 存储并正常响应。
        v.start()
        c = v.client()
        admin = v.admin()
        r = c.call(OP_HELLO)
        assert r["status"] == E_OK, r
        r = c.call(OP_CAP_LIST, auth=admin)
        assert r["status"] == E_OK and parseInt(r["td"][T_COUNT][0]) == 1

        # 写入一个新秘密后，磁盘上的 store.nezha 必须自动升级为全文件加密 NZS2 且无明文元数据。
        secret_val = b"migrated-secret-4242"
        r = c.call(
            OP_SECRET_PUT,
            tlv(T_NAME, b"migrated_key") + tlv(T_VALUE, secret_val),
            auth=admin,
        )
        assert r["status"] == E_OK, r
        upgraded = open(v.store, "rb").read()
        assert upgraded[:4] == NZS2_MAGIC
        assert (len(upgraded) - NZS2_HDR - 16) % NZS2_PAD == 0
        for forbidden in (b"format=", b"migrated_key", secret_val, b"4242", b"admin"):
            assert forbidden not in upgraded, f"leaked after v1 upgrade: {forbidden!r}"
        inner, _ = decrypt_nzs2_store(upgraded, PASS)
        assert b"secret.migrated_key.v1.state=active\n" in inner
        c.close()
        v.stop()

        # 重启后应直接以 NZS2 路径解锁并读出刚刚写入的秘密。
        v.start()
        c = v.client()
        r = c.call(OP_SECRET_GET, tlv(T_NAME, b"migrated_key"), auth=admin)
        assert r["status"] == E_OK and r["td"][T_VALUE][0] == secret_val
        c.close()
    finally:
        v.stop()
        shutil.rmtree(v.dir, ignore_errors=True)


# 顺序执行全部测试用例并汇总通过或失败结果。
# 任一用例抛出异常时打印堆栈并返回非零退出码。
def main():
    tests = [
        test_selftest,
        test_init_store_format_and_crypto,
        test_wrong_passphrase_and_tamper,
        test_hello_and_protocol_errors,
        test_auth_security,
        test_secret_lifecycle_and_inspect,
        test_state_transitions_and_zeroization,
        test_capabilities_scope_prefix_rotate_revoke,
        test_cap_expiry_and_input_validation,
        test_audit_pipeline_and_tail,
        test_persistence_shutdown_and_restart,
        test_concurrent_clients,
        test_boundary_64byte_names_and_prefixes,
        test_security_hardening_and_validation,
        test_store_audit_corruption_and_cli_errors,
        test_response_overflow_and_nezha_admin,
        test_v1_backward_compat_and_auto_upgrade,
    ]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS {t.__name__}")
        except Exception as e:
            failed += 1
            import traceback

            print(f"FAIL {t.__name__}: {e}")
            traceback.print_exc()
    if failed:
        print(f"{failed} test(s) failed")
        return 1
    print(f"all {len(tests)} tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
