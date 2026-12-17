# NezhaVault 二进制线协议（NZV1）

> 固定二进制帧 + 大端整数 + TLV 载荷：没有 JSON，没有文本分帧，没有 SDK。

除非另有说明，所有多字节整数均为大端序。传输层为 `AF_UNIX`、`SOCK_STREAM` 套接字上的字节流
（默认路径 `nezha.sock`，模式 `0600`）。协议不使用 JSON、文本分帧或 SDK；
任何能够打开 Unix 套接字并写出下列结构的程序都可以作为客户端。

实现支持在一条连接上逐帧请求，也支持多个流水线帧。响应严格按请求顺序返回。
发生分帧错误（`E_PROTO`、`E_FRAME_TOO_LARGE`）时，服务器发送错误响应后关闭连接。

## 1. 请求帧

```text
偏移    长度  字段
0       4     magic = 0x4E5A5631 ("NZV1")
4       1     proto = 1
5       1     opcode
6       2     flags
8       4     body_len          TLV 请求体长度
12      4     auth_len          认证块长度（未认证时为 0）
16      8     request_id        响应会回显，同时写入审计
24      8     timestamp         客户端 Unix 秒（认证操作使用）
32      16    nonce             每个认证请求唯一
48      auth_len   认证块
...     body_len   TLV 请求体
```

帧总长度为 `48 + auth_len + body_len`，必须满足 `<= 8192`。同时要求 `auth_len <= 160`、`body_len <= 8144`。

### 标志位

| 位 | 名称 | 使用操作 | 含义 |
| --- | --- | --- | --- |
| 0 | `FLAG_EXPLICIT_VERSION` | `SECRET_GET` | 显式选择版本；必须与 `VERSION` TLV 成对出现 |
| 1 | `FLAG_CAS` | `SECRET_PUT` | 比较并交换；要求 `VERSION` TLV 等于预期的当前版本总数（秘密不存在时为 0） |
| 2 | `FLAG_DESTROY_ALL` | `SECRET_DESTROY` | 销毁全部的保留标记（省略 `VERSION` 本身就会销毁所有版本） |

对于 `SECRET_PUT` 与 `SECRET_GET`，其他任何标志位都会以 `E_INVALID_ARG` 拒绝。
`SECRET_GET` 当且仅当存在 `VERSION` 时必须设置显式标志。其他操作码的标志位保留为零。

## 2. 认证块

未认证的 `HELLO` 使用 `auth_len = 0`。

```text
偏移    长度  字段
0       1     auth_type     1 = 管理员能力，2 = 开发者能力
1       1     scheme        1 = HMAC-SM3-256
2       2     principal_len 主体 UTF-8 字节长度（<= 64）
4       2     key_id_len    能力编号长度（必须为 16）
6       2     reserved      必须为 0
8       32    mac           HMAC-SM3 标签
40      principal_len   主体字节
...     key_id_len      能力编号字节（16 个 ASCII 小写十六进制字符）
```

`auth_len` 必须等于 `40 + principal_len + key_id_len`。

- 管理员：`auth_type = 1`、`principal = "admin"`、`key_id` 为管理员能力编号，HMAC 密钥为 32 字节原始管理员能力密钥。
- 开发者：`auth_type = 2`、`principal` 为能力绑定的开发者标识、`key_id` 为能力编号，HMAC 密钥为 32 字节原始能力密钥。

MAC 在规范转录内容上计算：

```text
HMAC-SM3(key,
    request_header[0..47]
 || auth_block[0..7]          // auth_type、scheme、principal_len、key_id_len、reserved
 || principal_bytes
 || key_id_bytes
 || body_bytes)
```

`mac` 字段本身不参与转录。服务器以常量时间验证 MAC，检查能力类型/状态/有效期，
检查 `|now - timestamp| <= 300`，并以 `E_REPLAY` 拒绝进程重放缓存中已经出现过的 `(key_id, nonce)` 组合。

## 3. 响应帧

```text
偏移    长度  字段
0       4     magic = 0x4E5A5231 ("NZR1")
4       1     proto = 1
5       1     status（见状态码表）
6       2     flags（位 0 表示已审计；当前实现始终设置为 1）
8       4     body_len
12      4     reserved = 0
16      8     request_id（回显）
24      8     audit_seq（持久化审计记录序号）
32      body_len   TLV 响应体
```

每个请求无论允许还是拒绝，都会在写出响应前完成审计。
因此 `audit_seq` 始终标识当前响应在本次实现中对应的审计记录。
对于被拒绝的请求，`status` 非零，响应体包含 `TAG_REASON`（u16 状态码）TLV。
允许的请求返回下文各操作码对应的 TLV。

## 4. TLV 编码

```text
u16 tag | u16 length | value[length]
```

没有填充。标签为 16 位；长度也为 16 位，只计算值字节数。
未知的请求标签会跳过以保持前向兼容；重复的已知标签会以 `E_INVALID_ARG` 拒绝。

| 标签 | 名称 | 值编码 |
| --- | --- | --- |
| 0x0001 | `NAME` | UTF-8 秘密名称，1..64 字节 `[a-z0-9_-]` |
| 0x0002 | `VALUE` | 原始秘密字节，1..4096 字节 |
| 0x0003 | `VERSION` | u32 |
| 0x0004 | `STATE` | u8：1 活跃，2 已弃用，3 已吊销，4 已销毁 |
| 0x0005 | `LAST4` | 4 字节（值最后 4 字节；值长度小于 4 时为 ASCII `****`） |
| 0x0006 | `DIGEST` | 32 字节 = `SM3(hex(name) : hex(value))` |
| 0x0007 | `TIMESTAMP` | u64 Unix 秒 |
| 0x0008 | `DEV_ID` | 1..31 字节 `[a-z0-9_-]` |
| 0x0009 | `SCOPES` | u32 权限位图 |
| 0x000A | `EXPIRES` | u64 Unix 秒；0 表示永不过期 |
| 0x000B | `CAP_SECRET` | 32 字节原始密钥；仅在签发/轮换时返回一次 |
| 0x000C | `CAP_ID` | 16 个 ASCII 小写十六进制字符 |
| 0x000D | `MSG` | UTF-8 诊断信息（已定义；当前核心不输出） |
| 0x000E | `COUNT` | u32 |
| 0x000F | `RECORD` | 嵌套 TLV 序列 |
| 0x0010 | `AUDIT_SEQ` | u64 |
| 0x0011 | `AUDIT_HASH` | 32 字节哈希链条目哈希 |
| 0x0012 | `NAME_PREFIX` | 0..64 字节 `[a-z0-9_-]`（原始字节，不是十六进制） |
| 0x0013 | `PROTO_VER` | u8 |
| 0x0014 | `VAULT_ID` | UTF-8 |
| 0x0015 | `SUITE` | UTF-8 密码套件字符串 |
| 0x0016 | `MAX_FRAME` | u32 |
| 0x0017 | `MAX_VALUE` | u32 |
| 0x0018 | `ITERATIONS` | u32 PBKDF2 迭代次数 |
| 0x0019 | `CAP_KIND` | u8：1 开发者，2 管理员 |
| 0x001A | `CREATED` | u64 |
| 0x001B | `CHANGED` | u64 |
| 0x001C | `ACTIVE_VERSION` | u32（0 表示无活跃版本） |
| 0x001D | `OPCODE` | u8（审计尾部记录） |
| 0x001E | `DECISION` | u8：0 允许，1 拒绝（审计尾部记录） |
| 0x001F | `REASON` | u16 状态/原因码 |
| 0x0020 | `WHO` | 审计主体字节 |
| 0x0021 | `FP` | 32 字节能力指纹 |
| 0x0022 | `CAP_STATE` | u8：1 活跃，2 已吊销 |

## 5. 权限范围位图

| 位 | 名称 | 授予的操作 |
| --- | --- | --- |
| 0x0001 | `SCOPE_READ` | `SECRET_GET` |
| 0x0002 | `SCOPE_INSPECT` | `SECRET_INSPECT` |
| 0x0004 | `SCOPE_LIST` | `SECRET_LIST` |
| 0x0008 | `SCOPE_WRITE` | `SECRET_PUT` |
| 0x0010 | `SCOPE_DEPRECATE` | `SECRET_DEPRECATE` |
| 0x0020 | `SCOPE_ACTIVATE` | `SECRET_ACTIVATE` |
| 0x0040 | `SCOPE_REVOKE` | `SECRET_REVOKE` |
| 0x0080 | `SCOPE_DESTROY` | `SECRET_DESTROY` |
| 0x0100 | `SCOPE_DEPRECATED_OK` | 允许显式读取已弃用版本 |
| 0x0200 | `SCOPE_CAP_MANAGE` | `CAP_ISSUE`、`CAP_LIST`、`CAP_REVOKE`、`CAP_ROTATE`、`CAP_INSPECT` |
| 0x0400 | `SCOPE_AUDIT_READ` | `AUDIT_VERIFY`、`AUDIT_TAIL`、`AUDIT_HEAD` |
| 0x07FF | `SCOPE_ALL` | 所有已定义权限范围（管理员能力持有） |

开发者能力还携带名称前缀。如果前缀非空，针对秘密的操作（`0x10..0x17`）只有在秘密名称以该前缀字节开头时才允许；
`LIST` 会静默过滤为匹配的名称。

## 6. 状态码

| 代码 | 名称 | 含义 |
| --- | --- | --- |
| 0 | `E_OK` | 成功 |
| 1 | `E_PROTO` | 帧格式错误、magic/版本/认证信封非法 |
| 2 | `E_AUTH` | MAC 缺失或无效、能力未知、主体/类型不匹配 |
| 3 | `E_SCOPE` | 已通过认证，但权限范围或名称前缀不允许该操作 |
| 4 | `E_NOT_FOUND` | 秘密、版本或能力不存在 |
| 5 | `E_VERSION_CONFLICT` | CAS 预期版本不匹配 |
| 6 | `E_EXPLICIT_REQUIRED` | 秘密没有活跃版本，必须显式选择版本 |
| 7 | `E_DEPRECATED_FORBIDDEN` | 显式读取已弃用版本但缺少 `SCOPE_DEPRECATED_OK` |
| 8 | `E_REVOKED` | 目标版本已吊销 |
| 9 | `E_DESTROYED` | 目标版本已销毁 |
| 10 | `E_INVALID_ARG` | TLV、标志或字段值缺失或非法 |
| 11 | `E_AUDIT_FAIL` | 审计追加/fsync 失败（核心失败关闭并停止） |
| 12 | `E_INTERNAL` | 内部密码或存储失败 |
| 13 | `E_REPLAY` | 检测到 nonce 重放 |
| 14 | `E_EXPIRED` | 时间戳超出窗口或能力已过期 |
| 15 | `E_FRAME_TOO_LARGE` | 帧超过最大长度 |
| 16 | `E_UNSUPPORTED` | 未知操作码 |
| 17 | `E_STORE_FAIL` | 存储暂存/提交失败（核心失败关闭并停止） |
| 18 | `E_CAP_REVOKED` | 能力已被吊销 |
| 19 | `E_LIMIT` | 达到容量或响应大小上限 |
| 20 | `E_STATE` | 非法版本状态转换 |

## 7. 操作码

### 0x01 HELLO

认证：无（`auth_len = 0`）。请求体：无。
响应 TLV：`PROTO_VER` u8=1、`VAULT_ID`、`SUITE` = `SM3/AES-256-GCM/HMAC-SM3/PBKDF2-SM3`、`MAX_FRAME` u32=8192、`MAX_VALUE` u32=4096、`ITERATIONS` u32。

### 0x10 SECRET_PUT

认证：`SCOPE_WRITE` + 前缀。标志：可选 `FLAG_CAS`。
请求：`NAME`、`VALUE`，可选 `VERSION`（设置 `FLAG_CAS` 时为预期的当前版本总数；0 表示“必须不存在”）。
响应：`NAME`、`VERSION`（新版本号）、`STATE`=1、`CREATED`、`CHANGED`、`LAST4`、`DIGEST`。
对已有秘密执行新的 PUT 会原子地把原活跃版本变为已弃用。

### 0x11 SECRET_GET

认证：`SCOPE_READ` + 前缀。标志：可选 `FLAG_EXPLICIT_VERSION`。
请求：`NAME`，可选 `VERSION`（当且仅当设置 `FLAG_EXPLICIT_VERSION`）。
默认读取（不带版本）：返回活跃版本；如果不存在活跃版本，返回 `E_EXPLICIT_REQUIRED`。
显式版本读取：活跃版本允许；已弃用版本仅在具备 `SCOPE_DEPRECATED_OK` 时允许（管理员具备该权限）；已吊销 -> `E_REVOKED`；已销毁 -> `E_DESTROYED`。
响应：`NAME`、`VERSION`、`STATE`、`VALUE`（明文）、`DIGEST`、`LAST4`、`CREATED`、`CHANGED`。

### 0x12 SECRET_INSPECT

认证：`SCOPE_INSPECT` + 前缀。标志：0。
请求：`NAME`。
响应：`NAME`、`ACTIVE_VERSION` u32（无则为 0）、`COUNT` u32，随后是 `COUNT` 个 `RECORD` TLV。每条记录包含 `VERSION`、`STATE`、`CREATED`、`CHANGED`、`LAST4`、`DIGEST`。永不包含 `VALUE`。

### 0x13 SECRET_LIST

认证：`SCOPE_LIST` + 前缀。标志：0。
请求：可选 `NAME_PREFIX` 过滤条件。
响应：`COUNT` u32，随后是 `COUNT` 个 `RECORD` TLV；每条记录包含 `NAME`、`ACTIVE_VERSION`、`COUNT`（版本数量）、最新版本号的 `STATE` 与 `CHANGED`，不包含值。结果同时受能力前缀与请求前缀过滤。

### 0x14 SECRET_DEPRECATE

认证：`SCOPE_DEPRECATE` + 前缀。标志：0。
请求：`NAME`、`VERSION`。版本必须为活跃状态。
响应：`NAME`、`VERSION`、`STATE`=2、`CHANGED`。

### 0x15 SECRET_ACTIVATE

认证：`SCOPE_ACTIVATE` + 前缀。标志：0。
请求：`NAME`、`VERSION`。
活跃 -> 幂等返回 `E_OK`；已弃用 -> 变为活跃，且其他活跃版本变为已弃用；已吊销/已销毁 -> `E_REVOKED`/`E_DESTROYED`。
响应：`NAME`、`VERSION`、`STATE`=1、`CHANGED`。

### 0x16 SECRET_REVOKE

认证：`SCOPE_REVOKE` + 前缀。标志：0。
请求：`NAME`、`VERSION`。状态必须为活跃或已弃用。密码学擦除该版本的密文、包裹密钥、nonce 与标签，并设置 `ct_len=0`。
响应：`NAME`、`VERSION`、`STATE`=3、`CHANGED`。

### 0x17 SECRET_DESTROY

认证：`SCOPE_DESTROY` + 前缀。标志：0 或 `FLAG_DESTROY_ALL`。
请求：`NAME`，可选 `VERSION`。带 `VERSION`：销毁该非销毁版本。不带 `VERSION`：销毁所有非销毁版本；没有可销毁版本时返回 `E_STATE`。清零密文、包裹密钥、nonce、标签与 `last4`，并设置 `ct_len=0`。
响应：`NAME`、`VERSION`（请求的版本号，销毁全部时为 0）、`STATE`=4、`COUNT`（销毁的版本数量）。

### 0x20 CAP_ISSUE

认证：`SCOPE_CAP_MANAGE`。标志：0。
请求：`DEV_ID`、`SCOPES`（`SCOPE_ALL` 的非零子集）、可选 `EXPIRES`（0 或未来 Unix 秒）、可选 `NAME_PREFIX`。
响应：`CAP_ID`（16 个 ASCII 十六进制字符）、`CAP_SECRET`（32 字节原始密钥，只返回一次）、`DEV_ID`、`SCOPES`、`EXPIRES`、`CREATED`、`CAP_KIND`=1、`NAME_PREFIX`、`FP`。
通常只有管理员类型能力可以持有 `SCOPE_CAP_MANAGE`，但签发仍遵循相同的权限范围检查。

### 0x21 CAP_LIST

认证：`SCOPE_CAP_MANAGE`。标志：0。
请求：可选 `DEV_ID` 过滤条件。
响应：`COUNT` u32，随后是 `COUNT` 个 `RECORD` TLV，包含 `CAP_ID`、`DEV_ID`、`CAP_KIND`、`SCOPES`、`EXPIRES`、`CREATED`、`CAP_STATE`、`NAME_PREFIX`、`FP`。永不包含密钥或包裹密钥。

### 0x22 CAP_REVOKE

认证：`SCOPE_CAP_MANAGE`。标志：0。
请求：`CAP_ID`。管理员类型能力会被拒绝并返回 `E_INVALID_ARG`；已吊销能力返回 `E_STATE`。清零包裹的能力密钥。
响应：`CAP_ID`、`CAP_STATE`=2。

### 0x23 CAP_ROTATE

认证：`SCOPE_CAP_MANAGE`。标志：0。
请求：活跃开发者能力的 `CAP_ID`（管理员能力以 `E_INVALID_ARG` 拒绝；旧能力已过期返回 `E_EXPIRED`）。签发具有相同开发者标识、权限范围、前缀与有效期的新能力，并吊销/清零旧能力。
响应：新能力的字段与 `CAP_ISSUE` 相同。

### 0x24 CAP_INSPECT

认证：`SCOPE_CAP_MANAGE`。标志：0。
请求：`CAP_ID`。
响应：与单条 CAP_LIST 记录相同的元数据 TLV（`CAP_ID`、`DEV_ID`、`CAP_KIND`、`SCOPES`、`EXPIRES`、`CREATED`、`CAP_STATE`、`NAME_PREFIX`、`FP`）；不包含密钥或包裹密钥。

### 0x30 AUDIT_VERIFY

认证：`SCOPE_AUDIT_READ`。标志：0。请求体：无。
从磁盘重新读取审计文件，验证序号连续性、前哈希链接、条目哈希以及 `K_audit` 下的 MAC。
响应：`COUNT` u32（已验证记录数）、`AUDIT_SEQ` u64（链头序号）、`AUDIT_HASH` 32 字节（链头条目哈希）。响应反映的是本次请求自身审计记录追加之前的链头；响应头中的 `audit_seq` 为本请求的记录序号。

### 0x31 AUDIT_TAIL

认证：`SCOPE_AUDIT_READ`。标志：0。
请求：可选 `AUDIT_SEQ`（返回的第一条序号，默认 1）、可选 `COUNT`（1..32，默认 16；0 非法；大于 32 会截断为 32）。
响应：`COUNT` u32（返回记录数），随后是 `COUNT` 个 `RECORD` TLV，每条包含 `AUDIT_SEQ` u64、`TIMESTAMP` u64、`OPCODE` u8、`DECISION` u8、`REASON` u16、`VERSION` u32、`NAME`、`WHO`。审计记录永不包含秘密值。

### 0x32 AUDIT_HEAD

认证：`SCOPE_AUDIT_READ`。标志：0。请求体：无。
响应：`AUDIT_SEQ` u64、`AUDIT_HASH` 32 字节。

### 0x7F SHUTDOWN

认证：管理员类型能力。标志：0。请求体：无。
响应：空成功响应体。响应写出后，服务器关闭连接、监听套接字与审计日志，删除套接字文件，然后以退出码 0 退出。

## 8. 最小原始客户端流程

1. 连接 Unix 套接字。
2. 使用唯一 nonce 和当前时间戳构造请求头。
3. 对于认证调用，构造认证前缀 + 全零 MAC 占位 + principal + key_id；
   计算 `HMAC-SM3(raw_key, header || prefix || principal || key_id || body)`；
   把 MAC 写入认证块偏移 8 处。
4. 发送 `header || auth_block || body`。
5. 读取 32 字节响应头，再读取 `body_len` 字节响应体，并解码 TLV。
6. 使用响应体字段之前，先校验 `magic == NZR1`、`request_id` 回显以及 `status == 0`。

密钥表示说明：`init` 打印的 `admin_cap_key` 是 32 字节密钥的小写十六进制表示，作为 HMAC 密钥前必须先做十六进制解码。
`CAP_ISSUE` / `CAP_ROTATE` 返回的 `CAP_SECRET` 已经是 32 字节原始密钥。
