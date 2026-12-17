# 密钥、口令与能力模型

> 哪吒密库把口令、主密钥、管理员能力与开发者能力分成四个互不混用的角色；主密钥永不离开进程。

哪吒密库明确区分四类角色：

1. **口令（Passphrase）** — 安装时以及每次服务启动时由人工输入的秘密（ssh 风格，关闭回显）。
2. **主密钥及派生子密钥** — 进程内部由口令、随机盐和加密随机 pepper 派生的密钥层级，永不经套接字传输。
3. **管理员能力（Admin capability）** — 安装时一次性签发的 32 字节持有者凭据，用于认证控制面操作（秘密写入/状态修改、能力管理、审计读取、服务关闭）。它不暴露主密钥，也不能批量导出明文。
4. **开发者能力（Developer capability）** — 由管理员能力签发的 32 字节凭据，带有操作权限位图、可选秘密名称前缀和可选有效期。

## 1. 口令与安装秘密材料

执行 `init` 时：

- 操作者在关闭终端回显的情况下输入口令并再次确认（或通过 `--passphrase-fd` 提供一行口令）。核心要求口令至少 8 字节。
- `salt`：由 `getentropy` 生成的 32 字节随机数，以明文形式保存在 `store.nezha` 中。
- `pepper`：由 `getentropy` 生成的 32 字节随机数，永不以明文保存。它使用 AES-256-GCM 在 `K_pw` 下加密，采用随机 12 字节 nonce 和 AAD `"nezha-pepper-v1"`；保存 nonce、32 字节密文与 16 字节标签。
- `iterations`：PBKDF2-HMAC-SM3 迭代次数，默认 100000，允许范围 1..5,000,000。

口令本身永远不会写入存储文件或审计日志。派生子密钥后，口令、`K_pw`、`pepper` 与 `K_master` 的副本都会被显式清零。

## 2. 密钥层级

所有哈希与 HMAC 原语均为 SM3 / HMAC-SM3（64 字节分组，32 字节输出）。`||` 表示字节拼接；数值编码均为大端序。

```text
K_pw      = PBKDF2-HMAC-SM3(passphrase, salt, iterations, 32)
verifier  = SM3("nezha-verify-v1" || salt || K_pw)
K_master  = HMAC-SM3(K_pw, "nezha-master-v1" || salt || pepper)
master_fp = SM3("nezha-master-fp-v1" || K_master)
K_wrap    = HMAC-SM3(K_master, "nezha-wrap-v1")
K_audit   = HMAC-SM3(K_master, "nezha-audit-v1")
K_meta    = HMAC-SM3(K_master, "nezha-meta-v1")
K_store   = HMAC-SM3(K_master, "nezha-store-v2")
```

核心使用的精确 ASCII 标签与长度：

| 标签 | 长度 | 用途 |
| --- | --- | --- |
| `nezha-verify-v1` | 15 | 口令校验值前缀 |
| `nezha-master-v1` | 15 | 主密钥派生前缀 |
| `nezha-wrap-v1` | 13 | `K_wrap` 子密钥标签及包裹 DEK 的 AAD 前缀 |
| `nezha-audit-v1` | 14 | `K_audit` 子密钥标签 |
| `nezha-meta-v1` | 13 | `K_meta` 子密钥标签 |
| `nezha-store-v2` | 14 | `K_store` 外层全文件存储加密子密钥标签 |
| `nezha-master-fp-v1` | 18 | 主密钥指纹前缀 |
| `nezha-pepper-v1` | 15 | pepper 加密 AAD |
| `nezha-cap-wrap-v1` | 17 | 能力密钥包裹 AAD 前缀 |
| `nezha-cap-fp-v1` | 15 | 能力指纹前缀 |
| `nezha-sec-v1` | 12 | 秘密值加密 AAD 前缀 |

解锁时的验证流程：派生 `K_pw`，重新计算 `verifier` 并以常量时间比较；解密 `pepper`，派生 `K_master`，重新计算 `master_fp` 并比较；派生各子密钥；擦除工作密钥。被篡改的盐、校验值或 pepper 会导致解锁失败，或随后被存储密封校验拒绝。

### 主密钥隔离

- `K_master` 永不在网络上传输，永不作为请求凭据接受，也永不写入磁盘。
- 主密钥只用于派生 `K_wrap`、`K_audit`、`K_meta` 和 `K_store`；派生完成后，内存中的 `K_master` 立即清零，且常驻子密钥页在启动解锁后会尝试通过 `mlock()` 锁定在物理内存中。
- `K_wrap` 负责包裹每个版本的数据加密密钥（DEK）与能力密钥。它不直接加密所有秘密值；每个版本都拥有独立的随机 256 位 DEK。
- `K_store` 负责对整份 `store.nezha`（`NZS2` 外层容器）做 AES-256-GCM 认证加密与 4096 字节分桶填充，隐藏所有磁盘元数据。
- 没有任何操作码会返回 `K_master`、`K_wrap`、`K_audit`、`K_meta`、`K_store`、`pepper` 或批量明文秘密列表。`SECRET_LIST` 与 `SECRET_INSPECT` 只返回元数据；`SECRET_GET` 每次只返回一个秘密版本，并经过权限检查与审计。

## 3. 秘密加密

对于每个新的秘密版本（`name`、`version`、`created` Unix 时间戳）：

1. 生成随机 32 字节 DEK 和随机 12 字节包裹 nonce。
2. 构造包裹 DEK 的 AAD：
   ```text
   "nezha-wrap-v1" || name_bytes || 0x00 || be32(version) || be64(created)
   ```
3. 使用 `K_wrap` 通过 AES-256-GCM 加密 DEK，保存 `wrap_nonce(12) || wrapped_dek(32) || wrap_tag(16)`。
4. 生成随机 12 字节值 nonce。
5. 构造秘密值的 AAD：
   ```text
   "nezha-sec-v1" || name_bytes || 0x00 || be32(version) || be64(created)
   ```
6. 使用 DEK 通过 AES-256-GCM 加密明文值，保存 `nonce(12) || ciphertext || tag(16)` 以及 `ct_len`。
7. 计算 `digest = SM3(hex(name_bytes) || ":" || hex(value_bytes))`，名称与值都使用小写十六进制编码，保存为 `sm3=`。
8. 保存 `last4`：当值长度 `len >= 4` 时取最后 4 字节，否则保存 ASCII `****`。

AAD 绑定可以防止把密文在不同名称、版本或时间戳之间调换。解密前会先验证存储 MAC，再根据已认证的存储元数据重新构造 AAD；任何标签不匹配都会返回 `E_INTERNAL`。

## 4. 能力记录

能力是与主密钥分离的控制面凭据。

| 字段 | 大小 | 说明 |
| --- | --- | --- |
| cap_id | 16 个 ASCII 字符 | 8 字节随机数编码为小写十六进制；发生冲突会重试 |
| dev_id | 最多 31 字符 + NUL | `[a-z0-9_-]`；管理员能力使用 `"admin"` |
| kind | 1 字节 | 1 表示开发者，2 表示管理员 |
| scopes | u32 | `0x07FF` 的子集；管理员拥有 `0x07FF` |
| created | u64 | Unix 秒 |
| expires | u64 | Unix 秒；0 表示永不过期；签发时必须为 0 或未来时间 |
| state | u8 | 1 活跃，2 已吊销 |
| prefix | 最多 64 字符 | 空表示所有名称；否则秘密名称必须以该前缀开头 |
| fp | 32 字节 | `SM3("nezha-cap-fp-v1" || cap_secret)` |
| wrapped | 60 字节 | 在 `K_wrap` 下的 AES-256-GCM：`nonce(12) || ct(32) || tag(16)` |

能力密钥包裹 AAD：

```text
"nezha-cap-wrap-v1" || cap_id_bytes(16 ASCII) || dev_id_bytes（不含结尾 NUL）
```

执行 `init` 时会创建一个管理员能力：`dev="admin"`、`kind=2`、`scopes=0x07FF`、`expires=0`、空前缀。它的 32 字节密钥在 `K_wrap` 下包裹；原始能力编号与密钥仅向标准输出打印一次（`admin_cap_id=<16 hex>`、`admin_cap_key=<64 hex of 32 raw bytes>`）。操作者必须先把十六进制字符串解码为原始字节，再作为 HMAC 密钥使用。

## 5. 认证协议

除 `HELLO` 外，每个请求都必须携带认证块（见 [`WIRE_PROTOCOL.md`](WIRE_PROTOCOL.md)）。验证流程：

1. 校验认证信封：`auth_type` 属于 {1,2}、`scheme=1`、`auth_len = 40 + principal_len + key_id_len`、`principal_len <= 64`、`key_id_len = 16`。
2. 按 `key_id` 查找活跃能力记录。
3. 要求类型匹配：类型 1 对应管理员能力，类型 2 对应开发者能力。
4. 要求 `principal` 与能力中保存的 `dev_id` 逐字节且长度完全相等。
5. 若能力状态为已吊销，返回 `E_CAP_REVOKED`。
6. 若 `expires != 0` 且 `now > expires`，返回 `E_EXPIRED`。
7. 要求 `|now - timestamp| <= 300` 秒，否则返回 `E_EXPIRED`。
8. 使用 `K_wrap` 和记录 AAD 解包能力密钥，并把计算结果与保存的 `fp` 比对。
9. 以常量时间验证请求 MAC：
   ```text
   HMAC-SM3(cap_secret,
       header[0..47] || auth_prefix[0..7] || principal || key_id || body)
   ```
   任何不匹配都会返回 `E_AUTH`。
10. 重放检查：在 1024 项环形缓存中扫描是否出现过 `(key_id, nonce)`；命中则返回 `E_REPLAY`，通过后写入该组合。

每条失败路径都会根据请求声明的字段构造审计主体字符串，并在返回错误前生成一条 `DENY` 审计记录。
`DENY` 记录中的声明主体按定义尚未验证；经过验证的身份会随 `ALLOW` 记录写入。

授权阶段随后按操作码表检查 `cap.scopes` 中是否具备所需权限位。对于操作码 `0x10..0x17`，
如果能力前缀非空，秘密名称必须以该前缀开头，否则返回 `E_SCOPE`。`SHUTDOWN` 还额外要求 `kind=2`（管理员）。

## 6. 权限范围语义

| 权限范围 | 位 | 允许操作 |
| --- | --- | --- |
| READ | 0x0001 | `SECRET_GET`（活跃版本） |
| INSPECT | 0x0002 | `SECRET_INSPECT`（仅元数据） |
| LIST | 0x0004 | `SECRET_LIST`（按前缀过滤的元数据行） |
| WRITE | 0x0008 | `SECRET_PUT` |
| DEPRECATE | 0x0010 | `SECRET_DEPRECATE` |
| ACTIVATE | 0x0020 | `SECRET_ACTIVATE` |
| REVOKE | 0x0040 | `SECRET_REVOKE` |
| DESTROY | 0x0080 | `SECRET_DESTROY` |
| DEPRECATED_OK | 0x0100 | 允许显式读取已弃用版本 |
| CAP_MANAGE | 0x0200 | `CAP_ISSUE`、`CAP_LIST`、`CAP_REVOKE`、`CAP_ROTATE`、`CAP_INSPECT` |
| AUDIT_READ | 0x0400 | `AUDIT_VERIFY`、`AUDIT_TAIL`、`AUDIT_HEAD` |

拥有 `SCOPE_READ` 但没有 `SCOPE_DEPRECATED_OK` 的开发者能力，在显式请求已弃用版本时会收到 `E_DEPRECATED_FORBIDDEN`。
管理员能力拥有 `SCOPE_ALL`。

## 7. 能力生命周期

- **签发**：通过管理员认证的 `CAP_ISSUE` 分配空闲槽位（最多 128 个），校验 `dev_id`、`scopes`（`0x07FF` 的非零子集）、可选 `expires`（0 或未来时间）与可选前缀，生成编号与 32 字节密钥，使用 `K_wrap` 包裹密钥，保存指纹，暂存存储并写入审计，随后一次性返回 `CAP_ID` 与 `CAP_SECRET`。使用完毕后，处理函数栈与响应缓冲区中的密钥都会被清零。
- **轮换**：对活跃且未过期的开发者能力执行 `CAP_ROTATE`，会创建具有相同 dev/scopes/prefix/expiry 的新能力，把旧能力标记为已吊销并清零其包裹密钥；新密钥只返回一次。旧编号立即以 `E_CAP_REVOKED` 失败。
- **吊销**：`CAP_REVOKE` 把开发者能力标记为已吊销并清零包裹密钥；之后使用该能力的请求会在解包前以 `E_CAP_REVOKED` 失败。通过 API 吊销管理员能力会被拒绝（`E_INVALID_ARG`），以防自锁。
- **过期**：在认证阶段强制检查；过期能力请求会以 `E_EXPIRED` 拒绝并写入审计。
- **检查/列表**：只返回元数据；永不返回原始密钥、包裹密钥或可推导密钥的指纹。

## 8. 清零与保管

- 口令、`K_pw`、`K_master`、`pepper` 副本在 `init`/启动派生密钥完成后立即擦除，并在停机保护或优雅关闭时再次擦除。
- 解包出的能力密钥、DEK、AAD 缓冲区、HMAC 上下文以及计算出的 MAC 缓冲区只存在于显式清零的栈帧中，返回前全部擦除。
- 明文秘密通过本地套接字返回调用方后，会先复制到每连接写缓冲区，再清零核心临时缓冲区；写缓冲区在发送完成后擦除；已消费的请求帧会从连接读缓冲区擦除。
- 操作者必须把初始化打印的管理员密钥当作秘密保管，通过终端或受保护的 fd 提供口令，并保护 `store.nezha`（核心以 0600 模式创建）及其备份。
