# 回复前不可变审计流水线

> 核心处理的每个请求——无论允许还是拒绝——都必须在发送任何回复字节之前写入且只写入一条审计记录。

审计日志是位于 `<store>.audit` 的二进制、仅追加、哈希链文件（对于默认存储 `store.nezha`，审计路径为 `store.nezha.audit`）。

## 1. 记录内容

| 必要元素 | 字段 | 编码 |
| --- | --- | --- |
| 谁（who） | `who` 载荷 | ASCII/UTF-8：`anon`、`admin:<principal>` 或 `dev:<dev_id>:<cap_id>` |
| 什么（what） | `opcode` + `name` 载荷 | opcode 为 u8；目标秘密名称、能力编号、开发者标识或按操作类型为空 |
| 版本（version） | `secret_version` u32 | 秘密操作解析后的目标版本；`PUT` 记录新版本；不适用时为 0 |
| 时间（when） | `timestamp` u64 | 创建审计记录时的服务器实际时间 Unix 秒（`gettimeofday`） |
| 状态（status） | `decision` u8 + `reason` u8 | decision 0 表示允许（`ALLOW`），1 表示拒绝（`DENY`）；允许时 reason 为 0，否则为状态码（例如 `E_AUTH`=2、`E_SCOPE`=3） |
| 关联（correlation） | `request_id` u64 | 回显线协议头中的请求编号 |
| 顺序（ordering） | `seq` u64 | 从 1 开始严格递增；同时通过响应头 `audit_seq` 返回调用方 |
| 完整性（integrity） | `prev_hash`、`entry_hash`、`mac` | 各 32 字节；用于链式连接与 HMAC-SM3 认证 |

认证失败时，服务器尚未证明请求声明的身份；审计仍会记录请求声明的 `who` 字符串（例如 `dev:<claimed>:<claimed_id>`），
并把 decision 设为 `DENY`、reason 设为 `E_AUTH`。`ALLOW` 记录始终来自已验证的能力。

## 2. 记录布局

所有整数均为大端序，字段之间没有填充。

```text
偏移    长度  字段
0       4     magic = "NZAL" (0x4E5A414C)
4       1     version = 1
5       1     opcode
6       1     decision        0 = ALLOW，1 = DENY
7       1     reason          拒绝时为状态码，否则为 0
8       8     seq             u64，从 1 开始
16      8     timestamp       u64 Unix 秒（服务器时间）
24      8     request_id      u64
32      4     secret_version  u32（不适用时为 0）
36      2     name_len        u16（0..64）
38      2     who_len         u16（0..120）
40      32    prev_hash       上一条记录的 entry_hash；seq 1 时为 32 个零字节
72      32    entry_hash      对下方规范字段计算 SM3
104     32    mac             HMAC-SM3(K_audit, entry_hash)
136     name_len   名称字节
136+name_len who_len  主体字节
```

记录总长度为 `136 + name_len + who_len`。

### 规范哈希

```text
entry_hash = SM3( record[0..71] || name_bytes || who_bytes )
```

`record[0..71]` 覆盖 magic、version、opcode、decision、reason、seq、timestamp、request_id、
secret_version、name_len、who_len 以及 `prev_hash`。`entry_hash` 与 `mac` 本身不参与哈希。

```text
mac = HMAC-SM3(K_audit, entry_hash)
```

创世记录的 `prev_hash` 为 32 个零字节。因此合法哈希链必须满足：

- `seq` 从 1 开始，每条记录恰好递增 1；
- `record[i].prev_hash == record[i-1].entry_hash`（第一条记录为零）；
- `entry_hash` 按规范字段重新计算一致；
- `mac` 在 `K_audit` 下验证通过（`K_audit` 为口令保护密钥层级派生的子密钥，见 [`KEYS_AND_CAPABILITIES.md`](KEYS_AND_CAPABILITIES.md)）。

修改任意字段、删除记录、重排记录、截断尾部或伪造缺少 `K_audit` 的记录，都会被链验证器检测出来。

## 3. 回复前持久化流水线

请求调度器严格遵循固定阶段顺序。关键性质是：**在审计记录通过单次写入并 `fsync` 落盘之前，
不会向客户端套接字写入任何响应帧**。

### 允许的请求

1. 解析、认证并授权请求（失败会转入拒绝流水线）。
2. 处理器校验输入，构造响应体以及最终审计目标（名称/版本）。
3. 如果操作会修改状态：
   - 备份秘密与能力数组（`state_backup`）；
   - 在内存中应用状态转换；
   - 把完整的新存储映像序列化到 `<store>.tmp`，写入 HMAC 密封并 `fsync` 临时文件。失败时恢复快照并返回 `E_STORE_FAIL`（暂存标志保持清零）。
   - 标记此次修改已暂存。
4. 检查 TLV 响应是否溢出；若溢出，转为 `E_LIMIT`，恢复快照，删除临时文件，并转入拒绝流水线。
5. 设置 decision=ALLOW、reason=0。根据全局审计上下文构造审计记录（opcode、已验证的 who、目标名称、解析/新版本号、服务器时间、请求编号）。
6. 把记录追加到审计 fd（以 `O_RDWR|O_CREAT|O_APPEND`、模式 0600 打开）并 `fsync` 审计 fd。
   - 写入或 `fsync` 失败时：恢复已暂存的快照，删除临时文件，清零密钥材料，并以退出码 11 停机保护。不发送任何回复；服务器停止，而不是发出未写入审计的响应。
7. 更新内存中的审计链头（`seq`、`entry_hash`）。
8. 提交暂存修改：`rename(<store>.tmp, store.nezha)`。失败时清零密钥并以退出码 17 停机保护，不发送回复。
9. 构造带 `audit_seq` 的 32 字节响应头和响应体并写入连接写缓冲区；清零响应体构造缓冲区。
10. 事件循环写回响应；发送完成后清零写缓冲区，重置连接状态以处理下一帧。

### 拒绝的请求

1. 任意校验阶段都可能拒绝请求（协议错误、解析错误、认证失败、作用域/前缀拒绝、处理器校验失败、状态非法、资源不存在、冲突、超限）。
2. 如果此前已暂存修改，恢复数组快照并删除临时文件。
3. 用 `TAG_REASON`（u16 状态码）替换响应体。
4. 设置 decision=DENY、reason=状态码。
5. 追加并 `fsync` 审计记录（失败时同样停机保护：退出码 11，不发送回复）。
6. 构造并发送 `status != 0` 的错误响应及其 `audit_seq`。

### 回复与记录的关联

每个响应头都包含该请求对应审计记录的 `audit_seq`。客户端或监控程序收到回复后，
可以立即按该序号读取审计日志，查看谁在何时以什么状态对什么版本执行了什么操作。
集成测试会在每次收到响应后立即解析日志并断言该关联关系。

## 4. 启动验证

在创建监听套接字之前，`serve` 会打开或创建审计文件，并从字节 0 到 EOF 验证已有哈希链：

- 最小头部尺寸与记录长度边界；
- magic 与 version；
- decision 属于 {0,1}；
- 从 1 开始的序号连续性；
- 包含创世零值在内的 `prev_hash` 链接；
- 重新计算 `entry_hash`；
- 以常量时间验证 `HMAC-SM3(K_audit, entry_hash)`。

任何格式错误、截断或伪造记录都会导致启动失败并退出码 5。
恢复出的链头序号与哈希将作为后续追加的内存链头。验证整条链之前不会执行任何新的追加。

## 5. 审计读取协议

- `AUDIT_HEAD` 返回当前已持久化的 `AUDIT_SEQ` 与 32 字节 `AUDIT_HASH`。
- `AUDIT_VERIFY` 映射审计文件，从磁盘重新验证完整哈希链，并返回已验证记录数 `COUNT`、链头 `AUDIT_SEQ` 与链头 `AUDIT_HASH`（这是本次验证请求自身记录追加之前的状态；响应头中的 `audit_seq` 标识该新记录）。
- `AUDIT_TAIL` 从指定序号开始返回最多 32 条记录；每条记录的 TLV 包含 sequence、timestamp、opcode、decision、reason、version、name 与 who。它永不暴露包裹密钥或秘密值。
- 审计读取需要 `SCOPE_AUDIT_READ`；被拒绝的审计读取本身也会写入审计。

## 6. 不可变属性与运维建议

- 核心从不重写、截断或删除审计记录。它只以追加模式打开文件并写入完整记录；每条记录在回复前都会执行 `fsync`。
- 哈希链加上 `K_audit` 下的 HMAC-SM3（由受口令保护的密钥层级派生），使离线篡改能够被明确发现。
- 文件创建时权限为 0600。若需要更强的 WORM 保证，应把审计文件持续发运到外部仅追加存储或文件系统快照；核心提供的是完整性检测与失败关闭写入。
- 审计写入失败或审计完成后的提交失败都会触发停机保护退出，确保仓库不会在没有持久日志的情况下继续服务。
- 审计记录只包含元数据，永不包含明文秘密。包含提交明文的请求读缓冲区在请求处理后清零；响应写缓冲区在发送后清零。
