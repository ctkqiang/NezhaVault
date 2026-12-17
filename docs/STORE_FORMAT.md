# `store.nezha` 文本存储格式

> 面向逐行解析的 `key=value` 文本格式：不包含 JSON，字段长度有界且确定，文件末尾由 HMAC-SM3 密封。

NezhaVault 把状态保存在名为 `store.nezha`（扩展名 `.nezha`）的逐行文本文件中。
该格式有意不使用 JSON：每条记录都是一行 `key=value`，字段有界且确定，
整个文件末尾带有一个 HMAC-SM3 密封。相邻的审计日志为 `store.nezha.audit`。

基本属性：

- ASCII/UTF-8 文本，使用 LF 换行，不允许空行与注释，每行一个 `key=value` 键值对。
- 所有二进制值都使用小写十六进制编码。
- 文件模式为 0600；更新会先暂存到 `store.nezha.tmp`，再原子重命名。
- 名称、开发者标识与名称前缀使用标识符字符集 `[a-z0-9_-]`；秘密名称不能包含 `.`，因为 `.` 是记录键的分隔符。值是原始字节的十六进制编码，可以包含任意字节。

## 1. 头部行

按以下顺序输出：

```text
format=nezha-store/1
vault=<vault_id>
kdf=pbkdf2-hmac-sm3
iter=<decimal iterations>
salt=<64 hex = 32-byte salt>
verifier=<64 hex = 32-byte verifier>
master_fp=<64 hex = 32-byte master fingerprint>
pepper_nonce=<24 hex = 12-byte nonce>
pepper_ct=<64 hex = 32-byte encrypted pepper>
pepper_tag=<32 hex = 16-byte AES-GCM tag>
```

头部约束：

- `format` 必须严格等于 `nezha-store/1`。
- `vault` 必须是 1..63 字节的合法标识符。
- `kdf` 必须等于 `pbkdf2-hmac-sm3`。
- `iter` 为十进制数，范围 1..5,000,000。
- 盐、校验值、主密钥指纹与 pepper 字段解码后的长度必须与上表完全一致。

## 2. 秘密记录

对于每个已存储的秘密及其每个版本 1..`version_count`：

```text
secret.<name>.v<version>.state=<active|deprecated|revoked|destroyed>
secret.<name>.v<version>.created=<decimal unix seconds>
secret.<name>.v<version>.changed=<decimal unix seconds>
secret.<name>.v<version>.last4=<8 hex = 4 bytes>
secret.<name>.v<version>.sm3=<64 hex = 32-byte digest>
secret.<name>.v<version>.value=<hex envelope, or empty>
secret.<name>.v<version>.wrapped=<hex envelope, or empty>
```

字段含义：

- `state`：版本状态，见 [`STATE_MACHINE.md`](STATE_MACHINE.md)。
- `created` / `changed`：版本创建时间与最后一次状态变更时间。
- `last4`：值长度大于等于 4 时为明文最后 4 字节；否则为 ASCII `****` 的十六进制（`2a2a2a2a`）。销毁后清零（全部为零字节）。
- `sm3`：第 4 节定义的键值摘要，作为元数据在状态转换期间始终保留。
- `value`：当状态为 `active` 或 `deprecated` 且 `ct_len > 0` 时，存储下列结构的十六进制：
  ```text
  value_nonce(12) || ciphertext(ct_len) || gcm_tag(16)
  ```
  版本被吊销或销毁后为空（`ct_len = 0`）。
- `wrapped`：当状态为 `active` 或 `deprecated` 且 `ct_len > 0` 时，存储下列结构的十六进制：
  ```text
  wrap_nonce(12) || wrapped_dek(32) || wrap_tag(16)
  ```
  版本被吊销或销毁后为空。

加密与 AAD 构造规则见 [`KEYS_AND_CAPABILITIES.md`](KEYS_AND_CAPABILITIES.md)。简而言之：
版本 DEK 是随机 32 字节，在绑定标签、名称、版本与创建时间戳的 AAD 下由 `K_wrap` 包裹；
秘密值则使用独立 nonce 和绑定相同元数据的另一条 AAD 标签在 DEK 下加密。

## 3. 能力记录

对于每个已存储的能力（包括管理员能力）：

```text
cap.<cap_id>.dev=<dev_id>
cap.<cap_id>.kind=<dev|admin>
cap.<cap_id>.state=<active|revoked>
cap.<cap_id>.scopes=<8 hex = big-endian u32>
cap.<cap_id>.prefix=<hex of prefix bytes, or empty>
cap.<cap_id>.created=<decimal unix seconds>
cap.<cap_id>.expires=<decimal unix seconds, 0 = never>
cap.<cap_id>.fp=<64 hex = 32-byte fingerprint>
cap.<cap_id>.wrapped=<120 hex = 60-byte wrapped secret, or empty if revoked>
```

- `cap_id` 是 16 个 ASCII 小写十六进制字符。
- `scopes` 是 4 字节大端 u32，渲染为 8 位小写十六进制数字（例如 `000007ff`）；读取时先做十六进制解码为 4 字节，再按大端解释。
- `prefix` 是原始前缀字节的十六进制编码；为空表示没有前缀限制。
- `wrapped` 是在 `K_wrap` 下的 `nonce(12) || ct(32) || tag(16)`；吊销或轮换后包裹密钥被清零时为空。
- `fp` 为 `SM3("nezha-cap-fp-v1" || cap_secret)`。

## 4. SM3 键值摘要

记录在 `secret.<name>.v<N>.sm3` 中的摘要为：

```text
digest = SM3( hex_lowercase(name_bytes) || ":" || hex_lowercase(value_bytes) )
```

键（秘密名称字节）与原始值字节都使用小写十六进制编码，中间用一个 ASCII 冒号（`0x3A`）连接，
然后计算 SM3（32 字节输出）。示例：

```text
name  = "api_key"              hex = 6170695f6b6579
value = "s3cr3t-value-1234"    hex = 7333637233742d76616c75652d31323334
digest = SM3(6170695f6b6579:7333637233742d76616c75652d31323334)
       = 31fb1d128d305e8081c154fdd068dd36e3d91fb6f32148bb665cc4044db31258
```

`SECRET_PUT`、`SECRET_GET` 以及 `SECRET_INSPECT` 返回的嵌套记录都会返回相同摘要（标签 `DIGEST`，32 字节）。
它让调用方可以在不保存明文的情况下，把候选值与元数据摘要进行比较。

## 5. 完整性密封

文件最后一行始终为：

```text
meta.mac=<64 hex = 32-byte HMAC-SM3 tag>
```

定义：

```text
meta.mac = HMAC-SM3(K_meta, bytes_from_file_start_up_to_but_not_including_the_final_meta.mac_line)
```

规范区域是 `meta.mac=` 行之前的全部字节，包括上一行末尾的换行符。
密封行本身固定为 74 字节（`meta.mac=` 占 9 字节、64 个十六进制字符、1 个 LF），并且必须是文件最后字节。
加载器要求 `file_size - meta_line_offset == 74`；尾部多余字节或缺少密封行都会被拒绝。
`K_meta = HMAC-SM3(K_master, "nezha-meta-v1")`，只有输入口令才能派生。

加载顺序：

1. 校验语法并解析头部字段。
2. 用口令解锁 -> `K_pw` -> 校验值 -> 解密 pepper -> `K_master` -> 子密钥。
3. 在规范前缀上验证 `meta.mac`。
4. 重建派生字段（`version_count` 取最高版本号，`active_version` 取标记为 active 的版本）并开始提供服务。

任何失败都会导致启动中止并返回退出码 4。

## 6. 加载器字段解析

解析器按第一个 `=` 切分每一行。`format` 行精确校验。头部键按名称精确匹配，并按严格长度校验解码结果。
`secret.` 行按如下格式解析：

```text
secret.<name>.v<digits>.<field>
```

- `<name>` 校验字符集 `[a-z0-9_-]`，长度 1..64 字节。
- 版本号数字为 1..4 个字符，按十进制解析，必须在 1..8 范围内。
- `state` 接受四个状态词；`created`/`changed` 为十进制 u64；`last4` 为 4 字节十六进制；`sm3` 为 32 字节十六进制。
- `value`：为空时设置 `ct_len = 0`；否则十六进制字符数必须为偶数，解码后长度在 29..4124 之间，`ct_len = decoded_len - 28`。解码器会把 12 字节 nonce 放入版本 nonce 字段，把 `ct_len` 字节密文放入密文字段，并把末尾 16 字节标签放入固定标签字段（对短值而言不是连续存放）。
- `wrapped`：为空时清零 60 字节包裹区域；否则必须为正好 120 个十六进制字符，按连续的 nonce(12)/wrapped-dek(32)/tag(16) 布局解码。

`cap.` 行按 `cap.<16hex>.<field>` 解析，字段包括 `dev`、`kind`、`state`、`scopes`、`prefix`、`created`、`expires`、`fp`、`wrapped`。
未知键或格式错误的值会导致加载失败。重复的版本/字段行会覆盖旧值，或仅在结构边界失败时被拒绝；核心生成的存储从不包含重复行。

加载完成后，`version_count` 为出现过的最大版本号，`active_version` 由状态为 `active` 的版本重建（没有则为 0；核心生成的存储始终满足单活跃版本不变量）。
重启后的服务器正是通过这种方式知道默认读取应返回哪个版本。

## 7. 原子保存协议

1. 构造临时路径 `<store>.tmp`（存储路径加 `.tmp`）。
2. 使用 `O_WRONLY | O_CREAT | O_TRUNC` 打开临时文件，模式 0600。
3. 输出头部、全部秘密版本与全部能力记录，同时逐行更新增量 HMAC-SM3 上下文。
4. 完成 `meta.mac`，写出不参与 MAC 计算的最后一行，对临时 fd 执行 `fsync` 并关闭。
5. 请求调度器追加并 `fsync` 当前操作的审计记录。
6. 原子执行 `rename(<store>.tmp, <store>)`。任何时刻都不会暴露部分写入的存储文件。

只读请求不会写入存储。被拒绝的请求会丢弃暂存的临时文件并恢复内存快照。

## 8. 示例片段

```text
format=nezha-store/1
vault=default
kdf=pbkdf2-hmac-sm3
iter=1000
salt=889fb818c3d6c503fef7bed33a6f410fe61c17bee8978b616dc97ef7277aac21
verifier=128a0b9835a4015c342389cbe52f283812f0ade260d5548e7071ce94245485da
master_fp=7beec0e4c763a1515fce744b007fd5bd03d9432696c896a64bb4735d4f8686b6
pepper_nonce=55f52cf81800755b9c395b76
pepper_ct=fd9484d3a70f63e7584a2088a793e8c88df11404f1c2a8461399c40310864e92
pepper_tag=0879fef70e5f5d8a57c6ee18f5039ade
cap.54aa07830452a91a.dev=admin
cap.54aa07830452a91a.kind=admin
cap.54aa07830452a91a.state=active
cap.54aa07830452a91a.scopes=000007ff
cap.54aa07830452a91a.prefix=
cap.54aa07830452a91a.created=1797434021
cap.54aa07830452a91a.expires=0
cap.54aa07830452a91a.fp=af7cba4a9b16d28e170975a6a0772f968f1c213123f77185e21c95cf93660a89
cap.54aa07830452a91a.wrapped=<120 hex chars>
secret.api_key.v1.state=active
secret.api_key.v1.created=1797434100
secret.api_key.v1.changed=1797434100
secret.api_key.v1.last4=31323334
secret.api_key.v1.sm3=31fb1d128d305e8081c154fdd068dd36e3d91fb6f32148bb665cc4044db31258
secret.api_key.v1.value=<hex of nonce||ciphertext||tag>
secret.api_key.v1.wrapped=<hex of wrap_nonce||wrapped_dek||wrap_tag>
meta.mac=<64 hex chars>
```

审计文件 `store.nezha.audit` 是二进制仅追加文件；其布局与验证规则见 [`AUDIT_PIPELINE.md`](AUDIT_PIPELINE.md)。
