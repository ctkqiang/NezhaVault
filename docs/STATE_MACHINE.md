# 版本化秘密状态机

> 每个秘密名称对应一条有序、不可复用的版本链；版本状态决定读取权限、密钥材料是否存在以及审计语义。

每个秘密名称都维护一个有序且不可复用的版本列表。版本号从 1 开始，每次被接受的 `SECRET_PUT` 都会单调递增；
即使旧版本已经被吊销或销毁，其版本号也永远不会重新分配。执行销毁类操作后，秘密记录会保留为墓碑记录，
从而保证版本编号与审计历史稳定。

## 1. 状态

| 值 | 状态 | 含义 | 是否可读取明文 |
| --- | --- | --- | --- |
| 1 | `ACTIVE` | 当前版本；默认 `SECRET_GET` 返回该版本 | 可以，需通过作用域与状态检查 |
| 2 | `DEPRECATED` | 被新版本取代或被显式弃用 | 仅限显式版本读取并具备 `SCOPE_DEPRECATED_OK`（或管理员能力） |
| 3 | `REVOKED` | 已泄露/已撤回；包裹 DEK、随机数、密文与标签已清零（`ct_len=0`） | 永不返回；返回 `E_REVOKED` |
| 4 | `DESTROYED` | 已墓碑化；密码材料与 `last4` 已清零（`ct_len=0`） | 永不返回；返回 `E_DESTROYED` |

每个秘密维护：

- `version_count`：历史上已创建的最高版本号（本构建中为 1..8）。
- `active_version`：当前处于 `ACTIVE` 的唯一版本号；没有活跃版本时为 0。

## 2. 不变量

1. 在合法存储中，每个秘密任意时刻最多只有一个版本处于 `ACTIVE`。
2. 仅允许 `ACTIVE -> DEPRECATED`、`ACTIVE/DEPRECATED -> REVOKED` 以及任意非销毁状态 -> `DESTROYED`；`REVOKED` 与 `DESTROYED` 是终态。
3. 处于 `REVOKED` 或 `DESTROYED` 的版本永远不会恢复为可读状态。
4. 版本号严格递增；新版本号始终为 `version_count + 1`。
5. `REVOKE` 与 `DESTROY` 会在审计记录最终确定前清零版本的包裹 DEK、密文、随机数与标签。`DESTROY` 还会清零 `last4`。
6. `digest`（`SM3(hex(name) : hex(value))`）作为元数据在状态转换期间始终保留；`last4` 在吊销时保留，在销毁时清零。
7. 对已有活跃版本的秘密执行新 `PUT` 时，会在同一个暂存存储映像中原子地把原活跃版本变为 `DEPRECATED`，并把新版本插入为唯一的 `ACTIVE` 版本。

## 3. 状态转换表

| 操作 | 要求状态 | 结果 | 副作用 / 响应 |
| --- | --- | --- | --- |
| `SECRET_PUT`（新名称） | 秘密不存在 | 新 v1 为 `ACTIVE` | `active=1`，生成加密值与被包裹 DEK，响应返回版本/状态/摘要/末四位/时间戳 |
| `SECRET_PUT`（已有秘密） | 任意已有状态 | 新 vN+1 为 `ACTIVE`；原活跃版本（如有）变为 `DEPRECATED` | 原活跃版本 `changed=now`；新版本 `created=changed=now`；CAS 可要求匹配当前 `version_count` |
| `SECRET_DEPRECATE` | 目标为 `ACTIVE` | 变为 `DEPRECATED` | 若目标是活跃版本，则 `active_version=0`；响应 `STATE=2` |
| `SECRET_ACTIVATE` | 目标为 `DEPRECATED` | 变为 `ACTIVE` | 原活跃版本变为 `DEPRECATED`；`active_version=target` |
| `SECRET_ACTIVATE` | 目标为 `ACTIVE` | 无变化（幂等 `E_OK`） | 返回现有 `changed` |
| `SECRET_REVOKE` | 目标为 `ACTIVE` 或 `DEPRECATED` | 变为 `REVOKED` | 清零密码字段，`ct_len=0`；若目标是活跃版本则 `active_version=0`；`changed=now` |
| `SECRET_DESTROY` 带 `VERSION` | 目标为非 `DESTROYED` 的任意状态 | 变为 `DESTROYED` | 清零密码字段与 `last4`，`ct_len=0`；必要时清除活跃指针；响应 `COUNT` 为 1 |
| `SECRET_DESTROY` 不带 `VERSION` | 至少存在一个未销毁版本 | 所有未销毁版本变为 `DESTROYED` | 响应 `VERSION=0`、`COUNT` 为销毁数量；没有可销毁版本时返回 `E_STATE` |
| `SECRET_GET` 默认读取 | `active_version != 0` | 返回活跃版本 | 仅有弃用版本的秘密返回 `E_EXPLICIT_REQUIRED` |
| `SECRET_GET` 显式读取 | 目标版本存在 | 活跃版本允许读取；弃用版本需 `SCOPE_DEPRECATED_OK` | 已吊销 -> `E_REVOKED`；已销毁 -> `E_DESTROYED`；版本不存在 -> `E_NOT_FOUND` |
| `SECRET_INSPECT` | 秘密存在 | 返回每个版本的元数据 | 永不包含值；显示状态、时间戳、末四位与摘要 |
| `SECRET_LIST` | 任意 | 返回元数据行 | 显示最新版本号/状态、活跃版本与计数；不包含值 |

## 4. 错误语义

| 条件 | 状态码 |
| --- | --- |
| 秘密名称不存在 | `E_NOT_FOUND` |
| 版本号为 0、超过 `version_count` 或显式目标不存在 | `E_NOT_FOUND` |
| `PUT` 时 `version_count == MAX_VERSIONS` | `E_LIMIT` |
| 带 `FLAG_CAS` 的 `PUT` 预期版本不匹配（或对不存在的秘密给出非零预期值） | `E_VERSION_CONFLICT` |
| 显式 `GET` 弃用版本但缺少 `SCOPE_DEPRECATED_OK` | `E_DEPRECATED_FORBIDDEN` |
| 默认 `GET` 但不存在活跃版本 | `E_EXPLICIT_REQUIRED` |
| 目标版本已吊销 | `E_REVOKED` |
| 目标版本已销毁 | `E_DESTROYED` |
| 对已弃用/已吊销/已销毁版本执行 `DEPRECATE` | `E_STATE`（对应终态分别返回 `E_REVOKED`/`E_DESTROYED`） |
| 对已吊销版本执行 `DEPRECATE` | `E_REVOKED` |
| 对已销毁版本执行 `DEPRECATE` | `E_DESTROYED` |
| 对已吊销版本执行 `ACTIVATE` | `E_REVOKED` |
| 对已销毁版本执行 `ACTIVATE` | `E_DESTROYED` |
| 对已吊销或已销毁版本执行 `REVOKE` | `E_STATE` |
| `DESTROY` 单个已销毁版本，或销毁全部时没有可销毁版本 | `E_STATE` |
| 名称/版本/标志缺失或非法 | `E_INVALID_ARG` |
| 未授权的权限范围或名称前缀不匹配 | `E_SCOPE` |

验证失败的状态修改请求永远不会修改状态，也不会暂存存储映像，但仍会在返回错误回复前生成一条 `DENY` 审计记录。

## 5. 示例序列

```text
PUT api_key=v1           -> v1 ACTIVE，active=1
GET（不带版本）           -> 返回 v1 明文
PUT api_key=v2           -> v1 DEPRECATED，v2 ACTIVE，active=2
GET（不带版本）           -> 返回 v2 明文
GET 显式 v1              -> 具备 SCOPE_DEPRECATED_OK 时允许，否则返回 E_DEPRECATED_FORBIDDEN
DEPRECATE v2             -> v2 DEPRECATED，active=0
GET（不带版本）           -> 返回 E_EXPLICIT_REQUIRED
GET 显式 v2              -> 适用弃用版本读取规则
ACTIVATE v1              -> v1 ACTIVE，active=1（v2 仍为 DEPRECATED）
PUT api_key=v3           -> v1 DEPRECATED，v2 DEPRECATED，v3 ACTIVE
REVOKE v1                -> v1 REVOKED，密码字段清零
DESTROY v2               -> v2 DESTROYED，last4 与密码字段清零
DESTROY（不带版本）       -> v1（REVOKED）与 v3（ACTIVE）变为 DESTROYED，COUNT=2
```

关于销毁全部：该操作会转换所有状态不是 `DESTROYED` 的版本，包括 `REVOKED` 版本，
因此销毁全部之后不会再残留任何未销毁版本。之后再次执行 `PUT` 会分配 `version_count + 1`，
创建新的 `ACTIVE` 版本，同时保留已墓碑化的历史记录。

## 6. 持久化映射

每个版本都会序列化为 `secret.<name>.v<N>.*` 下的扁平文本行：

- `state=active|deprecated|revoked|destroyed`
- `created=<unix>`、`changed=<unix>`
- `last4=<8 hex>`
- `sm3=<64 hex>` = `SM3(hex(name) : hex(value))`（稳定摘要元数据）
- `value=<hex>` = `nonce(12) || ciphertext || tag(16)` 的十六进制；仅在活跃/弃用状态下存在，吊销或销毁后为空
- `wrapped=<hex>` = `wrap_nonce(12) || wrapped_dek(32) || wrap_tag(16)` 的十六进制；仅在活跃/弃用状态下存在，吊销或销毁后为空

加载时，解析器逐行校验，根据出现过的最高版本重建 `version_count`，并根据状态为 `ACTIVE` 的版本重建 `active_version`。
存储密封确保未经认证的状态修改会被拒绝。
