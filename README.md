# 哪吒密库

> 哪吒密库（NezhaVault）：自托管、零 GUI 的秘密仓库引擎，AArch64 汇编核心，直接使用原始二进制帧通信。

<p align="center">
  <a href="https://github.com/ctkqiang/NezhaVault/actions/workflows/ci.yml"><img src="https://github.com/ctkqiang/NezhaVault/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://gitlab.com/ctkqiang/NezhaVault/-/pipelines"><img src="https://gitlab.com/ctkqiang/NezhaVault/badges/main/pipeline.svg" alt="GitLab CI"></a>
</p>

<p align="center">
  <code>AArch64 汇编</code> · <code>Darwin syscall</code> · <code>SM3</code> · <code>AES-256-GCM</code> · <code>Unix Socket</code> · <code>零 SDK</code>
</p>

哪吒密库面向本地开发、测试、UAT 与高并发无服务器工作节点场景，作为云端托管秘密管理服务的替代方案：
没有按请求计费的云端费用，工作节点无需保存长期 AWS 访问密钥，不使用 JSON、Rust 或任何客户端 SDK。
Go、C、C++、Python 与 Flutter 调用方直接连接 Unix 域套接字，通过原始二进制帧协议通信。

- **纯汇编机器核心**：AArch64 汇编实现，直接调用 Darwin 系统调用；SM3、HMAC-SM3、PBKDF2-HMAC-SM3、AES-256-GCM 全部内置。
- **版本化秘密状态机**：`PUT` 生成单调递增的新版本；默认读取唯一活跃版本，弃用版本需要显式版本选择与额外权限位。
- **能力密钥模型**：管理员能力签发带权限位、名称前缀与有效期的开发者能力；支持轮换、吊销与重放保护。
- **只返回元数据的检查**：`INSPECT` 与 `LIST` 只显示状态、时间、末四位与 SM3 摘要，永不返回明文。
- **回复前持久化审计**：允许与拒绝的每个请求都会先写入哈希链审计日志并 `fsync`，再发送任何回复字节。
- **文本存储**：磁盘状态保存在 `store.nezha` 文本键值文件中，每行 `key=value`，末尾带 HMAC-SM3 密封。
- **无 SDK**：协议是固定长度头部加 TLV 载荷，任何能打开 Unix 套接字的程序都可以直接构造请求帧。

> ⚠️ `init` 输出的 `admin_cap_key` 只在初始化时出现一次，请按秘密妥善离线保存。
> 口令输入、`store.nezha` 与 `store.nezha.audit` 都需要按敏感资产保护。

---

## 构建

环境要求：arm64 架构 macOS、`clang`、`make`、`python3`（仅测试使用）。
构建与运行仓库不需要任何第三方依赖包。

```sh
make build      # 构建 build/nezha-vault
make check      # 运行自检与原始套接字集成测试
make docs-check # 检查中文文档存在性与相对链接
make go-tool    # 可选：构建 Go 原始帧调用工具到 build/nezha-admin
make help       # 列出构建与检查目标
```

支持的 `make` 选项：

| 选项 | 作用 |
| --- | --- |
| `VERBOSE=1` | 输出完整编译与链接命令，而不是简短标签 |
| `NO_COLOR=1` | 关闭终端彩色输出 |

## 持续集成

仓库同时提供 GitHub Actions 与 GitLab CI，检查范围保持一致：

| 平台 | 配置文件 | 运行环境 | 检查内容 |
| --- | --- | --- | --- |
| GitHub Actions | `.github/workflows/ci.yml` | `macos-26`（arm64）与 `ubuntu-latest` | AArch64 汇编核心构建、arm64 Mach-O 产物校验、`selftest`、原始套接字集成测试、中文文档检查 |
| GitLab CI | `.gitlab-ci.yml` | `saas-macos-medium-m1` + `macos-26-xcode-26` 与 Linux 容器 | 同上 |

核心依赖 Darwin 系统调用与 ARMv8 AES 指令，因此两个平台的汇编构建、自检与集成测试都在 arm64 macOS 运行器上执行；
中文文档检查在 Linux 环境中完成。可选的 Go 调用工具不参与核心流水线，核心不依赖 Go 工具链。

## 快速开始

安装初始化（终端交互输入口令，行为类似 ssh，关闭回显并要求确认）：

```sh
./build/nezha-vault init --store store.nezha --iterations 200000
```

也可以从文件描述符读取口令进行非交互初始化：

```sh
printf 'correct horse battery staple\n' | \
  ./build/nezha-vault init --store store.nezha --passphrase-fd 0
```

`init` 会输出一次性管理员能力凭据。密钥为 32 字节原始随机数，以 64 位小写十六进制字符显示；
使用前必须解码为原始字节，再作为 HMAC-SM3 密钥：

```text
vault=default
admin_cap_id=0123456789abcdef
admin_cap_key=<64 hex characters>
```

启动服务：

```sh
exec 3<passphrase.txt
./build/nezha-vault serve --store store.nezha --socket nezha.sock --passphrase-fd 3
```

未提供 `--passphrase-fd` 时，`serve` 会在终端提示输入口令。
套接字权限以 `0600` 创建；`store.nezha` 是文本键值文件，审计日志为 `store.nezha.audit`。

无需启动服务即可检查密码学测试向量：

```sh
./build/nezha-vault selftest
```

## 命令行摘要

| 子命令 | 语法 |
| --- | --- |
| `init` | `nezha-vault init [--store PATH] [--vault ID] [--iterations N] [--passphrase-fd FD]` |
| `serve` | `nezha-vault serve [--store PATH] [--socket PATH] [--passphrase-fd FD]` |
| `selftest` | `nezha-vault selftest` |

默认值：`--store store.nezha`、`--socket nezha.sock`、`--vault default`、`--iterations 100000`、`--passphrase-fd -1`（终端提示输入）。

退出码：

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功 |
| `1` | 命令行参数错误或 `selftest` 失败 |
| `2` | 存储不存在/已存在、口令校验或认证失败 |
| `3` | `init` 初始化写入或内部错误 |
| `4` | 存储完整性或格式错误 |
| `5` | 审计验证失败 |
| `6` | 套接字初始化失败 |
| `11` | 审计失败停机 |
| `17` | 提交失败停机 |

---

## 核心特性

### 零 GUI 机器协议

48 字节请求头、认证块、TLV 请求体；32 字节响应头与 TLV 响应体。
支持长连接与流水线帧，响应严格按请求顺序返回。详见 [`docs/WIRE_PROTOCOL.md`](docs/WIRE_PROTOCOL.md)。

### 版本化秘密

每次 `PUT` 都会创建单调递增的新版本，默认返回唯一的活跃版本。
读取已弃用版本必须显式选择版本并同时具备 `SCOPE_DEPRECATED_OK` 权限。
已吊销版本会执行密码学擦除。详见 [`docs/STATE_MACHINE.md`](docs/STATE_MACHINE.md)。

### 安全元数据检查

`INSPECT` 与 `LIST` 只返回元数据（状态、时间戳、末四位字节、SM3 摘要、版本号），
检查操作永远不会返回明文。

### 能力模型

管理员能力可签发带范围限制的开发者能力（操作权限位图、秘密名称前缀、可选有效期）。
能力密钥为 32 字节随机数，以主密钥派生的包裹密钥加密保存，每个请求都使用 HMAC-SM3 认证，
具备重放保护，并支持吊销与轮换。详见 [`docs/KEYS_AND_CAPABILITIES.md`](docs/KEYS_AND_CAPABILITIES.md)。

### 主密钥隔离

口令派生出的密钥层级分别用于包裹每个版本的数据加密密钥（`K_wrap`）、
认证存储文件（`K_meta`）以及串联审计日志（`K_audit`）。
主密钥从不传输，不作为批量明文导出密钥使用，并在派生子密钥后立即清零。

### SM3 键值摘要

每个已存储的秘密版本都会记录 `SM3(hex(name) : hex(value))` 作为稳定的摘要元数据。
详见 [`docs/STORE_FORMAT.md`](docs/STORE_FORMAT.md)。

### 加密与内存清零

每个版本生成随机 256 位 DEK，使用带元数据 AAD 的 AES-256-GCM 加密；DEK 由 `K_wrap` 包裹；
口令通过 PBKDF2-HMAC-SM3 拉伸，并与存储的随机盐和加密保存的随机 pepper 混合。
核心对密钥、明文临时缓冲区、请求帧与响应缓冲区执行显式 `secure_zero` 擦除。

### 回复前不可变审计

每个允许或拒绝的请求都会追加到带哈希链和 HMAC 认证的审计日志，并在发送任何回复字节前执行 `fsync`。
审计失败时立即停机保护。详见 [`docs/AUDIT_PIPELINE.md`](docs/AUDIT_PIPELINE.md)。

---

## 仓库布局

```text
src/common/            共享 Darwin 常量（sys.inc）与产品常量（nezha.inc）
src/cli/main.s         程序入口、选项分派、输出辅助与密码学自检
src/crypto/            sm3.s、kdf.s、aes.s、keys.s
src/daemon/            init.s 与 serve.s 生命周期子命令
src/net/reactor.s      Unix 套接字初始化、poll 事件循环、帧与连接状态
src/proto/             tlv.s 编解码/解析与 auth.s 能力认证
src/handlers/          request.s 调度器及秘密、能力、审计与公共处理器
src/store/             model.s、linebuf.s、write.s、parse_fields.s、parse.s
src/audit/log.s        审计记录追加、哈希链验证与读取辅助
src/sys/               util.s、data.s、globals.s
tests/test_vault.py    原始套接字集成测试与离线存储/审计检查
tests/check_docs.py    中文文档存在性与相对链接检查
tools/nezha-admin/     可选 Go 原始帧调用工具（非核心，不提供 SDK）
.github/workflows/     GitHub Actions 持续集成配置
.gitlab-ci.yml         GitLab CI 配置
docs/                  架构、协议、状态机、密钥、审计与存储格式文档
```

## 可选 Go 调用工具

`tools/nezha-admin` 是一个小型 Go 程序，内部自带 SM3/HMAC-SM3 实现，通过 Unix 套接字发送原始 `NZV1` 帧。
它只属于调用工具层；核心从不依赖 Go，也不会安装任何 SDK。

```sh
make go-tool
./build/nezha-admin --socket nezha.sock --admin-id <id> --admin-key <64hex> get --name api_key
```

## 限制（核心编译期配置）

| 项目 | 上限 |
| --- | --- |
| 秘密值长度 | 4096 字节 |
| 秘密名称 / 前缀 / 开发者标识 | 64 / 64 / 31 字节（`[a-z0-9_-]`） |
| 存储秘密数量 | 64 |
| 每个秘密的版本数 | 8（v1..v8） |
| 存储能力数量 | 128 |
| 请求/响应帧大小 | 8192 字节 |
| 并发连接数 | 4096（单进程 poll 事件循环） |
| 审计尾部单页条数 | 32 条记录 |
| PBKDF2 迭代次数 | 可配置 1..5,000,000（默认 100,000） |
| 认证时间戳窗口 | ±300 秒 |
| 重放缓存 | 每进程 1024 个随机数 |

---

## 文档

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — 机器核心结构、生命周期、内存模型、密码核心、提交流水线、扩展性与威胁模型。
- [`docs/WIRE_PROTOCOL.md`](docs/WIRE_PROTOCOL.md) — 完整二进制协议规范。
- [`docs/STATE_MACHINE.md`](docs/STATE_MACHINE.md) — 版本状态、状态转换、不变量与错误语义。
- [`docs/KEYS_AND_CAPABILITIES.md`](docs/KEYS_AND_CAPABILITIES.md) — 口令、密钥层级、AAD 标签、能力授权、权限范围与重放控制。
- [`docs/AUDIT_PIPELINE.md`](docs/AUDIT_PIPELINE.md) — 审计记录布局、哈希链构造、回复前持久化流水线与停机策略。
- [`docs/STORE_FORMAT.md`](docs/STORE_FORMAT.md) — `store.nezha` 文本格式、`key=value` 行、SM3 键值摘要、完整性密封与原子更新。
