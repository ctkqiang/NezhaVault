<p align="center">
  <img src="docs/assets/logo.svg" alt="哪吒密库 NezhaVault" width="880">
</p>

<p align="center">
  自托管、零 GUI 的秘密仓库引擎，AArch64 汇编核心，直接使用原始二进制帧通信。
</p>

<p align="center">
  <a href="https://github.com/ctkqiang/NezhaVault/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ctkqiang/NezhaVault/ci.yml?branch=main&amp;label=GitHub%20CI&amp;logo=github&amp;style=flat" alt="GitHub CI"></a>
  <a href="https://gitlab.com/ctkqiang/NezhaVault/-/pipelines"><img src="https://img.shields.io/gitlab/pipeline-status/ctkqiang/NezhaVault?branch=main&amp;label=GitLab%20CI&amp;logo=gitlab&amp;style=flat" alt="GitLab CI"></a>
  <a href="https://www.ctkqiang.xin/NezhaVault/"><img src="https://img.shields.io/badge/Docs-GitHub%20Pages-C8232C?logo=github&amp;style=flat" alt="GitHub Pages"></a>
  <a href="https://ctkqiang.gitlab.io/NezhaVault/"><img src="https://img.shields.io/badge/Docs-GitLab%20Pages-D4A359?logo=gitlab&amp;style=flat" alt="GitLab Pages"></a>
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
- **回复前持久化审计**：允许与拒绝的每个请求都会先写入哈希链审计日志并执行 `F_FULLFSYNC` 落盘，再发送任何回复字节。
- **全文件加密存储（`NZS2`）**：磁盘状态保存为 `store.nezha` 全文件 AES-256-GCM 密封容器，4096 字节分桶填充，无任何明文元数据（密钥名、开发者 ID、时间戳、`last4` 等全部密文不可见），并通过 `F_FULLFSYNC` + 父目录 `fsync` + `mlock()` 保障生产级抗掉电与防换出；向下兼容自动升级旧版 v1 存储。
- **无 SDK**：协议是固定长度头部加 TLV 载荷，任何能打开 Unix 套接字的程序都可以直接构造请求帧。

> ⚠️ `init` 输出的 `admin_cap_key` 只在初始化时出现一次，请按秘密妥善离线保存。
> 口令输入、`store.nezha` 与 `store.nezha.audit` 都需要按敏感资产保护。

---

## 安装（`brew` / `apt` / `pkg` / `choco`）

推送 `v*` 标签后，GitHub Actions 与 GitLab CI/CD 会自动构建并发布多平台安装包（`nezha`、`nezha-admin` 及 Apple Silicon 完整 `nezha-vault` 汇编核心）：

### macOS / Linux（Homebrew）

```sh
# 方式 1：直接通过 Release 发布的 Formula 安装（自动匹配 Apple Silicon 完整套件 / Intel / Linux）
brew install --formula https://github.com/ctkqiang/NezhaVault/releases/latest/download/nezhavault.rb

# 方式 2：配置 Homebrew Tap 后安装
brew tap ctkqiang/tap
brew install nezhavault
```

### Debian / Ubuntu（`apt`）

```sh
# amd64（ARM64 请替换为 _arm64.deb；将 VERSION 替换为最新版本号，如 1.0.0）
VERSION=1.0.0
curl -LO "https://github.com/ctkqiang/NezhaVault/releases/download/v${VERSION}/nezhavault_${VERSION}_amd64.deb"
sudo apt install "./nezhavault_${VERSION}_amd64.deb"
```

### macOS 原生安装包（`.pkg`）与 FreeBSD（`pkg`）

```sh
# macOS (Apple Silicon .pkg，安装 nezha / nezha-vault / nezha-admin 到 /usr/local/bin)
VERSION=1.0.0
curl -LO "https://github.com/ctkqiang/NezhaVault/releases/download/v${VERSION}/nezhavault-v${VERSION}-darwin-arm64.pkg"
sudo installer -pkg "nezhavault-v${VERSION}-darwin-arm64.pkg" -target /

# FreeBSD (pkg，ARM64 请替换为 freebsd-arm64.pkg)
fetch "https://github.com/ctkqiang/NezhaVault/releases/download/v${VERSION}/nezhavault-${VERSION}-freebsd-amd64.pkg"
sudo pkg add "nezhavault-${VERSION}-freebsd-amd64.pkg"
```

### Windows（Chocolatey `choco`）

```powershell
# 从 Chocolatey 社区源安装（配置 CHOCO_API_KEY 发布后可用）
choco install nezhavault -y

# 或直接下载 GitHub / GitLab Release 中的 .nupkg 本地安装
$ver = "1.0.0"
curl.exe -LO "https://github.com/ctkqiang/NezhaVault/releases/download/v$ver/nezhavault.$ver.nupkg"
choco install nezhavault -s . -y
```

### 从源码构建安装（Apple Silicon macOS）

```sh
make build && make install   # 安装 nezha / nezha-vault / nezha-admin 到 ~/.local/bin
```

---

## 快速开始（3 步上手）

安装完成后（或源码构建后使用 `./build/nezha`），仅需 3 步即可运行密库：

```sh
# 1. 初始化密库并在后台启动服务（凭据自动以 0600 保存到 ~/.nezha/admin.env）
nezha init
nezha start

# 2. 写入、总览（脱敏表格）、读取与签发开发者能力
nezha put api_key "sk-live-1234"
nezha all
nezha get api_key
nezha cap-issue worker1 read,inspect,list prod_

# 3. 审计验证与停止服务
nezha audit
nezha stop
```

所有数据默认存放在 `~/.nezha/`（可通过 `NEZHA_HOME` 指定目录）。

---

## 如何写入与获取密钥值

### 1. 写入与更新密钥

> 命名规则：密钥名称、前缀与开发者标识仅允许小写字母、数字、下划线与连字符（`[a-z0-9_-]`，最长 64 字节，不可包含 `.` 或大写字母）。

```sh
# 写入新密钥（生成 v1）
nezha put api_key "sk-live-123456"

# 再次写入同名密钥会自动生成 v2 并设为活跃版本，旧版本保留为 deprecated
nezha put api_key "sk-live-999999"

# 可选：乐观锁写入（仅当当前最高版本为 2 时才允许写入 v3）
nezha put api_key "sk-live-v3" --cas 2
```

### 2. 一键查看所有密钥（彩色脱敏表格，新旧版本同屏展示）

`nezha all` 仅调用只读元数据接口，**全程不传输、不解密明文**，默认按密钥分组同屏展示**最新版本（`★`）与所有旧版本（树形缩进）**的脱敏值（末四位掩码）、状态、版本号、更新时间与 SM3 摘要：

```sh
nezha all                 # 默认同屏展示所有密钥的新旧全部版本
nezha all prod_           # 按前缀过滤
nezha all --active        # 精简模式：每个密钥仅显示当前活跃版本
nezha all --no-color      # 关闭 ANSI 配色（管道或日志场景自动关闭）
```

<p align="center">
  <img src="docs/assets/carbon-all.svg" alt="nezha all 彩色脱敏表格视图" width="880">
</p>

### 3. 读取密钥值（支持 `key.version` 指定任意版本）

同一个密钥多次 `put` 会自动生成递增版本（`v1`、`v2`、`v3`…）。当两个项目需要共用同一个密钥名、但分别读取旧值与新值时，直接使用 **`<key>.<version>`** 即可：

```sh
# 读取当前活跃版本（默认最新版本，例如 v3）
nezha get testing

# 仅输出原始字节（不附加换行，推荐用于脚本、管道与环境变量注入）
nezha get testing --raw

# 使用 key.version 直接读取指定版本（适合多项目同时使用旧值与新值）
nezha get testing.1 --raw       # 项目 A 读取旧值 (v1)
nezha get testing.2 --raw       # 项目 B 读取 v2
nezha get testing.3 --raw       # 项目 C 读取最新值 (v3)

# 直接注入到当前 Shell 环境变量或传给应用
export API_KEY="$(nezha get testing --raw)"
export LEGACY_API_KEY="$(nezha get testing.1 --raw)"
```

> 提示：同样支持 `nezha deprecate testing.1`、`nezha activate testing.2`、`nezha revoke testing.1`、`nezha destroy testing.1`。运行 `nezha all` 默认即可同屏看到所有 `testing.1`、`testing.2`、`testing.3` 新旧版本。

### 4. 只查看元数据（不暴露明文）

```sh
nezha list                    # 列出所有密钥名称及活跃版本
nezha list prod_              # 按前缀过滤列出密钥
nezha inspect api_key         # 查看全部版本的状态、时间、末四位与 SM3 摘要（无明文）
```

### 5. 在生产应用中使用受限开发者能力读取

建议为每个应用或工作节点签发最小权限的开发者能力，而不是分发管理员密钥：

```sh
# 1) 管理员签发只读能力（仅允许访问 prod_ 开头的密钥；如需读取历史旧版本如 prod_api.1，加上 deprecated_ok）
nezha cap-issue worker1 read,inspect,list prod_
nezha cap-issue legacy_app read,deprecated_ok prod_
# 从输出中记下：
#   cap_id=<16位十六进制>
#   cap_key=<64位十六进制>（仅显示一次）

# 2) 应用侧使用该开发者能力读取密钥值（新项目读活跃版本，旧项目用 key.1 读历史版本）
nezha-admin \
  --socket ~/.nezha/nezha.sock \
  --dev worker1 \
  --cap-id <16位cap_id> \
  --cap-key <64位cap_key> \
  get prod_api_key --raw

nezha-admin \
  --socket ~/.nezha/nezha.sock \
  --dev legacy_app \
  --cap-id <legacy_cap_id> \
  --cap-key <legacy_cap_key> \
  get prod_api_key.1 --raw

# 也可以通过环境变量传递凭据（NEZHA_SOCKET / NEZHA_DEV_ID / NEZHA_CAP_ID / NEZHA_CAP_KEY）
NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<cap_id> NEZHA_CAP_KEY=<cap_key> \
  nezha-admin get prod_api_key --raw
```

### 6. 全部 `nezha` 命令速查表

| 分类 | 命令 | 说明 |
| --- | --- | --- |
| 生命周期 | `nezha init` / `start` / `stop` / `restart` / `status` | 初始化、启停与状态查看（源码仓库内还支持 `build` / `test`） |
| 秘密总览与读写 | `nezha all [prefix] [--active]` | 彩色 TUI 表格同屏查看新旧全部版本（脱敏值 + 时间戳） |
| 秘密总览与读写 | `nezha put <name> <value> [--cas N]` | 写入/轮换密钥，自动递增版本号 |
| 秘密总览与读写 | `nezha get <name>[.<ver>] [--raw]` | 读取活跃版本或用 `testing.1` 指定历史版本明文 |
| 秘密总览与读写 | `nezha list [prefix]` / `inspect <name>` | 查看纯元数据与 SM3 摘要 |
| 版本状态控制 | `nezha deprecate <name>.<ver>` / `activate <name>.<ver>` | 弃用或重新激活指定版本 |
| 密码学擦除 | `nezha revoke <name>.<ver>` / `destroy <name>[.<ver>]` | 吊销并擦除密文，或彻底销毁（省去版本销毁全部） |
| 能力管理 | `nezha cap-issue <dev> <scopes> [prefix]` | 签发开发者能力（`scopes` 支持 `read,inspect,list,write,all` 或十六进制） |
| 能力管理 | `nezha cap-list [dev]` / `cap-inspect <id>` / `cap-rotate <id>` / `cap-revoke <id>` | 列出、检查、轮换或吊销能力 |
| 审计日志 | `nezha audit` / `audit-verify` / `audit-head` / `audit-tail` | 校验哈希链完整性并查看最近审计记录 |

> 提示：即使服务停止、重启或异常被杀，已写入的密钥都已以全文件加密 `NZS2` 格式落盘在 `~/.nezha/store.nezha`，不会丢失；重新执行 `nezha start` 输入口令即可恢复读取。

---

## 多语言极简接入示例（`demo/`）

无需任何 SDK 或第三方依赖包，团队内不同技术栈的开发者只需 **3 行代码**调用 `nezha-admin get <key>[.<ver>] --raw`（先执行 `make install`，或通过 `NEZHA_ADMIN_BIN` 指定路径），同时支持 `testing`（最新活跃值）与 `testing.1` / `testing.2`（指定历史版本）：

| 语言 | 文件 | 运行示例 |
| --- | --- | --- |
| Bash | [`demo/bash/get_secret.sh`](demo/bash/get_secret.sh) | `bash demo/bash/get_secret.sh testing.1` |
| C | [`demo/c/get_secret.c`](demo/c/get_secret.c) | `cc -O2 demo/c/get_secret.c -o /tmp/nz && /tmp/nz testing.1` |
| C++ (17) | [`demo/cpp/get_secret.cc`](demo/cpp/get_secret.cc) | `c++ -std=c++17 -O2 demo/cpp/get_secret.cc -o /tmp/nzpp && /tmp/nzpp testing.1` |
| Dart / Flutter | [`demo/dart/get_secret.dart`](demo/dart/get_secret.dart) | `dart run demo/dart/get_secret.dart testing.1` |
| .NET (C#) | [`demo/dotnet/Program.cs`](demo/dotnet/Program.cs) | `dotnet run --project demo/dotnet -- testing.1` |
| Erlang / OTP | [`demo/erlang/get_secret.escript`](demo/erlang/get_secret.escript) | `escript demo/erlang/get_secret.escript testing.1` |
| Go | [`demo/go/main.go`](demo/go/main.go) | `go run ./demo/go testing.1` |
| Java | [`demo/java/GetSecret.java`](demo/java/GetSecret.java) | `java demo/java/GetSecret.java testing.1` |
| JavaScript (Node.js) | [`demo/js/get_secret.mjs`](demo/js/get_secret.mjs) | `node demo/js/get_secret.mjs testing.1` |
| Pascal (FPC) | [`demo/pascal/get_secret.pas`](demo/pascal/get_secret.pas) | `fpc -O2 demo/pascal/get_secret.pas -o/tmp/nzp && /tmp/nzp testing.1` |
| Python 3 | [`demo/python/get_secret.py`](demo/python/get_secret.py) | `python3 demo/python/get_secret.py testing.1` |
| Ruby | [`demo/ruby/get_secret.rb`](demo/ruby/get_secret.rb) | `ruby demo/ruby/get_secret.rb testing.1` |
| Rust | [`demo/rust/src/main.rs`](demo/rust/src/main.rs) | `cargo run --manifest-path demo/rust/Cargo.toml -- testing.1` |
| Scala 3 | [`demo/scala/GetSecret.scala`](demo/scala/GetSecret.scala) | `scala demo/scala/GetSecret.scala testing.1` |

运行 `sh demo/run_all.sh` 可一键实测全部已安装语言的极简示例；如需零子进程直连原始 `NZV1` 二进制协议，参见 `demo/raw/` 与 [`demo/README.md`](demo/README.md)。

<p align="center">
  <img src="docs/assets/carbon-polyglot.svg" alt="sh demo/run_all.sh 多语言接入实测" width="880">
</p>

---

## 构建与常用命令

```sh
make build      # 构建 build/nezha-vault、build/nezha-admin 与 build/nezha（默认目标，等同 make）
make demo       # 在临时目录一键演示 init/start/put/get/cap-issue/audit/stop
make vault      # 仅构建 build/nezha-vault（AArch64 汇编核心）
make admin      # 仅构建 build/nezha-admin（可选 Go 调用工具）
make cross      # 交叉编译 darwin/linux/windows/freebsd（8 平台）的 nezha-admin 到 build/dist/
make package    # 生成 .tar.gz / .zip / .deb (apt) / .pkg (macOS & FreeBSD) / .nupkg (choco) / nezhavault.rb (brew)
make install    # 安装 nezha / nezha-vault / nezha-admin 到 ~/.local/bin（支持 PREFIX=...）
make lint       # 运行文档、脚本、Python 与 Go 格式/静态检查
make test       # 运行密码学自检与原始套接字集成测试
make check      # 运行 lint + test
make clean      # 删除 build/ 目录
make info       # 显示工具链与目标配置
make help       # 查看全部构建目标
```

支持的 `make` 选项：`VERBOSE=1`、`MACOS_MIN=14.0`、`PREFIX=~/.local`、`CC=clang`。

## 测试与验证报告

完整交互式 HTML 文档与全量测试矩阵见在线文档站：**[GitHub Pages](https://www.ctkqiang.xin/NezhaVault/)** · **[GitLab Pages](https://ctkqiang.gitlab.io/NezhaVault/)**（源码位于 [`docs/index.html`](docs/index.html)，推送 `main` 时由 GitHub Actions 与 GitLab Pages 双端自动部署）。

以下为 Apple Silicon (`arm64` macOS) 实测结果汇总：

| 验证套件 | 命令 | 结果 | 覆盖重点 |
| --- | --- | --- | --- |
| 密码学自检 | `make selftest` | **PASS** (`selftest=ok`) | SM3、HMAC-SM3、PBKDF2-SM3、AES-256-GCM 向量 |
| 集成与安全测试 | `make test` (`tests/test_vault.py`) | **17 / 17 PASS** | `NZS2` 全文件加密、4KB 填充与零明文元数据、头部/密文/标签篡改、重放/鉴权/前缀隔离、审计链 `F_FULLFSYNC`、16 并发连接、64B/4KB 边界、`./nezha all` 脱敏表格、`key.version`（`testing.1`/`.2`/`.3`）、旧版 v1 自动升级 |
| 14 语言极简接入实测 | `sh demo/run_all.sh` | **10 / 10 已装运行时 PASS** | Bash、C、C++、Python、JS、Ruby、Go、Dart、Java、Erlang 全部通过受限能力 `dev_demo` 读取 `testing` 与 `testing.1`（Rust/Scala/.NET/Pascal 代码已就绪） |
| 原始协议接入实测 | `sh demo/run_all.sh --raw` | **9 / 9 已装运行时 PASS** | 零子进程 `NZV1` + SM3 直连校验全部通过 |
| 静态检查与文档校验 | `make lint` | **PASS** (`docs=ok files=7`) | Markdown 相对链接、`sh -n`、`py_compile`、`gofmt`、`go vet` |
| 跨平台 CLI 构建与演示 | `make cross && make demo` | **PASS** | 交叉编译 `darwin`/`linux` (`arm64`/`amd64`) 4 产物 + 端到端 5 步演示 |

<p align="center">
  <img src="docs/assets/carbon-test.svg" alt="make test 17/17 集成测试实测输出" width="880">
</p>

<p align="center">
  <img src="docs/assets/carbon-demo.svg" alt="make demo 5步端到端演示实测输出" width="880">
</p>

## 持续集成、双端文档站与自动发布

| 平台 | 配置文件 | 运行环境 | 自动化能力 |
| --- | --- | --- | --- |
| GitHub Actions | `.github/workflows/ci.yml`<br>`.github/workflows/pages.yml`<br>`.github/workflows/release.yml` | `macos-26`（arm64）与 `ubuntu-latest` | 汇编核心构建与 17 项集成测试、自动发布 **GitHub Pages**（`docs/`）、推送 `v*` 标签自动发布 **GitHub Release**（`.tar.gz` / `.zip` / `.deb` / macOS & FreeBSD `.pkg` / `.nupkg` / Homebrew `nezhavault.rb` / `SHA256SUMS.txt`；配置 `HOMEBREW_TAP_TOKEN` / `CHOCO_API_KEY` 可自动同步 Tap 与 Chocolatey） |
| GitLab CI | `.gitlab-ci.yml` | 默认 Linux 共享 Runner（无需特殊标签）；设置 `MACOS_RUNNER_TAG` 后启用 macOS Runner | 文档/脚本/Go 静态检查、自动发布 **GitLab Pages**（`docs/` → `public/`）、推送 `v*` 标签自动上传全套包管理器产物（`.deb` / `.pkg` / `.nupkg` / `nezhavault.rb` / 8 平台 CLI）到 Package Registry 并创建 **GitLab Release** |

双端同步发版命令：

```sh
git tag -a v1.0.0 -m "NezhaVault v1.0.0"
git push origin main v1.0.0
git push gitlab main v1.0.0
```

核心依赖 Darwin 系统调用与 ARMv8 AES 指令，因此在 GitHub Actions 上直接运行完整 arm64 macOS 测试；GitLab CI 默认使用无需特殊标签的共享 Linux Runner（不会因缺少 macOS Runner 而卡死），若仓库配置了自托管或付费 macOS Runner，只需在 GitLab **Settings → CI/CD → Variables** 添加 `MACOS_RUNNER_TAG` 即可自动启用汇编作业。

## 直接调用底层二进制（进阶）

如果不使用 `nezha` 包装脚本，也可以直接运行汇编核心 `build/nezha-vault`：

```sh
# 交互初始化（关闭回显并二次确认）
./build/nezha-vault init --store store.nezha --iterations 200000

# 或非交互初始化（从文件描述符读取口令）
printf 'correct horse battery staple\n' | \
  ./build/nezha-vault init --store store.nezha --passphrase-fd 0
```

`init` 会输出一次性管理员能力凭据（32 字节原始随机数以 64 位小写十六进制显示，作为 HMAC-SM3 密钥前需解码为原始字节）：

```text
vault=default
admin_cap_id=0123456789abcdef
admin_cap_key=<64 hex characters>
```

启动服务与密码学自检：

```sh
exec 3<passphrase.txt
./build/nezha-vault serve --store store.nezha --socket nezha.sock --passphrase-fd 3
./build/nezha-vault selftest
```

未提供 `--passphrase-fd` 时，`serve` 会在终端提示输入口令。套接字权限以 `0600` 创建，`store.nezha` 为全文件加密 `NZS2` 容器（向下兼容旧版 v1 文本存储），`store.nezha.audit` 为哈希链审计日志。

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
认证内层存储密封（`K_meta`）、加密整份 `NZS2` 磁盘存储文件（`K_store`）以及串联审计日志（`K_audit`）。
主密钥从不传输，不作为批量明文导出密钥使用，并在派生子密钥后立即清零，常驻子密钥页通过 `mlock()` 锁定在内存中。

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
scripts/nezha          极简命令行入口源码（构建时输出到 build/nezha，发布打包自动内置）
packaging/             跨平台打包脚本（Homebrew / APT .deb / macOS & FreeBSD .pkg / Chocolatey .nupkg）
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
demo/                  14 语言零依赖原始帧接入示例（Bash/C/C++/Dart/.NET/Erlang/Go/Java/JS/Pascal/Python/Ruby/Rust/Scala）
.github/workflows/     GitHub Actions 持续集成配置
.gitlab-ci.yml         GitLab CI 配置
docs/                  架构、协议、状态机、密钥、审计与存储格式文档
```

## 可选 Go 调用工具

`tools/nezha-admin` 是一个小型 Go 程序，内部自带 SM3/HMAC-SM3 实现，通过 Unix 套接字发送原始 `NZV1` 帧。
它只属于调用工具层；核心从不依赖 Go，也不会安装任何 SDK。

```sh
make go-tool
# 自动读取 ~/.nezha/admin.env，也支持环境变量或显式参数
./build/nezha-admin get api_key
./build/nezha-admin put api_key "sk-live-1234"
./build/nezha-admin cap-issue worker1 read,inspect,list prod_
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

- [`docs/index.html`](docs/index.html) — GitHub Pages 静态 HTML/CSS/JS 官方文档站（玄墨朱砂双极主题、14 语言交互切换与完整测试报告）。
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — 机器核心结构、生命周期、内存模型、密码核心、提交流水线、扩展性与威胁模型。
- [`docs/WIRE_PROTOCOL.md`](docs/WIRE_PROTOCOL.md) — 完整二进制协议规范。
- [`docs/STATE_MACHINE.md`](docs/STATE_MACHINE.md) — 版本状态、状态转换、不变量与错误语义。
- [`docs/KEYS_AND_CAPABILITIES.md`](docs/KEYS_AND_CAPABILITIES.md) — 口令、密钥层级、AAD 标签、能力授权、权限范围与重放控制。
- [`docs/AUDIT_PIPELINE.md`](docs/AUDIT_PIPELINE.md) — 审计记录布局、哈希链构造、回复前持久化流水线与停机策略。
- [`docs/STORE_FORMAT.md`](docs/STORE_FORMAT.md) — `store.nezha` 全文件加密 `NZS2` 容器、4096 字节分桶填充、内层 `key=value` 记录、SM3 键值摘要、双层完整性认证与原子持久化。

---

<div align="center">

<h2>支持</h2>

<p>如果您觉得本项目对您有帮助，欢迎请我喝杯咖啡</p>
<p><sub>您的支持是我持续维护和改进的动力</sub></p>

<br/>

<strong>微信扫码捐赠</strong><br/><br/>
<img src="https://raw.gitcode.com/ctkqiang_sr/ctkqiang_sr/raw/main/mm_reward_qrcode_1778988737577.png"
     alt="微信扫码捐赠"
     width="240"
     style="border-radius: 12px; box-shadow: 0 4px 12px rgba(0,0,0,0.15);" />

<br/>
<br/>

</div>
