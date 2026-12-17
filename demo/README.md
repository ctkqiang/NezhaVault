# 多语言零依赖接入示例（`demo/`）

> 无需安装任何 SDK、npm 包、pub 包、gem、NuGet 包、Maven 依赖或 Cargo crate —— 所有示例仅使用各自语言标准库，通过 Unix 域套接字直连哪吒密库（`NZV1` 原始二进制帧 + 内置 SM3 / HMAC-SM3）。

所有示例统一支持：

- **读取最新活跃版本**：`testing`
- **读取指定历史版本（`key.version`）**：`testing.1`、`testing.2`、`testing.3`（适合多个项目共用同一密钥名，同时使用旧值与新值）
- **最小权限开发者能力认证**：通过环境变量 `NEZHA_SOCKET`、`NEZHA_DEV_ID`、`NEZHA_CAP_ID`、`NEZHA_CAP_KEY`；若未显式设置，本地开发时自动回退读取 `~/.nezha/admin.env`

## 1. 为不同项目的开发者签发能力凭据

```sh
# 写入同一密钥的旧值（v1）与新值（v2）
./nezha put testing "old-secret-v1"
./nezha put testing "new-secret-v2"

# 查看新旧全部版本（脱敏表格）
./nezha all

# 项目 B（仅需最新活跃值）：签发 read 权限
./nezha cap-issue project_b read testing

# 项目 A（仍需读取旧值 testing.1）：签发 read,deprecated_ok 权限
./nezha cap-issue project_a read,deprecated_ok testing
```

把输出中的 `cap_id` 与 `cap_key` 注入对应项目的环境变量即可：

```sh
export NEZHA_SOCKET="$HOME/.nezha/nezha.sock"
export NEZHA_DEV_ID="project_a"
export NEZHA_CAP_ID="<16位cap_id>"
export NEZHA_CAP_KEY="<64位cap_key>"
```

## 2. 全部 14 种语言运行示例

| 语言 | 示例文件 | 读取最新值（`testing`） | 读取旧值（`testing.1`） |
| --- | --- | --- | --- |
| Bash | [`demo/bash/get_secret.sh`](bash/get_secret.sh) | `bash demo/bash/get_secret.sh testing` | `bash demo/bash/get_secret.sh testing.1` |
| C | [`demo/c/get_secret.c`](c/get_secret.c) | `cc -O2 demo/c/get_secret.c -o /tmp/nz && /tmp/nz testing` | `/tmp/nz testing.1` |
| C++ (17) | [`demo/cpp/get_secret.cpp`](cpp/get_secret.cpp) | `c++ -std=c++17 -O2 demo/cpp/get_secret.cpp -o /tmp/nzpp && /tmp/nzpp testing` | `/tmp/nzpp testing.1` |
| Dart / Flutter | [`demo/dart/get_secret.dart`](dart/get_secret.dart) | `dart run demo/dart/get_secret.dart testing` | `dart run demo/dart/get_secret.dart testing.1` |
| .NET (C# 8+) | [`demo/dotnet/Program.cs`](dotnet/Program.cs) | `dotnet run --project demo/dotnet -- testing` | `dotnet run --project demo/dotnet -- testing.1` |
| Erlang / OTP | [`demo/erlang/get_secret.escript`](erlang/get_secret.escript) | `escript demo/erlang/get_secret.escript testing` | `escript demo/erlang/get_secret.escript testing.1` |
| Go | [`demo/go/main.go`](go/main.go) | `go run ./demo/go testing` | `go run ./demo/go testing.1` |
| Java (16+) | [`demo/java/GetSecret.java`](java/GetSecret.java) | `java demo/java/GetSecret.java testing` | `java demo/java/GetSecret.java testing.1` |
| JavaScript (Node.js) | [`demo/js/get_secret.mjs`](js/get_secret.mjs) | `node demo/js/get_secret.mjs testing` | `node demo/js/get_secret.mjs testing.1` |
| Pascal (FPC) | [`demo/pascal/get_secret.pas`](pascal/get_secret.pas) | `fpc -O2 demo/pascal/get_secret.pas -o/tmp/nzp && /tmp/nzp testing` | `/tmp/nzp testing.1` |
| Python 3 | [`demo/python/get_secret.py`](python/get_secret.py) | `python3 demo/python/get_secret.py testing` | `python3 demo/python/get_secret.py testing.1` |
| Ruby | [`demo/ruby/get_secret.rb`](ruby/get_secret.rb) | `ruby demo/ruby/get_secret.rb testing` | `ruby demo/ruby/get_secret.rb testing.1` |
| Rust | [`demo/rust/src/main.rs`](rust/src/main.rs) | `cargo run --manifest-path demo/rust/Cargo.toml -- testing` | `cargo run --manifest-path demo/rust/Cargo.toml -- testing.1` |
| Scala 3 | [`demo/scala/GetSecret.scala`](scala/GetSecret.scala) | `scala demo/scala/GetSecret.scala testing` | `scala demo/scala/GetSecret.scala testing.1` |

所有示例均支持 `--raw` 参数直接输出原始字节，不附加额外前缀或换行。

## 3. 一键端到端实测全部已安装语言

```sh
sh demo/run_all.sh
```

脚本会在临时隔离目录中自动初始化密库、写入 `testing` v1/v2、签发 `dev_demo` 开发者能力，并依次用已安装的运行时校验同时读取 `testing` 与 `testing.1`。
