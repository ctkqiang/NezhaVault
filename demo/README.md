# 多语言极简接入示例（`demo/`）

> **3 行代码接入，零 SDK、零依赖包**：所有语言直接调用 `nezha-admin get <key>[.<ver>] --raw`（先执行 `make install` 或设置 `NEZHA_ADMIN_BIN=./build/nezha-admin`）。

所有示例统一支持：

- **读取最新活跃版本**：`testing`
- **读取指定历史版本（`key.version`）**：`testing.1`、`testing.2`、`testing.3`（同一密钥名，旧项目读旧值、新项目读新值）
- **最小权限开发者能力认证**：通过环境变量 `NEZHA_SOCKET`、`NEZHA_DEV_ID`、`NEZHA_CAP_ID`、`NEZHA_CAP_KEY`；本地开发未设置时自动读取 `~/.nezha/admin.env`

## 1. 一行代码长什么样？

```js
// JavaScript (Node.js)
execFileSync("nezha-admin", ["get", "testing.1", "--raw"], { encoding: "utf8" });
```

```python
# Python
subprocess.check_output(["nezha-admin", "get", "testing.1", "--raw"], text=True)
```

```dart
// Dart / Flutter
(await Process.run('nezha-admin', ['get', 'testing.1', '--raw'])).stdout as String;
```

## 2. 全部 14 种语言极简示例

| 语言 | 极简示例（推荐） | 运行命令 |
| --- | --- | --- |
| Bash | [`demo/bash/get_secret.sh`](bash/get_secret.sh) | `bash demo/bash/get_secret.sh testing.1` |
| C | [`demo/c/get_secret.c`](c/get_secret.c) | `cc -O2 demo/c/get_secret.c -o /tmp/nz && /tmp/nz testing.1` |
| C++ (17) | [`demo/cpp/get_secret.cpp`](cpp/get_secret.cpp) | `c++ -std=c++17 -O2 demo/cpp/get_secret.cpp -o /tmp/nzpp && /tmp/nzpp testing.1` |
| Dart / Flutter | [`demo/dart/get_secret.dart`](dart/get_secret.dart) | `dart run demo/dart/get_secret.dart testing.1` |
| .NET (C#) | [`demo/dotnet/Program.cs`](dotnet/Program.cs) | `dotnet run --project demo/dotnet -- testing.1` |
| Erlang / OTP | [`demo/erlang/get_secret.escript`](erlang/get_secret.escript) | `escript demo/erlang/get_secret.escript testing.1` |
| Go | [`demo/go/main.go`](go/main.go) | `go run ./demo/go testing.1` |
| Java | [`demo/java/GetSecret.java`](java/GetSecret.java) | `java demo/java/GetSecret.java testing.1` |
| JavaScript (Node.js) | [`demo/js/get_secret.mjs`](js/get_secret.mjs) | `node demo/js/get_secret.mjs testing.1` |
| Pascal (FPC) | [`demo/pascal/get_secret.pas`](pascal/get_secret.pas) | `fpc -O2 demo/pascal/get_secret.pas -o/tmp/nzp && /tmp/nzp testing.1` |
| Python 3 | [`demo/python/get_secret.py`](python/get_secret.py) | `python3 demo/python/get_secret.py testing.1` |
| Ruby | [`demo/ruby/get_secret.rb`](ruby/get_secret.rb) | `ruby demo/ruby/get_secret.rb testing.1` |
| Rust | [`demo/rust/src/main.rs`](rust/src/main.rs) | `cargo run --manifest-path demo/rust/Cargo.toml -- testing.1` |
| Scala 3 | [`demo/scala/GetSecret.scala`](scala/GetSecret.scala) | `scala demo/scala/GetSecret.scala testing.1` |

## 3. 进阶：零子进程原始 `NZV1` 协议参考（`demo/raw/`）

如果你在超高并发（数千 QPS、长连接复用）场景下不希望启动子进程，[`demo/raw/`](raw/) 目录保留了全部 13 种语言的零依赖原始 `NZV1` 二进制帧 + SM3 / HMAC-SM3 协议参考实现。

## 4. 一键实测全部已安装语言

```sh
sh demo/run_all.sh         # 实测全部 14 种极简示例（demo/）
sh demo/run_all.sh --raw   # 实测全部 13 种原始协议示例（demo/raw/）
```
