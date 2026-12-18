#!/bin/sh
# 在临时隔离密库中一键实测所有已安装语言的客户端 Demo（共 14 种语言）。
# 默认测试 demo/ 下的极简示例（调用 nezha-admin）；传入 --raw 可测试 demo/raw/ 下的原始二进制帧示例。

set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
MODE="simple"
if [ "${1:-}" = "--raw" ]; then
    MODE="raw"
fi

if [ ! -x "$ROOT/build/nezha-vault" ] || [ ! -x "$ROOT/build/nezha-admin" ] || [ ! -x "$ROOT/build/nezha" ]; then
    make -C "$ROOT" build
fi

NEZHA_CLI="$ROOT/build/nezha"

TMP="$(mktemp -d)"
cleanup() {
    NEZHA_HOME="$TMP" "$NEZHA_CLI" stop >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap cleanup EXIT

NEZHA_HOME="$TMP" NEZHA_PASSPHRASE="demo-passphrase-1234" NEZHA_ITERATIONS=1000 \
    "$NEZHA_CLI" init >/dev/null
NEZHA_HOME="$TMP" NEZHA_PASSPHRASE="demo-passphrase-1234" \
    "$NEZHA_CLI" start >/dev/null
NEZHA_HOME="$TMP" "$NEZHA_CLI" put testing "old-secret-v1" >/dev/null
NEZHA_HOME="$TMP" "$NEZHA_CLI" put testing "new-secret-v2" >/dev/null

cap_out="$(NEZHA_HOME="$TMP" "$NEZHA_CLI" cap-issue dev_demo read,deprecated_ok testing)"
cap_id="$(printf '%s\n' "$cap_out" | sed -n 's/^cap_id=//p')"
cap_key="$(printf '%s\n' "$cap_out" | sed -n 's/^cap_key=//p')"

DIR="$ROOT/demo"
if [ "$MODE" = "raw" ]; then
    DIR="$ROOT/demo/raw"
fi
printf '=== NezhaVault multi-language demo check (%s) ===\n' "$MODE"

run_check() {
    lang="$1"
    shift
    got_new="$(env -u NEZHA_ADMIN_ID -u NEZHA_ADMIN_KEY -u NEZHA_ENV \
        NEZHA_ADMIN_BIN="$ROOT/build/nezha-admin" \
        NEZHA_SOCKET="$TMP/nezha.sock" NEZHA_DEV_ID="dev_demo" \
        NEZHA_CAP_ID="$cap_id" NEZHA_CAP_KEY="$cap_key" \
        "$@" testing --raw)"
    got_old="$(env -u NEZHA_ADMIN_ID -u NEZHA_ADMIN_KEY -u NEZHA_ENV \
        NEZHA_ADMIN_BIN="$ROOT/build/nezha-admin" \
        NEZHA_SOCKET="$TMP/nezha.sock" NEZHA_DEV_ID="dev_demo" \
        NEZHA_CAP_ID="$cap_id" NEZHA_CAP_KEY="$cap_key" \
        "$@" testing.1 --raw)"
    if [ "$got_new" != "new-secret-v2" ] || [ "$got_old" != "old-secret-v1" ]; then
        printf 'FAIL %-7s  got testing=%s testing.1=%s\n' "$lang" "$got_new" "$got_old" >&2
        exit 1
    fi
    printf 'PASS %-7s  testing=%s  |  testing.1=%s\n' "$lang" "$got_new" "$got_old"
}

if [ "$MODE" = "simple" ]; then
    if command -v bash >/dev/null 2>&1; then
        run_check "bash" bash "$ROOT/demo/bash/get_secret.sh"
    else
        printf 'SKIP %-7s  (bash 未安装)\n' "bash"
    fi
fi

if command -v cc >/dev/null 2>&1; then
    cc -O2 "$DIR/c/get_secret.c" -o "$TMP/nezha-demo-c"
    run_check "c" "$TMP/nezha-demo-c"
else
    printf 'SKIP %-7s  (cc 未安装)\n' "c"
fi

if command -v c++ >/dev/null 2>&1; then
    c++ -std=c++17 -O2 "$DIR/cpp/get_secret.cc" -o "$TMP/nezha-demo-cpp"
    run_check "cpp" "$TMP/nezha-demo-cpp"
else
    printf 'SKIP %-7s  (c++ 未安装)\n' "cpp"
fi

if command -v python3 >/dev/null 2>&1; then
    run_check "python" python3 "$DIR/python/get_secret.py"
else
    printf 'SKIP %-7s  (python3 未安装)\n' "python"
fi

if command -v node >/dev/null 2>&1; then
    run_check "js" node "$DIR/js/get_secret.mjs"
else
    printf 'SKIP %-7s  (node 未安装)\n' "js"
fi

if command -v ruby >/dev/null 2>&1; then
    run_check "ruby" ruby "$DIR/ruby/get_secret.rb"
else
    printf 'SKIP %-7s  (ruby 未安装)\n' "ruby"
fi

if command -v go >/dev/null 2>&1; then
    (cd "$DIR/go" && go build -o "$TMP/nezha-demo-go" .)
    run_check "go" "$TMP/nezha-demo-go"
else
    printf 'SKIP %-7s  (go 未安装)\n' "go"
fi

if command -v dart >/dev/null 2>&1 && (dart --version >/dev/null 2>&1) 2>/dev/null; then
    run_check "dart" dart run "$DIR/dart/get_secret.dart"
else
    printf 'SKIP %-7s  (dart 未安装)\n' "dart"
fi

if command -v java >/dev/null 2>&1 && (java -version >/dev/null 2>&1) 2>/dev/null; then
    run_check "java" java "$DIR/java/GetSecret.java"
else
    printf 'SKIP %-7s  (java 未安装)\n' "java"
fi

if command -v escript >/dev/null 2>&1; then
    run_check "erlang" escript "$DIR/erlang/get_secret.escript"
else
    printf 'SKIP %-7s  (escript 未安装)\n' "erlang"
fi

if command -v scala >/dev/null 2>&1 && (scala -version >/dev/null 2>&1) 2>/dev/null; then
    run_check "scala" scala "$DIR/scala/GetSecret.scala"
else
    printf 'SKIP %-7s  (scala 未安装)\n' "scala"
fi

if command -v dotnet >/dev/null 2>&1 && (dotnet --version >/dev/null 2>&1) 2>/dev/null; then
    dotnet build -c Release -o "$TMP/dotnet-out" "$DIR/dotnet/NezhaDemo.csproj" >/dev/null
    run_check "dotnet" "$TMP/dotnet-out/NezhaDemo"
else
    printf 'SKIP %-7s  (dotnet 未安装)\n' "dotnet"
fi

if command -v fpc >/dev/null 2>&1; then
    fpc -O2 -FU"$TMP" -o"$TMP/nezha-demo-pascal" "$DIR/pascal/get_secret.pas" >/dev/null
    run_check "pascal" "$TMP/nezha-demo-pascal"
else
    printf 'SKIP %-7s  (fpc 未安装)\n' "pascal"
fi

if command -v rustc >/dev/null 2>&1 && (rustc --version >/dev/null 2>&1) 2>/dev/null; then
    rustc -O "$DIR/rust/src/main.rs" -o "$TMP/nezha-demo-rust"
    run_check "rust" "$TMP/nezha-demo-rust"
else
    printf 'SKIP %-7s  (rustc 未安装或本地工具链异常)\n' "rust"
fi
