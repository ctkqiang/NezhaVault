#!/bin/sh
# 在临时隔离密库中一键实测所有已安装语言的零依赖客户端 Demo。
# 测试使用真实开发者能力（dev_demo: read,deprecated_ok, prefix=testing），
# 验证每种语言都能通过原始 NZV1 Unix 套接字同时读取最新版本（testing）与旧版本（testing.1）。

set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
if [ ! -x "$ROOT/build/nezha-vault" ] || [ ! -x "$ROOT/build/nezha-admin" ]; then
    make -C "$ROOT" build
fi

TMP="$(mktemp -d)"
cleanup() {
    NEZHA_HOME="$TMP" "$ROOT/nezha" stop >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap cleanup EXIT

NEZHA_HOME="$TMP" NEZHA_PASSPHRASE="demo-passphrase-1234" NEZHA_ITERATIONS=1000 \
    "$ROOT/nezha" init >/dev/null
NEZHA_HOME="$TMP" NEZHA_PASSPHRASE="demo-passphrase-1234" \
    "$ROOT/nezha" start >/dev/null
NEZHA_HOME="$TMP" "$ROOT/nezha" put testing "old-secret-v1" >/dev/null
NEZHA_HOME="$TMP" "$ROOT/nezha" put testing "new-secret-v2" >/dev/null

cap_out="$(NEZHA_HOME="$TMP" "$ROOT/nezha" cap-issue dev_demo read,deprecated_ok testing)"
cap_id="$(printf '%s\n' "$cap_out" | sed -n 's/^cap_id=//p')"
cap_key="$(printf '%s\n' "$cap_out" | sed -n 's/^cap_key=//p')"

run_check() {
    lang="$1"
    shift
    got_new="$(env -u NEZHA_ADMIN_ID -u NEZHA_ADMIN_KEY -u NEZHA_ENV \
        NEZHA_SOCKET="$TMP/nezha.sock" NEZHA_DEV_ID="dev_demo" \
        NEZHA_CAP_ID="$cap_id" NEZHA_CAP_KEY="$cap_key" \
        "$@" testing --raw)"
    got_old="$(env -u NEZHA_ADMIN_ID -u NEZHA_ADMIN_KEY -u NEZHA_ENV \
        NEZHA_SOCKET="$TMP/nezha.sock" NEZHA_DEV_ID="dev_demo" \
        NEZHA_CAP_ID="$cap_id" NEZHA_CAP_KEY="$cap_key" \
        "$@" testing.1 --raw)"
    if [ "$got_new" != "new-secret-v2" ] || [ "$got_old" != "old-secret-v1" ]; then
        printf 'FAIL %-5s  got testing=%s testing.1=%s\n' "$lang" "$got_new" "$got_old" >&2
        exit 1
    fi
    printf 'PASS %-5s  testing=%s  |  testing.1=%s\n' "$lang" "$got_new" "$got_old"
}

if command -v node >/dev/null 2>&1; then
    run_check "js" node "$ROOT/demo/js/get_secret.mjs"
else
    printf 'SKIP %-5s  (node 未安装)\n' "js"
fi

if command -v ruby >/dev/null 2>&1; then
    run_check "ruby" ruby "$ROOT/demo/ruby/get_secret.rb"
else
    printf 'SKIP %-5s  (ruby 未安装)\n' "ruby"
fi

if command -v go >/dev/null 2>&1; then
    (cd "$ROOT/demo/go" && go build -o "$TMP/nezha-demo-go" .)
    run_check "go" "$TMP/nezha-demo-go"
else
    printf 'SKIP %-5s  (go 未安装)\n' "go"
fi

if command -v rustc >/dev/null 2>&1 && (rustc --version >/dev/null 2>&1) 2>/dev/null; then
    rustc -O "$ROOT/demo/rust/src/main.rs" -o "$TMP/nezha-demo-rust"
    run_check "rust" "$TMP/nezha-demo-rust"
else
    printf 'SKIP %-5s  (rustc 未安装或本地工具链异常)\n' "rust"
fi

if command -v dart >/dev/null 2>&1 && (dart --version >/dev/null 2>&1) 2>/dev/null; then
    run_check "dart" dart run "$ROOT/demo/dart/get_secret.dart"
else
    printf 'SKIP %-5s  (dart 未安装)\n' "dart"
fi
