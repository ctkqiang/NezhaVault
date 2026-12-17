#!/usr/bin/env bash
# NezhaVault Bash 脚本接入示例。
# 通过本地 build/nezha-admin（或已安装的 nezha-admin）读取最新或历史版本密钥。
#
# 用法：
#   bash demo/bash/get_secret.sh testing
#   bash demo/bash/get_secret.sh testing.1
#   NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> bash demo/bash/get_secret.sh prod_api.1 --raw

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ADMIN_BIN="${NEZHA_ADMIN_BIN:-$ROOT/build/nezha-admin}"
if [[ ! -x "$ADMIN_BIN" ]]; then
    ADMIN_BIN="$(command -v nezha-admin || true)"
fi
if [[ -z "$ADMIN_BIN" || ! -x "$ADMIN_BIN" ]]; then
    echo "[bash] error: nezha-admin not found (run: make admin)" >&2
    exit 1
fi

RAW=0
KEY_SPEC="testing"
for arg in "$@"; do
    if [[ "$arg" == "--raw" ]]; then
        RAW=1
    elif [[ "$arg" != -* ]]; then
        KEY_SPEC="$arg"
    fi
done

VAL="$("$ADMIN_BIN" get "$KEY_SPEC" --raw)"
if [[ "$RAW" -eq 1 ]]; then
    printf '%s' "$VAL"
else
    printf '[bash] %s = %s\n' "$KEY_SPEC" "$VAL"
fi
