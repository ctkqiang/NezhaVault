#!/usr/bin/env python3
"""NezhaVault Python 极简读取示例（调用 nezha-admin，零依赖）。
用法：python3 demo/python/get_secret.py testing | testing.1 [--raw]
"""

import os
import subprocess
import sys

BIN = os.environ.get("NEZHA_ADMIN_BIN", "nezha-admin")


def get_secret(key: str) -> str:
    return subprocess.check_output([BIN, "get", key, "--raw"], text=True)


if __name__ == "__main__":
    raw = "--raw" in sys.argv[1:]
    key = next((a for a in sys.argv[1:] if not a.startswith("-")), "testing")
    val = get_secret(key)
    sys.stdout.write(val if raw else f"[python] {key} = {val}\n")
