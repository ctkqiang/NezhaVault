#!/usr/bin/env node
// NezhaVault Node.js 极简读取示例（调用 nezha-admin，零依赖）。
// 用法：node demo/js/get_secret.mjs testing | testing.1 [--raw]

import { execFileSync } from "node:child_process";

const bin = process.env.NEZHA_ADMIN_BIN || "nezha-admin";

export function getSecret(key) {
  return execFileSync(bin, ["get", key, "--raw"], { encoding: "utf8" });
}

const raw = process.argv.includes("--raw");
const key = process.argv.slice(2).find((a) => !a.startsWith("-")) || "testing";
const val = getSecret(key);
process.stdout.write(raw ? val : `[js] ${key} = ${val}\n`);
