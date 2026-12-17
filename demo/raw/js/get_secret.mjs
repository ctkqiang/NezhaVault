#!/usr/bin/env node
// NezhaVault 零依赖 Node.js (ESM) 原始二进制帧客户端示例。
// 仅使用 Node 标准库（node:net / node:crypto / node:fs），内置 SM3 与 HMAC-SM3。
//
// 用法：
//   node demo/js/get_secret.mjs testing
//   node demo/js/get_secret.mjs testing.1
//   NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> node demo/js/get_secret.mjs prod_api.1 --raw

import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const REQ_MAGIC = 0x4e5a5631;
const RESP_MAGIC = 0x4e5a5231;
const OP_SECRET_GET = 0x11;
const TAG_NAME = 0x0001;
const TAG_VALUE = 0x0002;
const TAG_VERSION = 0x0003;
const FLAG_EXPLICIT_VERSION = 0x0001;

// --- SM3 & HMAC-SM3 (GB/T 32905-2016) ---
const rotl = (x, n) => (((x << (n & 31)) | (x >>> (32 - (n & 31)))) >>> 0);
const p0 = (x) => (x ^ rotl(x, 9) ^ rotl(x, 17)) >>> 0;
const p1 = (x) => (x ^ rotl(x, 15) ^ rotl(x, 23)) >>> 0;

function sm3(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const h = new Uint32Array([
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
    0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e,
  ]);
  const bitLen = BigInt(buf.length) * 8n;
  const padLen = ((56 - ((buf.length + 1) % 64)) + 64) % 64;
  const msg = Buffer.alloc(buf.length + 1 + padLen + 8);
  buf.copy(msg, 0);
  msg[buf.length] = 0x80;
  msg.writeBigUInt64BE(bitLen, msg.length - 8);

  const w = new Uint32Array(68);
  for (let off = 0; off < msg.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = msg.readUInt32BE(off + i * 4);
    for (let j = 16; j < 68; j++) {
      w[j] = (p1((w[j - 16] ^ w[j - 9] ^ rotl(w[j - 3], 15)) >>> 0) ^
        rotl(w[j - 13], 7) ^ w[j - 6]) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let j = 0; j < 64; j++) {
      const tj = j < 16 ? 0x79cc4519 : 0x7a879d8a;
      const ss1 = rotl((rotl(a, 12) + e + rotl(tj, j)) >>> 0, 7);
      const ss2 = (ss1 ^ rotl(a, 12)) >>> 0;
      const ff = j < 16 ? (a ^ b ^ c) >>> 0 : ((a & b) | (a & c) | (b & c)) >>> 0;
      const gg = j < 16 ? (e ^ f ^ g) >>> 0 : ((e & f) | (~e & g)) >>> 0;
      const tt1 = (ff + d + ss2 + ((w[j] ^ w[j + 4]) >>> 0)) >>> 0;
      const tt2 = (gg + hh + ss1 + w[j]) >>> 0;
      d = c;
      c = rotl(b, 9);
      b = a;
      a = tt1;
      hh = g;
      g = rotl(f, 19);
      f = e;
      e = p0(tt2);
    }
    h[0] ^= a; h[1] ^= b; h[2] ^= c; h[3] ^= d;
    h[4] ^= e; h[5] ^= f; h[6] ^= g; h[7] ^= hh;
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) out.writeUInt32BE(h[i] >>> 0, i * 4);
  return out;
}

function hmacSm3(key, data) {
  let k = Buffer.isBuffer(key) ? key : Buffer.from(key);
  if (k.length > 64) k = sm3(k);
  const ipad = Buffer.alloc(64, 0x36);
  const opad = Buffer.alloc(64, 0x5c);
  for (let i = 0; i < k.length; i++) {
    ipad[i] ^= k[i];
    opad[i] ^= k[i];
  }
  return sm3(Buffer.concat([opad, sm3(Buffer.concat([ipad, data]))]));
}

// --- 协议与配置辅助 ---
function loadEnvFile(filePath) {
  const out = {};
  if (!filePath || !fs.existsSync(filePath)) return out;
  for (const raw of fs.readFileSync(filePath, "utf8").split("\n")) {
    const line = raw.trim().replace(/^export\s+/, "");
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq < 0) continue;
    out[line.slice(0, eq).trim()] = line.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
  }
  return out;
}

function loadConfig() {
  const envFile = process.env.NEZHA_ENV || path.join(os.homedir(), ".nezha", "admin.env");
  const fileCfg = loadEnvFile(envFile);
  const pick = (k, fb = "") => process.env[k] || fileCfg[k] || fb;
  const socketPath = pick("NEZHA_SOCKET", path.join(os.homedir(), ".nezha", "nezha.sock"));
  const devId = pick("NEZHA_DEV_ID", "");
  const capId = pick("NEZHA_CAP_ID", pick("NEZHA_ADMIN_ID", ""));
  const capKeyHex = pick("NEZHA_CAP_KEY", pick("NEZHA_ADMIN_KEY", ""));
  if (!capId || !capKeyHex) {
    throw new Error("missing NEZHA_CAP_ID/NEZHA_CAP_KEY (or ~/.nezha/admin.env)");
  }
  return {
    socketPath,
    authType: devId ? 2 : 1,
    principal: devId || "admin",
    capId,
    capKey: Buffer.from(capKeyHex, "hex"),
  };
}

function tlv(tag, val) {
  const v = Buffer.isBuffer(val) ? val : Buffer.from(val);
  const b = Buffer.alloc(4 + v.length);
  b.writeUInt16BE(tag, 0);
  b.writeUInt16BE(v.length, 2);
  v.copy(b, 4);
  return b;
}

function parseKeyVersion(spec) {
  const dot = spec.lastIndexOf(".");
  if (dot < 0) return { name: spec, version: null };
  const name = spec.slice(0, dot);
  const verStr = spec.slice(dot + 1).replace(/^v/, "");
  const version = Number.parseInt(verStr, 10);
  if (!name || !Number.isInteger(version) || version <= 0) {
    throw new Error(`invalid key.version: ${spec}`);
  }
  return { name, version };
}

export function getSecret(keySpec, cfg = loadConfig()) {
  const { name, version } = parseKeyVersion(keySpec);
  const parts = [tlv(TAG_NAME, Buffer.from(name, "utf8"))];
  let flags = 0;
  if (version !== null) {
    flags = FLAG_EXPLICIT_VERSION;
    const vb = Buffer.alloc(4);
    vb.writeUInt32BE(version, 0);
    parts.push(tlv(TAG_VERSION, vb));
  }
  const body = Buffer.concat(parts);
  const principalBuf = Buffer.from(cfg.principal, "utf8");
  const capIdBuf = Buffer.from(cfg.capId, "utf8");
  const authLen = 40 + principalBuf.length + capIdBuf.length;

  const header = Buffer.alloc(48);
  header.writeUInt32BE(REQ_MAGIC, 0);
  header.writeUInt8(1, 4);
  header.writeUInt8(OP_SECRET_GET, 5);
  header.writeUInt16BE(flags, 6);
  header.writeUInt32BE(body.length, 8);
  header.writeUInt32BE(authLen, 12);
  header.writeBigUInt64BE(1n, 16);
  header.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000)), 24);
  crypto.randomBytes(16).copy(header, 32);

  const prefix = Buffer.alloc(8);
  prefix.writeUInt8(cfg.authType, 0);
  prefix.writeUInt8(1, 1);
  prefix.writeUInt16BE(principalBuf.length, 2);
  prefix.writeUInt16BE(capIdBuf.length, 4);
  prefix.writeUInt16BE(0, 6);

  const mac = hmacSm3(cfg.capKey, Buffer.concat([header, prefix, principalBuf, capIdBuf, body]));
  const frame = Buffer.concat([header, prefix, mac, principalBuf, capIdBuf, body]);

  return new Promise((resolve, reject) => {
    const sock = net.createConnection(cfg.socketPath);
    let rx = Buffer.alloc(0);
    sock.setTimeout(5000, () => {
      sock.destroy();
      reject(new Error("socket timeout"));
    });
    sock.on("error", reject);
    sock.on("connect", () => sock.write(frame));
    sock.on("data", (chunk) => {
      rx = Buffer.concat([rx, chunk]);
      if (rx.length < 32) return;
      const bodyLen = rx.readUInt32BE(8);
      if (rx.length < 32 + bodyLen) return;
      sock.end();
      if (rx.readUInt32BE(0) !== RESP_MAGIC) {
        return reject(new Error("bad response magic"));
      }
      const status = rx.readUInt8(5);
      if (status !== 0) {
        return reject(new Error(`vault error status=${status}`));
      }
      const rbody = rx.subarray(32, 32 + bodyLen);
      let off = 0;
      let val = null;
      let ver = 0;
      while (off + 4 <= rbody.length) {
        const tag = rbody.readUInt16BE(off);
        const len = rbody.readUInt16BE(off + 2);
        const slice = rbody.subarray(off + 4, off + 4 + len);
        if (tag === TAG_VALUE) val = slice;
        if (tag === TAG_VERSION && len === 4) ver = slice.readUInt32BE(0);
        off += 4 + len;
      }
      if (val === null) return reject(new Error("missing TAG_VALUE in response"));
      resolve({ value: val, version: ver });
    });
  });
}

// 直接作为命令行运行时执行
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  const args = process.argv.slice(2);
  const raw = args.includes("--raw");
  const keySpec = args.find((a) => !a.startsWith("-")) || "testing";
  try {
    const res = await getSecret(keySpec);
    if (raw) {
      process.stdout.write(res.value);
    } else {
      console.log(`[js] ${keySpec} (v${res.version}) = ${res.value.toString("utf8")}`);
    }
  } catch (err) {
    console.error(`[js] error: ${err.message}`);
    process.exit(1);
  }
}
