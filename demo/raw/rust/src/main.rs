// NezhaVault 零依赖 Rust 原始二进制帧客户端示例（无任何外部 crate）。
// 仅使用 Rust std（std::os::unix::net::UnixStream），内置 SM3 与 HMAC-SM3。
//
// 用法：
//   cargo run --manifest-path demo/rust/Cargo.toml -- testing
//   cargo run --manifest-path demo/rust/Cargo.toml -- testing.1
//   NEZHA_DEV_ID=worker1 NEZHA_CAP_ID=<id> NEZHA_CAP_KEY=<hex> cargo run --manifest-path demo/rust/Cargo.toml -- prod_api.1 --raw

use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const REQ_MAGIC: u32 = 0x4E5A_5631;
const RESP_MAGIC: u32 = 0x4E5A_5231;
const OP_SECRET_GET: u8 = 0x11;
const TAG_NAME: u16 = 0x0001;
const TAG_VALUE: u16 = 0x0002;
const TAG_VERSION: u16 = 0x0003;
const FLAG_EXPLICIT_VERSION: u16 = 0x0001;

#[inline]
fn p0(x: u32) -> u32 {
    x ^ x.rotate_left(9) ^ x.rotate_left(17)
}

#[inline]
fn p1(x: u32) -> u32 {
    x ^ x.rotate_left(15) ^ x.rotate_left(23)
}

fn sm3(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x7380_166f, 0x4914_b2b9, 0x1724_42d7, 0xda8a_0600,
        0xa96f_30bc, 0x1631_38aa, 0xe38d_ee4d, 0xb0fb_0e4e,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 68];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for j in 16..68 {
            w[j] = p1(w[j - 16] ^ w[j - 9] ^ w[j - 3].rotate_left(15))
                ^ w[j - 13].rotate_left(7)
                ^ w[j - 6];
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for j in 0..64 {
            let tj: u32 = if j < 16 { 0x79cc_4519 } else { 0x7a87_9d8a };
            let ss1 = a
                .rotate_left(12)
                .wrapping_add(e)
                .wrapping_add(tj.rotate_left((j as u32) & 31))
                .rotate_left(7);
            let ss2 = ss1 ^ a.rotate_left(12);
            let (ff, gg) = if j < 16 {
                (a ^ b ^ c, e ^ f ^ g)
            } else {
                ((a & b) | (a & c) | (b & c), (e & f) | ((!e) & g))
            };
            let tt1 = ff
                .wrapping_add(d)
                .wrapping_add(ss2)
                .wrapping_add(w[j] ^ w[j + 4]);
            let tt2 = gg.wrapping_add(hh).wrapping_add(ss1).wrapping_add(w[j]);
            d = c;
            c = b.rotate_left(9);
            b = a;
            a = tt1;
            hh = g;
            g = f.rotate_left(19);
            f = e;
            e = p0(tt2);
        }
        h[0] ^= a;
        h[1] ^= b;
        h[2] ^= c;
        h[3] ^= d;
        h[4] ^= e;
        h[5] ^= f;
        h[6] ^= g;
        h[7] ^= hh;
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sm3(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sm3(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let ih = sm3(&inner);

    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&ih);
    sm3(&outer)
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex length".into());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

fn load_env_file(path: &PathBuf) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(content) = fs::read_to_string(path) else {
        return map;
    };
    for raw in content.lines() {
        let line = raw.trim().strip_prefix("export ").unwrap_or(raw.trim()).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            map.insert(k.trim().to_string(), val.to_string());
        }
    }
    map
}

struct Config {
    socket_path: String,
    auth_type: u8,
    principal: String,
    cap_id: String,
    cap_key: Vec<u8>,
}

fn load_config() -> Result<Config, String> {
    let home = env::var("HOME").unwrap_or_default();
    let env_path = env::var("NEZHA_ENV")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(&home).join(".nezha/admin.env"));
    let file_cfg = load_env_file(&env_path);
    let pick = |k: &str, fb: &str| -> String {
        if let Ok(v) = env::var(k) {
            if !v.is_empty() {
                return v;
            }
        }
        if let Some(v) = file_cfg.get(k) {
            if !v.is_empty() {
                return v.clone();
            }
        }
        fb.to_string()
    };

    let default_sock = format!("{home}/.nezha/nezha.sock");
    let socket_path = pick("NEZHA_SOCKET", &default_sock);
    let dev_id = pick("NEZHA_DEV_ID", "");
    let cap_id = pick("NEZHA_CAP_ID", &pick("NEZHA_ADMIN_ID", ""));
    let cap_key_hex = pick("NEZHA_CAP_KEY", &pick("NEZHA_ADMIN_KEY", ""));
    if cap_id.is_empty() || cap_key_hex.is_empty() {
        return Err("missing NEZHA_CAP_ID/NEZHA_CAP_KEY (or ~/.nezha/admin.env)".into());
    }
    let cap_key = hex_decode(&cap_key_hex)?;
    if cap_key.len() != 32 {
        return Err("cap key must decode to 32 bytes".into());
    }
    let (auth_type, principal) = if dev_id.is_empty() {
        (1u8, "admin".to_string())
    } else {
        (2u8, dev_id)
    };
    Ok(Config {
        socket_path,
        auth_type,
        principal,
        cap_id,
        cap_key,
    })
}

fn put_tlv(buf: &mut Vec<u8>, tag: u16, val: &[u8]) {
    buf.extend_from_slice(&tag.to_be_bytes());
    buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
    buf.extend_from_slice(val);
}

fn get_secret(key_spec: &str, cfg: &Config) -> Result<(Vec<u8>, u32), String> {
    let (name, version) = match key_spec.rsplit_once('.') {
        Some((base, suffix)) => {
            let v_str = suffix.strip_prefix('v').unwrap_or(suffix);
            let parsed: u32 = v_str
                .parse()
                .map_err(|_| format!("invalid key.version: {key_spec}"))?;
            if base.is_empty() || parsed == 0 {
                return Err(format!("invalid key.version: {key_spec}"));
            }
            (base, Some(parsed))
        }
        None => (key_spec, None),
    };

    let mut body = Vec::new();
    put_tlv(&mut body, TAG_NAME, name.as_bytes());
    let mut flags: u16 = 0;
    if let Some(ver) = version {
        flags = FLAG_EXPLICIT_VERSION;
        put_tlv(&mut body, TAG_VERSION, &ver.to_be_bytes());
    }

    let principal = cfg.principal.as_bytes();
    let cap_id = cfg.cap_id.as_bytes();
    let auth_len = (40 + principal.len() + cap_id.len()) as u32;

    let mut nonce = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut nonce))
        .map_err(|e| format!("urandom: {e}"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();

    let mut header = Vec::with_capacity(48);
    header.extend_from_slice(&REQ_MAGIC.to_be_bytes());
    header.push(1);
    header.push(OP_SECRET_GET);
    header.extend_from_slice(&flags.to_be_bytes());
    header.extend_from_slice(&(body.len() as u32).to_be_bytes());
    header.extend_from_slice(&auth_len.to_be_bytes());
    header.extend_from_slice(&1u64.to_be_bytes());
    header.extend_from_slice(&now.to_be_bytes());
    header.extend_from_slice(&nonce);

    let mut prefix = Vec::with_capacity(8);
    prefix.push(cfg.auth_type);
    prefix.push(1);
    prefix.extend_from_slice(&(principal.len() as u16).to_be_bytes());
    prefix.extend_from_slice(&(cap_id.len() as u16).to_be_bytes());
    prefix.extend_from_slice(&0u16.to_be_bytes());

    let mut transcript = Vec::with_capacity(56 + principal.len() + cap_id.len() + body.len());
    transcript.extend_from_slice(&header);
    transcript.extend_from_slice(&prefix);
    transcript.extend_from_slice(principal);
    transcript.extend_from_slice(cap_id);
    transcript.extend_from_slice(&body);
    let mac = hmac_sm3(&cfg.cap_key, &transcript);

    let mut frame = Vec::with_capacity(48 + auth_len as usize + body.len());
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&prefix);
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(principal);
    frame.extend_from_slice(cap_id);
    frame.extend_from_slice(&body);

    let mut stream = UnixStream::connect(&cfg.socket_path).map_err(|e| format!("connect: {e}"))?;
    let timeout = Some(Duration::from_secs(5));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    stream.write_all(&frame).map_err(|e| format!("write: {e}"))?;

    let mut rh = [0u8; 32];
    stream
        .read_exact(&mut rh)
        .map_err(|e| format!("read header: {e}"))?;
    if u32::from_be_bytes(rh[0..4].try_into().unwrap()) != RESP_MAGIC {
        return Err("bad response magic".into());
    }
    if rh[5] != 0 {
        return Err(format!("vault error status={}", rh[5]));
    }
    let blen = u32::from_be_bytes(rh[8..12].try_into().unwrap()) as usize;
    let mut rbody = vec![0u8; blen];
    stream
        .read_exact(&mut rbody)
        .map_err(|e| format!("read body: {e}"))?;

    let mut off = 0usize;
    let mut val: Option<Vec<u8>> = None;
    let mut got_ver: u32 = 0;
    while off + 4 <= rbody.len() {
        let tag = u16::from_be_bytes(rbody[off..off + 2].try_into().unwrap());
        let len = u16::from_be_bytes(rbody[off + 2..off + 4].try_into().unwrap()) as usize;
        let slice = &rbody[off + 4..off + 4 + len];
        if tag == TAG_VALUE {
            val = Some(slice.to_vec());
        } else if tag == TAG_VERSION && len == 4 {
            got_ver = u32::from_be_bytes(slice.try_into().unwrap());
        }
        off += 4 + len;
    }
    val.map(|v| (v, got_ver))
        .ok_or_else(|| "missing TAG_VALUE in response".into())
}

fn main() {
    let mut raw = false;
    let mut key_spec = String::from("testing");
    for arg in env::args().skip(1) {
        if arg == "--raw" {
            raw = true;
        } else if !arg.starts_with('-') {
            key_spec = arg;
        }
    }
    let cfg = match load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[rust] error: {e}");
            process::exit(1);
        }
    };
    match get_secret(&key_spec, &cfg) {
        Ok((val, ver)) => {
            if raw {
                let _ = std::io::stdout().write_all(&val);
            } else {
                println!(
                    "[rust] {} (v{}) = {}",
                    key_spec,
                    ver,
                    String::from_utf8_lossy(&val)
                );
            }
        }
        Err(e) => {
            eprintln!("[rust] error: {e}");
            process::exit(1);
        }
    }
}
