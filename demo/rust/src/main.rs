// NezhaVault Rust 极简读取示例（调用 nezha-admin，零依赖）。
// 用法：cargo run --manifest-path demo/rust/Cargo.toml -- testing | testing.1 [--raw]

use std::env;
use std::process::{self, Command};

fn get_secret(key: &str) -> Result<String, String> {
    let bin = env::var("NEZHA_ADMIN_BIN").unwrap_or_else(|_| "nezha-admin".into());
    let out = Command::new(bin)
        .args(["get", key, "--raw"])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let raw = args.iter().any(|a| a == "--raw");
    let key = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or("testing");
    match get_secret(key) {
        Ok(val) if raw => print!("{val}"),
        Ok(val) => println!("[rust] {key} = {val}"),
        Err(e) => {
            eprintln!("[rust] error: {e}");
            process::exit(1);
        }
    }
}
