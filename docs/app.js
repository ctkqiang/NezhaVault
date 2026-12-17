// 哪吒密库 (NezhaVault) 文档站交互脚本（纯原生 JS，零外部依赖）。
// 提供魔丸/灵珠双极主题切换、滚动进度条、14 语言极简代码切换、一键复制与测试分类筛选。

(() => {
  const html = document.documentElement;
  const themeBtn = document.getElementById("theme-toggle");
  const themeLabel = document.getElementById("theme-label");
  const themeMeta = document.querySelector('meta[name="theme-color"]');

  function applyTheme(mode) {
    const isLight = mode === "light";
    html.classList.toggle("light", isLight);
    html.classList.toggle("dark", !isLight);
    if (themeLabel) {
      themeLabel.textContent = isLight ? "灵珠 · 宣纸" : "魔丸 · 玄墨";
    }
    if (themeMeta) {
      themeMeta.setAttribute("content", isLight ? "#F6F1E7" : "#09080A");
    }
    try {
      localStorage.setItem("nezha-docs-theme", mode);
    } catch (_) {}
  }

  let saved = "dark";
  try {
    saved = localStorage.getItem("nezha-docs-theme") || "dark";
  } catch (_) {}
  applyTheme(saved);

  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      applyTheme(html.classList.contains("light") ? "dark" : "light");
    });
  }

  // 顶部导航滚动吸顶 + 进度细线 + 当前章节高亮
  const navbar = document.getElementById("navbar");
  const progress = document.getElementById("scroll-progress");
  const navLinks = Array.from(document.querySelectorAll(".nav-link[href^='#']"));
  const sections = navLinks
    .map((a) => document.querySelector(a.getAttribute("href")))
    .filter(Boolean);

  function onScroll() {
    const y = window.scrollY;
    if (navbar) navbar.classList.toggle("scrolled", y > 20);
    if (progress) {
      const max = document.documentElement.scrollHeight - window.innerHeight;
      const pct = max > 0 ? Math.min(100, Math.max(0, (y / max) * 100)) : 0;
      progress.style.width = `${pct}%`;
    }
    let current = sections[0]?.id || "";
    for (const sec of sections) {
      if (sec.getBoundingClientRect().top <= 140) current = sec.id;
    }
    for (const link of navLinks) {
      link.classList.toggle("active", link.getAttribute("href") === `#${current}`);
    }
  }
  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  // 滚动显现（首屏可见元素立即显现，避免长页面卡片卡在 opacity: 0）
  const reveals = Array.from(document.querySelectorAll("[data-reveal]"));
  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reduced || !("IntersectionObserver" in window)) {
    reveals.forEach((el) => el.classList.add("revealed"));
  } else {
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) {
            e.target.classList.add("revealed");
            io.unobserve(e.target);
          }
        }
      },
      { threshold: 0.04 }
    );
    for (const el of reveals) {
      if (el.getBoundingClientRect().top < window.innerHeight * 0.96) {
        el.classList.add("revealed");
      } else {
        io.observe(el);
      }
    }
  }

  // 一键复制按钮
  function bindCopy(btn, getText) {
    btn.addEventListener("click", async () => {
      const text = getText();
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = "已复制 ✓";
        setTimeout(() => (btn.textContent = orig), 1400);
      } catch (_) {
        btn.textContent = "复制失败";
        setTimeout(() => (btn.textContent = "复制"), 1400);
      }
    });
  }

  document.querySelectorAll(".copy-btn[data-copy-target]").forEach((btn) => {
    const target = document.getElementById(btn.getAttribute("data-copy-target"));
    if (target) bindCopy(btn, () => target.textContent.trim());
  });

  // 14 种语言极简接入代码数据
  const LANGS = {
    js: {
      title: "JavaScript (Node.js) · demo/js/get_secret.mjs",
      run: "node demo/js/get_secret.mjs testing.1",
      rawPath: "../demo/raw/js/get_secret.mjs",
      code: `import { execFileSync } from "node:child_process";

const bin = process.env.NEZHA_ADMIN_BIN || "nezha-admin";
export const getSecret = (key) =>
  execFileSync(bin, ["get", key, "--raw"], { encoding: "utf8" });

// 最新版本 vs 旧版本（同密钥名不同版本）
const latest = getSecret("testing");
const legacy = getSecret("testing.1");`,
    },
    python: {
      title: "Python 3 · demo/python/get_secret.py",
      run: "python3 demo/python/get_secret.py testing.1",
      rawPath: "../demo/raw/python/get_secret.py",
      code: `import os, subprocess

BIN = os.environ.get("NEZHA_ADMIN_BIN", "nezha-admin")

def get_secret(key: str) -> str:
    return subprocess.check_output([BIN, "get", key, "--raw"], text=True)

latest = get_secret("testing")
legacy = get_secret("testing.1")`,
    },
    dart: {
      title: "Dart / Flutter · demo/dart/get_secret.dart",
      run: "dart run demo/dart/get_secret.dart testing.1",
      rawPath: "../demo/raw/dart/get_secret.dart",
      code: `import 'dart:io';

final _bin = Platform.environment['NEZHA_ADMIN_BIN'] ?? 'nezha-admin';

Future<String> getSecret(String key) async {
  final res = await Process.run(_bin, ['get', key, '--raw']);
  if (res.exitCode != 0) throw StateError('\${res.stderr}'.trim());
  return res.stdout as String;
}`,
    },
    ruby: {
      title: "Ruby · demo/ruby/get_secret.rb",
      run: "ruby demo/ruby/get_secret.rb testing.1",
      rawPath: "../demo/raw/ruby/get_secret.rb",
      code: `BIN = ENV.fetch("NEZHA_ADMIN_BIN", "nezha-admin")

def get_secret(key)
  out = IO.popen([BIN, "get", key, "--raw"], &:read)
  raise "nezha-admin failed" unless $?.success?
  out
end

latest = get_secret("testing")
legacy = get_secret("testing.1")`,
    },
    go: {
      title: "Go · demo/go/main.go",
      run: "go run ./demo/go testing.1",
      rawPath: "../demo/raw/go/main.go",
      code: `func getSecret(key string) (string, error) {
    bin := os.Getenv("NEZHA_ADMIN_BIN")
    if bin == "" {
        bin = "nezha-admin"
    }
    out, err := exec.Command(bin, "get", key, "--raw").Output()
    return string(out), err
}`,
    },
    rust: {
      title: "Rust · demo/rust/src/main.rs",
      run: "cargo run --manifest-path demo/rust/Cargo.toml -- testing.1",
      rawPath: "../demo/raw/rust/src/main.rs",
      code: `fn get_secret(key: &str) -> Result<String, String> {
    let bin = std::env::var("NEZHA_ADMIN_BIN").unwrap_or_else(|_| "nezha-admin".into());
    let out = std::process::Command::new(bin)
        .args(["get", key, "--raw"])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}`,
    },
    java: {
      title: "Java · demo/java/GetSecret.java",
      run: "java demo/java/GetSecret.java testing.1",
      rawPath: "../demo/raw/java/GetSecret.java",
      code: `public static String getSecret(String key) throws Exception {
    String bin = System.getenv("NEZHA_ADMIN_BIN");
    if (bin == null || bin.isEmpty()) bin = "nezha-admin";
    Process p = new ProcessBuilder(bin, "get", key, "--raw").start();
    byte[] out = p.getInputStream().readAllBytes();
    if (p.waitFor() != 0) throw new RuntimeException("nezha-admin failed");
    return new String(out, StandardCharsets.UTF_8);
}`,
    },
    c: {
      title: "C (C11) · demo/c/get_secret.c",
      run: "cc -O2 demo/c/get_secret.c -o /tmp/nz && /tmp/nz testing.1",
      rawPath: "../demo/raw/c/get_secret.c",
      code: `// 无 shell 注入：fork + pipe + execlp(bin, bin, "get", key, "--raw", NULL)
int pfd[2]; pipe(pfd);
if (fork() == 0) {
    dup2(pfd[1], STDOUT_FILENO);
    close(pfd[0]); close(pfd[1]);
    execlp(bin, bin, "get", key, "--raw", (char *)NULL);
    _exit(127);
}`,
    },
    cpp: {
      title: "C++17 · demo/cpp/get_secret.cpp",
      run: "c++ -std=c++17 -O2 demo/cpp/get_secret.cpp -o /tmp/nzpp && /tmp/nzpp testing.1",
      rawPath: "../demo/raw/cpp/get_secret.cpp",
      code: `// 见 demo/cpp/get_secret.cpp（fork + pipe + execlp 安全参数传递）
std::string latest = get_secret("testing");
std::string legacy = get_secret("testing.1");`,
    },
    bash: {
      title: "Bash · demo/bash/get_secret.sh",
      run: "bash demo/bash/get_secret.sh testing.1",
      rawPath: "../demo/bash/get_secret.sh",
      code: `export API_KEY="$(nezha-admin get testing --raw)"
export LEGACY_KEY="$(nezha-admin get testing.1 --raw)"`,
    },
    erlang: {
      title: "Erlang / OTP · demo/erlang/get_secret.escript",
      run: "escript demo/erlang/get_secret.escript testing.1",
      rawPath: "../demo/raw/erlang/get_secret.escript",
      code: `Port = open_port({spawn_executable, Bin},
                 [{args, ["get", Key, "--raw"]}, binary, exit_status, eof]),
{0, SecretBin} = collect(Port, <<>>).`,
    },
    scala: {
      title: "Scala 3 · demo/scala/GetSecret.scala",
      run: "scala demo/scala/GetSecret.scala testing.1",
      rawPath: "../demo/raw/scala/GetSecret.scala",
      code: `def getSecret(key: String): String =
  val bin = Option(System.getenv("NEZHA_ADMIN_BIN")).filter(_.nonEmpty).getOrElse("nezha-admin")
  val p = ProcessBuilder(bin, "get", key, "--raw").start()
  val out = p.getInputStream.readAllBytes()
  if p.waitFor() != 0 then throw RuntimeException("nezha-admin failed")
  String(out, StandardCharsets.UTF_8)`,
    },
    dotnet: {
      title: ".NET 8 (C#) · demo/dotnet/Program.cs",
      run: "dotnet run --project demo/dotnet -- testing.1",
      rawPath: "../demo/raw/dotnet/Program.cs",
      code: `var psi = new ProcessStartInfo(bin) { RedirectStandardOutput = true };
psi.ArgumentList.Add("get");
psi.ArgumentList.Add(key);
psi.ArgumentList.Add("--raw");
using var proc = Process.Start(psi)!;
string val = proc.StandardOutput.ReadToEnd();
proc.WaitForExit();`,
    },
    pascal: {
      title: "Free Pascal · demo/pascal/get_secret.pas",
      run: "fpc -O2 demo/pascal/get_secret.pas -o/tmp/nzp && /tmp/nzp testing.1",
      rawPath: "../demo/raw/pascal/get_secret.pas",
      code: `uses Process, SysUtils;
var Val: string;
begin
  if not RunCommand('nezha-admin', ['get', 'testing.1', '--raw'], Val) then Halt(1);
  Write(Val);
end.`,
    },
  };

  const tabBtns = Array.from(document.querySelectorAll(".tab-btn[data-lang]"));
  const langTitle = document.getElementById("lang-title");
  const langCode = document.getElementById("lang-code");
  const langRun = document.getElementById("lang-run");
  const langCopy = document.getElementById("lang-copy");

  function selectLang(key) {
    const item = LANGS[key];
    if (!item) return;
    tabBtns.forEach((b) => b.classList.toggle("active", b.dataset.lang === key));
    if (langTitle) langTitle.textContent = item.title;
    if (langCode) langCode.textContent = item.code;
    if (langRun) langRun.textContent = item.run;
  }

  tabBtns.forEach((b) => b.addEventListener("click", () => selectLang(b.dataset.lang)));
  if (langCopy && langCode) bindCopy(langCopy, () => langCode.textContent);
  selectLang("js");

  // 测试矩阵分类筛选
  const filterBtns = Array.from(document.querySelectorAll(".pill[data-filter]"));
  const testRows = Array.from(document.querySelectorAll("tr[data-cat]"));
  const testCount = document.getElementById("test-filter-count");

  filterBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const cat = btn.dataset.filter;
      filterBtns.forEach((b) => b.classList.toggle("active", b === btn));
      let visible = 0;
      for (const row of testRows) {
        const show = cat === "all" || row.dataset.cat === cat;
        row.style.display = show ? "" : "none";
        if (show) visible++;
      }
      if (testCount) testCount.textContent = `显示 ${visible} / ${testRows.length} 项测试`;
    });
  });
})();
