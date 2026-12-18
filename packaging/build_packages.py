#!/usr/bin/env python3
"""NezhaVault 跨平台发布打包脚本。

基于交叉编译产物与 scripts/nezha 生成全部发布包（零第三方依赖）：
  - .tar.gz（macOS arm64 完整套件 + darwin/linux/freebsd CLI）
  - .zip（Windows amd64/arm64 CLI，含 nezha-admin.exe 与 nezha.cmd）
  - .deb（Debian / Ubuntu APT 包，amd64 / arm64）
  - .pkg（FreeBSD pkg 包，amd64 / arm64；以及 macOS pkgbuild 安装包）
  - .nupkg（Windows Chocolatey 包，含校验与自动 shim）
  - nezhavault.rb（Homebrew Formula，含真实 SHA-256 校验和）
  - SHA256SUMS.txt（全部产物校验文件）
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NEZHA_SCRIPT = ROOT / "scripts" / "nezha"
README_FILE = ROOT / "README.md"
HOMEPAGE = "https://www.ctkqiang.xin/NezhaVault/"
REPO_URL = "https://github.com/ctkqiang/NezhaVault"
MAINTAINER = "ctkqiang <johnmelodymel@qq.com>"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_version(tag: str) -> str:
    v = tag.strip()
    if v.startswith(("v", "V")):
        v = v[1:]
    return v or "0.1.0"


def add_tar_bytes(
    tf: tarfile.TarFile, name: str, data: bytes, mode: int, mtime: int
) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = mode
    info.mtime = mtime
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    tf.addfile(info, io.BytesIO(data))


def build_tar_gz(out_path: Path, top_dir: str, files: list[tuple[str, bytes, int]], mtime: int) -> None:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=mtime) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for rel, data, mode in files:
                add_tar_bytes(tf, f"{top_dir}/{rel}", data, mode, mtime)
    out_path.write_bytes(buf.getvalue())


def build_zip(out_path: Path, files: list[tuple[str, bytes, int]]) -> None:
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, data, mode in files:
            zi = zipfile.ZipInfo(rel)
            zi.date_time = (2026, 1, 1, 0, 0, 0)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = ((stat.S_IFREG | mode) & 0xFFFF) << 16
            zf.writestr(zi, data)


def ar_member(name: str, data: bytes, mtime: int) -> bytes:
    header = (
        f"{name:<16}"
        f"{mtime:<12}"
        f"{0:<6}"
        f"{0:<6}"
        f"{'100644':<8}"
        f"{len(data):<10}"
        "`\n"
    ).encode("ascii")
    assert len(header) == 60
    pad = b"\n" if (len(data) % 2 == 1) else b""
    return header + data + pad


def build_deb(
    out_path: Path,
    version: str,
    arch: str,
    admin_bytes: bytes,
    nezha_bytes: bytes,
    readme_bytes: bytes,
    mtime: int,
) -> None:
    installed_kb = max(1, (len(admin_bytes) + len(nezha_bytes) + len(readme_bytes) + 1023) // 1024)
    control_text = (
        f"Package: nezhavault\n"
        f"Version: {version}\n"
        f"Section: utils\n"
        f"Priority: optional\n"
        f"Architecture: {arch}\n"
        f"Maintainer: {MAINTAINER}\n"
        f"Homepage: {HOMEPAGE}\n"
        f"Installed-Size: {installed_kb}\n"
        f"Description: NezhaVault secret vault CLI (nezha & nezha-admin)\n"
        f" Self-hosted, zero-GUI secret vault CLI communicating over raw NZV1\n"
        f" binary frames with built-in SM3 and HMAC-SM3 capability authentication.\n"
    ).encode("utf-8")

    ctrl_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=ctrl_buf, mtime=mtime) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            add_tar_bytes(tf, "./control", control_text, 0o644, mtime)
    ctrl_bytes = ctrl_buf.getvalue()

    data_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=data_buf, mtime=mtime) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            add_tar_bytes(tf, "./usr/bin/nezha", nezha_bytes, 0o755, mtime)
            add_tar_bytes(tf, "./usr/bin/nezha-admin", admin_bytes, 0o755, mtime)
            add_tar_bytes(tf, "./usr/share/doc/nezhavault/README.md", readme_bytes, 0o644, mtime)
    data_bytes = data_buf.getvalue()

    deb_bytes = (
        b"!<arch>\n"
        + ar_member("debian-binary", b"2.0\n", mtime)
        + ar_member("control.tar.gz", ctrl_bytes, mtime)
        + ar_member("data.tar.gz", data_bytes, mtime)
    )
    out_path.write_bytes(deb_bytes)


def build_freebsd_pkg(
    out_path: Path,
    version: str,
    arch: str,
    admin_bytes: bytes,
    nezha_bytes: bytes,
    readme_bytes: bytes,
    mtime: int,
) -> None:
    fbsd_arch = "amd64" if arch == "amd64" else "aarch64"
    compact_manifest = {
        "name": "nezhavault",
        "origin": "security/nezhavault",
        "version": version,
        "comment": "NezhaVault zero-SDK secret vault CLI",
        "maintainer": MAINTAINER,
        "www": HOMEPAGE,
        "abi": f"FreeBSD:*:{fbsd_arch}",
        "arch": f"freebsd:*:{fbsd_arch}",
        "prefix": "/usr/local",
        "flatsize": len(admin_bytes) + len(nezha_bytes) + len(readme_bytes),
        "desc": "Self-hosted, zero-GUI secret vault CLI (nezha & nezha-admin) with built-in SM3/HMAC-SM3.",
    }
    full_manifest = dict(compact_manifest)
    full_manifest["files"] = {
        "/usr/local/bin/nezha": f"1${sha256_bytes(nezha_bytes)}",
        "/usr/local/bin/nezha-admin": f"1${sha256_bytes(admin_bytes)}",
        "/usr/local/share/doc/nezhavault/README.md": f"1${sha256_bytes(readme_bytes)}",
    }

    with tarfile.open(out_path, mode="w:xz") as tf:
        add_tar_bytes(
            tf,
            "+COMPACT_MANIFEST",
            (json.dumps(compact_manifest, separators=(",", ":")) + "\n").encode("utf-8"),
            0o644,
            mtime,
        )
        add_tar_bytes(
            tf,
            "+MANIFEST",
            (json.dumps(full_manifest, separators=(",", ":")) + "\n").encode("utf-8"),
            0o644,
            mtime,
        )
        add_tar_bytes(tf, "/usr/local/bin/nezha", nezha_bytes, 0o755, mtime)
        add_tar_bytes(tf, "/usr/local/bin/nezha-admin", admin_bytes, 0o755, mtime)
        add_tar_bytes(tf, "/usr/local/share/doc/nezhavault/README.md", readme_bytes, 0o644, mtime)


def build_macos_pkg(
    out_path: Path,
    version: str,
    vault_bytes: bytes,
    admin_bytes: bytes,
    nezha_bytes: bytes,
) -> bool:
    pkgbuild = shutil.which("pkgbuild")
    if not pkgbuild:
        return False
    with tempfile.TemporaryDirectory(prefix="nezha-pkgroot-") as tmp:
        bindir = Path(tmp) / "usr" / "local" / "bin"
        bindir.mkdir(parents=True, exist_ok=True)
        for name, data in (
            ("nezha-vault", vault_bytes),
            ("nezha-admin", admin_bytes),
            ("nezha", nezha_bytes),
        ):
            dest = bindir / name
            dest.write_bytes(data)
            dest.chmod(0o755)
        subprocess.run(
            [
                pkgbuild,
                "--root",
                tmp,
                "--identifier",
                "com.ctkqiang.nezhavault",
                "--version",
                version,
                "--install-location",
                "/",
                str(out_path),
            ],
            check=True,
        )
    return True


def build_chocolatey_nupkg(
    out_path: Path,
    tag: str,
    version: str,
    base_url: str,
    win_amd64_name: str,
    win_amd64_sha: str,
    win_arm64_name: str,
    win_arm64_sha: str,
) -> None:
    content_types = """<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml" />
  <Default Extension="nuspec" ContentType="application/octet" />
  <Default Extension="ps1" ContentType="application/octet" />
  <Default Extension="txt" ContentType="text/plain" />
</Types>
"""
    rels = """<?xml version="1.0" encoding="utf-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Type="http://schemas.microsoft.com/packaging/2010/07/manifest" Target="/nezhavault.nuspec" Id="R1" />
</Relationships>
"""
    nuspec = f"""<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>nezhavault</id>
    <version>{version}</version>
    <title>NezhaVault (哪吒密库)</title>
    <authors>ctkqiang</authors>
    <owners>ctkqiang</owners>
    <projectUrl>{HOMEPAGE}</projectUrl>
    <projectSourceUrl>{REPO_URL}</projectSourceUrl>
    <docsUrl>{HOMEPAGE}</docsUrl>
    <bugTrackerUrl>{REPO_URL}/issues</bugTrackerUrl>
    <releaseNotes>{REPO_URL}/releases/tag/{tag}</releaseNotes>
    <tags>nezhavault vault secret cli security sm3 aes-gcm</tags>
    <summary>Self-hosted, zero-GUI secret vault CLI (nezha &amp; nezha-admin)</summary>
    <description>NezhaVault (哪吒密库) command-line client communicating over raw NZV1 binary frames with built-in SM3 / HMAC-SM3 authentication.</description>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
  </metadata>
  <files>
    <file src="tools\\**" target="tools" />
  </files>
</package>
"""
    url_amd64 = f"{base_url}/{win_amd64_name}"
    url_arm64 = f"{base_url}/{win_arm64_name}"
    install_ps1 = f"""$ErrorActionPreference = 'Stop'
$toolsDir = "$(Split-Path -Parent $MyInvocation.MyCommand.Definition)"
$isArm64 = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq [System.Runtime.InteropServices.Architecture]::Arm64

$packageArgs = @{{
  packageName    = $env:ChocolateyPackageName
  unzipLocation  = $toolsDir
  url64bit       = if ($isArm64) {{ '{url_arm64}' }} else {{ '{url_amd64}' }}
  checksum64     = if ($isArm64) {{ '{win_arm64_sha}' }} else {{ '{win_amd64_sha}' }}
  checksumType64 = 'sha256'
}}

Install-ChocolateyZipPackage @packageArgs

$adminExe = Join-Path $toolsDir 'nezha-admin.exe'
if (Test-Path $adminExe) {{
  Install-BinFile -Name 'nezha' -Path $adminExe
}}
"""
    uninstall_ps1 = """$ErrorActionPreference = 'Stop'
Uninstall-BinFile -Name 'nezha'
"""
    verification_txt = (
        f"VERIFICATION\n\n"
        f"NezhaVault {tag} official release archives:\n"
        f"  {win_amd64_name}: {url_amd64}\n"
        f"    SHA256: {win_amd64_sha}\n"
        f"  {win_arm64_name}: {url_arm64}\n"
        f"    SHA256: {win_arm64_sha}\n"
    )

    build_zip(
        out_path,
        [
            ("[Content_Types].xml", content_types.encode("utf-8"), 0o644),
            ("_rels/.rels", rels.encode("utf-8"), 0o644),
            ("nezhavault.nuspec", nuspec.encode("utf-8"), 0o644),
            ("tools/chocolateyinstall.ps1", install_ps1.encode("utf-8"), 0o644),
            ("tools/chocolateyuninstall.ps1", uninstall_ps1.encode("utf-8"), 0o644),
            ("tools/VERIFICATION.txt", verification_txt.encode("utf-8"), 0o644),
        ],
    )


def render_homebrew_formula(
    tag: str,
    version: str,
    base_url: str,
    checksums: dict[str, str],
    has_full_darwin_arm64: bool,
) -> str:
    darwin_arm_pkg = (
        f"nezha-vault-{tag}-darwin-arm64.tar.gz"
        if has_full_darwin_arm64
        else f"nezha-admin-{tag}-darwin-arm64.tar.gz"
    )
    darwin_intel_pkg = f"nezha-admin-{tag}-darwin-amd64.tar.gz"
    linux_arm_pkg = f"nezha-admin-{tag}-linux-arm64.tar.gz"
    linux_intel_pkg = f"nezha-admin-{tag}-linux-amd64.tar.gz"

    return f"""class Nezhavault < Formula
  desc "Self-hosted, zero-GUI secret vault (AArch64 assembly core + raw NZV1 CLI)"
  homepage "{HOMEPAGE}"
  version "{version}"

  on_macos do
    if Hardware::CPU.arm?
      url "{base_url}/{darwin_arm_pkg}"
      sha256 "{checksums[darwin_arm_pkg]}"
    else
      url "{base_url}/{darwin_intel_pkg}"
      sha256 "{checksums[darwin_intel_pkg]}"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "{base_url}/{linux_arm_pkg}"
      sha256 "{checksums[linux_arm_pkg]}"
    else
      url "{base_url}/{linux_intel_pkg}"
      sha256 "{checksums[linux_intel_pkg]}"
    end
  end

  def install
    bin.install "nezha"
    bin.install "nezha-admin"
    bin.install "nezha-vault" if File.exist?("nezha-vault")
  end

  test do
    assert_match "哪吒密库", shell_output("#{{bin}}/nezha --help")
    if File.exist?("#{{bin}}/nezha-vault")
      assert_match "selftest=ok", shell_output("#{{bin}}/nezha-vault selftest")
    end
  end
end
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Build NezhaVault multi-platform release packages")
    parser.add_argument("--tag", required=True, help="Release tag, e.g. v1.0.0")
    parser.add_argument("--dist-dir", default="build/dist", help="Directory with cross-compiled nezha-admin binaries")
    parser.add_argument("--out-dir", default="release-dist", help="Output directory for release artifacts")
    parser.add_argument("--vault-bin", default="", help="Optional path to macOS arm64 build/nezha-vault binary")
    parser.add_argument(
        "--base-url",
        default="",
        help="Release download base URL for Homebrew Formula & Chocolatey (defaults to GitHub Releases)",
    )
    args = parser.parse_args()

    tag = args.tag.strip()
    version = normalize_version(tag)
    base_url = args.base_url.rstrip("/") if args.base_url else f"{REPO_URL}/releases/download/{tag}"

    dist_dir = Path(args.dist_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    nezha_bytes = NEZHA_SCRIPT.read_bytes()
    readme_bytes = README_FILE.read_bytes()
    mtime = int(os.environ.get("SOURCE_DATE_EPOCH", int(time.time())))

    checksums: dict[str, str] = {}
    artifacts: list[Path] = []

    def record(path: Path) -> str:
        digest = sha256_file(path)
        checksums[path.name] = digest
        artifacts.append(path)
        return digest

    # 1. Optional macOS arm64 full suite (.tar.gz + native .pkg)
    has_full_darwin_arm64 = False
    vault_path = Path(args.vault_bin) if args.vault_bin else None
    darwin_arm_admin = dist_dir / "nezha-admin-darwin-arm64"
    if vault_path and vault_path.is_file() and darwin_arm_admin.is_file():
        vault_bytes = vault_path.read_bytes()
        admin_bytes = darwin_arm_admin.read_bytes()
        full_tar = out_dir / f"nezha-vault-{tag}-darwin-arm64.tar.gz"
        build_tar_gz(
            full_tar,
            f"nezha-vault-{tag}-darwin-arm64",
            [
                ("nezha-vault", vault_bytes, 0o755),
                ("nezha-admin", admin_bytes, 0o755),
                ("nezha", nezha_bytes, 0o755),
                ("README.md", readme_bytes, 0o644),
            ],
            mtime,
        )
        record(full_tar)
        has_full_darwin_arm64 = True

        macos_pkg = out_dir / f"nezhavault-{tag}-darwin-arm64.pkg"
        if build_macos_pkg(macos_pkg, version, vault_bytes, admin_bytes, nezha_bytes):
            record(macos_pkg)

    # 2. Unix .tar.gz CLI archives (darwin / linux / freebsd)
    for target in (
        "darwin-arm64",
        "darwin-amd64",
        "linux-arm64",
        "linux-amd64",
        "freebsd-amd64",
        "freebsd-arm64",
    ):
        bin_path = dist_dir / f"nezha-admin-{target}"
        if not bin_path.is_file():
            continue
        admin_bytes = bin_path.read_bytes()
        tar_path = out_dir / f"nezha-admin-{tag}-{target}.tar.gz"
        build_tar_gz(
            tar_path,
            f"nezha-admin-{tag}-{target}",
            [
                ("nezha-admin", admin_bytes, 0o755),
                ("nezha", nezha_bytes, 0o755),
                ("README.md", readme_bytes, 0o644),
            ],
            mtime,
        )
        record(tar_path)

    # 3. Debian / Ubuntu APT packages (.deb)
    for arch in ("amd64", "arm64"):
        bin_path = dist_dir / f"nezha-admin-linux-{arch}"
        if not bin_path.is_file():
            continue
        deb_path = out_dir / f"nezhavault_{version}_{arch}.deb"
        build_deb(deb_path, version, arch, bin_path.read_bytes(), nezha_bytes, readme_bytes, mtime)
        record(deb_path)

    # 4. FreeBSD pkg packages (.pkg)
    for arch in ("amd64", "arm64"):
        bin_path = dist_dir / f"nezha-admin-freebsd-{arch}"
        if not bin_path.is_file():
            continue
        pkg_path = out_dir / f"nezhavault-{version}-freebsd-{arch}.pkg"
        build_freebsd_pkg(pkg_path, version, arch, bin_path.read_bytes(), nezha_bytes, readme_bytes, mtime)
        record(pkg_path)

    # 5. Windows .zip archives + Chocolatey .nupkg
    win_cmd = b'@echo off\r\n"%~dp0nezha-admin.exe" %*\r\n'
    win_shas: dict[str, tuple[str, str]] = {}
    for arch in ("amd64", "arm64"):
        bin_path = dist_dir / f"nezha-admin-windows-{arch}.exe"
        if not bin_path.is_file():
            continue
        zip_name = f"nezha-admin-{tag}-windows-{arch}.zip"
        zip_path = out_dir / zip_name
        build_zip(
            zip_path,
            [
                ("nezha-admin.exe", bin_path.read_bytes(), 0o755),
                ("nezha.cmd", win_cmd, 0o755),
                ("README.md", readme_bytes, 0o644),
            ],
        )
        win_shas[arch] = (zip_name, record(zip_path))

    if "amd64" in win_shas and "arm64" in win_shas:
        nupkg_path = out_dir / f"nezhavault.{version}.nupkg"
        build_chocolatey_nupkg(
            nupkg_path,
            tag,
            version,
            base_url,
            win_shas["amd64"][0],
            win_shas["amd64"][1],
            win_shas["arm64"][0],
            win_shas["arm64"][1],
        )
        record(nupkg_path)

    # 6. Homebrew Formula (nezhavault.rb)
    required_brew = [
        f"nezha-admin-{tag}-darwin-amd64.tar.gz",
        f"nezha-admin-{tag}-linux-arm64.tar.gz",
        f"nezha-admin-{tag}-linux-amd64.tar.gz",
        (
            f"nezha-vault-{tag}-darwin-arm64.tar.gz"
            if has_full_darwin_arm64
            else f"nezha-admin-{tag}-darwin-arm64.tar.gz"
        ),
    ]
    if all(name in checksums for name in required_brew):
        formula_path = out_dir / "nezhavault.rb"
        formula_path.write_text(
            render_homebrew_formula(tag, version, base_url, checksums, has_full_darwin_arm64),
            encoding="utf-8",
        )
        record(formula_path)

    # 7. SHA256SUMS.txt
    sums_lines = [f"{checksums[p.name]}  {p.name}" for p in sorted(artifacts, key=lambda x: x.name)]
    (out_dir / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    print(f"Built {len(artifacts)} release artifacts in {out_dir}/:")
    for p in sorted(artifacts, key=lambda x: x.name):
        print(f"  {p.name:44s}  {p.stat().st_size:>10d} B")
    return 0


if __name__ == "__main__":
    sys.exit(main())
