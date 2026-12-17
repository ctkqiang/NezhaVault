#!/usr/bin/env python3
# 文档一致性检查脚本。
# 确认 README 与 docs 目录中的中文 Markdown 文档存在、包含中文正文，并且所有相对链接都指向仓库内存在的文件。
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`]*`")
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
CJK_RE = re.compile(r"[\u4e00-\u9fff]")


# 收集 README 与 docs 目录下的全部 Markdown 文件。
# 返回相对仓库根目录的路径列表，供后续统一校验与链接解析。
def collect_docs():
    docs = ["README.md"]
    docs_dir = os.path.join(ROOT, "docs")
    for name in sorted(os.listdir(docs_dir)):
        if name.endswith(".md"):
            docs.append(os.path.join("docs", name))
    return docs


# 检查单个文档是否存在、是否包含中文，并验证其中所有相对链接。
# 返回错误信息列表；HTTP、锚点与 mailto 链接由文档渲染器处理，不在本地校验范围内。
def check_file(rel):
    errors = []
    path = os.path.join(ROOT, rel)
    if not os.path.isfile(path):
        return [f"{rel}: 文件不存在"]
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if not CJK_RE.search(text):
        errors.append(f"{rel}: 正文缺少中文内容")
    stripped = INLINE_CODE_RE.sub("", FENCE_RE.sub("", text))
    base = os.path.dirname(path)
    root_real = os.path.realpath(ROOT)
    for match in LINK_RE.finditer(stripped):
        target = match.group(1).strip().strip("<>")
        if not target:
            continue
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        target = target.split("#", 1)[0].strip()
        if not target:
            continue
        resolved = os.path.realpath(os.path.join(base, target))
        if not resolved.startswith(root_real + os.sep) and resolved != root_real:
            errors.append(f"{rel}: 链接越出仓库根目录: {target}")
        elif not os.path.exists(resolved):
            errors.append(f"{rel}: 链接目标不存在: {target}")
    return errors


# 执行全部文档检查并输出汇总结果。
# 发现任何错误时逐条写入标准错误并以非零退出码结束，确保 CI 能阻断合并。
def main():
    docs = collect_docs()
    errors = []
    for rel in docs:
        errors.extend(check_file(rel))
    if errors:
        for item in errors:
            print(item, file=sys.stderr)
        print(f"docs=fail files={len(docs)} errors={len(errors)}", file=sys.stderr)
        return 1
    print(f"docs=ok files={len(docs)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
