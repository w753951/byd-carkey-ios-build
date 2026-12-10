#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Swift 文件结构体检：括号配平（剥离注释与字符串）+ iOS 16 独占 API 扫描。"""
import sys, io, os, re

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

WS = r"D:\game\zzmoniqi\挂载存档\Documents\deepseek-harness\default-workspace"
FILES = [
    os.path.join(WS, "dl_re", "ci", "BydCarKeyApp", "Sources", "QrAuthSheet.swift"),
]

# iOS 16 起才有的 API —— 部署目标是 15.0，出现即崩
IOS16 = [
    ".bold()", ".fontWeight(", "NavigationStack", ".topBarTrailing",
    "presentationDetents", ".scrollContentBackground", "DataScannerViewController",
    ".toolbarBackground", "Grid {", "ShareLink", ".navigationDestination(",
    ".scrollIndicators(", "LabeledContent", ".bold(", ".monospaced(",
]
# 这些是安全的：只做 substring 提示，由人判断
SAFE_HINT = [".autocapitalization(", ".navigationBarTrailing", "NavigationView"]


def strip(src):
    """去掉注释和字符串字面量，避免误判括号与误报 API。"""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        # 行注释
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        # 块注释
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        # 三引号字符串
        if src.startswith('"""', i):
            j = src.find('"""', i + 3)
            i = n if j < 0 else j + 3
            out.append('""')
            continue
        # 普通字符串（含插值 \\(...)，插值里的代码保留不剥）
        if c == '"':
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == '"':
                    break
                j += 1
            i = j + 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)


for path in FILES:
    name = os.path.basename(path)
    src = open(path, encoding="utf-8").read()
    code = strip(src)

    print("=" * 70)
    print(f"{name}   {len(src)} B / {src.count(chr(10))+1} 行")
    print("=" * 70)

    for label, o, c in [("圆括号", "(", ")"), ("花括号", "{", "}"), ("方括号", "[", "]")]:
        a, b = code.count(o), code.count(c)
        flag = "OK " if a == b else "!! "
        print(f"  {flag}{label}: {o}={a}  {c}={b}  差={a-b}")

    # 逐行跟踪花括号深度，找出提前归零的可疑位置
    depth = 0
    prev0 = None
    for ln, line in enumerate(code.split("\n"), 1):
        for ch in line:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
        if depth == 0 and ln < len(code.split("\n")) and line.strip():
            prev0 = ln
    print(f"  末行深度: {depth}")

    hits = []
    for api in IOS16:
        for m in re.finditer(re.escape(api), code):
            ln = code[:m.start()].count("\n") + 1
            hits.append((api, ln))
    print()
    if hits:
        print("  检查以下 API（可能 iOS 16+）：")
        for api, ln in hits:
            print(f"    L{ln}: {api}")
    else:
        print("  未发现 iOS 16+ 独占 API")
    print()
