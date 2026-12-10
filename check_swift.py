#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Swift 全仓体检：
  1) 括号/引号配平（剥离注释与字符串）；
  2) iOS 16+ 独占 API 扫描（部署目标 15.0，出现即崩）；
  3) 跨模块符号引用检查（BydCarKeyCrypto 不得引用 BydCarKey 里的 Diag 等）；
  4) 未定义标识符粗筛（调用了某模块内不存在的方法名）。
"""
import sys, io, os, re

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

WS = r"D:\game\zzmoniqi\挂载存档\Documents\deepseek-harness\default-workspace"
ROOT = os.path.join(WS, "dl_re", "ci")

# iOS 15 不支持的 API。
# 注意：Font.bold() / Font.monospaced() 是 iOS 13+ 就有，只有 **View 级**
# 的 .bold() / .monospaced() 才是 iOS 16+，所以那两个单独用正则判。
IOS16 = [
    ".fontWeight(", "NavigationStack", ".topBarTrailing",
    "presentationDetents", ".scrollContentBackground", "DataScannerViewController",
    ".toolbarBackground", "ShareLink", ".navigationDestination(",
    ".scrollIndicators(", "LabeledContent",
    ".foregroundStyle(", "chartXAxis", ".sensoryFeedback",
    "@Observable", ".contentMargins", ".defaultScrollAnchor",
    ".containerRelativeFrame",
]

# Font 样式名：这些后面的 .bold() 是在 Font 上调用，iOS 13+ 安全
FONT_STYLES = ("caption2", "caption", "body", "callout", "headline",
               "subheadline", "footnote", "title3", "title2", "title",
               "largeTitle")
SAFE = set()


def strip(src):
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if src.startswith('"""', i):
            j = src.find('"""', i + 3)
            i = n if j < 0 else j + 3
            out.append('""')
            continue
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


def swift_files(sub):
    base = os.path.join(ROOT, sub)
    got = []
    for d, _, fs in os.walk(base):
        if ".build" in d or "Resources" in d:
            continue
        for f in fs:
            if f.endswith(".swift"):
                got.append(os.path.join(d, f))
    return sorted(got)


# --- 1) BydCarKeyCrypto 里允许出现的标识符来自本模块 ---
CRYPTO_FILES = swift_files("BydCarKey/Sources/BydCarKeyCrypto")
APP_FILES = swift_files("BydCarKey/Sources/BydCarKey")
UI_FILES = swift_files("BydCarKeyApp/Sources")

# BydCarKey 模块里定义、但 Crypto 不可见的东西
# BydCryptoError 定义在 Crypto 模块自己的 Bytes.swift 里，不算外部。
FOREIGN = ["Diag.log", "Diag.", "CarKeyStore", "BydFrame",
           "BydKeyEngine", "BydBleLink", "SessionModel"]

problems = 0

print("=" * 78)
print("1) 括号配平 + iOS 16 API 扫描")
print("=" * 78)
for path in CRYPTO_FILES + APP_FILES + UI_FILES:
    name = os.path.relpath(path, ROOT)
    try:
        src = open(path, encoding="utf-8").read()
    except Exception as e:
        print(f"  !! 读取失败 {name}: {e}")
        problems += 1
        continue
    code = strip(src)
    bad = []
    for label, o, c in [("()", "(", ")"), ("{}", "{", "}"), ("[]", "[", "]")]:
        a, b = code.count(o), code.count(c)
        if a != b:
            bad.append(f"{label} {a}/{b}")
    depth = 0
    for ch in code:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
    if depth != 0:
        bad.append(f"花括号末深 {depth}")
    hits = []
    for api in IOS16:
        if api in SAFE:
            continue
        for m in re.finditer(re.escape(api), code):
            hits.append((api, code[:m.start()].count("\n") + 1))

    # View 级 .bold() / .monospaced()（iOS 16+）。
    # 判定：前面紧邻 ".<样式名>" 的是 Font 上的调用，安全；否则是 View 上的。
    for m in re.finditer(r"\.bold\(\)|\.monospaced\(\)", code):
        before = code[max(0, m.start() - 40):m.start()]
        is_font = any(before.rstrip().endswith("." + st)
                      for st in FONT_STYLES)
        if not is_font:
            hits.append((m.group(0) + " 【View 级】",
                         code[:m.start()].count("\n") + 1))

    # onChange(of:) 双参数闭包才是 iOS 17+；单参数是 iOS 14 旧签名，安全。
    for m in re.finditer(r"\.onChange\(of:", code):
        tail = code[m.start():m.start() + 120]
        if re.search(r"\)\s*\{\s*[^,()]{1,40},\s*[^,()]{1,40}\bin\b", tail):
            hits.append((".onChange(of:) 双参数闭包",
                         code[:m.start()].count("\n") + 1))
    if bad or hits:
        print(f"  !! {name}")
        for x in bad:
            print(f"       配平: {x}")
        for api, ln in hits:
            print(f"       L{ln}: {api}  (iOS16+)")
        problems += len(bad) + len(hits)
print(f"  扫描 {len(CRYPTO_FILES)+len(APP_FILES)+len(UI_FILES)} 个文件，问题 {problems} 项")

print()
print("=" * 78)
print("2) Crypto 模块跨模块引用检查")
print("=" * 78)
cross = 0
for path in CRYPTO_FILES:
    src = open(path, encoding="utf-8").read()
    code = strip(src)
    for sym in FOREIGN:
        if sym in code:
            ln = code[:code.index(sym)].count("\n") + 1
            print(f"  !! {os.path.basename(path)}:L{ln} 引用了 {sym}")
            cross += 1
print(f"  跨模块违规 {cross} 项")

print()
print("=" * 78)
print("3) WatchChan 依赖的 WhiteBoxVM 公开成员")
print("=" * 78)
vm_path = os.path.join(ROOT, "BydCarKey/Sources/BydCarKeyCrypto/WhiteBoxVM.swift")
vm_src = open(vm_path, encoding="utf-8").read()
need = ["public static func load", "public enum Table", "public func map(",
        "public func iv0(", "public func iv1(",
        "public func encryptionKey(", "public func decryptionKey(",
        "public func nativeEncrypt(", "public func nativeDecrypt(",
        "public let opNames", "public let count"]
miss = [n for n in need if n not in vm_src]
if miss:
    for m in miss:
        print(f"  !! 缺少 {m}")
else:
    print("  全部齐备")

print()
print("=" * 78)
print("4) 资源清单")
print("=" * 78)
res = os.path.join(ROOT, "BydCarKey/Sources/BydCarKeyCrypto/Resources")
pkg = open(os.path.join(ROOT, "BydCarKey/Package.swift"), encoding="utf-8").read()
if os.path.isdir(res):
    for f in sorted(os.listdir(res)):
        size = os.path.getsize(os.path.join(res, f))
        inpkg = f in pkg
        print(f"  {'OK ' if inpkg else '!! '}{f:16s} {size:>8d} B  {'已声明' if inpkg else '未在 Package.swift 声明'}")
else:
    print("  !! Resources 目录不存在")

print()
print("=" * 78)
print("总结:", "全部通过" if (problems == 0 and cross == 0 and not miss) else "存在问题")
print("=" * 78)
sys.exit(0 if (problems == 0 and cross == 0 and not miss) else 1)
