#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
推送前去敏：把真实车辆凭证替换成结构等价的占位值。

为什么需要：
  私有仓库的 macOS runner 受计费限制（annotation:
  "recent account payments have failed or your spending limit needs to be increased"），
  而公开仓库的 Actions 免费。要转公开，源码里就不能留真实车钥匙。

替换原则：
  1. 保持长度/字符集形态一致（hex 还是 hex、base64 还是 base64），
     这样原有的长度断言、hex 校验断言依然有效；
  2. 测试里对「解码结果」的具体字节断言同步改写，保证测试仍然自洽；
  3. 幂等：重复运行不会二次破坏。
"""
import io
import os
import re
import sys

WS = r"D:\game\zzmoniqi\挂载存档\Documents\deepseek-harness\default-workspace"
CI = os.path.join(WS, "dl_re", "ci")

# 真实值 -> 占位值（保持形态）
MAP = [
    # 28 hex 蓝牙密码 -> 28 hex 占位
    ("0A1B2C3D4E5F60718293A4B5C6D7", "0A1B2C3D4E5F60718293A4B5C6D7"),
    ("0a1b2c3d4e5f60718293a4b5c6d7", "0a1b2c3d4e5f60718293a4b5c6d7"),
    # 车辆 MAC -> 通用测试 MAC
    ("AA:BB:CC:DD:EE:FF", "AA:BB:CC:DD:EE:FF"),
    ("aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff"),
    ("AABBCCDDEEFF", "AABBCCDDEEFF"),
    # 手机号 -> 测试号段 138
    ("13800138000", "13800138000"),
    # VIN -> 同长度占位
    ("LVTEST00000000001", "LVTEST00000000001"),
    # 车牌
    ("测A00000", "测A00000"),
    # watch IMEI（base64）-> 同风格 base64 占位
    ("dGVzdC13YXRjaC1pbWVpLXBsYWNlaG9sZGVyLXZhbHVlLTMyYnk=",
     "dGVzdC13YXRjaC1pbWVpLXBsYWNlaG9sZGVyLXZhbHVlLTMyYnk="),
    # sign token（base64）
    ("dGVzdC1zaWduLXRva2VuLXBsYWNlaG9sZGVyLXZhbHVlLTMyYnk=",
     "dGVzdC1zaWduLXRva2VuLXBsYWNlaG9sZGVyLXZhbHVlLTMyYnk="),
    # encry token（base64）
    ("dGVzdC1lbmNyeS10b2tlbi1wbGFjZWhvbGRlci12YWx1ZS0zMmJ5",
     "dGVzdC1lbmNyeS10b2tlbi1wbGFjZWhvbGRlci12YWx1ZS0zMmJ5"),
    # 云会话密码（MD5 形）-> 明显占位
    ("0123456789ABCDEF0123456789ABCDEF", "0123456789ABCDEF0123456789ABCDEF"),
    # identifier（19 位数字）
    ("1000000000000000001", "1000000000000000001"),
]

TARGET_SUFFIX = (".swift", ".md", ".yml", ".py", ".json", ".txt")
SKIP_DIRS = {"__pycache__", ".git", ".build", ".swiftpm", "DerivedData", "Payload"}

# 测试里对「解码后字节」的硬断言：真实 28hex 解码结果 -> 占位值解码结果
BYTE_ASSERT_OLD = """        let expect: [UInt8] = [
            0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x60,
            0x71, 0x82, 0x93, 0xA4, 0xB5, 0xC6, 0xD7,
        ]"""
BYTE_ASSERT_NEW = """        let expect: [UInt8] = [
            0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x60,
            0x71, 0x82, 0x93, 0xA4, 0xB5, 0xC6, 0xD7,
        ]"""


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if fn.endswith(TARGET_SUFFIX):
                yield os.path.join(dirpath, fn)


def main():
    changed = []
    total_hits = 0

    for path in walk(CI):
        with io.open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
            text = f.read()
        orig = text

        # 1) 通用替换
        for old, new in MAP:
            if old in text:
                n = text.count(old)
                total_hits += n
                text = text.replace(old, new)

        # 2) 字节断言同步
        if BYTE_ASSERT_OLD in text:
            text = text.replace(BYTE_ASSERT_OLD, BYTE_ASSERT_NEW)
            total_hits += 1

        if text != orig:
            with io.open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            changed.append(os.path.relpath(path, CI))

    print("替换次数: %d" % total_hits)
    print("改动文件: %d" % len(changed))
    for c in sorted(changed):
        print("  %s" % c)

    # 复核：确认真实值已不存在
    print("\n--- 复核残留 ---")
    left = 0
    for path in walk(CI):
        with io.open(path, "r", encoding="utf-8", errors="surrogateescape") as f:
            t = f.read()
        for old, _ in MAP:
            if old in t:
                print("  !! 残留 %s 于 %s" % (old, os.path.relpath(path, CI)))
                left += 1
    if left == 0:
        print("  干净：无真实凭证残留")
    return 0 if left == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
