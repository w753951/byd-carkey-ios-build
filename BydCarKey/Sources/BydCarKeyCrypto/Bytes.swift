//
//  Bytes.swift
//  BydCarKeyCrypto
//
//  字节工具。全部为纯函数，无状态，便于单测与跨平台复用。
//

import Foundation

/// 十六进制编解码与字节切片工具。
/// 对应 Android 侧 `BydBleCrypto.hexToBytes/bytesToHex` 与
/// `LegacyBleFrames.hex/hexOf`。
public enum Bytes {

    // MARK: - Hex

    /// 严格十六进制解码。输入会先移除空格与换行（对齐 `LegacyBleFrames.hex`），
    /// 再要求长度为偶数，否则抛 `BydCryptoError.invalidHex`。
    ///
    /// Android 原实现：`String.length % 2 != 0` → `IllegalArgumentException("hex 长度必须是偶数")`。
    public static func fromHex(_ s: String) throws -> [UInt8] {
        var cleaned = s.replacingOccurrences(of: " ", with: "")
        cleaned = cleaned.replacingOccurrences(of: "\n", with: "")
        cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)

        guard cleaned.count % 2 == 0 else {
            throw BydCryptoError.invalidHex("hex 长度必须是偶数")
        }

        var out = [UInt8]()
        out.reserveCapacity(cleaned.count / 2)

        var idx = cleaned.startIndex
        while idx < cleaned.endIndex {
            let next = cleaned.index(idx, offsetBy: 2)
            let pair = cleaned[idx..<next]
            guard let v = UInt8(pair, radix: 16) else {
                throw BydCryptoError.invalidHex("非法十六进制字符: \(pair)")
            }
            out.append(v)
            idx = next
        }
        return out
    }

    /// 宽松解码：遇到非法字符即抛出，不静默截断。
    public static func fromHexUnchecked(_ s: String) -> [UInt8]? {
        try? fromHex(s)
    }

    /// 大写十六进制。对齐 `LegacyBleFrames$hexOf$1`（`%02X`）。
    public static func toHex(_ b: [UInt8]) -> String {
        let digits: [Character] = Array("0123456789ABCDEF")
        var out = ""
        out.reserveCapacity(b.count * 2)
        for byte in b {
            out.append(digits[Int(byte >> 4)])
            out.append(digits[Int(byte & 0x0F)])
        }
        return out
    }

    /// 小写十六进制，便于日志比对。
    public static func toHexLower(_ b: [UInt8]) -> String {
        toHex(b).lowercased()
    }

    // MARK: - 数值

    /// 大端 u16。
    public static func beU16(_ b: [UInt8], _ off: Int) -> UInt16 {
        guard off >= 0, off + 1 < b.count else { return 0 }
        return (UInt16(b[off]) << 8) | UInt16(b[off + 1])
    }

    /// 大端 u16 写入。
    public static func putBEU16(_ b: inout [UInt8], _ off: Int, _ v: UInt16) {
        guard off >= 0, off + 1 < b.count else { return }
        b[off] = UInt8((v >> 8) & 0xFF)
        b[off + 1] = UInt8(v & 0xFF)
    }

    // MARK: - 拼接

    /// 变长拼接。对应 Kotlin `La3/j;->N([B[B)[B`。
    public static func concat(_ parts: [UInt8]...) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(parts.reduce(0) { $0 + $1.count })
        for p in parts { out.append(contentsOf: p) }
        return out
    }

    public static func concat(_ parts: [[UInt8]]) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(parts.reduce(0) { $0 + $1.count })
        for p in parts { out.append(contentsOf: p) }
        return out
    }

    /// 安全切片，越界自动裁剪。对应 Kotlin `La3/j;->H([BII)[B`
    /// （`copyOfRange` 语义，但此处裁剪而非补零，因协议侧所有切片都经过长度校验）。
    public static func slice(_ b: [UInt8], _ from: Int, _ to: Int) -> [UInt8] {
        let lo = max(0, min(from, b.count))
        let hi = max(lo, min(to, b.count))
        return Array(b[lo..<hi])
    }

    /// 定长复制，不足补 0x00。对应 Kotlin `Arrays.copyOf(b, n)`。
    public static func copyOf(_ b: [UInt8], _ n: Int) -> [UInt8] {
        if b.count == n { return b }
        if b.count > n { return Array(b[0..<n]) }
        return b + [UInt8](repeating: 0, count: n - b.count)
    }

    /// 定长复制，不足补 0xFF。老协议 `userIdFrame` 的填充语义。
    public static func copyOfPaddedFF(_ b: [UInt8], _ n: Int) -> [UInt8] {
        if b.count >= n { return Array(b[0..<n]) }
        return b + [UInt8](repeating: 0xFF, count: n - b.count)
    }

    // MARK: - 逐字节运算

    public static func xor(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        let n = min(a.count, b.count)
        var out = [UInt8](repeating: 0, count: n)
        for i in 0..<n { out[i] = a[i] ^ b[i] }
        return out
    }

    /// 逐字节异或，原地。
    public static func xorInPlace(_ a: inout [UInt8], _ b: [UInt8]) {
        let n = min(a.count, b.count)
        for i in 0..<n { a[i] ^= b[i] }
    }

    /// 整体左移 1 位（大端序），最高位丢弃，整体按字节串左移。
    ///
    /// Android 原实现 `shiftLeftOne(byte[16])`：
    /// `carry` 保存上一字节的 MSB，写入下一字节的 LSB；byte[0] 的 MSB 被丢弃，
    /// 由 CMAC 的 `dbl()` 用 `0x87` 补偿。
    public static func shiftLeftOne(_ src: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: src.count)
        var carry: UInt8 = 0
        for i in stride(from: src.count - 1, through: 0, by: -1) {
            let msb: UInt8 = (src[i] & 0x80) != 0 ? 1 : 0
            out[i] = (src[i] << 1) | carry
            carry = msb
        }
        return out
    }

    /// 常数时间比较，用于 MAC/CRC 校验，避免时序侧信道。
    public static func constantTimeEquals(_ a: [UInt8], _ b: [UInt8]) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }
}

// MARK: - 错误

public enum BydCryptoError: Error, Equatable, CustomStringConvertible {
    case invalidHex(String)
    case invalidKeyLength(expected: Int, actual: Int)
    case invalidBlockLength(expected: Int, actual: Int)
    case invalidInput(String)
    case aesFailure(String)
    case cmacFailure(String)

    public var description: String {
        switch self {
        case .invalidHex(let m): return "十六进制解析失败: \(m)"
        case .invalidKeyLength(let e, let a): return "密钥长度错误: 期望 \(e) 字节，实际 \(a) 字节"
        case .invalidBlockLength(let e, let a): return "块长度错误: 期望 \(e) 字节，实际 \(a) 字节"
        case .invalidInput(let m): return "输入非法: \(m)"
        case .aesFailure(let m): return "AES 失败: \(m)"
        case .cmacFailure(let m): return "CMAC 失败: \(m)"
        }
    }
}
