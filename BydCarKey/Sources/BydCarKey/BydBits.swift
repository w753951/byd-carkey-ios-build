//
//  BydBits.swift
//  BydCarKey
//
//  位域解析。逐行对应 `BydBits` / `BydBits$Range` / `BydBits$FieldTable`。
//
//  车端状态帧用「字节.位」字符串描述字段，例如 "2.0-2.7" 表示
//  第 2 字节的第 0 位到第 7 位。
//
//  === 位序约定（易错，已按 smali 逐行核对）===
//  `compile` 把坐标线性化为 `abs = byte*8 + bit`（smali 行 118-121），
//  而 `read` 取位时用 `shift = 7 - (abs & 7)`（smali 行 185-187），
//  即 **abs 的 bit 0 对应字节最高位**。两者配合的结果：
//  - "2.0-2.7" → abs 16..23 → 读出字节 2 的完整 8 位值（MSB 先）
//  - "4.0-4.2" → abs 32..34 → 读出字节 4 的**最高 3 位**作为 3 位数值
//  因此绝不能把 compile 写成 `byte*8 + (7-bit)`，否则位域会整体翻转。
//

import BydCarKeyCrypto
import Foundation

public enum BydBits {

    /// 绝对位区间 `[start, end]`（含两端）。
    ///
    /// `start = byteStart*8 + bitStart`，`end = byteEnd*8 + bitEnd`，
    /// 要求 `start <= end`，否则 Android 侧抛 "位域起止颠倒"。
    public struct Range: Equatable {
        public let start: Int
        public let end: Int

        public init(start: Int, end: Int) {
            self.start = start
            self.end = end
        }

        /// 位宽。
        public var width: Int { end - start + 1 }
    }

    /// 编译错误。Android 侧为 `IllegalArgumentException`，文案已保留。
    public enum CompileError: Error, CustomStringConvertible {
        case invalidCoord(String)
        case byteOutOfRange(String)
        case bitOutOfRange(String)
        case reversed(String)

        public var description: String {
            switch self {
            case .invalidCoord(let s): return "位域坐标非法：\(s)"
            case .byteOutOfRange(let s): return "字节下标越界：\(s)"
            case .bitOutOfRange(let s): return "位下标越界：\(s)"
            case .reversed(let s): return "位域起止颠倒：\(s)"
            }
        }
    }

    // MARK: - 编译

    /// 编译 "b.b-b.b" 形式的位域描述。
    ///
    /// 对应 `compile(name, span)`：
    /// 1. 找 `-`，必须存在且下标 > 0，否则 "位域坐标非法"
    /// 2. 左右各自 trim
    /// 3. 各自 `splitCoord`：找 `.`，必须存在且下标 > 0，parseInt 两侧
    /// 4. 字节下标须 ∈ [0, 64)，位下标须 ∈ [0, 8)
    /// 5. `start = byteStart*8 + bitStart`，`end = byteEnd*8 + bitEnd`
    /// 6. 要求 `start <= end`
    public static func compile(_ name: String, _ span: String) throws -> (name: String, range: Range) {
        guard let dash = span.firstIndex(of: "-"), dash != span.startIndex else {
            throw CompileError.invalidCoord(span)
        }
        let leftStr = String(span[span.startIndex..<dash]).trimmingCharacters(in: .whitespacesAndNewlines)
        let rightStr = String(span[span.index(after: dash)...]).trimmingCharacters(in: .whitespacesAndNewlines)

        let lo = try splitCoord(leftStr)
        let hi = try splitCoord(rightStr)

        // 字节下标范围 [0, 64)
        guard (0..<64).contains(lo.byte), (0..<64).contains(hi.byte) else {
            throw CompileError.byteOutOfRange(span)
        }
        // 位下标范围 [0, 8)
        guard (0..<8).contains(lo.bit), (0..<8).contains(hi.bit) else {
            throw CompileError.bitOutOfRange(span)
        }

        let start = lo.byte * 8 + lo.bit
        let end = hi.byte * 8 + hi.bit

        guard start <= end else {
            throw CompileError.reversed(span)
        }
        return (name, Range(start: start, end: end))
    }

    /// 拆 "b.b" → (byte, bit)。对应 `splitCoord`。
    private static func splitCoord(_ s: String) throws -> (byte: Int, bit: Int) {
        guard let dot = s.firstIndex(of: "."), dot != s.startIndex else {
            throw CompileError.invalidCoord(s)
        }
        let byteStr = String(s[s.startIndex..<dot]).trimmingCharacters(in: .whitespacesAndNewlines)
        let bitStr = String(s[s.index(after: dot)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let b = Int(byteStr), let k = Int(bitStr) else {
            throw CompileError.invalidCoord(s)
        }
        return (b, k)
    }

    // MARK: - 读取

    /// 从字节数组读出位区间整数值（MSB-first）。
    ///
    /// 对应 `read(bytes, range)`：
    /// ```
    /// if (start > end) return null
    /// if (end >= bytes.size * 8) return null
    /// acc = 0
    /// for (abs in start..end):
    ///     v = (bytes[abs ushr 3] and 0xFF) ushr (7 - (abs and 7)) and 1
    ///     acc = (acc shl 1) or v
    /// return acc
    /// ```
    public static func read(_ bytes: [UInt8], _ range: Range) -> Int? {
        guard range.start <= range.end else { return nil }
        guard range.end < bytes.count * 8 else { return nil }
        guard range.start >= 0 else { return nil }

        var acc = 0
        for abs in range.start...range.end {
            let byteVal = UInt32(bytes[abs >> 3])
            let shift = UInt32(7 - (abs & 7))
            let bit = Int((byteVal >> shift) & 1)
            acc = (acc << 1) | bit
        }
        return acc
    }

    /// 便捷重载：直接从 span 字符串读值。对应 `read(pl, span)`。
    public static func read(_ pl: [UInt8], span: String) -> Int? {
        guard let c = try? compile("", span) else { return nil }
        return read(pl, c.range)
    }

    // MARK: - 字段表

    /// 字段表：把字段名映射到位区间，一次性解码整帧。
    ///
    /// 对应 `BydBits$FieldTable`。Android 侧遇到非法 span 会抛异常；
    /// 这里改为收集到 `invalid` 并继续，避免车端下发异常数据导致 App 崩溃，
    /// 同时保留诊断信息。
    public struct FieldTable {
        public let fields: [(name: String, range: Range)]
        /// 编译失败的字段及原因，便于日志排查。
        public let invalid: [(name: String, span: String, reason: String)]

        public init(_ spans: [(String, String)]) {
            var ok: [(String, Range)] = []
            var bad: [(String, String, String)] = []
            for (name, span) in spans {
                do {
                    let c = try BydBits.compile(name, span)
                    ok.append((c.name, c.range))
                } catch {
                    bad.append((name, span, "\(error)"))
                }
            }
            self.fields = ok
            self.invalid = bad
        }

        /// 解码，字段越界时不出现在结果中。
        public func decode(_ payload: [UInt8]) -> [String: Int] {
            var out: [String: Int] = [:]
            for f in fields {
                if let v = BydBits.read(payload, f.range) {
                    out[f.name] = v
                }
            }
            return out
        }

        /// 单字段读取。
        public func read(_ payload: [UInt8], _ name: String) -> Int? {
            guard let f = fields.first(where: { $0.name == name }) else { return nil }
            return BydBits.read(payload, f.range)
        }
    }
}
