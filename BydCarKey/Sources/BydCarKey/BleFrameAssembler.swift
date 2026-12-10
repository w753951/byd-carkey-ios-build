//
//  BleFrameAssembler.swift
//  BydCarKey
//
//  BLE 通知流的分片重组器。逐行对应 `BleFrameAssembler`。
//
//  BLE 单次 notify 最多 20 字节（MTU 23 时），而一帧就是 20 字节，
//  车端可能把帧拆开或粘在一起推送，因此必须维护一个滑动缓冲区。
//

import Foundation
import BydCarKeyCrypto

/// 组装出的完整下行帧。
public struct AssembledFrame: Equatable {
    /// 16 字节有效载荷（AES 密文块）。
    public let payload: [UInt8]
    /// 帧头 u16 值，用于区分协议族（0xA55A / 0xB55B）。
    public let magic: UInt16
    /// 该帧在缓冲区中的起止，便于日志定位。
    public let byteOffset: Int

    public init(payload: [UInt8], magic: UInt16, byteOffset: Int) {
        self.payload = payload
        self.magic = magic
        self.byteOffset = byteOffset
    }
}

public final class BleFrameAssembler {

    // MARK: - 常量（对齐 Android 侧魔数）

    /// 缓冲区上限。超限丢弃最旧 64 字节，防止内存无限增长。
    public static let maxPending = 4096
    /// 超限时丢弃的字节数。
    public static let overflowDrop = 64
    /// 单帧长度。
    public static let frameLength = 20
    /// 载荷长度。
    public static let payloadLength = 16
    /// 帧尾魔数 u16 大端值（字节 F5 FA）。
    public static let tailMagic: UInt16 = 0xF5FA

    /// 下行合法帧头 u16 大端值。
    ///
    /// Android `extractOne` 的真实常量：
    /// ```
    /// const v3, 42330     // 0xA55A
    /// if-eq v1, v3, +008h
    /// const v3, 46427     // 0xB55B
    /// if-eq v1, v3, +003h
    /// ```
    /// 读法是大端：`(buf[off] & 0xFF) << 8 | (buf[off+1] & 0xFF)`。
    /// 因此：
    /// - `0xA55A` 对应线上字节 **A5 5A**
    /// - `0xB55B` 对应线上字节 **B5 5B**
    ///
    /// 注意后者与**上行**帧头 `5B B5`（大端读作 `0x5BB5`）字节序相反，
    /// 两者都合法但属于不同方向，不要混用。
    public static let headerMagicsA55A: UInt16 = 0xA55A
    /// 见 `headerMagicsA55A`。
    public static let headerMagicsB55B: UInt16 = 0xB55B
    /// 下行合法帧头集合。
    public static let headerMagics: Set<UInt16> = [headerMagicsA55A, headerMagicsB55B]

    private var pending: [UInt8] = []

    public init() {}

    /// 清空缓冲。对应 `reset()`。
    public func reset() {
        pending.removeAll(keepingCapacity: true)
    }

    /// 当前缓冲字节数，便于诊断。
    public var pendingCount: Int { pending.count }

    /// 追加一个 BLE 分片，返回所有被完整解析出的帧。
    ///
    /// 对应 `feed(chunk): List<ByteArray>`：
    /// 1. `pending = pending + chunk`
    /// 2. 循环 `extractOne(pending, off)`，成功则收集并把 `off` 前移
    /// 3. 收集结束后 `pending = pending[off..]`（丢掉已消费前缀）
    /// 4. 若 `pending.size > 4096`，丢掉最旧的 64 字节
    public func feed(_ chunk: [UInt8]) -> [AssembledFrame] {
        pending.append(contentsOf: chunk)

        var out: [AssembledFrame] = []
        var off = 0

        while let found = extractOne(pending, off) {
            out.append(found.frame)
            off = found.nextOffset
        }

        // 丢弃已消费前缀
        if off > 0 {
            pending.removeFirst(off)
        }

        // 溢出保护：保留最近的 maxPending 字节。
        //
        // Android 侧是 `if (pending.size > 4096) pending = pending.copyOfRange(size-64, size)`，
        // 也就是**只保留末尾 64 字节**（不是丢前 64 字节）。
        // 语义差别很大：保留尾部才能让「帧刚进来一半」的粘包继续被解析，
        // 丢头部会把最新数据也一起扔掉。
        if pending.count > Self.maxPending {
            pending = Array(pending.suffix(Self.overflowDrop))
        }

        return out
    }

    /// 在缓冲区 `off` 起尝试切出一帧。
    ///
    /// 对应 `extractOne(buf, off): Pair<ByteArray, Int>?`：
    /// - 要求 `off + 20 <= buf.size`
    /// - 读大端 u16 `buf[off]`，必须 ∈ {0xA55A, 0xB55B}
    /// - 读大端 u16 `buf[off+18]`，必须 == 0xF5FA
    /// - `crc8` 必须等于 `frame[17]`
    /// - 成功返回 `copyOfRange(frame, 2, 18)`（16 字节）与 `off + 20`
    ///
    /// 任一条不满足就 `off += 1` 继续找，因此对噪声与错位有自愈能力。
    ///
    /// ── CRC 覆盖范围 ──────────────────────────────────────────────
    /// 上行 `5A A5` 握手帧确证为覆盖 `[0..<17)`（含 CRC 槽自身）。
    /// 下行帧的覆盖范围尚未有真车应答样本，因此这里**两种都接受**：
    /// 覆盖 `[0..<16)` 与覆盖 `[0..<17)` 任一成立即视为合法。
    /// 这样既不会漏掉 `[0..<17)` 家族的应答，也保留了原始 `[0..<16)`
    /// 语义；两路同时候选导致误判的概率极低（1/65536 量级）。
    private func extractOne(_ buf: [UInt8], _ off: Int) -> (frame: AssembledFrame, nextOffset: Int)? {
        var cursor = off
        while cursor + Self.frameLength <= buf.count {
            let magic = Bytes.beU16(buf, cursor)
            guard Self.headerMagics.contains(magic) else {
                cursor += 1
                continue
            }

            let tail = Bytes.beU16(buf, cursor + 18)
            guard tail == Self.tailMagic else {
                cursor += 1
                continue
            }

            let frame = Bytes.slice(buf, cursor, cursor + Self.frameLength)
            let crcInFrame = frame[17]
            let crc16 = CRCChecks.crc8(frame, 0, 16)
            let crc17 = CRCChecks.crc8(frame, 0, 17)

            guard crc16 == crcInFrame || crc17 == crcInFrame else {
                cursor += 1
                continue
            }

            let payload = Bytes.slice(frame, 2, 18)
            return (
                AssembledFrame(payload: payload, magic: magic, byteOffset: cursor),
                cursor + Self.frameLength
            )
        }
        return nil
    }
}
