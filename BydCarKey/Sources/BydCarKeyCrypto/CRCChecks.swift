//
//  CRCChecks.swift
//  BydCarKeyCrypto
//
//  CRC8（poly 0x07, init 0x00, MSB-first, 无终值异或）与
//  CRC32（IEEE 802.3, poly 0x04C11DB7, init 0xFFFFFFFF, 反射, 终值异或 0xFFFFFFFF）。
//
//  两个实现均逐位运算，与原 Kotlin 一一对应，保证结果字节级一致。
//

import Foundation

public enum CRCChecks {

    // MARK: - CRC8

    /// 新协议帧校验：`crc8(frame[0..16])` 结果与 `frame[17]` 比较。
    ///
    /// 对应 `BydBleCrypto.crc8(data, off, len)`：
    /// ```
    /// crc = 0
    /// for i in off ..< min(off+len, data.size):
    ///     crc ^= data[i] & 0xFF
    ///     for _ in 0..<8:
    ///         if (crc & 0x80) != 0: crc = ((crc << 1) ^ 0x07) & 0xFF
    ///         else:                 crc = (crc << 1) & 0xFF
    /// return crc
    /// ```
    public static func crc8(_ data: [UInt8], _ off: Int = 0, _ len: Int? = nil) -> UInt8 {
        let end = min(off + (len ?? data.count), data.count)
        guard off >= 0, off < end else { return 0 }

        var crc: UInt8 = 0
        for i in off..<end {
            crc ^= data[i]
            for _ in 0..<8 {
                if (crc & 0x80) != 0 {
                    crc = ((crc << 1) ^ 0x07) & 0xFF
                } else {
                    crc = (crc << 1) & 0xFF
                }
            }
        }
        return crc
    }

    // MARK: - CRC32

    /// 老协议 `ctrlFrameCrc` 使用的 CRC32。poly 0x04C11DB7，反射实现，
    /// init 0xFFFFFFFF，终值异或 0xFFFFFFFF，结果按**大端**写入 4 字节。
    ///
    /// 对应 `LegacyBleFrames.crc32(data, len)`：
    /// 反射表常量 `0xEDB88320` = 3988292384。
    public static func crc32(_ data: [UInt8], _ len: Int? = nil) -> UInt32 {
        let n = min(len ?? data.count, data.count)
        guard n > 0 else { return 0 }

        var crc: UInt32 = 0xFFFF_FFFF
        for i in 0..<n {
            crc ^= UInt32(data[i])
            for _ in 0..<8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >>= 1
                }
            }
        }
        return crc ^ 0xFFFF_FFFF
    }

    /// CRC32 拆成大端 4 字节，供帧尾部写入。
    public static func crc32BigEndianBytes(_ data: [UInt8], _ len: Int? = nil) -> [UInt8] {
        let v = crc32(data, len)
        return [
            UInt8((v >> 24) & 0xFF),
            UInt8((v >> 16) & 0xFF),
            UInt8((v >> 8) & 0xFF),
            UInt8(v & 0xFF),
        ]
    }
}
