//
//  MD5.swift
//  BydCarKeyCrypto
//
//  纯 Swift MD5（RFC 1320）。
//
//  为什么不用 CryptoKit：`Insecure.MD5` 不符合 `HashFunction` 协议
//  （它的 `hash(data:)` 是静态方法，无法当泛型用），而且 `BydCarKeyCrypto`
//  刻意零依赖、不引 CommonCrypto —— 白盒 VM 那套资源已经够重了，
//  再链 CommonCrypto 只会让这个包更难往别处搬。
//
//  用途单一：`WatchChan.obfMd5` 计算 `checkcode`。每请求一次，
//  输入是几十到几百字节的 JSON，性能不是瓶颈。
//

import Foundation

public enum MD5 {

    /// 标准 MD5，返回 16 字节摘要。
    public static func digest(_ message: [UInt8]) -> [UInt8] {
        // ---- 1. 填充：0x80 + 若干个 0，使长度 ≡ 56 (mod 64) ----
        var msg = message
        let bitLen = UInt64(message.count) &* 8
        msg.append(0x80)
        while msg.count % 64 != 56 {
            msg.append(0)
        }
        // 追加 64 位小端长度
        for i in 0..<8 {
            msg.append(UInt8(truncatingIfNeeded: bitLen >> (8 * UInt64(i))))
        }

        // ---- 2. 初始状态 ----
        var a0: UInt32 = 0x67452301
        var b0: UInt32 = 0xefcdab89
        var c0: UInt32 = 0x98badcfe
        var d0: UInt32 = 0x10325476

        // ---- 3. 每轮常量 K[i] = floor(2^32 * |sin(i+1)|) ----
        let K: [UInt32] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
            0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
            0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
            0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
            0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
            0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
            0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
            0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
            0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
            0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
            0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
            0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
            0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
            0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
        ]

        // 每轮左移位数
        let S: [[UInt32]] = [
            [7, 12, 17, 22],
            [5, 9, 14, 20],
            [4, 11, 16, 23],
            [6, 10, 15, 21],
        ]

        func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 {
            (x << n) | (x >> (32 - n))
        }

        // ---- 4. 逐块处理 ----
        var off = 0
        while off < msg.count {
            // 取 16 个 32 位小端字
            var M = [UInt32](repeating: 0, count: 16)
            for i in 0..<16 {
                let p = off + i * 4
                M[i] = UInt32(msg[p])
                    | (UInt32(msg[p + 1]) << 8)
                    | (UInt32(msg[p + 2]) << 16)
                    | (UInt32(msg[p + 3]) << 24)
            }

            var A = a0, B = b0, C = c0, D = d0

            for i in 0..<64 {
                var F: UInt32
                var g: Int
                switch i {
                case ..<16:
                    F = (B & C) | (~B & D)
                    g = i
                case ..<32:
                    F = (D & B) | (~D & C)
                    g = (5 * i + 1) % 16
                case ..<48:
                    F = B ^ C ^ D
                    g = (3 * i + 5) % 16
                default:
                    F = C ^ (B | ~D)
                    g = (7 * i) % 16
                }
                F = F &+ A &+ K[i] &+ M[g]
                A = D
                D = C
                C = B
                B = B &+ rotl(F, S[i / 16][i % 4])
            }

            a0 = a0 &+ A
            b0 = b0 &+ B
            c0 = c0 &+ C
            d0 = d0 &+ D

            off += 64
        }

        // ---- 5. 输出 16 字节小端 ----
        var out = [UInt8]()
        out.reserveCapacity(16)
        for v in [a0, b0, c0, d0] {
            out.append(UInt8(truncatingIfNeeded: v))
            out.append(UInt8(truncatingIfNeeded: v >> 8))
            out.append(UInt8(truncatingIfNeeded: v >> 16))
            out.append(UInt8(truncatingIfNeeded: v >> 24))
        }
        return out
    }

    public static func hex(_ message: [UInt8]) -> String {
        digest(message).map { String(format: "%02x", $0) }.joined()
    }
}
