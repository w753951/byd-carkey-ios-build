//
//  AESCMAC.swift
//  BydCarKeyCrypto
//
//  AES-CMAC（RFC 4493）的截断变体实现。
//  与 Android 侧 `BydBleCrypto.aesCmac4` 完全一致：只取前 4 字节。
//
//  注意：协议里的 "CMAC" 只用于 12 字节输入的完整性标签，
//  因此必须逐字节复刻原实现的子密钥派生与填充规则，不能用库里的通用 CMAC。
//

import Foundation

public enum AESCMAC {

    /// 计算 CMAC 并截断为 `truncated` 字节（协议固定 4）。
    ///
    /// 对应 `BydBleCrypto.aesCmac4(cmacKey, msg)`：
    /// ```
    /// require(cmacKey.size == 16)
    /// require(msg.size <= 16)
    /// L  = AES-ECB(cmacKey, 0x00 * 16)
    /// K1 = dbl(L)
    /// K2 = dbl(K1)
    /// if msg.size == 16: block = msg XOR K1
    /// else:              block = (msg || 0x80 || 0x00*) XOR K2
    /// return AES-ECB(cmacKey, block).copyOfRange(0, 4)
    /// ```
    public static func cmac(key: [UInt8], message: [UInt8], truncated: Int = 4) throws -> [UInt8] {
        guard key.count == 16 else {
            throw BydCryptoError.invalidKeyLength(expected: 16, actual: key.count)
        }
        guard message.count <= 16 else {
            throw BydCryptoError.invalidInput("CMAC 输入不得超过 16 字节，实际 \(message.count)")
        }

        let zero = [UInt8](repeating: 0, count: 16)
        let l = try AESECB.encryptBlock(key: key, block: zero)
        let k1 = dbl(l)
        let k2 = dbl(k1)

        var block: [UInt8]
        if message.count == 16 {
            block = Bytes.xor(message, k1)
        } else {
            // 补 0x80 再补 0x00 到 16 字节（RFC 4493 的 10* 填充）。
            var padded = message
            padded.append(0x80)
            while padded.count < 16 { padded.append(0x00) }
            block = Bytes.xor(padded, k2)
        }

        let mac = try AESECB.encryptBlock(key: key, block: block)
        return Bytes.slice(mac, 0, truncated)
    }

    /// 子密钥派生：左移 1 位，若原最高位为 1 则末字节异或 0x87。
    ///
    /// 对应 `BydBleCrypto` 内的 `dbl()`：
    /// `shiftLeftOne(x)` 后检查 `x[0] & 0x80`。
    static func dbl(_ x: [UInt8]) -> [UInt8] {
        var out = Bytes.shiftLeftOne(x)
        if let first = x.first, (first & 0x80) != 0 {
            out[out.count - 1] ^= 0x87
        }
        return out
    }
}
