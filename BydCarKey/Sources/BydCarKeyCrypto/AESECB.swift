//
//  AESECB.swift
//  BydCarKeyCrypto
//
//  单块 AES-ECB 加密。Android 侧走 `javax.crypto` 的
//  `AES/ECB/NoPadding`，属于标准 AES，iOS 直接可用 CommonCrypto。
//
//  说明：CryptoKit 的 `AES.GCM` 不提供 ECB 模式，因此这里用 CCCrypt。
//  这是 Apple 平台对标准 AES 的公开接口，不需要白盒表。
//

import Foundation
import CommonCrypto

public enum AESECB {

    /// 加密单个 16 字节块，密钥长度必须为 16/24/32。
    ///
    /// 对应 `BydBleCrypto.aesEcbEncryptBlock(key, block)`：
    /// `Cipher.getInstance("AES/ECB/NoPadding")` + `SecretKeySpec(key, "AES")`。
    public static func encryptBlock(key: [UInt8], block: [UInt8]) throws -> [UInt8] {
        guard [16, 24, 32].contains(key.count) else {
            throw BydCryptoError.invalidKeyLength(expected: 16, actual: key.count)
        }
        guard block.count == kCCBlockSizeAES128 else {
            throw BydCryptoError.invalidBlockLength(expected: 16, actual: block.count)
        }
        return try crypt(key: key, input: block, encrypt: true)
    }

    /// 解密单个 16 字节块。车端下行帧需要它。
    public static func decryptBlock(key: [UInt8], block: [UInt8]) throws -> [UInt8] {
        guard [16, 24, 32].contains(key.count) else {
            throw BydCryptoError.invalidKeyLength(expected: 16, actual: key.count)
        }
        guard block.count == kCCBlockSizeAES128 else {
            throw BydCryptoError.invalidBlockLength(expected: 16, actual: block.count)
        }
        return try crypt(key: key, input: block, encrypt: false)
    }

    /// 多块 ECB（ECB 无链接，逐块独立）。用于需要处理 >16 字节明文的场景。
    public static func encryptECB(key: [UInt8], data: [UInt8]) throws -> [UInt8] {
        guard data.count % 16 == 0, !data.isEmpty else {
            throw BydCryptoError.invalidBlockLength(expected: 16, actual: data.count)
        }
        return try crypt(key: key, input: data, encrypt: true)
    }

    // MARK: - 底层

    private static func crypt(key: [UInt8], input: [UInt8], encrypt: Bool) throws -> [UInt8] {
        var out = [UInt8](repeating: 0, count: input.count + kCCBlockSizeAES128)
        var moved = 0

        // 先把长度取出来：在 out.withUnsafeMutableBytes 的闭包里再读 out.count
        // 会构成对 out 的重叠访问，Swift 独占性检查会直接报错。
        let outCapacity = out.count
        let inLength = input.count
        let keyLength = key.count

        let status = key.withUnsafeBytes { keyPtr -> CCCryptorStatus in
            input.withUnsafeBytes { inPtr -> CCCryptorStatus in
                out.withUnsafeMutableBytes { outPtr -> CCCryptorStatus in
                    CCCrypt(
                        CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyPtr.baseAddress, keyLength,
                        nil,                       // ECB 无 IV
                        inPtr.baseAddress, inLength,
                        outPtr.baseAddress, outCapacity,
                        &moved
                    )
                }
            }
        }

        guard status == kCCSuccess else {
            throw BydCryptoError.aesFailure("CCCrypt 返回 \(status)")
        }
        return Array(out[0..<moved])
    }
}
