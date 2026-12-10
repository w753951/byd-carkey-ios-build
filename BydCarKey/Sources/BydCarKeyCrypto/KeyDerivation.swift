//
//  KeyDerivation.swift
//  BydCarKeyCrypto
//
//  DK → (AES-Key, CMAC-Key) 派生。
//  对应 `BydBleCrypto.deriveKeys(dkHex, carRandom8, appRandom8)`。
//
//  这一步是整个新协议的关键：车端与手机各自贡献 8 字节随机数，
//  与长期密钥 DK 一起做 SHA-256，前 16 字节作 AES 密钥，后 16 字节作 CMAC 密钥。
//  因此每次连接的会话密钥都不同，重放帧无效。
//

import Foundation
import CryptoKit

public enum KeyDerivation {

    /// 派生结果。
    public struct SessionKeys: Equatable {
        /// AES-128 会话密钥（SHA-256 前 16 字节）。
        public let aesKey: [UInt8]
        /// CMAC 会话密钥（SHA-256 后 16 字节）。
        public let cmacKey: [UInt8]

        public init(aesKey: [UInt8], cmacKey: [UInt8]) {
            self.aesKey = aesKey
            self.cmacKey = cmacKey
        }
    }

    /// 派生会话密钥。
    ///
    /// `SHA-256( hexToBytes(dkHex) || carRandom8 || appRandom8 )`，
    /// 取 `h[0..<16]` 与 `h[16..<32]`。
    ///
    /// - Parameters:
    ///   - dkHex: 32 位十六进制长期密钥（16 字节）。
    ///   - carRandom: 车端下发的 8 字节随机数。
    ///   - appRandom: App 生成的 8 字节随机数。
    public static func derive(dkHex: String, carRandom: [UInt8], appRandom: [UInt8]) throws -> SessionKeys {
        guard carRandom.count == 8 else {
            throw BydCryptoError.invalidInput("车端随机数须为 8 字节，实际 \(carRandom.count)")
        }
        guard appRandom.count == 8 else {
            throw BydCryptoError.invalidInput("App 随机数须为 8 字节，实际 \(appRandom.count)")
        }
        let dk = try Bytes.fromHex(dkHex)
        return try derive(dk: dk, carRandom: carRandom, appRandom: appRandom)
    }

    /// 字节版派生，便于自测与批量校验。
    public static func derive(dk: [UInt8], carRandom: [UInt8], appRandom: [UInt8]) throws -> SessionKeys {
        guard carRandom.count == 8, appRandom.count == 8 else {
            throw BydCryptoError.invalidInput("随机数须为 8 字节")
        }
        let material = Bytes.concat(dk, carRandom, appRandom)
        let digest = SHA256.hash(data: Data(material))
        let h = [UInt8](digest)

        return SessionKeys(
            aesKey: Array(h[0..<16]),
            cmacKey: Array(h[16..<32])
        )
    }

    /// 生成 8 字节 App 随机数。Android 侧用 SecureRandom，这里用系统 CSPRNG。
    public static func random8() -> [UInt8] {
        var r = [UInt8](repeating: 0, count: 8)
        let status = SecRandomCopyBytes(kSecRandomDefault, r.count, &r)
        if status != errSecSuccess {
            // 兜底：CSPRNG 不可用时仍返回 SystemRandomNumberGenerator 结果，
            // 绝不返回全零（全零会让会话密钥可预测）。
            var g = SystemRandomNumberGenerator()
            for i in 0..<8 { r[i] = UInt8.random(in: 0...255, using: &g) }
        }
        return r
    }
}

// SecRandomCopyBytes 需要 Security 框架
#if canImport(Security)
import Security
#endif
