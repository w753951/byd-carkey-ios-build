//
//  WatchCipher.swift
//  BydCarKeyCrypto
//
//  手表云接口的加密层。逐行对应 `com.qinl.car.pub.cloud.WatchCipher`。
//
//  === 与白盒层的关系 ===
//  这是**两套完全独立的加密**：
//  - `Wbsk`：白盒 AES，用于 `dilinkwatchapp` / `dilinksuperapp` 的业务封装（encode/decode）。
//  - `WatchCipher`：标准 AES-256-CBC + HMAC-SHA256，用于 watch 云接口的
//    `encryData` / `sign` 字段。
//
//  === 命名陷阱（务必注意）===
//  Android 方法名 `aes256CbcEncryptBase64Key` 里带 "Base64"，但**输出其实是大写 HEX**：
//  ```
//  invoke-virtual WatchPy->bytesToHexUpper([B)Ljava/lang/String;
//  ```
//  方法名里的 "Base64" 只描述**输入 key 的编码**（`key32` 内部做 `b64d`）。
//  照名字实现成 base64 会 100% 失败。
//

import Foundation
import CommonCrypto

public enum WatchCipher {

    /// 全零 16 字节 IV。对应 `WatchCipher.ZERO16`。
    public static let zero16 = [UInt8](repeating: 0, count: 16)

    // MARK: - Key 归一化

    /// 把 base64 编码的密钥归一成 32 字节。
    ///
    /// 对应 `key32(String)`：
    /// ```
    /// b = b64d(keyB64)
    /// if (b.length >= 32) return copyOf(b, 32)   // 截断
    /// else return N(b, new byte[32 - b.length])  // 右侧补零
    /// ```
    /// `La3/j;->N([B[B)[B` 是 Kotlin 的 `ByteArray.plus`，即拼接。
    public static func key32(_ keyB64: String) -> [UInt8] {
        let raw = Base64Codec.decode(keyB64)
        if raw.count >= 32 {
            return Array(raw.prefix(32))
        }
        var out = raw
        out += [UInt8](repeating: 0, count: 32 - raw.count)
        return out
    }

    // MARK: - AES-256-CBC

    /// AES/CBC/PKCS5Padding 加密，输出**大写 HEX**。
    ///
    /// 对应 `aes256CbcEncryptBase64Key(plain, keyB64)`。
    ///
    /// - Parameters:
    ///   - plain: 明文字符串，按 UTF-8 取字节。
    ///   - keyB64: base64 形式的密钥（内部归一成 32 字节）。
    /// - Returns: 密文的大写十六进制字符串。
    public static func aes256CbcEncryptHex(plain: String, keyB64: String) throws -> String {
        let key = key32(keyB64)
        let data = Array(plain.utf8)
        let ct = try cbc(key: key, iv: zero16, data: data, encrypt: true)
        return Bytes.toHex(ct)
    }

    /// AES/CBC/PKCS5Padding 解密。输入为 HEX 或 Base64（自动识别）。
    ///
    /// 对应 `aes256CbcDecryptBase64Key(cipher, keyB64)`。
    public static func aes256CbcDecryptString(_ cipherText: String, keyB64: String) throws -> String {
        let key = key32(keyB64)
        let raw: [UInt8]
        if let hex = try? Bytes.fromHex(cipherText) {
            raw = hex
        } else {
            raw = Base64Codec.decode(cipherText)
        }
        let pt = try cbc(key: key, iv: zero16, data: raw, encrypt: false)
        return String(decoding: pt, as: UTF8.self)
    }

    // MARK: - CBC 底层

    /// 标准 AES-CBC，带 PKCS5/PKCS7 填充。
    public static func cbc(
        key: [UInt8],
        iv: [UInt8],
        data: [UInt8],
        encrypt: Bool
    ) throws -> [UInt8] {
        guard [16, 24, 32].contains(key.count) else {
            throw BydCryptoError.invalidKeyLength(expected: 32, actual: key.count)
        }
        guard iv.count == kCCBlockSizeAES128 else {
            throw BydCryptoError.invalidBlockLength(expected: 16, actual: iv.count)
        }
        // 解密时长度必须是 16 的整数倍
        if !encrypt {
            guard data.count % 16 == 0, !data.isEmpty else {
                throw BydCryptoError.invalidBlockLength(expected: 16, actual: data.count)
            }
        }

        let outCapacity = data.count + kCCBlockSizeAES128
        var out = [UInt8](repeating: 0, count: outCapacity)
        var moved = 0
        let inLength = data.count
        let keyLength = key.count

        // === 致命细节：CCOptions(0) 不等于 PKCS7 ===
        // CommonCrypto 的选项位：
        //   kCCOptionPKCS7Padding = 1
        //   kCCOptionECBMode      = 2
        // 传 0 的语义是「CBC + **不填充**」。不填充时 CCCrypt 要求明文长度
        // 必须是块大小的整数倍，否则直接返回 kCCParamError(-4303)。
        // 之前这里写成 CCOptions(0) 并注释「0 = CBC + PKCS7」是错的，
        // 导致 "hello"(5B) 这类输入全部 -4303、空串被加密成 0 字节。
        // Android 侧 Cipher.getInstance("AES/CBC/PKCS5Padding") 用满 16 字节块，
        // 所以这里必须显式带上 kCCOptionPKCS7Padding。
        let options = CCOptions(kCCOptionPKCS7Padding)

        // 空输入 + PKCS7 时 CCCrypt 需要非 nil 的输入指针，否则也可能 -4303。
        // Swift 里空数组的 withUnsafeBytes 会给出 nil baseAddress，
        // 所以给一个 1 字节的占位缓冲并传 inLength = 0。
        let inBuf: [UInt8] = data.isEmpty ? [0] : data

        let status = key.withUnsafeBytes { keyPtr -> CCCryptorStatus in
            iv.withUnsafeBytes { ivPtr -> CCCryptorStatus in
                inBuf.withUnsafeBytes { inPtr -> CCCryptorStatus in
                    out.withUnsafeMutableBytes { outPtr -> CCCryptorStatus in
                        CCCrypt(
                            CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            options,
                            keyPtr.baseAddress, keyLength,
                            ivPtr.baseAddress,
                            inPtr.baseAddress, inLength,
                            outPtr.baseAddress, outCapacity,
                            &moved
                        )
                    }
                }
            }
        }

        guard status == kCCSuccess else {
            throw BydCryptoError.aesFailure("CCCrypt(CBC) 返回 \(status)")
        }
        return Array(out[0..<moved])
    }

    // MARK: - HMAC / MD5

    /// HMAC-SHA256，输出大写 HEX。
    ///
    /// 对应 `hmacSha256Hex(text, key)`：key 与 text 都按 UTF-8 取字节。
    public static func hmacSha256Hex(text: String, key: String) -> String {
        let keyBytes = Array(key.utf8)
        let textBytes = Array(text.utf8)
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))

        keyBytes.withUnsafeBytes { kp in
            textBytes.withUnsafeBytes { tp in
                CCHmac(
                    CCHmacAlgorithm(kCCHmacAlgSHA256),
                    kp.baseAddress, keyBytes.count,
                    tp.baseAddress, textBytes.count,
                    &digest
                )
            }
        }
        return Bytes.toHex(digest)
    }

    /// MD5，输出大写 HEX。对应 `obfMd5(String)`。
    public static func md5Hex(_ s: String) -> String {
        md5Hex(Array(s.utf8))
    }

    /// MD5，输出大写 HEX。对应 `obfMd5(byte[])`。
    public static func md5Hex(_ data: [UInt8]) -> String {
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        data.withUnsafeBytes { p in
            _ = CC_MD5(p.baseAddress, CC_LONG(data.count), &digest)
        }
        return Bytes.toHex(digest)
    }

    // MARK: - 请求签名

    /// 构造 watch 接口的 `sign`。
    ///
    /// === 逐行还原 `buildWatchSign(params, signKey)` ===
    /// ```
    /// sb = ""
    /// for (k in params.keys) {          // 保持 LinkedHashMap 的插入顺序
    ///     if (k == "sign") continue
    ///     sb += k; sb += '='; sb += params[k]; sb += '&'
    /// }
    /// sb += "password="; sb += signKey
    /// return hmacSha256Hex(sb.toString(), signKey)
    /// ```
    ///
    /// 注意三点，任一处不符都会签名失败：
    /// 1. **键序**是 Map 的插入顺序，不做字典序排序。
    /// 2. 每个 `k=v` 后面都带 `&`，包括最后一项。
    /// 3. 末尾追加的是字面量 `"password="` + signKey。
    ///
    /// - Parameters:
    ///   - params: 有序键值对。
    ///   - signKey: 签名密钥，同时作为 HMAC 的 key。
    public static func buildWatchSign(
        params: [(String, String)],
        signKey: String
    ) -> String {
        var sb = ""
        for (k, v) in params where k != "sign" {
            sb += k
            sb += "="
            sb += v
            sb += "&"
        }
        sb += "password="
        sb += signKey
        return hmacSha256Hex(text: sb, key: signKey)
    }
}

// MARK: - Base64

/// Base64 编解码。Android 侧用 `android.util.Base64` 默认（带 `=` 补位、含换行不换行）。
public enum Base64Codec {

    /// 标准 Base64 编码。
    public static func encode(_ data: [UInt8]) -> String {
        Data(data).base64EncodedString()
    }

    /// 标准 Base64 解码，容忍空白与 URL-safe 变体。
    public static func decode(_ s: String) -> [UInt8] {
        var t = s.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: " ", with: "")
        // URL-safe → 标准
        t = t.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        // 补齐 padding
        let rem = t.count % 4
        if rem == 2 { t += "==" }
        else if rem == 3 { t += "=" }
        else if rem == 1 { return [] }

        guard let d = Data(base64Encoded: t, options: [.ignoreUnknownCharacters]) else {
            return []
        }
        return [UInt8](d)
    }
}
