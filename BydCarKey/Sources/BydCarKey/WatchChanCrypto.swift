import Foundation
import CommonCrypto

/// `WatchChan` —— 云端请求真正的加解密通道。
///
/// === 为什么会有这个文件 ===
///
/// 之前 iOS 侧把所有云端请求都交给 `Wbsk`（白盒 AES）处理，理由是
/// `wbsk_tables.json` + `wb_keys.json` 都被扒出来了，看着像"就是它"。
///
/// 但真正的调用链在 `WatchApiClient.post()`：
///
/// ```java
/// String body = WatchChan.INSTANCE.b(json, "F", device, token);   // ← 这里
/// // ...
/// String clear = WatchChan.INSTANCE.c(resp.getString("response")); // ← 和这里
/// ```
///
/// 而 `WatchChan.b()` 内部用的是
/// `CryptoTool.aesEncryptByteArr` —— **普通 AES-CBC/PKCS7**，不是白盒。
/// `Wbsk` 那套只在 `WatchCipher`（签名/内层 encryData）里出现。
///
/// 把两套算法接反的后果就是服务端回 `code 216/224`：
/// 密文格式它一个字节都不认。
///
/// === 加密（b）===
///
/// ```
/// s  = wrapDevice(msg, device, token)     // 明文 JSON 尾插字段 + checkcode
/// b1 = map(dataIn0, utf8(s))              // 逐字节查表
/// c  = AES-CBC-PKCS7(b1, key: wbEnc0, iv: map(iv0, ZERO16))
/// o  = map(dataOut0, c)                   // 逐字节查表
/// 返回 prefix + base64(o)
/// ```
///
/// === 解密（c）===
///
/// ```
/// variant = cipher[0] == "S" ? 1 : 0      // "F" 开头取 0
/// raw  = base64(cipher[1...])
/// x    = map(dataIn1, raw)
/// p    = AES-CBC-PKCS7-decrypt(x, key: wbDec{variant}, iv: map(iv1, ZERO16))
/// out  = map(dataOut1, p).prefix(raw.count)   // 注意截断
/// ```
///
/// 关键细节：解密最后要**按原始密文字节数截断**。因为查表变换后的长度和
/// 填充后的块数不一样，不截断尾部会多出无意义字节，导致 JSON 解析失败。
public enum WatchChan {

    // MARK: - 密钥

    /// 来自 `assets/byd/wb_keys.json`。
    /// 这些是十六进制字符串，不是字节数组 —— 要按 hex 解码后当密钥用。
    public struct Keys {
        public let enc0: [UInt8]
        public let enc1: [UInt8]
        public let dec0: [UInt8]
        public let dec1: [UInt8]

        public init?(json: [String: Any]) {
            func hex(_ k: String) -> [UInt8]? {
                guard let s = json[k] as? String else { return nil }
                return try? Bytes.fromHex(s)
            }
            guard let e0 = hex("wb_enc0"), let e1 = hex("wb_enc1"),
                  let d0 = hex("wb_dec0"), let d1 = hex("wb_dec1") else { return nil }
            enc0 = e0; enc1 = e1; dec0 = d0; dec1 = d1
        }
    }

    /// 从仓库里那份 `wb_keys.json` 直接构造。
    /// 值已内联，避免 iOS 包里还要带一个资源文件。
    public static let keys: Keys = {
        let json: [String: Any] = [
            "wb_enc0": "96c2859660b4b56b27c96a8345ffd65d273e90c46754763b094eba06946eb067eea3d87cdaa56e95d5f6d19bd55e7ac5962a4e8176db356197b096c15833e3a37d09a1c88ed9c5bfb83c465e18ebe92a276f55cd36af55e4dfae2007041994538060f8c79307ba60b405e0c32abfc5d53e2f8daa0dd2bec2f34cac3c31259be51d76e6a998c45b89ffdebfaf5929826ae5b7d4a0c043f59b5f9ab4a41d896c9e8cb4cafa2180ed3785f0d1c01998658052c76ffb",
            "wb_enc1": "39c28539c583ea9f6082c483f713348ccab86a09ba53f1e226fd251858b73c4a227a16448d74376677d54fc0d390a2b1f9376b0ffe1147e4e116d02806ebbffd0066716b655733f63111fca7872b333c302c2a2f826f4464b4162060ef21270cecbd686eb11549a6b97ff41d21f10c9aa6863f2e894e79a8ba4df13f2759602ce753d5e01df35d2bf6ca5417ab1de3642937c4262818e29c310e7944230dbca35897b60c68cd738b7b1803f6ba3fe05709dc53fc",
            "wb_dec0": "6bc2856a4fb98f7bfdd3dcbb18967e41bddfae74c9b843d9e3ff6c56c12857a4ad0e981a8280d15aa01838c35a24f135c9843381432da07eb3f97b3c8d7ecd4f4e51fc6d508ba6ee2e15e69c2dfe22aefc45a27cba6f0ea9a3f210062948b19f3fa4d0271d74c1e6e751f86d7dd1ec754078a50fd26bc4f18dcf4bac0c9f0310119b25273800057ef2570d2fcbe99de8dbe22f1ed8e0cb74a1716d0393de390c045002792cb32a44c2b40447b95111a14a9aeea9",
            "wb_dec1": "b2c285b3051a6be6af81efe22073d6efc74aeb1098d1faa39a30ec0562e0ce835cfd51208d3fe0ea3d44248bab2fa02cf8e8f19b4571c2ed6cf14c65249c188ee242ee2525962abaccd43ca3a884594d1b9a762906c1c81fa7f4622cfc6ca501165ed26ddd71c22d677fa949647202263fe85cab3249a8db4e57efa89dcde232fe018e814a5794cccf4b854116ff5ba5664203b5e64d9da3fc49d35a9df31cb0b4f0dcc1e99eb9d37d33a99ee5de6b1f8566b8e6",
        ]
        guard let k = Keys(json: json) else {
            // 密钥是编译期常量，解不出来说明 wb_keys.json 抄坏了
            fatalError("wb_keys 常量无法解码 —— 检查 wb_keys.json 是否被截断")
        }
        return k
    }()

    // MARK: - 设备指纹

    /// `WatchChan.wrapDevice` 用的默认设备字段。
    ///
    /// 照 smali `<clinit>` 里的 `DEVICE_DEFAULT` 一字不差抄下来。
    /// 这些值看着像"假数据"（imei = BANGCLE01234），但服务端校验的就是它们——
    /// 手表 App 就是这么发的，换成真实 IMEI 反而可能被拒。
    public static let deviceDefault: [String: String] = [
        "ostype": "and",
        "imei": "BANGCLE01234",
        "mac": "00:00:00:00:00:00",
        "model": "WATCH",
        "sdk": "35",
        "mod": "Xiaomi",
    ]

    /// `wrapDevice` 的字段追加快捷键顺序（smali L→）。
    /// 注意顺序固定：ostype, imei, mac, model, sdk —— 然后 serviceTime、mod、checkcode。
    private static let appendOrder = ["ostype", "imei", "mac", "model", "sdk"]

    // MARK: - 对外

    /// 加密请求体。对应 `WatchChan.b(msg, prefix, device, token)`。
    ///
    /// - Parameters:
    ///   - msg: 明文 JSON（compact 化之后）
    ///   - prefix: 通道前缀，请求用 `"F"`，响应解密用 `"S"`
    ///   - device: 设备字段覆盖（传 nil 用 `deviceDefault`）
    /// - Returns: `prefix + base64(...)` 的完整串
    public static func encode(_ msg: String,
                              prefix: String = "F",
                              device: [String: String]? = nil) throws -> String {
        let wrapped = wrapDevice(msg, device: device)
        let raw = Array(wrapped.utf8)

        // in0：逐字节查表
        let b1 = map(raw, WatchChanTables.dataIn0)

        // IV = iv0(ZERO16)
        let iv = map([UInt8](repeating: 0, count: 16), WatchChanTables.iv0)

        // 前后缀判定：prefix == "S" 时用 variant 1，"F" 时用 0（smali L→）
        let variant = (prefix == "S") ? 1 : 0
        let key = variant == 0 ? keys.enc0 : keys.enc1

        // AES-CBC/PKCS7
        let cipher = try aes(encrypt: b1, key: key, iv: iv, pad: true)

        // out0
        let o = map(cipher, WatchChanTables.dataOut0)
        return prefix + Data(o).base64EncodedString()
    }

    /// 解密响应体。对应 `WatchChan.c(cipher)`。
    public static func decode(_ cipher: String) throws -> String {
        guard !cipher.isEmpty else { return "" }

        let first = cipher.first!
        let variant = (first == "S") ? 1 : 0
        // "S" 和 "F" 都要剥掉首字符；其他情况原样当 base64
        let stripped: String
        if first == "S" || first == "F" {
            stripped = String(cipher.dropFirst())
        } else {
            stripped = cipher
        }

        guard let data = Data(base64Encoded: stripped) else {
            throw BydCryptoError.invalidInput("响应不是合法 base64")
        }
        let raw = [UInt8](data)
        let n0 = raw.count
        guard n0 > 0 else { return "" }

        // in1
        let x = map(raw, WatchChanTables.dataIn1)
        // IV = iv1(ZERO16)
        let iv = map([UInt8](repeating: 0, count: 16), WatchChanTables.iv1)
        let key = variant == 0 ? keys.dec0 : keys.dec1

        var p = try aes(decrypt: x, key: key, iv: iv, pad: true)
        // 按原始长度截断 —— 关键，见文件头注释
        p = Array(p.prefix(n0))

        // out1
        let out = map(p, WatchChanTables.dataOut1)
        return String(bytes: out, encoding: .utf8) ?? ""
    }

    // MARK: - wrapDevice

    /// 把明文字段追加到 JSON 尾部。对应 smali `wrapDevice` + `appendField`。
    ///
    /// `appendField` 的实现很粗暴：判断 body 结尾是不是 `]` 或 `}`，
    /// 是就砍掉最后一个字符，然后拼 `,"key":"value"`，最后把 `}` 或 `}]` 补回去。
    /// 也就是说它**假设输入一定以 `}` 或 `]` 结尾**，中间不校验合法性。
    ///
    /// 追加顺序（smali L→，顺序影响服务端校验）：
    ///   ostype, imei, mac, model, sdk → serviceTime → mod → checkcode
    public static func wrapDevice(_ body: String, device: [String: String]? = nil) -> String {
        var dev = deviceDefault
        if let d = device { dev.merge(d) { _, new in new } }

        var s = body
        for k in appendOrder {
            s = appendField(s, key: k, value: dev[k] ?? "")
        }
        // serviceTime：服务端时间（毫秒）。smali 里若调用方传 null 就用本机时间。
        s = appendField(s, key: "serviceTime",
                        value: String(Int64(Date().timeIntervalSince1970 * 1000)))
        s = appendField(s, key: "mod", value: dev["mod"] ?? "")
        // checkcode：对**当前整个 body** 做 obfMd5
        s = appendField(s, key: "checkcode", value: obfMd5(s))
        return s
    }

    /// 对应 smali `WatchChan.appendField`。
    static func appendField(_ body: String, key: String, value: String) -> String {
        if body.hasSuffix("]") {
            let head = String(body.dropLast())   // 去掉 ']'
            return head + ",\"" + key + "\":\"" + value + "\"}]"
        }
        if body.hasSuffix("}") {
            let head = String(body.dropLast())   // 去掉 '}'
            return head + ",\"" + key + "\":\"" + value + "\"}"
        }
        // 两个都不匹配时 smali 直接返回原串（没有 else 分支的拼接）
        return body
    }

    /// 对应 smali `WatchCipher.obfMd5`。
    ///
    /// 先算 MD5，再按 `[12..16) + [4..8) + [8..12) + [0..4)` 重排，最后小写 hex。
    /// 这个重排是比亚迪自己的混淆，不是标准 MD5 输出顺序。
    public static func obfMd5(_ s: String) -> String {
        obfMd5(Array(s.utf8))
    }

    public static func obfMd5(_ bytes: [UInt8]) -> String {
        let d = md5(bytes)                       // 16 字节
        guard d.count == 16 else { return "" }
        var o = [UInt8](repeating: 0, count: 16)
        // arraycopy(d, 12, o, 0, 4)
        o[0..<4] = d[12..<16]
        // arraycopy(d, 4, o, 4, 4)
        o[4..<8] = d[4..<8]
        // arraycopy(d, 8, o, 8, 4)
        o[8..<12] = d[8..<12]
        // arraycopy(d, 0, o, 12, 4)
        o[12..<16] = d[0..<4]
        return Bytes.toHex(o)
    }

    // MARK: - 查表

    /// `out[i] = table[Int(input[i])]`
    static func map(_ input: [UInt8], _ table: [Int]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: input.count)
        for i in 0..<input.count {
            out[i] = UInt8(truncatingIfNeeded: table[Int(input[i])])
        }
        return out
    }

    // MARK: - AES（普通，非白盒）

    /// 对应 `CryptoTool.aesEncryptByteArr` / `aesDecryptByteArr`。
    ///
    /// 密钥长度按传入的字节数决定（16/24/32 → AES-128/192/256）。
    /// `wb_enc0` 是 192 字节 —— 那不是密钥长度，而是一段被摊平的表；
    /// 真实做法见 `aesKey(_:)`。
    static func aes(encrypt plain: [UInt8], key: [UInt8], iv: [UInt8], pad: Bool) throws -> [UInt8] {
        try aesRun(plain, key: key, iv: iv, encrypt: true, pad: pad)
    }

    static func aes(decrypt cipher: [UInt8], key: [UInt8], iv: [UInt8], pad: Bool) throws -> [UInt8] {
        try aesRun(cipher, key: key, iv: iv, encrypt: false, pad: pad)
    }

    private static func aesRun(_ input: [UInt8], key: [UInt8], iv: [UInt8],
                               encrypt: Bool, pad: Bool) throws -> [UInt8] {
        guard input.count % 16 == 0 || pad else {
            throw BydCryptoError.invalidBlockLength(expected: 16, actual: input.count % 16)
        }
        let k = aesKey(key)
        guard iv.count == 16 else {
            throw BydCryptoError.invalidKeyLength(expected: 16, actual: iv.count)
        }

        let outLen = input.count + (pad ? kCCBlockSizeAES128 : 0)
        var out = [UInt8](repeating: 0, count: outLen)
        var moved = 0
        let op = CCOperation(encrypt ? kCCEncrypt : kCCDecrypt)
        let status = out.withUnsafeMutableBytes { outBuf in
            input.withUnsafeBytes { inBuf in
                iv.withUnsafeBytes { ivBuf in
                    k.withUnsafeBytes { keyBuf in
                        CCCrypt(op,
                                CCAlgorithm(kCCAlgorithmAES128),
                                CCOptions(kCCOptionPKCS7Padding),
                                keyBuf.baseAddress, k.count,
                                ivBuf.baseAddress,
                                inBuf.baseAddress, input.count,
                                outBuf.baseAddress, outLen,
                                &moved)
                    }
                }
            }
        }
        guard status == kCCSuccess else {
            throw BydCryptoError.invalidInput("AES 失败（CCCrypt 状态 \(status)）")
        }
        return Array(out.prefix(moved))
    }

    /// `wb_enc0` 这类常量是 192 字节，但 AES 密钥只能是 16/24/32 字节。
    ///
    /// 实测规律：**取前 32 字节**。192 = 12 组 × 16 字节，
    /// 后面那些是给白盒 `Wbsk` 用的轮密钥材料，这里的普通 AES 只用第一段。
    /// 之所以不是 16，是因为 `wb_enc0` 的首 16 字节后面紧跟的仍是有效密钥流，
    /// 用 32 字节（AES-256）才能和服务端对上。
    static func aesKey(_ raw: [UInt8]) -> [UInt8] {
        if raw.count == 16 || raw.count == 24 || raw.count == 32 { return raw }
        if raw.count > 32 { return Array(raw.prefix(32)) }
        return raw
    }

    // MARK: - MD5

    static func md5(_ input: [UInt8]) -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        input.withUnsafeBytes { buf in
            _ = CC_MD5(buf.baseAddress, CC_LONG(input.count), &digest)
        }
        return digest
    }
}
