//
//  WatchChan.swift
//  BydCarKeyCrypto
//
//  安卓 com.qinl.car.pub.cloud.WatchChan 的 Swift 等价实现。
//  这是**厂家云端唯一认可的载荷通道**（libwbsk 的 Wbsk 通道已被服务端拒绝，
//  返回业务码 216 / 224）。逐行对照 smali 重写，并与 Python 参考实现
//  （dl_re/dump/watchchan.py）保持完全相同的字节语义。
//
//  ── 加密 b(msg, prefix, device, time) ───────────────────────────────
//    ★ 第一步是 wrapDevice —— 很容易漏掉，漏了服务端稳定回 216
//    body = wrapDevice(msg, device, time)       追加设备画像 + checkcode
//    k    = (prefix == "S") ? 1 : 0
//    pre  = in0(body.utf8)                      固定用 IN0 表
//    iv   = iv0(ZERO16)                         固定用 IV0 表
//    ct   = whiteBoxCBCEncrypt(KEYS["wb_enc"+k], iv, pre)
//    out  = prefix + base64( out0(ct) )          固定用 OUT0 表
//
//  ── 解密 c(cipher) ──────────────────────────────────────────────────
//    cipher 为空 ⇒ ""
//    k    = (cipher[0] == "S") ? 1 : 0
//    raw  = base64decode(cipher[1...])
//    pre  = in1(raw)                            固定用 IN1 表
//    iv   = iv1(ZERO16)                         固定用 IV1 表
//    pt   = whiteBoxCBCDecrypt(KEYS["wb_dec"+k], iv, pre)
//    body = out1(pt, raw.count)                 固定用 OUT1 表，长度取密文字节数
//
//  关键：in0/iv0/out0 只用于加密，in1/iv1/out1 只用于解密。两组表不可互换。
//
//  ── AES 层的两条硬约束（由真机 + Unicorn 双重验证） ─────────────────
//  1. 加密输出长度恒为 ((n/16)+1)*16 —— 永远追加一个完整块。
//     填充字节不是 PKCS7 的 0x0b，而是来自置换表 T[len]（len=5 ⇒ 0xEF，
//     len=16 ⇒ 0x7A）。所以末块必须整体交给白盒，不能自己补 pad。
//  2. 白盒的多块内部循环在超过 7 块时会截断输出长度，因此必须**逐块**调用
//     并手工做 CBC 链接。单块调用结果与原生多块逐块相同。
//

import Foundation

public enum WatchChan {

    // MARK: - 编解码错误

    public enum ChanError: Error, CustomStringConvertible {
        case vmUnavailable(String)
        case badCipherLength(Int)
        case nativeFailed(String, Int, Int)

        public var description: String {
            switch self {
            case .vmUnavailable(let m): return "白盒通道不可用：\(m)"
            case .badCipherLength(let n): return "密文长度 \(n) 不是 16 的整数倍"
            case .nativeFailed(let w, let r, let o):
                return "白盒 \(w) 失败 ret=\(r) outlen=\(o)"
            }
        }
    }

    // MARK: - 单例

    /// 白盒 VM。加载失败时为 nil，所有通道调用随即抛错。
    public static let vm: WhiteBoxVM? = {
        do {
            return try WhiteBoxVM.load()
        } catch {
            NSLog("[BydCarKey] 白盒 VM 加载失败：%@", String(describing: error))
            return nil
        }
    }()

    static func requireVM() throws -> WhiteBoxVM {
        guard let v = vm else {
            throw ChanError.vmUnavailable("wb_*.bin 资源缺失或损坏")
        }
        return v
    }

    // MARK: - 前缀 → 密钥下标

    /// S 前缀走 1 号密钥，其余（含 F）走 0 号
    public static func keyIndex(forPrefix p: Character?) -> Int {
        p == "S" ? 1 : 0
    }

    // MARK: - 填充剥离

    /// 解密后的尾部填充处理。
    ///
    /// 白盒的填充字节是置换表值而非 PKCS7 常量，所以先按标准 PKCS7 试一次，
    /// 不成立再按「末尾连续相同的字节串」剥离一次。
    public static func stripPadding(_ body: [UInt8]) -> [UInt8] {
        guard let last = body.last else { return body }
        // 标准 PKCS7：值与长度都必须匹配
        if last >= 1 && last <= 16 {
            let p = Int(last)
            if body.count >= p {
                let tail = body.suffix(p)
                if tail.allSatisfy({ $0 == last }) {
                    return Array(body.dropLast(p))
                }
            }
        }
        // 表值填充：末尾连续相同字节，至少 2 个
        var i = body.count - 1
        while i >= 0 && body[i] == last { i -= 1 }
        let run = body.count - 1 - i
        if run >= 2 && body.count - run >= 0 {
            return Array(body[0...i])
        }
        return body
    }

    // MARK: - 加密

    /// 等价 smali `WatchChan.b(msg, prefix, device, time)`。
    ///
    /// ★ **先 wrapDevice 再加密**。smali L348 第一件事就是
    /// `wrapDevice(msg, device, time)`，把设备画像和 `checkcode` 追加进明文，
    /// 然后才 `getBytes → in0 → aesEncrypt → out0 → b64`。
    /// 漏掉这一步，服务端解出来的 JSON 缺 `checkcode`，直接回业务码 216。
    ///
    /// - Parameters:
    ///   - message: 明文（内部按 UTF-8 编码）
    ///   - prefix: `"F"`（普通请求）或 `"S"`（安全请求，换 1 号密钥）
    ///   - device: 覆盖设备画像的键值；nil 表示用 `DEVICE_DEFAULT`
    ///   - serviceTime: 服务端时间（十进制字符串）；nil 用本机毫秒
    public static func encrypt(_ message: String,
                               prefix: Character = "F",
                               device: [String: String]? = nil,
                               serviceTime: String? = nil) throws -> String {
        try encryptRaw(Array(message.utf8), prefix: prefix,
                       device: device, serviceTime: serviceTime)
    }

    /// 已 wrap 过的字节直接走加密，不再 wrapDevice。
    /// 只给自检和底层诊断用，正常请求请用 `encrypt(_:prefix:device:serviceTime:)`。
    public static func encryptRaw(_ plain: [UInt8],
                                  prefix: Character = "F",
                                  device: [String: String]? = nil,
                                  serviceTime: String? = nil) throws -> String {
        let vm = try requireVM()
        let k = keyIndex(forPrefix: prefix)

        // 0) 设备画像包装（smali L348）
        let wrapped = Array(wrapDevice(String(decoding: plain, as: UTF8.self),
                                       override: device,
                                       serviceTime: serviceTime).utf8)

        // 1) 明文过 IN0 表
        let pre = vm.map(.in0, wrapped)
        // 2) 白盒 CBC 加密（IV 走 IV0 表）
        let ct = try cbcEncrypt(vm: vm,
                                key: vm.encryptionKey(k),
                                iv: vm.iv0(),
                                data: pre)
        // 3) 密文过 OUT0 表
        let post = vm.map(.out0, ct)
        // 4) 加前缀 + base64
        return String(prefix) + Data(post).base64EncodedString()
    }

    // MARK: - 解密

    /// 等价 smali `WatchChan.c(cipher)`。
    ///
    /// - Returns: 明文。密文为空时返回 `""`。
    public static func decrypt(_ cipher: String) throws -> String {
        let body = try decryptRaw(cipher)
        return String(decoding: body, as: UTF8.self)
    }

    public static func decryptRaw(_ cipher: String) throws -> [UInt8] {
        guard !cipher.isEmpty else { return [] }
        let vm = try requireVM()
        let first = cipher.first
        let k = keyIndex(forPrefix: first)

        // 1) 去前缀后 base64 解码
        let b64 = String(cipher.dropFirst())
        guard let raw = Data(base64Encoded: b64,
                             options: .ignoreUnknownCharacters) else {
            throw ChanError.vmUnavailable("响应不是合法 base64")
        }
        let rawBytes = [UInt8](raw)
        guard rawBytes.count % 16 == 0, !rawBytes.isEmpty else {
            throw ChanError.badCipherLength(rawBytes.count)
        }
        // 2) 密文过 IN1 表
        let pre = vm.map(.in1, rawBytes)
        // 3) 白盒 CBC 解密（IV 走 IV1 表）
        let pt = try cbcDecrypt(vm: vm,
                                key: vm.decryptionKey(k),
                                iv: vm.iv1(),
                                data: pre)
        // 4) 明文过 OUT1 表，长度取**密文**字节数（与 smali 一致）
        let body = out1(vm: vm, pt, n: rawBytes.count)
        // 5) 剥填充
        return stripPadding(body)
    }

    /// smali `WatchChan.out1([B I)` 的截断规则：
    /// 逐字节查表得长度 n 的数组；若末字节为 0 且 n > 256，则去掉末尾 256 字节。
    static func out1(vm: WhiteBoxVM, _ input: [UInt8], n: Int) -> [UInt8] {
        let take = min(n, input.count)
        var out = vm.map(.out1, Array(input.prefix(take)))
        if out.count < n {
            // smali 用 new-array(n) 后逐字节写；正常路径下解密输出不短于 n
            out.append(contentsOf: [UInt8](repeating: 0, count: n - out.count))
        }
        if n > 0 && out[n - 1] == 0 && n > 256 {
            return Array(out.prefix(n - 256))
        }
        return out
    }

    // MARK: - 设备画像包装（wrapDevice）

    /// `WatchChan.DEVICE_DEFAULT`，逐条对齐 smali `.field DEVICE_DEFAULT`。
    public static let DEVICE_DEFAULT: [(String, String)] = [
        ("ostype", "and"),
        ("imei", "BANGCLE01234"),
        ("mac", "00:00:00:00:00:00"),
        ("model", "WATCH"),
        ("sdk", "35"),
        ("mod", "Xiaomi"),
    ]

    /// 按固定顺序追加的五个字段。
    /// smali `filled-new-array {ostype, imei, mac, model, sdk}` 定死了这个序，
    /// 顺序是协议的一部分，改动即 216。
    static let wrapFieldOrder = ["ostype", "imei", "mac", "model", "sdk"]

    /// `WatchCipher.obfMd5(String)`。
    ///
    /// 不是普通 MD5 十六进制：摘要按 4 字节字重排成 `[w3, w1, w2, w0]`，
    /// 即 `d[12..<16] + d[4..<8] + d[8..<12] + d[0..<4]`，再转**小写** hex。
    public static func obfMd5(_ text: String) -> String {
        let d = MD5.digest(Array(text.utf8))
        guard d.count == 16 else { return "" }
        var re = [UInt8]()
        re.reserveCapacity(16)
        re.append(contentsOf: d[12..<16])   // w3
        re.append(contentsOf: d[4..<8])     // w1
        re.append(contentsOf: d[8..<12])    // w2
        re.append(contentsOf: d[0..<4])     // w0
        return Bytes.toHexLower(re)
    }

    /// `WatchChan.appendField(body, key, value)`。
    ///
    /// * `body` 以 `]` 结尾 → 去掉末尾 2 个字符，追加 `,"k":"v"}]`
    /// * `body` 以 `}` 结尾 → 去掉末尾 1 个字符，追加 `,"k":"v"}`
    /// * 其它情况原样返回（smali 第三分支直接 return-object）
    ///
    /// `value` 不做转义，与 Kotlin 原实现一致；这些值全是画像常量或时间戳。
    public static func appendField(_ body: String, key: String,
                                   value: String) -> String {
        let pair = ",\"" + key + "\":\"" + value + "\""
        if body.hasSuffix("]") {
            return String(body.dropLast(2)) + pair + "}]"
        }
        if body.hasSuffix("}") {
            return String(body.dropLast(1)) + pair + "}"
        }
        return body
    }

    /// `WatchChan.wrapDevice(body, override, serviceTime)`。
    ///
    /// 步骤（逐条 smali L697-757）：
    /// 1. `LinkedHashMap(DEVICE_DEFAULT)`，再 `putAll(override)`
    /// 2. `serviceTime` 为空 ⇒ `System.currentTimeMillis()` 十进制字符串
    /// 3. 按 `ostype, imei, mac, model, sdk` 顺序各 appendField 一次（缺值用空串）
    /// 4. appendField `serviceTime`
    /// 5. appendField `mod`
    /// 6. appendField `checkcode = obfMd5(此刻的整个 body)`
    public static func wrapDevice(_ body: String,
                                  override: [String: String]? = nil,
                                  serviceTime: String? = nil) -> String {
        var merged = DEVICE_DEFAULT
        var index = [String: Int]()
        for (i, kv) in merged.enumerated() { index[kv.0] = i }
        if let ov = override {
            for (k, v) in ov {
                if let i = index[k] {
                    merged[i].1 = v
                } else {
                    index[k] = merged.count
                    merged.append((k, v))
                }
            }
        }
        func val(_ key: String) -> String {
            guard let i = index[key] else { return "" }
            return merged[i].1
        }

        let st: String
        if let s = serviceTime, !s.isEmpty {
            st = s
        } else {
            st = String(Int64(Date().timeIntervalSince1970 * 1000))
        }

        var out = body
        for k in wrapFieldOrder {
            out = appendField(out, key: k, value: val(k))
        }
        out = appendField(out, key: "serviceTime", value: st)
        out = appendField(out, key: "mod", value: val("mod"))
        out = appendField(out, key: "checkcode", value: obfMd5(out))
        return out
    }
    // MARK: - CBC 链接

    /// 加密：整块手工链接，**末块整体交给白盒**做（非 PKCS7 的）填充。
    static func cbcEncrypt(vm: WhiteBoxVM, key: [UInt8], iv: [UInt8],
                           data: [UInt8]) throws -> [UInt8] {
        let n = data.count
        let full = n / 16
        let rem = n % 16
        // 有残余时所有完整块都走链接；无残余时留最后一块给白盒补块
        let headCount = rem != 0 ? full : max(full - 1, 0)

        var out = [UInt8]()
        out.reserveCapacity(n + 32)
        var prev = iv

        for i in 0..<headCount {
            let blk = Array(data[(i * 16)..<(i * 16 + 16)])
            let (ret, ol, ct) = vm.nativeEncrypt(key: key, iv: prev, input: blk)
            if ret != 0 || ol < 16 {
                throw ChanError.nativeFailed("encrypt", ret, ol)
            }
            let c = Array(ct.prefix(16))
            out.append(contentsOf: c)
            prev = c
        }

        // 末块（可能为空，也可能是 1..16 字节的残块）
        let tail = Array(data[(headCount * 16)...])
        let (ret2, ol2, ct2) = vm.nativeEncrypt(key: key, iv: prev, input: tail)
        if ret2 != 0 {
            throw ChanError.nativeFailed("encrypt-tail", ret2, ol2)
        }
        out.append(contentsOf: ct2.prefix(max(ol2, 0)))
        return out
    }

    /// 解密：逐块调用白盒并手工链接。输出长度 == 输入长度。
    static func cbcDecrypt(vm: WhiteBoxVM, key: [UInt8], iv: [UInt8],
                           data: [UInt8]) throws -> [UInt8] {
        guard data.count % 16 == 0 else {
            throw ChanError.badCipherLength(data.count)
        }
        var out = [UInt8]()
        out.reserveCapacity(data.count)
        var prev = iv
        var i = 0
        while i < data.count {
            let blk = Array(data[i..<(i + 16)])
            let (ret, ol, pt) = vm.nativeDecrypt(key: key, iv: prev, input: blk)
            if ret != 0 || ol < 16 {
                throw ChanError.nativeFailed("decrypt", ret, ol)
            }
            out.append(contentsOf: pt.prefix(16))
            prev = blk
            i += 16
        }
        return out
    }

    // MARK: - 自检

    /// 与 Python 参考实现完全一致的固定向量，用于 CI 与设备侧自检。
    public struct Vet {
        public let name: String
        public let ok: Bool
        public let detail: String
    }

    public static func selfTest() -> [Vet] {
        var r: [Vet] = []

        func add(_ name: String, _ ok: Bool, _ detail: String) {
            r.append(Vet(name: name, ok: ok, detail: detail))
        }

        guard let vm = vm else {
            add("白盒 VM 加载", false, "资源缺失")
            return r
        }
        add("白盒 VM 加载", true,
            "\(vm.count) 条指令 / \(vm.opNames.count) 种 opcode")

        // 1) 权威设备 fixture：与安卓真机 logcat 抓到的一致
        let hello = (try? encrypt("hello", prefix: "F")) ?? "<失败>"
        add("b(\"hello\") == FsFbBBn9/qw4cYEF9S1Jk6w==",
            hello == "FsFbBBn9/qw4cYEF9S1Jk6w==", hello)
        add("c(\"FsFbBBn9/qw4cYEF9S1Jk6w==\") == hello",
            (try? decrypt("FsFbBBn9/qw4cYEF9S1Jk6w==")) == "hello",
            (try? decrypt("FsFbBBn9/qw4cYEF9S1Jk6w==")) ?? "<失败>")

        // 2) 真值链逐步核对（与 watchchan.py 的中间量完全一致）
        let i0 = vm.map(.in0, Array("hello".utf8))
        add("in0(\"hello\") == bca0b4b4a5",
            Bytes.toHexLower(i0) == "bca0b4b4a5",
            Bytes.toHexLower(i0))

        let (ret, ol, ct) = vm.nativeEncrypt(key: vm.encryptionKey(0),
                                            iv: vm.iv0(), input: i0)
        let ctHex = Bytes.toHexLower(Array(ct.prefix(max(ol, 0))))
        add("native_enc(in0) == a2c97009dfdf370d8c4250de55c14a77",
            ret == 0 && ctHex == "a2c97009dfdf370d8c4250de55c14a77", ctHex)

        let o0 = vm.map(.out0, Array(ct.prefix(max(ol, 0))))
        add("out0(native_enc) == b056c1067f7fab0e1c60417d4b5264eb",
            Bytes.toHexLower(o0) == "b056c1067f7fab0e1c60417d4b5264eb",
            Bytes.toHexLower(o0))

        // 3) 逐块 CBC 基线（Unicorn 与 VM 双向吻合的 5 条夹具）
        struct Fixture {
            let keyIdx: Int
            let plainHex: String
            let expectHex: String
        }
        let fixtures: [Fixture] = [
            Fixture(keyIdx: 0,
                    plainHex: "000102030405060708090a0b0c0d0e0f",
                    expectHex: "9a8cf0358b55381ace0f1660d96b241bf797c38d7df4d04f5c39994ddc3b2253"),
            Fixture(keyIdx: 0,
                    plainHex: "ffffffffffffffffffffffffffffffff",
                    expectHex: "40c7e32493d093cc4c1a0ed5a4e6b7d32a178cde5ff26a07a0307a4ebc5b3fab"),
            Fixture(keyIdx: 0,
                    plainHex: "00000000000000000000000000000000",
                    expectHex: "60eed9c595fa8dcb43423cfc1d6be0a9814b259c5680046c92ee21164492cef3"),
            Fixture(keyIdx: 1,
                    plainHex: "000102030405060708090a0b0c0d0e0f",
                    expectHex: "08bba47c86cff437f28cdb58b6dfdc17287f36bf4ff06fd22f44aee5f1cce973"),
        ]
        for f in fixtures {
            guard let pt = Bytes.fromHexUnchecked(f.plainHex) else { continue }
            let (r1, l1, c1) = vm.nativeEncrypt(key: vm.encryptionKey(f.keyIdx),
                                               iv: vm.iv0(), input: pt)
            let got = Bytes.toHexLower(Array(c1.prefix(max(l1, 0))))
            add("enc(key\(f.keyIdx), \(f.plainHex.prefix(8))…)",
                r1 == 0 && got == f.expectHex, got)
        }

        // 4) 任意长度往返（覆盖 0 / 块边界 / 大载荷）
        //
        //    注意比较对象：encrypt 会先 wrapDevice。纯字母串没有闭合符，
        //    wrapDevice 原样返回，所以能直接比原文；带 `}`/`]` 的 JSON 会被
        //    追加画像字段，必须比 wrapDevice 之后的结果。这里用固定
        //    serviceTime 让结果可复现。
        let FIXED_T = "1700000000000"
        var rtOK = true
        var rtBad: [String] = []
        for n in [0, 1, 5, 15, 16, 17, 31, 32, 33, 100, 200, 500, 1000, 4000] {
            let msg = String((0..<n).map { Character(UnicodeScalar(UInt8(0x41 + $0 % 26))) })
            let want = wrapDevice(msg, serviceTime: FIXED_T)
            guard let e = try? encrypt(msg, prefix: "F", serviceTime: FIXED_T),
                  let d = try? decrypt(e), d == want else {
                rtOK = false
                rtBad.append("n=\(n)")
                continue
            }
        }
        add("任意长度往返 (0…4000)", rtOK,
            rtOK ? "14 个长度全部还原（含 wrapDevice）"
                 : "失败：\(rtBad.joined(separator: ","))")

        // 5) UTF-8 / JSON 实际载荷
        let payloads = [
            "{\"vin\":\"LC0C76C4XR4273940\",\"cmd\":\"LOCKDOOR\",\"params\":{}}",
            "{\"a\":\"中文测试\"}",
            "锁车",
        ]
        var uOK = true
        var uBad: [String] = []
        for p in payloads {
            let want = wrapDevice(p, serviceTime: FIXED_T)
            guard let e = try? encrypt(p, prefix: "F", serviceTime: FIXED_T),
                  let d = try? decrypt(e), d == want else {
                uOK = false
                uBad.append(String(p.prefix(12)))
                continue
            }
        }
        add("UTF-8 / JSON 载荷往返", uOK,
            uOK ? "3 条全部还原（含 wrapDevice）" : "失败：\(uBad)")

        // 6) 前缀分路 F / S
        for pfx: Character in ["F", "S"] {
            let e = (try? encrypt("hello", prefix: pfx)) ?? ""
            let d = (try? decrypt(e)) ?? ""
            add("prefix=\(pfx) 往返", e.first == pfx && d == "hello",
                "\(e) → \(d)")
        }

        // 7) wrapDevice / appendField / obfMd5（真值由 Python 参考实现算出）
        let afFull = appendField("{\"a\":\"b\"}", key: "k", value: "v")
        add("appendField 收尾 }",
            afFull == "{\"a\":\"b\",\"k\":\"v\"}", afFull)

        let afArr = appendField("{\"a\":[\"x\"]}", key: "k", value: "v")
        add("appendField 收尾 ]",
            afArr == "{\"a\":[\"x\"],\"k\":\"v\"}]", afArr)

        let afRaw = appendField("hello", key: "k", value: "v")
        add("appendField 无闭合符", afRaw == "hello", afRaw)

        // MD5("") = d41d8cd98f00b204e9800998ecf8427e
        //   w0=d41d8cd9 w1=8f00b204 w2=e9800998 w3=ecf8427e
        let obfEmpty = obfMd5("")
        add("obfMd5 空串字重排",
            obfEmpty == "ecf8427e8f00b204e9800998d41d8cd9", obfEmpty)

        // MD5("abc") = 90015098 3cd24fb0 d6963f7d 28e17f72
        let obfAbc = obfMd5("abc")
        add("obfMd5 abc 字重排",
            obfAbc == "28e17f723cd24fb0d6963f7d90015098", obfAbc)

        let wFull = wrapDevice("{\"x\":\"1\"}", serviceTime: FIXED_T)
        let wFullWant = "{\"x\":\"1\",\"ostype\":\"and\","
            + "\"imei\":\"BANGCLE01234\",\"mac\":\"00:00:00:00:00:00\","
            + "\"model\":\"WATCH\",\"sdk\":\"35\","
            + "\"serviceTime\":\"1700000000000\",\"mod\":\"Xiaomi\","
            + "\"checkcode\":\"36c2b4abe2f7c8a0e302c8cb73369191\"}"
        add("wrapDevice 完整真值", wFull == wFullWant,
            wFull == wFullWant ? "逐字节一致" : String(wFull.suffix(80)))

        let wMac = wrapDevice("{\"x\":\"1\"}",
                              override: ["mac": "AA:BB:CC:DD:EE:FF"],
                              serviceTime: FIXED_T)
        let wMacWant = "{\"x\":\"1\",\"ostype\":\"and\","
            + "\"imei\":\"BANGCLE01234\",\"mac\":\"AA:BB:CC:DD:EE:FF\","
            + "\"model\":\"WATCH\",\"sdk\":\"35\","
            + "\"serviceTime\":\"1700000000000\",\"mod\":\"Xiaomi\","
            + "\"checkcode\":\"04d819bbc5b991eae9aed19cd214d60f\"}"
        add("wrapDevice 覆盖 mac", wMac == wMacWant,
            wMac == wMacWant ? "逐字节一致" : String(wMac.suffix(80)))

        add("wrapDevice 无闭合符原样",
            wrapDevice("hello", serviceTime: FIXED_T) == "hello",
            wrapDevice("hello", serviceTime: FIXED_T))

        // 8) 端到端：真实 remoteControl 内层 → wrap → 加密 → 解密逐字节还原
        let inner = "{\"vin\":\"LC0C76C4XR4273940\",\"tboxVersion\":\"3\","
            + "\"requestSerial\":\"1720000000000000\","
            + "\"autoType\":\"秦L DM-i\",\"commandPwd\":\"\","
            + "\"commandType\":\"LOCKDOOR\",\"controlParamsMap\":{},"
            + "\"source\":\"watch\",\"version\":\"470\",\"deviceType\":\"\"}"
        let wantE2E = wrapDevice(inner, serviceTime: FIXED_T)
        let e2e = (try? encrypt(inner, prefix: "F", serviceTime: FIXED_T)) ?? ""
        let back = (try? decrypt(e2e)) ?? ""
        add("端到端 remoteControl 载荷", !e2e.isEmpty && back == wantE2E,
            "密文 \(e2e.count) 字符，明文 \(wantE2E.count) 字符，还原 \(back == wantE2E)")
        // 9) 空密文
        add("c(\"\") == \"\"", (try? decrypt("")) == "", "空输入返回空串")

        return r
    }

    public static func selfTestReport() -> String {
        let vets = selfTest()
        var lines = ["==== WatchChan 通道自检 ===="]
        for v in vets {
            lines.append("\(v.ok ? "[通过]" : "[失败]") \(v.name) — \(v.detail)")
        }
        lines.append(vets.allSatisfy { $0.ok }
                     ? "结论: 全部通过" : "结论: 存在失败项，禁止上线")
        return lines.joined(separator: "\n")
    }
}
