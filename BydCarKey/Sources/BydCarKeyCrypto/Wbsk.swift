//
//  Wbsk.swift
//  BydCarKeyCrypto
//
//  白盒 AES 移植（对应 com.qinl.car.pub.byd.Wbsk）。
//
//  背景：BYD 云端 postSecure 的请求体是 {"request": Wbsk.encode(json)}，
//  响应是 {"response": Wbsk.decode(str)}。Android 侧这套算法是纯 Kotlin + smali，
//  不调用任何 .so（libwbsk_crypto_tool.so 是另一套标准 AES，与本链路无关），
//  因此可以完整搬到 iOS，无需原生库。
//
//  实现要点（逐条对齐 smali，勿按常规 AES 习惯改写）：
//  1. 这是 Chow-Wu 风格的全编码白盒：16 张 T 表（encTe0..3 / decTd0..3）
//     的四个字节是各自独立的双射编码后的结果，不能用标准 AES 表替代。
//  2. 因此 decrypt(encrypt(x)) != x 属于正常现象：encode 走 enc 表族、
//     decode 走 dec 表族，两者服务于不同方向（请求 vs 响应），并非互逆。
//     正确性判据是「与 Python 参考实现逐字节一致」，不是本地往返。
//  3. protXor 既充当字节 XOR，又合成外部编码，全部混合运算都必须走它。
//  4. 属性不对称：nibbleEncode / nibbleDecode / wbcInputEncode 是单次查表，
//     wbcOutputDecode 是双重查表（smali L1092-1097 连查两次）。
//

import Foundation

public enum Wbsk {

    // MARK: - 公开入口

    /// 加密请求体。对应 Wbsk.encode(String): String。
    ///
    /// 流水线（smali L457-470 -> encryptEnvelope L771-836）：
    /// utf8 -> wbcInputEncode -> addWbcPkcs7 -> 内层 CBC -> wbcOutputDecode
    /// -> base64 -> 与 wbcOutputDecode(IV_INNER) 逐字节 XOR
    /// -> wbcInputEncode -> addWbcPkcs7 -> 外层 CBC -> wbcOutputDecode -> base64
    public static func encode(_ plaintext: String) throws -> String {
        let pt = Array(plaintext.utf8)

        // 内层
        var p1 = nibbleSingle(WbskTablesData.mysteryEncode, pt)          // wbcInputEncode
        p1 = try addPad(p1)
        var c1 = try encryptCBC(p1, key: kInnerEnc, iv: ivInner, rounds: rInnerEnc)
        c1 = nibbleDouble(WbskTablesData.nibbleEncode, c1)               // wbcOutputDecode
        let b1 = Data(c1).base64EncodedString()
        let s = Array(b1.utf8)

        // 与掩码异或（Kotlin La3/j;->N 逐字节 XOR，长度取较短）
        // 注意 smali L814：掩码是 wbcOutputDecode(v9)，而 v9 在 L798 被赋成
        // fromHex(innerEncIvHex) —— 即内层 IV，不是外层 IV。
        let mask = nibbleDouble(WbskTablesData.nibbleEncode, ivInner)
        let x = xorShort(s, mask)

        // 外层
        var p2 = nibbleSingle(WbskTablesData.mysteryEncode, x)
        p2 = try addPad(p2)
        var c2 = try encryptCBC(p2, key: kOuterEnc, iv: ivOuter, rounds: rOuterEnc)
        c2 = nibbleDouble(WbskTablesData.nibbleEncode, c2)
        return Data(c2).base64EncodedString()
    }

    /// 解密响应体。对应 Wbsk.decode(String): String。
    ///
    /// 注意与 encode 的三处不对称（smali L385-455）：
    /// 1. 只有 4 个参数——内层 IV 藏在外层明文尾部 16 字节；
    /// 2. 首尾都用 nibbleEncode（单次），而不是 wbcOutputDecode；
    /// 3. 外层解密结果需先按 base64 字符串长度截断再解码。
    public static func decode(_ base64String: String) throws -> String {
        guard let raw = Data(base64Encoded: base64String) else {
            throw BydCryptoError.invalidInput("响应不是合法 base64")
        }
        let rawBytes = [UInt8](raw)
        let n0 = rawBytes.count

        // nibbleEncode（单次）——注意不是 wbcOutputDecode
        let x = nibbleSingle(WbskTablesData.nibbleEncode, rawBytes)
        // smali L400-402：与 ZERO256 异或，实为空操作，保留以对齐结构

        var d = try decryptCBC(x, key: kOuterDec, iv: ivOuterDec, rounds: rOuterDec)
        d = Array(d.prefix(n0))
        d = nibbleSingle(WbskTablesData.nibbleDecode, d)
        d = stripPad(d)

        // 尾部 16 字节即内层 IV
        guard d.count >= 16 else {
            throw BydCryptoError.invalidInput("响应外层明文过短: \(d.count) 字节")
        }
        let split = d.count - 16
        let head = Array(d[0..<split])
        let innerIV = Array(d[split..<d.count])

        guard let innerB64 = String(bytes: head, encoding: .utf8),
              let hbData = Data(base64Encoded: innerB64) else {
            throw BydCryptoError.invalidInput("响应内层不是合法 base64")
        }
        let hb = [UInt8](hbData)

        var y = nibbleSingle(WbskTablesData.nibbleEncode, hb)
        y = try decryptCBC(y, key: kInnerDec, iv: innerIV, rounds: rInnerDec)
        y = Array(y.prefix(hb.count))
        y = nibbleSingle(WbskTablesData.nibbleDecode, y)
        y = stripPad(y)

        return String(bytes: y, encoding: .utf8) ?? ""
    }

    // MARK: - 单块

    /// 加密单块。对应 encryptBlock([B,[B,I):[B。
    public static func encryptBlock(_ inp: [UInt8], keyData: [UInt8], rounds: Int) throws -> [UInt8] {
        try whiteBoxBlock(encTables, state: inp, key: keyData, rounds: rounds,
                          idx: encIdx, final: encFinal)
    }

    /// 解密单块。对应 decryptBlock([B,[B,I):[B。
    public static func decryptBlock(_ inp: [UInt8], keyData: [UInt8], rounds: Int) throws -> [UInt8] {
        try whiteBoxBlock(decTables, state: inp, key: keyData, rounds: rounds,
                          idx: decIdx, final: decFinal)
    }

    private static func whiteBoxBlock(_ t: Tables,
                                      state: [UInt8],
                                      key: [UInt8],
                                      rounds: Int,
                                      idx: [[Int]],
                                      final: [Int]) throws -> [UInt8] {
        guard state.count == 16 else {
            throw BydCryptoError.invalidBlockLength(expected: 16, actual: state.count)
        }
        // 末轮要读 key[rounds*16 ..< rounds*16+16]，越界即密钥材料不匹配
        guard key.count >= rounds * 16 + 16 else {
            throw BydCryptoError.invalidKeyLength(expected: rounds * 16 + 16, actual: key.count)
        }
        guard t.sbox.count == 256, t.initial.count == 256,
              t.round.count == 256, t.final.count == 256,
              t.te.count == 4, t.te.allSatisfy({ $0.count == 256 }) else {
            throw BydCryptoError.invalidInput("白盒表加载不完整")
        }

        // 初始白化：state[i] = protXor(init[i], inp[i], key[i])
        var st = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 {
            st[i] = UInt8(protXor(t.initial, Int(state[i]), Int(key[i])) & 0xFF)
        }

        for r in 1..<rounds {
            var acc: [UInt8]? = nil
            for k in 0..<4 {
                var cur = [UInt8](repeating: 0, count: 16)
                for c in 0..<4 {
                    let v = t.te[k][Int(st[idx[k][c]])]
                    cur[c * 4 + 0] = UInt8((v >> 24) & 0xFF)
                    cur[c * 4 + 1] = UInt8((v >> 16) & 0xFF)
                    cur[c * 4 + 2] = UInt8((v >> 8) & 0xFF)
                    cur[c * 4 + 3] = UInt8(v & 0xFF)
                }
                if var a = acc {
                    for i in 0..<16 {
                        a[i] = UInt8(protXor(t.round, Int(a[i]), Int(cur[i])) & 0xFF)
                    }
                    acc = a
                } else {
                    acc = cur
                }
            }
            let a = acc ?? [UInt8](repeating: 0, count: 16)
            for i in 0..<16 {
                st[i] = UInt8(protXor(t.round, Int(a[i]), Int(key[r * 16 + i])) & 0xFF)
            }
        }

        // 末轮：sbox 按 final 索引取，再与 key[rounds*16+i] 混合
        var out = [UInt8](repeating: 0, count: 16)
        for i in 0..<16 {
            let v = t.sbox[Int(st[final[i]])]
            out[i] = UInt8(protXor(t.final, Int(v), Int(key[rounds * 16 + i])) & 0xFF)
        }
        return out
    }

    // MARK: - CBC

    /// 对应 encryptCbc(plaintext, keyData, rounds, iv)。
    public static func encryptCBC(_ data: [UInt8],
                                  key: [UInt8],
                                  iv: [UInt8],
                                  rounds: Int) throws -> [UInt8] {
        guard iv.count == 16 else {
            throw BydCryptoError.invalidBlockLength(expected: 16, actual: iv.count)
        }
        var out = [UInt8]()
        out.reserveCapacity(data.count)
        var prev = iv
        var i = 0
        while i + 16 <= data.count {
            var blk = [UInt8](repeating: 0, count: 16)
            for j in 0..<16 { blk[j] = data[i + j] ^ prev[j] }
            let enc = try encryptBlock(blk, keyData: key, rounds: rounds)
            out.append(contentsOf: enc)
            prev = enc
            i += 16
        }
        return out
    }

    /// 对应 decryptCbc(ciphertext, keyData, rounds, iv)。
    public static func decryptCBC(_ data: [UInt8],
                                  key: [UInt8],
                                  iv: [UInt8],
                                  rounds: Int) throws -> [UInt8] {
        guard iv.count == 16 else {
            throw BydCryptoError.invalidBlockLength(expected: 16, actual: iv.count)
        }
        var out = [UInt8]()
        out.reserveCapacity(data.count)
        var prev = iv
        var i = 0
        while i + 16 <= data.count {
            let cur = Array(data[i..<(i + 16)])
            let dec = try decryptBlock(cur, keyData: key, rounds: rounds)
            for j in 0..<16 { out.append(dec[j] ^ prev[j]) }
            prev = cur
            i += 16
        }
        return out
    }

    // MARK: - 填充

    /// 对应 addWbcPkcs7(buf, 16)：填充字节由 mysteryEncode 映射，不是裸 n。
    public static func addPad(_ buf: [UInt8]) throws -> [UInt8] {
        let n = 16 - (buf.count % 16)
        guard n >= 1, n <= 16 else {
            throw BydCryptoError.invalidInput("填充长度非法: \(n)")
        }
        let hi = WbskTablesData.mysteryEncode[n >> 4] & 0x0F
        let lo = WbskTablesData.mysteryEncode[n & 0x0F] & 0x0F
        let pad = UInt8((hi << 4) | lo)
        return buf + [UInt8](repeating: pad, count: n)
    }

    /// 对应 stripPkcs7：末字节不在 1...16 或填充不一致时原样返回。
    public static func stripPad(_ buf: [UInt8]) -> [UInt8] {
        guard let last = buf.last else { return buf }
        let n = Int(last)
        guard n >= 1, n <= 16, n <= buf.count else { return buf }
        for i in (buf.count - n)..<buf.count where buf[i] != last {
            return buf
        }
        return Array(buf[0..<(buf.count - n)])
    }

    // MARK: - 半字节编码

    /// 单次半字节置换：out = (T[b>>4]&0xF)<<4 | (T[b&0xF]&0xF)。
    /// 用于 nibbleEncode / nibbleDecode / wbcInputEncode。
    public static func nibbleSingle(_ t: [UInt8], _ buf: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: buf.count)
        for i in 0..<buf.count {
            let hi = (t[Int(buf[i] >> 4)] & 0x0F) << 4
            let lo = t[Int(buf[i] & 0x0F)] & 0x0F
            out[i] = hi | lo
        }
        return out
    }

    /// 双重半字节置换：out = (T[T[b>>4]]&0xF)<<4 | (T[T[b&0xF]]&0xF)。
    /// 仅 wbcOutputDecode 使用（smali L1092-1097 各连查两次）。
    public static func nibbleDouble(_ t: [UInt8], _ buf: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: buf.count)
        for i in 0..<buf.count {
            let hi = (t[Int(t[Int(buf[i] >> 4)])] & 0x0F) << 4
            let lo = t[Int(t[Int(buf[i] & 0x0F)])] & 0x0F
            out[i] = hi | lo
        }
        return out
    }

    /// 对应 protXor(table, a, b)：半字节查表混合。
    public static func protXor(_ table: [UInt8], _ a: Int, _ b: Int) -> Int {
        let hi = Int(table[((a >> 4) << 4) ^ (b >> 4)]) & 0xF0
        let lo = (Int(table[(((a & 0x0F) << 4) ^ (b & 0x0F))]) & 0xFF) >> 4
        return hi | lo
    }

    private static func xorShort(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        let n = min(a.count, b.count)
        var out = [UInt8](repeating: 0, count: n)
        for i in 0..<n { out[i] = a[i] ^ b[i] }
        return out
    }

    // MARK: - 密钥解析

    /// 对应 parseWbcKey（smali L893-989）。
    ///
    /// mode = blob[0] ^ blob[3]；keyData[i-4] = blob[i] ^ blob[i % 3]（i 从 4 起）。
    public static func parseWbcKey(_ hex: String) throws -> ParsedWbcKey {
        let b = try Bytes.fromHex(hex)
        guard b.count >= 5 else {
            throw BydCryptoError.invalidInput("WBC key blob too short: \(b.count) bytes")
        }
        let mode = Int(b[0]) ^ Int(b[3])

        var keyData = [UInt8]()
        keyData.reserveCapacity(b.count - 4)
        for i in 4..<b.count {
            keyData.append(b[i] ^ b[i % 3])
        }

        let keyBits: Int
        switch mode {
        case 0x10, 0x11: keyBits = 128
        case 0x12, 0x13: keyBits = 192
        case 0x14, 0x15: keyBits = 256
        default:
            throw BydCryptoError.invalidInput(
                String(format: "Unknown WBC mode: 0x%02X", mode))
        }
        // smali L955-957: rounds = (keyBits >> 5) + 6
        let numRounds = (keyBits >> 5) + 6
        return ParsedWbcKey(mode: mode,
                            keySizeBits: keyBits,
                            numRounds: numRounds,
                            isDecrypt: mode & 1,
                            keyData: keyData)
    }

    // MARK: - 内部表结构

    struct Tables {
        let sbox: [UInt8]
        let te: [[UInt32]]
        let initial: [UInt8]
        let round: [UInt8]
        let final: [UInt8]
    }

    static let encTables = Tables(
        sbox: decodeB64(WbskTablesData.encSbox),
        te: [WbskTablesData.encTe0, WbskTablesData.encTe1,
             WbskTablesData.encTe2, WbskTablesData.encTe3].map { decodeU32($0) },
        initial: decodeB64(WbskTablesData.encInitXor),
        round: decodeB64(WbskTablesData.encRoundXor),
        final: decodeB64(WbskTablesData.encFinalXor)
    )

    static let decTables = Tables(
        sbox: decodeB64(WbskTablesData.decInvSbox),
        te: [WbskTablesData.decTd0, WbskTablesData.decTd1,
             WbskTablesData.decTd2, WbskTablesData.decTd3].map { decodeU32($0) },
        initial: decodeB64(WbskTablesData.decInitXor),
        round: decodeB64(WbskTablesData.decRoundXor),
        final: decodeB64(WbskTablesData.decFinalXor)
    )

    /// T 表是小端 u32 数组（Kotlin u32() 按 b0|b1<<8|b2<<16|b3<<24 组装）。
    private static func decodeU32(_ b64: String) -> [UInt32] {
        guard let d = Data(base64Encoded: b64) else { return [] }
        let bytes = [UInt8](d)
        var out = [UInt32]()
        out.reserveCapacity(bytes.count / 4)
        var i = 0
        while i + 4 <= bytes.count {
            out.append(UInt32(bytes[i])
                       | (UInt32(bytes[i + 1]) << 8)
                       | (UInt32(bytes[i + 2]) << 16)
                       | (UInt32(bytes[i + 3]) << 24))
            i += 4
        }
        return out
    }

    private static func decodeB64(_ b64: String) -> [UInt8] {
        guard let d = Data(base64Encoded: b64) else { return [] }
        return [UInt8](d)
    }

    // MARK: - 内嵌匿名索引数组（smali fill-array-data L728-731 / L335-338）

    /// encryptBlock：v10=[5,9,13,1] v11=[10,14,2,6] v12=[15,3,7,11]。
    /// 第 0 组直接用列偏移，因此 idx[0] = [0,4,8,12]。
    static let encIdx: [[Int]] = [
        [0, 4, 8, 12],
        [5, 9, 13, 1],
        [10, 14, 2, 6],
        [15, 3, 7, 11],
    ]

    /// encryptBlock 末轮 sbox 索引（16 项）。
    static let encFinal: [Int] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11]

    /// decryptBlock：v10=[13,1,5,9] v11=[10,14,2,6] v12=[7,11,15,3]。
    static let decIdx: [[Int]] = [
        [0, 4, 8, 12],
        [13, 1, 5, 9],
        [10, 14, 2, 6],
        [7, 11, 15, 3],
    ]

    /// decryptBlock 末轮 sbox 索引（16 项）。
    static let decFinal: [Int] = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3]

    // MARK: - 密钥材料（静态懒加载，避免每次调用重复 hex 解码）

    static let kInnerEnc: [UInt8] = parsedOrEmpty(WbskTablesData.KEY_INNER_ENCRYPT)
    static let kInnerDec: [UInt8] = parsedOrEmpty(WbskTablesData.KEY_INNER_DECRYPT)
    static let kOuterEnc: [UInt8] = parsedOrEmpty(WbskTablesData.KEY_OUTER_ENCRYPT)
    static let kOuterDec: [UInt8] = parsedOrEmpty(WbskTablesData.KEY_OUTER_DECRYPT)

    static let rInnerEnc: Int = parsedRounds(WbskTablesData.KEY_INNER_ENCRYPT)
    static let rInnerDec: Int = parsedRounds(WbskTablesData.KEY_INNER_DECRYPT)
    static let rOuterEnc: Int = parsedRounds(WbskTablesData.KEY_OUTER_ENCRYPT)
    static let rOuterDec: Int = parsedRounds(WbskTablesData.KEY_OUTER_DECRYPT)

    private static func parsedOrEmpty(_ hex: String) -> [UInt8] {
        (try? parseWbcKey(hex).keyData) ?? []
    }

    private static func parsedRounds(_ hex: String) -> Int {
        (try? parseWbcKey(hex).numRounds) ?? 10
    }

    static let ivInner: [UInt8] = (try? Bytes.fromHex(WbskTablesData.IV_INNER_ENCRYPT)) ?? []
    static let ivOuter: [UInt8] = (try? Bytes.fromHex(WbskTablesData.IV_OUTER_ENCRYPT)) ?? []
    static let ivOuterDec: [UInt8] = (try? Bytes.fromHex(WbskTablesData.IV_OUTER_DECRYPT)) ?? []
}

// MARK: - 解析结果

/// 对应 com.qinl.car.pub.byd.ParsedWbcKey。
public struct ParsedWbcKey: Equatable {
    public let mode: Int
    public let keySizeBits: Int
    public let numRounds: Int
    public let isDecrypt: Int
    public let keyData: [UInt8]

    public init(mode: Int,
                keySizeBits: Int,
                numRounds: Int,
                isDecrypt: Int,
                keyData: [UInt8]) {
        self.mode = mode
        self.keySizeBits = keySizeBits
        self.numRounds = numRounds
        self.isDecrypt = isDecrypt
        self.keyData = keyData
    }
}
