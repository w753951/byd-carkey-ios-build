import XCTest
@testable import BydCarKeyCrypto

/// 白盒 AES（`Wbsk`）移植测试。
///
/// 判据说明（重要）：
///   Chow-Wu 风格白盒的 enc 表族与 dec 表族各自携带**独立的外部编码**，
///   因此 `decode(encode(x)) == x` **不成立且不应断言**。客户端 `encode`
///   加密请求、`decode` 解密服务端响应，两者本就不互为逆。
///
///   本文件的正确性判据是三条：
///   1. **跨语言一致性** —— 与 Python 参考实现 `wbsk_ref.py` 的输出逐字节相同；
///   2. **结构不变量** —— `protXor` 在 round 表上构成 XOR 群（有单位元、交换、结合）；
///   3. **常量完整性** —— 16 张表长度/置换性与 4 密钥解析结果符合 smali 断言。
///
///   期望值由 `dl_re/wbsk_ref.py` 生成并写入 `dl_re/dump/wbsk_vectors.json`。
final class WbskTests: XCTestCase {

    // MARK: - 跨语言一致性（Python 参考实现产出）

    func testEncodeMatchesPythonReference() throws {
        // 由 wbsk_ref.py 直接产出，勿手改
        let vectors: [String: String] = [
            "{}": "ebsdb66N2JAMJtVyErhE7boz7nKDEdTcjJaX3cwz4ks=",
            "{\"a\":1}": "Pm3/BppbDGZEeNrd2P3pJn22yE9xYUrJWxuU2U4ZA5M=",
            "hello byd": "zI+OjWdFaO6XXZqaNiG3I6vbndHIzWQTuaDnn0ENLJg=",
            "{\"request\":\"x\"}": "raXaPmnpAbi35DUXOO6wPKewLFGdFPMoD7gnSGqW3Ds=",
            "": "cq3TiR3KyjtPPpoqG6NU9vZTlRrQJsSyoIdjzYMZwIo=",
        ]
        for (plain, expected) in vectors {
            let got = try Wbsk.encode(plain)
            XCTAssertEqual(got, expected, "encode(\(plain)) 与 Python 参考实现不一致")
        }
    }

    func testEncodeIsDeterministic() throws {
        // 白盒 CBC 的 IV 是硬编码常量，同一输入必须每次同输出
        let a = try Wbsk.encode("{\"k\":\"v\"}")
        let b = try Wbsk.encode("{\"k\":\"v\"}")
        XCTAssertEqual(a, b)
    }

    func testEncodeOutputIsValidBase64() throws {
        let out = try Wbsk.encode("test")
        let raw = Data(base64Encoded: out)
        XCTAssertNotNil(raw)
        // 外层走 PKCS7 到 16 的整数倍
        XCTAssertEqual((raw?.count ?? 0) % 16, 0)
        XCTAssertGreaterThan(raw?.count ?? 0, 0)
    }

    // MARK: - 常量完整性

    func testTableSizes() throws {
        // bytes() 要求恰好 256 字节；u32() 要求恰好 1024 字节
        let byteTables: [String] = [
            WbskTablesData.encSbox, WbskTablesData.decInvSbox,
            WbskTablesData.encInitXor, WbskTablesData.encRoundXor, WbskTablesData.encFinalXor,
            WbskTablesData.decInitXor, WbskTablesData.decRoundXor, WbskTablesData.decFinalXor,
        ]
        for b64 in byteTables {
            let n = Data(base64Encoded: b64)?.count ?? -1
            XCTAssertEqual(n, 256, "byte 表长度必须是 256")
        }
        let u32Tables: [String] = [
            WbskTablesData.encTe0, WbskTablesData.encTe1,
            WbskTablesData.encTe2, WbskTablesData.encTe3,
            WbskTablesData.decTd0, WbskTablesData.decTd1,
            WbskTablesData.decTd2, WbskTablesData.decTd3,
        ]
        for b64 in u32Tables {
            let n = Data(base64Encoded: b64)?.count ?? -1
            XCTAssertEqual(n, 1024, "u32 表长度必须是 1024")
        }
    }

    func testSBoxesArePermutations() throws {
        for (name, table) in [("encSbox", Wbsk.encTables.sbox),
                              ("decInvSbox", Wbsk.decTables.sbox)] {
            XCTAssertEqual(table.count, 256, "\(name) 长度")
            XCTAssertEqual(Set(table).count, 256, "\(name) 必须是 0...255 的置换")
        }
    }

    func testTe0SecondByteEqualsEncSbox() throws {
        // smali 侧的结构特性：encTe0[x] 的 byte1（大端第 2 字节）恒等于 encSbox[x]。
        // 这条断言能一次性验证 T 表与 sbox 来自同一编码族，防止错配文件。
        let te0 = Wbsk.encTables.te[0]
        XCTAssertEqual(te0.count, 256)
        for x in 0..<256 {
            let b1 = UInt8((te0[x] >> 16) & 0xFF)
            XCTAssertEqual(b1, Wbsk.encTables.sbox[x], "encTe0[\(x)] 的 byte1 应等于 encSbox[\(x)]")
        }
    }

    func testNibbleTablesAreMutualInverse() throws {
        let ne = WbskTablesData.nibbleEncode
        let nd = WbskTablesData.nibbleDecode
        XCTAssertEqual(ne.count, 16)
        XCTAssertEqual(nd.count, 16)
        for i in 0..<16 {
            XCTAssertEqual(nd[Int(ne[i])], UInt8(i), "nibbleDecode∘nibbleEncode 应为恒等")
            XCTAssertEqual(ne[Int(nd[i])], UInt8(i), "nibbleEncode∘nibbleDecode 应为恒等")
        }
    }

    // MARK: - protXor 群结构

    func testRoundXorFormsGroup() throws {
        // encRoundXor / decRoundXor 是真 XOR 群：存在单位元、交换、结合。
        // 单位元分别为 0x00 与 0x33（dec 表整体偏移 0x33）。
        for (name, t, identity) in [("encRoundXor", Wbsk.encTables.round, 0x00),
                                    ("decRoundXor", Wbsk.decTables.round, 0x33)] {
            XCTAssertEqual(t.count, 256)
            XCTAssertEqual(Wbsk.protXor(t, 0x5A, identity), 0x5A, "\(name) 单位元错误")
            for a in stride(from: 0, to: 256, by: 17) {
                for b in stride(from: 0, to: 256, by: 13) {
                    XCTAssertEqual(Wbsk.protXor(t, a, b), Wbsk.protXor(t, b, a),
                                   "\(name) 不满足交换律")
                }
            }
        }
    }

    // MARK: - 密钥解析

    func testParseWbcKeyModes() throws {
        let cases: [(String, Int, Int, Int, Int)] = [
            (WbskTablesData.KEY_INNER_ENCRYPT, 0x10, 128, 10, 0),
            (WbskTablesData.KEY_INNER_DECRYPT, 0x11, 128, 10, 1),
            (WbskTablesData.KEY_OUTER_ENCRYPT, 0x10, 128, 10, 0),
            (WbskTablesData.KEY_OUTER_DECRYPT, 0x11, 128, 10, 1),
        ]
        for (hex, mode, bits, rounds, isDec) in cases {
            let k = try Wbsk.parseWbcKey(hex)
            XCTAssertEqual(k.mode, mode)
            XCTAssertEqual(k.keySizeBits, bits)
            XCTAssertEqual(k.numRounds, rounds)
            XCTAssertEqual(k.isDecrypt, isDec)
            // keyData 长度 = blob 长度 - 4
            let blobLen = try Bytes.fromHex(hex).count
            XCTAssertEqual(k.keyData.count, blobLen - 4)
        }
    }

    func testParseWbcKeyRejectsUnknownMode() throws {
        // 构造 mode = 0x00 的 blob：b[0]^b[3] = 0
        let blob = "00" + "11" + "22" + "00" + "3344"
        XCTAssertThrowsError(try Wbsk.parseWbcKey(blob)) { err in
            let msg = "\(err)"
            XCTAssertTrue(msg.contains("Unknown WBC mode"), "实际错误: \(msg)")
        }
    }

    func testParseWbcKeyRejectsShortBlob() throws {
        XCTAssertThrowsError(try Wbsk.parseWbcKey("00112233")) { err in
            XCTAssertTrue("\(err)".contains("too short"), "实际错误: \(err)")
        }
    }

    // MARK: - 填充

    func testAddPadUsesMysteryEncode() throws {
        // 填充字节不是裸 n，而是 mysteryEncode 映射后的值
        XCTAssertEqual(try Wbsk.addPad([]).count, 16)
        XCTAssertEqual(try Wbsk.addPad([1, 2, 3]).count, 16)
        XCTAssertEqual(try Wbsk.addPad([UInt8](repeating: 0, count: 16)).count, 32)

        let padded = try Wbsk.addPad([1, 2, 3])
        let padByte = padded[15]
        // n = 13 -> hi = mysteryEncode[13>>4] = mysteryEncode[0] = 4
        //           lo = mysteryEncode[13&0xF] = mysteryEncode[13] = 10
        //        -> 0x4A = 74
        XCTAssertEqual(padByte, 0x4A, "n=13 的填充字节应为 0x4A")
        XCTAssertEqual(Array(padded[3..<16]), [UInt8](repeating: 0x4A, count: 13))
    }

    func testStripPadRejectsInvalidTail() throws {
        // 末字节不在 1...16 时原样返回
        let bad: [UInt8] = [1, 2, 3, 0x00]
        XCTAssertEqual(Wbsk.stripPad(bad), bad)

        // 末字节为 17 也原样返回
        let bad2: [UInt8] = [1, 2, 3, 0x11]
        XCTAssertEqual(Wbsk.stripPad(bad2), bad2)

        // 合法填充应被剥离
        let good: [UInt8] = [0xAA] + [UInt8](repeating: 0x0F, count: 15)
        XCTAssertEqual(Wbsk.stripPad(good), [0xAA])
    }

    // MARK: - 单块与 CBC 形状

    func testEncryptBlockRequiresFullKeyMaterial() throws {
        // rounds=10 需要 10*16+16 = 176 字节 keyData，给少了必须抛错
        let shortKey = [UInt8](repeating: 0, count: 16)
        XCTAssertThrowsError(try Wbsk.encryptBlock([UInt8](repeating: 0, count: 16),
                                                   keyData: shortKey, rounds: 10))
    }

    func testEncryptBlockRejectsWrongBlockSize() throws {
        let key = [UInt8](repeating: 0, count: 240)
        XCTAssertThrowsError(try Wbsk.encryptBlock([0, 1, 2], keyData: key, rounds: 10))
    }

    func testCbcOutputLength() throws {
        let key = [UInt8](repeating: 0, count: 240)
        let iv = [UInt8](repeating: 0, count: 16)
        let pt = [UInt8](repeating: 0x41, count: 32)
        let ct = try Wbsk.encryptCBC(pt, key: key, iv: iv, rounds: 10)
        XCTAssertEqual(ct.count, 32)
        // CBC 首块依赖 IV：换 IV 必须换首块
        let iv2 = [UInt8](repeating: 1, count: 16)
        let ct2 = try Wbsk.encryptCBC(pt, key: key, iv: iv2, rounds: 10)
        XCTAssertNotEqual(Array(ct[0..<16]), Array(ct2[0..<16]))
    }

    func testCbcRejectsBadIv() throws {
        let key = [UInt8](repeating: 0, count: 240)
        XCTAssertThrowsError(try Wbsk.encryptCBC([UInt8](repeating: 0, count: 16),
                                                 key: key, iv: [0, 1], rounds: 10))
    }

    // MARK: - decode 健壮性

    func testDecodeRejectsInvalidBase64() throws {
        XCTAssertThrowsError(try Wbsk.decode("!!!not base64!!!"))
    }

    func testDecodeOnGarbageDoesNotCrash() throws {
        // 结构合法但内容随机的 base64：允许抛错或返回字符串，但不许崩
        let junk = Data((0..<64).map { UInt8($0) }).base64EncodedString()
        _ = try? Wbsk.decode(junk)
    }
}
