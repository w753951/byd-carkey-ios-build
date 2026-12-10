import XCTest
@testable import BydCarKeyCrypto
@testable import BydCarKey

/// CRC 与密码学向量测试。
///
/// 期望值来源：
///   CRC-8/ATM (poly 0x07, init 0x00) 与 CRC-32 (IEEE 802.3) 标准校验值
///   AES-128 ECB 取自 NIST SP 800-38A F.1.1
///   CMAC 取自 RFC 4493 附录
final class CryptoTests: XCTestCase {

    // MARK: - CRC8

    func testCrc8KnownVectors() throws {
        // CRC-8/ATM：poly 0x07，init 0x00，不反射，不异或
        XCTAssertEqual(CRCChecks.crc8([0x01], 0, 1), 0x07)
        XCTAssertEqual(CRCChecks.crc8(Array("123".utf8), 0, 3), 0xC0)
        // 标准校验串 "123456789" -> 0xF4
        XCTAssertEqual(CRCChecks.crc8(Array("123456789".utf8), 0, 9), 0xF4)
        // 空输入应为 init 值
        XCTAssertEqual(CRCChecks.crc8([], 0, 0), 0x00)
    }

    func testCrc8RangeArgument() throws {
        let buf: [UInt8] = [0xAA, 0xBB, 0x31, 0x32, 0x33, 0xCC]
        // 只算中间 "123"
        XCTAssertEqual(CRCChecks.crc8(buf, 2, 3), 0xC0)
        // 越界长度应被夹住而不是崩
        XCTAssertNoThrow(CRCChecks.crc8(buf, 2, 999))
    }

    // MARK: - CRC32

    func testCrc32KnownVector() throws {
        // 反射多项式 0xEDB88320，init/final 0xFFFFFFFF
        // crc32 的第二参数是「长度」，nil 表示整段
        XCTAssertEqual(CRCChecks.crc32(Array("123456789".utf8), 9), 0xCBF43926)
        XCTAssertEqual(CRCChecks.crc32([]), 0x00000000)
    }

    func testCrc32BigEndianBytes() throws {
        let b = CRCChecks.crc32BigEndianBytes(Array("123456789".utf8), 9)
        XCTAssertEqual(b, [0xCB, 0xF4, 0x39, 0x26])
    }

    // MARK: - AES-128 ECB

    func testAesEcbNistVector() throws {
        let key = try Bytes.fromHex("000102030405060708090A0B0C0D0E0F")
        let plain = try Bytes.fromHex("00112233445566778899AABBCCDDEEFF")
        let expect = try Bytes.fromHex("69C4E0D86A7B0430D8CDB78070B4C55A")

        let ct = try AESECB.encryptBlock(key: key, block: plain)
        XCTAssertEqual(Bytes.toHex(ct), Bytes.toHex(expect))

        let back = try AESECB.decryptBlock(key: key, block: ct)
        XCTAssertEqual(Bytes.toHex(back), Bytes.toHex(plain))
    }

    func testAesEcbMultiBlock() throws {
        let key = try Bytes.fromHex("000102030405060708090A0B0C0D0E0F")
        let plain = try Bytes.fromHex(
            "00112233445566778899AABBCCDDEEFF" +
            "00112233445566778899AABBCCDDEEFF"
        )
        let ct = try AESECB.encryptECB(key: key, data: plain)
        XCTAssertEqual(ct.count, 32)
        // 两块相同明文 + ECB -> 两块密文也相同
        XCTAssertEqual(Array(ct[0..<16]), Array(ct[16..<32]))
    }

    func testAesEcbRejectsBadLength() throws {
        let key = try Bytes.fromHex("000102030405060708090A0B0C0D0E0F")
        XCTAssertThrowsError(try AESECB.encryptBlock(key: key, block: [0, 1, 2]))
        XCTAssertThrowsError(try AESECB.encryptECB(key: key, data: [0, 1, 2]))
    }

    // MARK: - AES-CMAC

    func testCmacRfc4493() throws {
        // RFC 4493 附录 A 的测试密钥
        let key = try Bytes.fromHex("2B7E151628AED2A6ABF7158809CF4F3C")

        // 空消息
        let m0: [UInt8] = []
        XCTAssertEqual(Bytes.toHex(try AESCMAC.cmac(key: key, message: m0, truncated: 16)),
                       "BB1D6929E95937287FA37D129B756746")

        // 16 字节
        let m16 = try Bytes.fromHex("6BC1BEE22E409F96E93D7E117393172A")
        XCTAssertEqual(Bytes.toHex(try AESCMAC.cmac(key: key, message: m16, truncated: 16)),
                       "070A16B46B4D4144F79BDD9DD04A287C")

        // 40 字节 —— RFC 4493 要求，但本实现是**单块 CMAC**，输入上限 16 字节。
        // 这不是缺陷：协议里的 CMAC 只给 12 字节 data12 算完整性标签，
        // Android 侧 `BydBleCrypto.aesCmac4` 同样 `require(msg.size <= 16)`。
        let m40 = try Bytes.fromHex(
            "6BC1BEE22E409F96E93D7E117393172A" +
            "AE2D8A571E03AC9C9EB76FAC45AF8E51" +
            "30C81C46A35CE411E5FBC1191A0A52EF"
        )
        XCTAssertThrowsError(try AESCMAC.cmac(key: key, message: m40, truncated: 16)) { err in
            guard case BydCryptoError.invalidInput = err else {
                return XCTFail("超长输入应报 invalidInput，实际 \(err)")
            }
        }
    }

    /// 恰好 12 字节是协议真实用法（`data12`），必须能算且结果确定。
    func testCmacTwelveBytes() throws {
        let key = try Bytes.fromHex("2B7E151628AED2A6ABF7158809CF4F3C")
        let m12 = try Bytes.fromHex("D8FFFFFFFFFFFFFFFFFFFFFF")
        let mac4 = try AESCMAC.cmac(key: key, message: m12, truncated: 4)
        XCTAssertEqual(mac4.count, 4)
        // 同一输入两次必须一致（ECB 无 IV）
        XCTAssertEqual(mac4, try AESCMAC.cmac(key: key, message: m12, truncated: 4))
    }

    /// 16 字节是上限，刚好允许。
    func testCmacSixteenBytesIsLimit() throws {
        let key = try Bytes.fromHex("2B7E151628AED2A6ABF7158809CF4F3C")
        let m16 = try Bytes.fromHex("6BC1BEE22E409F96E93D7E117393172A")
        XCTAssertNoThrow(try AESCMAC.cmac(key: key, message: m16, truncated: 16))
        // 17 字节必须拒绝
        let m17 = m16 + [0x00]
        XCTAssertThrowsError(try AESCMAC.cmac(key: key, message: m17, truncated: 16))
    }

    /// 密钥必须是 16 字节。
    func testCmacRejectsBadKeyLength() throws {
        let m16 = try Bytes.fromHex("6BC1BEE22E409F96E93D7E117393172A")
        XCTAssertThrowsError(try AESCMAC.cmac(key: [0x00], message: m16, truncated: 16))
    }

    func testCmacTruncation() throws {
        let key = try Bytes.fromHex("2B7E151628AED2A6ABF7158809CF4F3C")
        let m16 = try Bytes.fromHex("6BC1BEE22E409F96E93D7E117393172A")
        let full = try AESCMAC.cmac(key: key, message: m16, truncated: 16)
        let half = try AESCMAC.cmac(key: key, message: m16, truncated: 4)
        // 截断取前 4 字节
        XCTAssertEqual(Array(half), Array(full[0..<4]))
    }

    // MARK: - 密钥派生

    func testDerivationShape() throws {
        let dk = String(repeating: "AB", count: 16)   // 32 hex = 16 字节
        let car = [UInt8](repeating: 0x11, count: 8)
        let app = [UInt8](repeating: 0x22, count: 8)

        let k = try KeyDerivation.derive(dkHex: dk, carRandom: car, appRandom: app)
        XCTAssertEqual(k.aesKey.count, 16)
        XCTAssertEqual(k.cmacKey.count, 16)
        // 两把子密钥必须不同，否则派生公式写错了
        XCTAssertNotEqual(k.aesKey, k.cmacKey)
    }

    func testDerivationDeterminism() throws {
        let dk = String(repeating: "CD", count: 16)
        let car = [UInt8](repeating: 0x33, count: 8)
        let app = [UInt8](repeating: 0x44, count: 8)
        let a = try KeyDerivation.derive(dkHex: dk, carRandom: car, appRandom: app)
        let b = try KeyDerivation.derive(dkHex: dk, carRandom: car, appRandom: app)
        XCTAssertEqual(a.aesKey, b.aesKey)
        XCTAssertEqual(a.cmacKey, b.cmacKey)
    }

    func testDerivationRejectsShortInput() throws {
        let dk = String(repeating: "AB", count: 16)
        XCTAssertThrowsError(try KeyDerivation.derive(
            dkHex: dk, carRandom: [1, 2, 3], appRandom: [1, 2, 3, 4, 5, 6, 7, 8]
        ))
    }

    func testRandom8NotAllZero() throws {
        // 极小概率全零；连续 32 次都全零说明实现有问题
        for _ in 0..<32 {
            let r = KeyDerivation.random8()
            XCTAssertEqual(r.count, 8)
            XCTAssertTrue(r.contains { $0 != 0 })
        }
    }

    // MARK: - Bytes 工具

    func testHexRoundTrip() throws {
        let h = "00FF5BB5F5FA"
        let b = try Bytes.fromHex(h)
        XCTAssertEqual(Bytes.toHex(b), h)
        XCTAssertEqual(Bytes.toHexLower(b), h.lowercased())
    }

    func testHexRejectsOddLength() throws {
        XCTAssertThrowsError(try Bytes.fromHex("ABC"))
        XCTAssertThrowsError(try Bytes.fromHex("ZZ"))
    }

    func testSliceClamps() throws {
        let b: [UInt8] = [1, 2, 3, 4, 5]
        XCTAssertEqual(Bytes.slice(b, 1, 3), [2, 3])
        // 越界应被夹住，不崩溃
        XCTAssertEqual(Bytes.slice(b, 3, 99), [4, 5])
        XCTAssertEqual(Bytes.slice(b, 99, 2), [])
    }

    func testConstantTimeEquals() throws {
        XCTAssertTrue(Bytes.constantTimeEquals([1, 2, 3], [1, 2, 3]))
        XCTAssertFalse(Bytes.constantTimeEquals([1, 2, 3], [1, 2, 4]))
        XCTAssertFalse(Bytes.constantTimeEquals([1, 2], [1, 2, 3]))
    }
}
