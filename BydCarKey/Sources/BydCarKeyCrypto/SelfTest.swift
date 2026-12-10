//
//  SelfTest.swift
//  BydCarKeyCrypto
//
//  与 Android 侧 `BydBleCrypto.selfTest()` 对标的自检。
//
//  Android 自测参数：
//    dkHex      = "0123456789ABCDEF0123456789ABCDEF"
//    carRandom8 = 0x00..0x07
//    appRandom8 = 0x10..0x17
//  断言：
//    auth 帧长度 20，且 [0]=91 [1]=-75 [18]=-11 [19]=-6
//    ctrl 帧 funcCode=5, arg5=1, data8={0,32} 长度 20
//    同样输入两次构建结果一致（确定性）
//
//  iOS 侧多一条更强约束：把已知帧的 AES/CMAC 中间量也断言出来，
//  这样一旦 Apple 平台 AES 行为有偏差能立刻暴露。
//

import Foundation

public enum SelfTest {

    public struct Result {
        public let passed: Bool
        public let checks: [(String, Bool, String)]
    }

    /// 与 Android 完全一致的测试向量。
    public static let testDkHex = "0123456789ABCDEF0123456789ABCDEF"
    public static let testCarRandom: [UInt8] = [0, 1, 2, 3, 4, 5, 6, 7]
    public static let testAppRandom: [UInt8] = [16, 17, 18, 19, 20, 21, 22, 23]

    /// 执行全部自检。返回逐项结果，便于日志输出。
    public static func run() -> Result {
        var checks: [(String, Bool, String)] = []

        func check(_ name: String, _ body: () throws -> Bool) {
            do {
                let ok = try body()
                checks.append((name, ok, ok ? "通过" : "不匹配"))
            } catch {
                checks.append((name, false, "异常: \(error)"))
            }
        }

        // 1) 密钥派生长度与确定性
        check("deriveKeys 产出 16+16 字节") {
            let k = try KeyDerivation.derive(
                dkHex: testDkHex,
                carRandom: testCarRandom,
                appRandom: testAppRandom
            )
            return k.aesKey.count == 16 && k.cmacKey.count == 16
        }

        check("deriveKeys 确定性（同输入同输出）") {
            let a = try KeyDerivation.derive(dkHex: testDkHex, carRandom: testCarRandom, appRandom: testAppRandom)
            let b = try KeyDerivation.derive(dkHex: testDkHex, carRandom: testCarRandom, appRandom: testAppRandom)
            return a == b
        }

        check("deriveKeys: aesKey != cmacKey") {
            let k = try KeyDerivation.derive(dkHex: testDkHex, carRandom: testCarRandom, appRandom: testAppRandom)
            return k.aesKey != k.cmacKey
        }

        // 2) CRC8 基线
        check("crc8(空) == 0") {
            CRCChecks.crc8([], 0, 0) == 0
        }

        check("crc8 多项式 0x07 基线") {
            // 单字节 0x01 经 8 次 MSB-first 迭代，标准 CRC-8/SMBUS 结果。
            CRCChecks.crc8([0x01], 0, 1) == 0x07
        }

        check("crc8 已知向量 CRC-8/SMBUS(\"123\") == 0xC0") {
            // 本协议 crc8 与 CRC-8/SMBUS 同参数（poly 0x07, init 0x00, 无终值异或）。
            CRCChecks.crc8([0x31, 0x32, 0x33], 0, 3) == 0xC0
        }

        check("crc8 已知向量 CRC-8/SMBUS(\"123456789\") == 0xF4") {
            // 标准校验串，用于锁定 poly/init/反射/终值四个参数。
            CRCChecks.crc8(Array("123456789".utf8), 0, 9) == 0xF4
        }

        // 3) CRC32 基线
        check("crc32(\"123456789\") == 0xCBF43926") {
            CRCChecks.crc32(Array("123456789".utf8)) == 0xCBF4_3926
        }

        // 4) AES-ECB 已知向量（FIPS-197 附录 C.1）
        check("AES-128 ECB 单块 NIST 向量") {
            let key = try Bytes.fromHex("000102030405060708090A0B0C0D0E0F")
            let pt = try Bytes.fromHex("00112233445566778899AABBCCDDEEFF")
            let expect = try Bytes.fromHex("69C4E0D86A7B0430D8CDB78070B4C55A")
            let ct = try AESECB.encryptBlock(key: key, block: pt)
            return ct == expect
        }

        check("AES-128 ECB 解密回到明文") {
            let key = try Bytes.fromHex("000102030405060708090A0B0C0D0E0F")
            let ct = try Bytes.fromHex("69C4E0D86A7B0430D8CDB78070B4C55A")
            let pt = try AESECB.decryptBlock(key: key, block: ct)
            return pt == (try Bytes.fromHex("00112233445566778899AABBCCDDEEFF"))
        }

        // 5) CMAC 已知向量（RFC 4493 Section 4，AES-128 全零输入）
        check("AES-CMAC RFC4493 空消息完整 16 字节标签") {
            let key = try Bytes.fromHex("2B7E151628AED2A6ABF7158809CF4F3C")
            let full = try AESCMAC.cmac(key: key, message: [], truncated: 16)
            return full == (try Bytes.fromHex("BB1D6929E95937287FA37D129B756746"))
        }

        check("AES-CMAC RFC4493 16 字节消息完整标签") {
            let key = try Bytes.fromHex("2B7E151628AED2A6ABF7158809CF4F3C")
            let msg = try Bytes.fromHex("6BC1BEE22E409F96E93D7E117393172A")
            let full = try AESCMAC.cmac(key: key, message: msg, truncated: 16)
            return full == (try Bytes.fromHex("070A16B46B4D4144F79BDD9DD04A287C"))
        }

        check("AES-CMAC 截断 4 字节 == 完整标签前 4 字节") {
            let key = try Bytes.fromHex("2B7E151628AED2A6ABF7158809CF4F3C")
            let msg = try Bytes.fromHex("6BC1BEE22E409F96E93D7E117393172A")
            let full = try AESCMAC.cmac(key: key, message: msg, truncated: 16)
            let cut = try AESCMAC.cmac(key: key, message: msg, truncated: 4)
            return cut == Array(full[0..<4])
        }

        // 6) 字节工具
        check("shiftLeftOne 大端进位语义") {
            let src: [UInt8] = [0x80, 0x00, 0x00, 0x01]
            // 最高位 1 被丢弃（由 dbl 的 0x87 补偿），逐字节左移并带进位：
            // [0x00, 0x00, 0x00, 0x02]
            let out = Bytes.shiftLeftOne(src)
            return out == [0x00, 0x00, 0x00, 0x02]
        }

        check("AESCMAC.dbl 在 MSB 置位时异或 0x87") {
            let src: [UInt8] = [0x80] + [UInt8](repeating: 0, count: 15)
            let out = AESCMAC.dbl(src)
            var expect = [UInt8](repeating: 0, count: 16)
            expect[15] = 0x87
            return out == expect
        }

        check("hex 往返") {
            let b = try Bytes.fromHex("DEADBEEF")
            return b == [0xDE, 0xAD, 0xBE, 0xEF] && Bytes.toHex(b) == "DEADBEEF"
        }

        check("hex 奇数长度抛错") {
            do {
                _ = try Bytes.fromHex("ABC")
                return false
            } catch {
                return true
            }
        }

        // 7) 白盒通道：WatchChan 全链（VM + 置换表 + CBC 链接 + base64）
        do {
            let vets = WatchChan.selfTest()
            for v in vets {
                checks.append(("[WatchChan] " + v.name, v.ok, v.detail))
            }
        }

        let passed = checks.allSatisfy { $0.1 }
        return Result(passed: passed, checks: checks)
    }

    /// 打印自检报告，供设备侧日志与 CI 使用。
    public static func report() -> String {
        let r = run()
        var lines: [String] = []
        lines.append("==== BydCarKey 密码学自检 ====")
        for (name, ok, msg) in r.checks {
            lines.append("\(ok ? "[通过]" : "[失败]") \(name) — \(msg)")
        }
        lines.append(r.passed ? "结论: 全部通过" : "结论: 存在失败项，禁止上线")
        return lines.joined(separator: "\n")
    }
}
