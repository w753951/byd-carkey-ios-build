//
//  HandshakeFrameTests.swift
//  BydCarKeyTests
//
//  握手帧回归测试。
//
//  这里的期望值全部来自**真机运行时采样**（Frida 对
//  `com.byd.aeri.projectCore.bluetooth.btkey.codec.BtJniUtils` 的
//  `createWakeUpFrame / createVersionFrame / createKaFrame /
//  createAppRndFrame` 逐帧抓取），不是猜的。
//
//  任何时候改动 `BydKeyEngine.WireLayout` 都必须让这些断言继续通过；
//  一旦失败，说明握手帧又偏了，车机必然不回应 → 表现为
//  「采集中 / 判定值 -- dBm / 失败: 断开」。
//

import XCTest
@testable import BydCarKey
import BydCarKeyCrypto

final class HandshakeFrameTests: XCTestCase {

    private func hx(_ b: [UInt8]) -> String {
        b.map { String(format: "%02X", $0) }.joined()
    }

    private func bytes(_ s: String) -> [UInt8] {
        var out: [UInt8] = []
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            out.append(UInt8(s[i..<j], radix: 16)!)
            i = j
        }
        return out
    }

    // MARK: - 唤醒帧

    /// 真机 `createWakeUpFrame()` = `5AA5D50000F5FA`（7 字节常数）。
    func testWakeFrameIsConstant() {
        XCTAssertEqual(hx(BydKeyEngine.WireLayout.wakeFrame), "5AA5D50000F5FA")
        XCTAssertEqual(BydKeyEngine.WireLayout.wakeFrame.count, 7)
        XCTAssertEqual(BydKeyEngine.WireLayout.wakeFrameLength, 7)
        // 帧头与帧尾
        XCTAssertEqual(BydKeyEngine.WireLayout.wakeFrame[0], 0x5A)
        XCTAssertEqual(BydKeyEngine.WireLayout.wakeFrame[1], 0xA5)
        XCTAssertEqual(BydKeyEngine.WireLayout.wakeFrame[2], 0xD5)
        XCTAssertEqual(BydKeyEngine.WireLayout.wakeFrame[5], 0xF5)
        XCTAssertEqual(BydKeyEngine.WireLayout.wakeFrame[6], 0xFA)
    }

    // MARK: - 版本帧

    /// 真机实测：`5AA5D10167C6697351FF4AEC29CDBAABF231F5FA`
    func testVersionFrameMatchesRealCapture() {
        let real = "5AA5D10167C6697351FF4AEC29CDBAABF231F5FA"
        let frame = bytes(real)
        let random13 = Array(frame[4..<17])

        let built = BydKeyEngine.WireLayout.versionFrame(random13: random13)

        XCTAssertEqual(built.count, 20)
        XCTAssertEqual(hx(built), real)
        XCTAssertEqual(built[0], 0x5A)
        XCTAssertEqual(built[1], 0xA5)
        XCTAssertEqual(built[2], 0xD1)
        XCTAssertEqual(built[3], 0x01, "版本号必须为 1")
    }

    // MARK: - KA 帧

    /// 真机实测：`5AA5D058A3A7D15A254F2D5D053B21FFFF86F5FA`
    func testKaFrameMatchesRealCapture() {
        let real = "5AA5D058A3A7D15A254F2D5D053B21FFFF86F5FA"
        let frame = bytes(real)
        let random12 = Array(frame[3..<15])

        let built = BydKeyEngine.WireLayout.kaFrame(random12: random12)

        XCTAssertEqual(built.count, 20)
        XCTAssertEqual(hx(built), real)
        XCTAssertEqual(built[2], 0xD0)
        XCTAssertEqual(built[15], 0xFF, "KA 帧 [15] 固定 FF")
        XCTAssertEqual(built[16], 0xFF, "KA 帧 [16] 固定 FF")
    }

    // MARK: - AppRnd 帧

    /// 真机实测（keyNo=0）：`5AA5D65903C38A796D09EB00FFFFFFFFFF1DF5FA`
    func testAppRandomFrameKeyNoZero() {
        let real = "5AA5D65903C38A796D09EB00FFFFFFFFFF1DF5FA"
        let frame = bytes(real)
        let random8 = Array(frame[3..<11])
        let keyNo = frame[11]

        let built = BydKeyEngine.WireLayout.appRandomFrame(keyNo: keyNo, random8: random8)

        XCTAssertEqual(hx(built), real)
        XCTAssertEqual(built[2], 0xD6)
        XCTAssertEqual(built[11], 0x00, "keyNo 落点必须是 [11]")
    }

    /// 真机实测（keyNo=1）：`5AA5D65903C38A796D09EB01FFFFFFFFFF34F5FA`
    ///
    /// 同一随机数仅改 keyNo，验证 `[11]` 与 CRC 联动。
    func testAppRandomFrameKeyNoOne() {
        let real = "5AA5D65903C38A796D09EB01FFFFFFFFFF34F5FA"
        let frame = bytes(real)
        let random8 = Array(frame[3..<11])
        let keyNo = frame[11]

        let built = BydKeyEngine.WireLayout.appRandomFrame(keyNo: keyNo, random8: random8)

        XCTAssertEqual(hx(built), real)
        XCTAssertEqual(built[11], 0x01)
        // 只有 [11] 与 [17] 与 keyNo=0 版本不同
        XCTAssertEqual(built[13], 0xFF)
        XCTAssertEqual(built[14], 0xFF)
        XCTAssertEqual(built[15], 0xFF)
        XCTAssertEqual(built[16], 0xFF)
    }

    /// AppRnd 随机数回读必须与写入一致。
    func testAppRandomRoundTrip() {
        let rnd: [UInt8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]
        let f = BydKeyEngine.WireLayout.appRandomFrame(keyNo: 2, random8: rnd)
        XCTAssertEqual(BydKeyEngine.WireLayout.appRandom8(of: f), rnd)
        XCTAssertEqual(f[11], 2)
    }

    // MARK: - CRC8 覆盖范围

    /// `5A A5` 家族的 CRC8 覆盖 `[0..<17)`——**包含 CRC 槽自身**。
    ///
    /// 这与 `5B B5` 帧的 `[0..<16)` 不同，是最容易搞错的一点。
    func testCrcCoversIncludingSlot() {
        let samples = [
            "5AA5D10167C6697351FF4AEC29CDBAABF231F5FA",
            "5AA5D058A3A7D15A254F2D5D053B21FFFF86F5FA",
            "5AA5D65903C38A796D09EB00FFFFFFFFFF1DF5FA",
            "5AA5D65903C38A796D09EB01FFFFFFFFFF34F5FA",
        ]
        for s in samples {
            let f = bytes(s)
            let inFrame = f[17]
            let c17 = CRCChecks.crc8(f, 0, 17)
            let c16 = CRCChecks.crc8(f, 0, 16)

            XCTAssertEqual(c17, inFrame, "\(s)：CRC8 必须覆盖 [0..<17)")
            XCTAssertNotEqual(c16, inFrame, "\(s)：覆盖 [0..<16) 是错的")
            XCTAssertTrue(BydKeyEngine.WireLayout.verifyPlain(f), "\(s) 应通过 verifyPlain")
        }
    }

    // MARK: - 帧头更正

    /// 握手帧帧头是 `5A A5`，不是 `5B B5`。
    func testHandshakeHeaderIs5AA5() {
        XCTAssertEqual(BydKeyEngine.WireLayout.header0, 0x5A)
        XCTAssertEqual(BydKeyEngine.WireLayout.header1, 0xA5)
        // 控车帧帧头仍是 5B B5
        XCTAssertEqual(BydFrame.magic0, 0x5B)
        XCTAssertEqual(BydFrame.magic1, 0xB5)
    }

    /// opcode 更正：D5/D1/D0/D6，不是 E0/E4/E6/E7。
    func testOpcodes() {
        XCTAssertEqual(BydKeyEngine.WireLayout.opWake, 0xD5)
        XCTAssertEqual(BydKeyEngine.WireLayout.opVersion, 0xD1)
        XCTAssertEqual(BydKeyEngine.WireLayout.opKa, 0xD0)
        XCTAssertEqual(BydKeyEngine.WireLayout.opAppRandom, 0xD6)
    }
}
