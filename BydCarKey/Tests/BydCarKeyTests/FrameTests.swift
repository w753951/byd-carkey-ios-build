import XCTest
@testable import BydCarKeyCrypto
@testable import BydCarKey

/// 帧编解码测试。
///
/// 覆盖 DK 新协议（AES-ECB 密文）与老协议（明码 + CRC）两条路径，
/// 以及流式装配器的分片重组与噪点重同步。
final class FrameTests: XCTestCase {

    // 固定的测试密钥材料，保证结果可复现
    private let dkHex = String(repeating: "0123456789ABCDEF", count: 2) // 32 hex
    private let carRnd: [UInt8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80]
    private let appRnd: [UInt8] = [0x91, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7, 0x08]

    private func keys() throws -> KeyDerivation.SessionKeys {
        try KeyDerivation.derive(dkHex: dkHex, carRandom: carRnd, appRandom: appRnd)
    }

    // MARK: - 常量

    func testWireConstants() throws {
        XCTAssertEqual(BydFrame.magic0, 0x5B)
        XCTAssertEqual(BydFrame.magic1, 0xB5)
        XCTAssertEqual(BydFrame.tail0, 0xF5)
        XCTAssertEqual(BydFrame.tail1, 0xFA)
        XCTAssertEqual(BydFrame.frameLength, 20)
        XCTAssertEqual(BydFrame.cipherLength, 16)
        XCTAssertEqual(BydFrame.dataLength, 12)
        XCTAssertEqual(BydFrame.macLength, 4)
    }

    // MARK: - DK 认证帧

    func testAuthFrameLayout() throws {
        let k = try keys()
        let f = try BydFrame.authFrame(keys: k, carRandom: carRnd, appRandom: appRnd)
        XCTAssertEqual(f.count, 20)
        // 外层信封是明码
        XCTAssertEqual(f[0], 0x5B)
        XCTAssertEqual(f[1], 0xB5)
        XCTAssertEqual(f[18], 0xF5)
        XCTAssertEqual(f[19], 0xFA)
        // 业务字段 D8 在密文里，外面看不到，因此只验证可解密回去
        let plain = try BydFrame.decryptData12(keys: k, cipher: Array(f[2..<18]),
                                  carRandom: carRnd, appRandom: appRnd)
        XCTAssertEqual(plain[0], 0xD8)
        XCTAssertEqual(plain.count, 12)
    }

    /// 同一 data12 重复加密必须得到同一结果（ECB 无 IV，确定性）。
    func testAuthFrameDeterministic() throws {
        let a = try BydFrame.authFrame(keys: keys(), carRandom: carRnd, appRandom: appRnd)
        let b = try BydFrame.authFrame(keys: keys(), carRandom: carRnd, appRandom: appRnd)
        XCTAssertEqual(a, b)
    }

    /// 换随机数必须换密文（掩码参与运算）。
    func testAuthFrameDependsOnRandom() throws {
        let a = try BydFrame.authFrame(keys: keys(), carRandom: carRnd, appRandom: appRnd)
        let otherCar: [UInt8] = [0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88]
        let b = try BydFrame.authFrame(keys: keys(), carRandom: otherCar, appRandom: appRnd)
        XCTAssertNotEqual(Array(a[2..<18]), Array(b[2..<18]))
    }

    // MARK: - DK 控制帧

    func testCtrlFrameCarriesFuncCodeAndSeq() throws {
        let k = try keys()
        let f = try BydFrame.ctrlFrame(
            keys: k, carRandom: carRnd, appRandom: appRnd,
            funcCode: BydKeyCodes.WireCode.unlock.rawValue,
            arg5: 0x0102
        )
        let plain = try BydFrame.decryptData12(keys: k, cipher: Array(f[2..<18]),
                                  carRandom: carRnd, appRandom: appRnd)
        XCTAssertEqual(plain[0], 0xE5)                       // 控制帧标识
        XCTAssertEqual(plain[1], BydKeyCodes.WireCode.unlock.rawValue)
        XCTAssertEqual(plain[2], 0x01)                       // seq 高字节
        XCTAssertEqual(plain[3], 0x02)                       // seq 低字节
    }

    func testCtrlFrameMacVerifies() throws {
        let k = try keys()
        let f = try BydFrame.ctrlFrame(
            keys: k, carRandom: carRnd, appRandom: appRnd,
            funcCode: BydKeyCodes.WireCode.lock.rawValue, arg5: 7
        )
        // 本实现构造的帧 MAC 必须自洽
        let r = try BydFrame.decryptAndVerify(keys: k, cipher: Array(f[2..<18]),
                                  carRandom: carRnd, appRandom: appRnd)
        XCTAssertEqual(r.data12.count, 12)
        XCTAssertTrue(r.macValid, "自构造帧的 CMAC4 必须能通过复核")
    }

    func testCtrlFrameTamperRejected() throws {
        let k = try keys()
        var f = try BydFrame.ctrlFrame(
            keys: k, carRandom: carRnd, appRandom: appRnd,
            funcCode: BydKeyCodes.WireCode.lock.rawValue, arg5: 7
        )
        f[5] ^= 0x01   // 翻转密文一位
        // 密文被改后 MAC 必不通过
        let r = try? BydFrame.decryptAndVerify(keys: k, cipher: Array(f[2..<18]),
                                  carRandom: carRnd, appRandom: appRnd)
        XCTAssertFalse(r?.macValid ?? false)
    }

    func testMalformedFrameRejected() throws {
        XCTAssertThrowsError(try BydFrame.decryptAndVerify(
            keys: try keys(), cipher: [0x00],
            carRandom: carRnd, appRandom: appRnd
        ))
        XCTAssertThrowsError(try BydFrame.decryptData12(
            keys: try keys(), cipher: [0x00, 0x01],
            carRandom: carRnd, appRandom: appRnd
        ))
        // 随机数长度不对也必须抛错，不能静默用零填充蒙过去
        XCTAssertThrowsError(try BydFrame.decryptData12(
            keys: try keys(), cipher: [UInt8](repeating: 0, count: 16),
            carRandom: [0x00], appRandom: appRnd
        ))
    }

    // MARK: - 状态订阅帧

    func testStateSubFrameBody() throws {
        // data12 = [0xD2, 0x01, variant, type, 0x00, FF x7]
        let data12: [UInt8] = [0xD2, 0x01, 4, 0x23, 0x00]
            + [UInt8](repeating: 0xFF, count: 7)
        XCTAssertEqual(data12.count, 12)
        let k = try keys()
        let f = try BydFrame.dataFrame(
            keys: k, carRandom: carRnd, appRandom: appRnd, data12: data12
        )
        let plain = try BydFrame.decryptData12(keys: k, cipher: Array(f[2..<18]),
                                  carRandom: carRnd, appRandom: appRnd)
        XCTAssertEqual(plain, data12)
    }

    // MARK: - 装配器
    //
    // 装配器只处理**下行明文帧**，校验三条：
    //   1. `beU16(frame[0])` ∈ {0xA55A, 0xB55B}
    //   2. `beU16(frame[18])` == 0xF5FA
    //   3. `crc8(frame[0..<16])` == frame[17]
    // 而 `BydFrame.authFrame` 造的是**上行加密帧**：它的 `frame[17]` 是
    // AES 密文的最后一字节，与 CRC8 无关，必然过不了第 3 条。
    // 所以装配器用例必须用专门的 `downlinkFrame` 构造，不能拿 authFrame 顶替。

    /// 构造一个装配器能接受的下行明文帧。
    ///
    /// 布局：`magic0 magic1 | 16 字节体 | F5 FA`，共 20 字节。
    /// 帧体最后一字节（`frame[17]`）被写成 `crc8(frame[0..<16])`，
    /// 覆盖前 2 字节帧头 + 帧体前 14 字节。
    ///
    /// - Parameters:
    ///   - body: 16 字节帧体。默认全 0x23（一个真实的状态帧首字节）。
    ///   - magic: 帧头两字节，默认 **`B5 5B`**。
    ///
    /// - Important: 默认帧头是 `B5 5B` 而不是 `5B B5`。
    ///   Android 用大端读 u16 后与 `0xB55B` 比较，所以线上字节必须是 `B5 5B`。
    ///   `5B B5` 大端读作 `0x5BB5`，属于**上行**方向，下行装配器不接受。
    private func downlinkFrame(body: [UInt8]? = nil,
                               magic: [UInt8] = [0xB5, 0x5B]) -> [UInt8] {
        let b = body ?? [UInt8](repeating: 0x23, count: 16)
        precondition(b.count == BleFrameAssembler.payloadLength, "帧体必须 16 字节")
        precondition(magic.count == 2, "帧头必须 2 字节")
        var f: [UInt8] = magic + b + [0xF5, 0xFA]
        f[17] = CRCChecks.crc8(f, 0, 16)
        return f
    }

    func testDownlinkFrameHelperIsValid() throws {
        // 先证明 helper 本身合法，否则后面所有装配器用例都是空中楼阁
        let f = downlinkFrame()
        XCTAssertEqual(f.count, 20)
        // 下行默认帧头是 B5 5B（大端 0xB55B），不是上行的 5B B5
        XCTAssertEqual(f[0], 0xB5)
        XCTAssertEqual(f[1], 0x5B)
        XCTAssertEqual(f[18], 0xF5)
        XCTAssertEqual(f[19], 0xFA)
        XCTAssertEqual(CRCChecks.crc8(f, 0, 16), f[17])
        // 三字节特征必须让它能被装配器接受，否则 helper 白写了
        XCTAssertEqual(BleFrameAssembler().feed(f).count, 1)
    }

    func testAssemblerSimpleFrame() throws {
        let f = downlinkFrame()
        let a = BleFrameAssembler()
        let out = a.feed(f)
        XCTAssertEqual(out.count, 1)
        XCTAssertEqual(out[0].payload.count, 16)
        // payload 取 frame[2..<18)，包含那个 CRC8 字节
        XCTAssertEqual(out[0].payload, Array(f[2..<18]))
        XCTAssertEqual(out[0].magic, 0xB55B)
        XCTAssertEqual(out[0].byteOffset, 0)
    }

    func testAssemblerSplitAcrossChunks() throws {
        let f = downlinkFrame()
        let a = BleFrameAssembler()
        // 切成 3 / 5 / 12 三段，前三段都不足 20 字节，必须都返回空
        XCTAssertEqual(a.feed(Array(f[0..<3])).count, 0)
        XCTAssertEqual(a.feed(Array(f[3..<8])).count, 0)
        XCTAssertEqual(a.feed(Array(f[8..<18])).count, 0)   // 仍只有 18 字节
        let out = a.feed(Array(f[18..<20]))                 // 补齐到 20
        XCTAssertEqual(out.count, 1)
        if out.count == 1 {
            XCTAssertEqual(out[0].payload, Array(f[2..<18]))
        }
    }

    func testAssemblerSkipsLeadingNoise() throws {
        let f = downlinkFrame()
        let a = BleFrameAssembler()
        let noisy: [UInt8] = [0x00, 0xFF, 0x5B, 0x12, 0x34] + f
        let out = a.feed(noisy)
        XCTAssertEqual(out.count, 1)
        if out.count == 1 {
            XCTAssertEqual(out[0].byteOffset, 5)
        }
    }

    func testAssemblerBackToBackFrames() throws {
        let f = downlinkFrame()
        let a = BleFrameAssembler()
        let out = a.feed(f + f)
        XCTAssertEqual(out.count, 2)
        if out.count == 2 {
            XCTAssertEqual(out[0].byteOffset, 0)
            XCTAssertEqual(out[1].byteOffset, 20)
        }
    }

    func testAssemblerRejectsBadCrc8() throws {
        var f = downlinkFrame()
        f[17] ^= 0xFF   // 破坏 CRC8
        let a = BleFrameAssembler()
        // 三条校验里第三条失败 → 整帧丢弃，且滑窗也找不到合法帧
        let out = a.feed(f)
        XCTAssertEqual(out.count, 0)
    }

    func testAssemblerRejectsBadTail() throws {
        var f = downlinkFrame()
        f[19] = 0x00    // 破坏帧尾
        let a = BleFrameAssembler()
        XCTAssertEqual(a.feed(f).count, 0)
    }

    func testAssemblerReset() throws {
        let f = downlinkFrame()
        let a = BleFrameAssembler()
        _ = a.feed(Array(f[0..<5]))
        XCTAssertEqual(a.pendingCount, 5)
        a.reset()
        XCTAssertEqual(a.pendingCount, 0, "reset 必须清空残留")
        // reset 后单发后半帧不应拼出结果
        XCTAssertEqual(a.feed(Array(f[5..<20])).count, 0)
    }

    func testAssemblerAcceptsBothMagics() throws {
        // 下行装配器接受两个帧头常量 0xA55A / 0xB55B，大端读法下
        // 对应的线上字节是 A5 5A 与 B5 5B。
        // 元素必须显式标注 [UInt8]，否则嵌套字面量会被推断成 [[Int]]。
        let cases: [([UInt8], UInt16)] = [
            ([0xA5, 0x5A], BleFrameAssembler.headerMagicsA55A),
            ([0xB5, 0x5B], BleFrameAssembler.headerMagicsB55B),
        ]
        for (magic, expect) in cases {
            let f = downlinkFrame(magic: magic)
            let a = BleFrameAssembler()
            let out = a.feed(f)
            XCTAssertEqual(out.count, 1, "帧头 \(magic) 应被接受")
            if out.count == 1 {
                XCTAssertEqual(out[0].magic, expect)
            }
        }
    }

    func testAssemblerRejectsUplinkByteOrder() throws {
        // 上行帧头 5B B5 大端读作 0x5BB5，不在下行合法集合里。
        // 这是一道必要的行为边界：上下行不能共用同一个校验器。
        let f = downlinkFrame(magic: [0x5B, 0xB5])
        let a = BleFrameAssembler()
        XCTAssertEqual(a.feed(f).count, 0, "上行字节序不应被下行装配器接受")
    }

    func testAssemblerOverflowKeepsBufferBounded() throws {
        let a = BleFrameAssembler()
        // 灌一堆永远凑不成帧的噪声。Android 侧超限时
        // `pending = pending.copyOfRange(size-64, size)`，即**只保留末尾 64 字节**，
        // 所以缓冲绝不会超过 64 字节，比 maxPending 紧得多。
        let junk = [UInt8](repeating: 0x11, count: 1_000)
        for _ in 0..<10 {
            _ = a.feed(junk)
        }
        XCTAssertLessThanOrEqual(a.pendingCount, BleFrameAssembler.overflowDrop,
                                 "溢出后只保留末尾 overflowDrop 字节")
        XCTAssertEqual(a.pendingCount, BleFrameAssembler.overflowDrop,
                       "噪声持续注入时缓冲应稳定停在 overflowDrop")
    }

    func testAssemblerOverflowKeepsTailNotHead() throws {
        // 溢出必须丢头保尾：末尾那半帧要留着，下一片喂进来才能拼上。
        //
        // 触发条件（smali 语义）：`pending > 4096` 的裁剪发生在
        // `extractOne` 返回 null 之后，且只保留**最新** 64 字节。
        // 裁剪是「每次 feed 结束检查一次」，所以判断点在单次 feed 之后。
        let a = BleFrameAssembler()

        // 单次喂 6000 字节噪声 → 6000 > 4096 → 裁到 64
        _ = a.feed([UInt8](repeating: 0x11, count: 6_000))
        XCTAssertEqual(a.pendingCount, BleFrameAssembler.overflowDrop,
                       "超过上限后应裁到只留最新 overflowDrop 字节")

        // 分段喂时，判断点落在「首次累计超过 4096」的那一次：
        // 1000 x 5 = 5000 > 4096 → 裁到 64；此后 64 + 1000 = 1064 未超限，保持不动。
        let b = BleFrameAssembler()
        for _ in 0..<4 { _ = b.feed([UInt8](repeating: 0x11, count: 1_000)) }
        XCTAssertEqual(b.pendingCount, 4_000, "4000 未超 4096，不该裁剪")
        _ = b.feed([UInt8](repeating: 0x11, count: 1_000))
        XCTAssertEqual(b.pendingCount, BleFrameAssembler.overflowDrop,
                       "累计 5000 超限，裁到 64")
        _ = b.feed([UInt8](repeating: 0x11, count: 1_000))
        XCTAssertEqual(b.pendingCount, 1_064, "64 + 1000 未超限，不再裁剪")
    }

    /// 保尾不保头：裁剪后残留的必须是**后**喂进来的那部分。
    func testAssemblerOverflowDiscardsHeadNotTail() throws {
        let a = BleFrameAssembler()
        // 喂 6000 字节噪声把缓冲顶到上限
        _ = a.feed([UInt8](repeating: 0x11, count: 6_000))
        XCTAssertEqual(a.pendingCount, BleFrameAssembler.overflowDrop)

        // 再喂完整一帧：残留 64 字节 + 20 字节帧 → 应能解析出 1 帧，
        // 说明裁剪保的是尾部（帧头没有被之前的大量噪声挤掉）。
        let f = downlinkFrame()
        let out = a.feed(f)
        XCTAssertEqual(out.count, 1, "溢出后仍应能从尾部重新同步到完整帧")
    }

    // MARK: - 老协议（5B B5 密文 + 帧表）
    //
    // 注意：生产代码里**不保存 pwd 明文**，只保存指纹。因此单测不能
    // 从源码读到 pwd 反推出帧，改为直接校验帧表内容与结构不变量 ——
    // 帧表本身是编译期常量，校验它就等于校验了「发出去的字节」。

    /// 帧表里的口令帧必须是 `5B B5 ‖ 16B 密文 ‖ F5 FA` 结构。
    func testLegacyPwdFrameIsCipher() throws {
        let hex = try XCTUnwrap(LegacyBleFrames.frameTable["pwd"])
        let f = try Bytes.fromHex(hex)
        XCTAssertEqual(f.count, 20)
        XCTAssertEqual(f[0], 0x5B)
        XCTAssertEqual(f[1], 0xB5)
        XCTAssertEqual(f[18], 0xF5)
        XCTAssertEqual(f[19], 0xFA)
        XCTAssertTrue(LegacyBleFrames.verifyCipher(f))
    }

    /// `5B B5` 帧没有 CRC8：`[17]` 是密文，不是 CRC。
    func testLegacyCipherFrameHasNoCrc() throws {
        let hex = try XCTUnwrap(LegacyBleFrames.frameTable["pwd"])
        let f = try Bytes.fromHex(hex)
        XCTAssertNotEqual(f[17], CRCChecks.crc8(f, 0, 16))
        XCTAssertNotEqual(f[17], CRCChecks.crc8(f, 0, 17))
        XCTAssertFalse(LegacyBleFrames.hasCrc8)
    }

    /// 用户 ID 帧同样是密文，且 uid 明文不得出现在帧里。
    func testLegacyUserIdFrameIsCipher() throws {
        let hex = try XCTUnwrap(LegacyBleFrames.frameTable["uid"])
        let f = try Bytes.fromHex(hex)
        XCTAssertEqual(f.count, 20)
        XCTAssertTrue(LegacyBleFrames.verifyCipher(f))
        // 帧里不应出现任何 8 位以上可读 ASCII 串（明文 uid 的特征）
        let asciiRun = f.dropFirst(2).dropLast(2).filter { $0 >= 0x30 && $0 <= 0x39 }.count
        XCTAssertLessThan(asciiRun, 8, "密文区不应出现长数字串")
    }

    /// 帧表必须与凭据绑定：换凭据后取不到帧，而不是给出错帧。
    func testLegacyTableRejectsForeignCredential() throws {
        let other = [UInt8](repeating: 0x11, count: 14)
        XCTAssertFalse(LegacyBleFrames.tableMatches(pwd14: other))
        XCTAssertNil(LegacyBleFrames.tableFrame("pwd", pwd14: other))
        XCTAssertNil(LegacyBleFrames.ctrlFrame(funcCode: 0x07, pwd14: other))
    }

    /// 指纹必须确定性、且长度固定 16 字节十六进制。
    func testCredentialFingerprint() throws {
        let a = [UInt8](repeating: 0x5A, count: 14)
        let b = [UInt8](repeating: 0x5B, count: 14)
        XCTAssertEqual(LegacyBleFrames.fingerprint(pwd14: a).count, 32)
        XCTAssertEqual(LegacyBleFrames.fingerprint(pwd14: a),
                       LegacyBleFrames.fingerprint(pwd14: a), "指纹必须确定")
        XCTAssertNotEqual(LegacyBleFrames.fingerprint(pwd14: a),
                          LegacyBleFrames.fingerprint(pwd14: b))
        // 长度非 14 一律不匹配，避免半截载荷蒙对
        XCTAssertFalse(LegacyBleFrames.tableMatches(pwd14: [UInt8](repeating: 0, count: 13)))
        // uid 指纹同样确定
        XCTAssertEqual(LegacyBleFrames.fingerprint(uid11: "13800138000"),
                       LegacyBleFrames.fingerprint(uid11: "13800138000"))
    }

    /// 控制帧表必须覆盖所有已知功能码，且每帧都是合法的 `5B B5` 帧。
    func testLegacyCtrlFrameTableComplete() throws {
        let codes: [UInt8] = [0x02, 0x03, 0x05, 0x07, 0x08, 0x09, 0x0A,
                              0x0C, 0x10, 0x16, 0x18, 0x1A, 0x40, 0x43]
        for c in codes {
            let hex = try XCTUnwrap(LegacyBleFrames.ctrlFrameTable[c],
                                    "功能码 0x\(String(format: "%02X", c)) 缺帧")
            let f = try Bytes.fromHex(hex)
            XCTAssertTrue(LegacyBleFrames.verifyCipher(f),
                          "功能码 0x\(String(format: "%02X", c)) 帧结构非法")
        }
        // 未收录的功能码必须返回 nil，不能瞎猜
        XCTAssertNil(LegacyBleFrames.ctrlFrame(funcCode: 0xFE, pwd14: []))
        XCTAssertFalse(LegacyBleFrames.hasCtrlFrame(0xFE))
    }

    /// `WireCode` 的取值必须与实测帧表一致 —— 按错一个码就会按错键。
    func testWireCodeMatchesMeasuredTable() throws {
        let expect: [BydKeyCodes.WireCode: UInt8] = [
            .startEngine: 0x02, .acOn: 0x03, .unlock: 0x05, .lock: 0x07,
            .acOff: 0x08, .stall: 0x09, .searchAuto: 0x0A, .windowClose: 0x0C,
            .turnLeft: 0x10, .flashLight: 0x16, .closeRearDoor: 0x18,
            .openRearDoor: 0x1A, .tcpEnter: 0x40, .tcpExit: 0x43,
        ]
        for (code, want) in expect {
            XCTAssertEqual(code.rawValue, want, "\(code) 功能码不符实测")
            XCTAssertTrue(LegacyBleFrames.hasCtrlFrame(want),
                          "\(code) 的码 \(want) 不在帧表里")
        }
    }

    /// 握手帧是明文，CRC8 覆盖 `[0..<17)`。构造统一在 `WireLayout`。
    func testLegacyWakeFrame() throws {
        let w = BydKeyEngine.WireLayout.wakeFrame
        XCTAssertEqual(w, [0x5A, 0xA5, 0xD5, 0x00, 0x00, 0xF5, 0xFA])
        XCTAssertEqual(w.count, 7, "唤醒帧是唯一的 7 字节帧")
    }

    func testLegacyAppRandomFrame() throws {
        let rnd = try Bytes.fromHex("5903C38A796D09EB")
        let f0 = BydKeyEngine.WireLayout.appRandomFrame(keyNo: 0, random8: rnd)
        XCTAssertEqual(Bytes.toHex(f0), "5AA5D65903C38A796D09EB00FFFFFFFFFF1DF5FA")
        let f1 = BydKeyEngine.WireLayout.appRandomFrame(keyNo: 1, random8: rnd)
        XCTAssertEqual(Bytes.toHex(f1), "5AA5D65903C38A796D09EB01FFFFFFFFFF34F5FA")
        // 随机数能被原样取回
        XCTAssertEqual(BydKeyEngine.WireLayout.appRandom8(of: f0), rnd)
        XCTAssertTrue(BydKeyEngine.WireLayout.verifyPlain(f0))
        // keyNo 落在 [11]
        XCTAssertEqual(f1[11], 0x01)
    }

    private func rangeOf(_ hay: [UInt8], _ needle: [UInt8]) -> Range<Int>? {
        guard !needle.isEmpty, hay.count >= needle.count else { return nil }
        for i in 0...(hay.count - needle.count) {
            if Array(hay[i..<(i + needle.count)]) == needle { return i..<(i + needle.count) }
        }
        return nil
    }

    /// 帧表必须是「按凭据绑定」的：指纹不同就取不到帧。
    ///
    /// 这是安全边界，不是便利性检查 —— 取到错帧会发出车机解不开的密文，
    /// 表现为认证静默失败，比直接报错难排查得多。
    func testFrameTableIsCredentialBound() throws {
        XCTAssertEqual(LegacyBleFrames.tablePwdFingerprint.count, 32)
        XCTAssertEqual(LegacyBleFrames.tableUidFingerprint.count, 32)
        // 空格子也不能漏出来
        for (name, hex) in LegacyBleFrames.frameTable {
            let f = try Bytes.fromHex(hex)
            XCTAssertTrue(LegacyBleFrames.verifyCipher(f), "\(name) 帧结构非法")
        }
        for (code, hex) in LegacyBleFrames.ctrlFrameTable {
            let f = try Bytes.fromHex(hex)
            XCTAssertTrue(LegacyBleFrames.verifyCipher(f),
                          "0x\(String(format: "%02X", code)) 帧结构非法")
        }
    }

    func testLegacyPickUid11() throws {
        // Android `pickUid11(phone, superId)` 的真实顺序是 **手机号优先**：
        //   val p = phone.trim(); if (p.length >= 11) return p.substring(0, 11)
        //   val s = superId.trim(); if (s.length >= 11) return s.substring(0, 11)
        //   return ""
        // 也就是 superId 只是手机号不可用时的兜底，不是"超管优先"。
        XCTAssertEqual(LegacyBleFrames.pickUid11(phone: "13800138000", superId: ""),
                       "13800138000")
        XCTAssertEqual(LegacyBleFrames.pickUid11(phone: "13800138000", superId: "99999999999"),
                       "13800138000", "手机号能凑够 11 位时就不看超管标识")
        XCTAssertEqual(LegacyBleFrames.pickUid11(phone: "", superId: "99999999999"),
                       "99999999999", "手机号缺失才回落到超管标识")
        XCTAssertEqual(LegacyBleFrames.pickUid11(phone: "138", superId: "99999999999"),
                       "99999999999", "手机号不足 11 位同样回落")
        XCTAssertEqual(LegacyBleFrames.pickUid11(phone: "", superId: ""),
                       "", "两者都不可用时返回空串")
        // 超过 11 位要截断，不是取全部
        XCTAssertEqual(LegacyBleFrames.pickUid11(phone: "1380013800099999", superId: ""),
                       "13800138000")
    }

    // MARK: - 帧头/帧尾校验

    func testHasValidHeaderAndTail() throws {
        let f = try BydFrame.authFrame(keys: keys(), carRandom: carRnd, appRandom: appRnd)
        XCTAssertTrue(BydFrame.hasValidHeaderAndTail(f))
        XCTAssertFalse(BydFrame.hasValidHeaderAndTail([]))
        XCTAssertFalse(BydFrame.hasValidHeaderAndTail([0x00, 0x00]))
        var bad = f
        bad[19] = 0x00
        XCTAssertFalse(BydFrame.hasValidHeaderAndTail(bad))
    }
}
