import XCTest
@testable import BydCarKeyCrypto
@testable import BydCarKey

/// 车况解码与位域读取测试。
final class StateTests: XCTestCase {

    private var clock: TimeInterval = 5000
    private func now() -> TimeInterval { clock }
    private func advance(_ s: TimeInterval) { clock += s }

    /// 造一个 12 字节的状态载荷，首字节为类型。
    private func payload(_ type: UInt8, fill: UInt8 = 0) -> [UInt8] {
        var p = [UInt8](repeating: fill, count: 12)
        p[0] = type
        return p
    }

    // MARK: - 新鲜度

    func testSensedFreshness() throws {
        let s = Sensed<UInt8>(1, at: 100)
        XCTAssertTrue(s.isFresh(now: 105, within: 15))
        XCTAssertFalse(s.isFresh(now: 200, within: 15))
        XCTAssertEqual(s.value, 1)
        XCTAssertEqual(s.at, 100)
    }

    func testSensedEqual() throws {
        XCTAssertEqual(Sensed<UInt8>(3, at: 10), Sensed<UInt8>(3, at: 10))
        XCTAssertNotEqual(Sensed<UInt8>(3, at: 10), Sensed<UInt8>(4, at: 10))
    }

    // MARK: - 分发

    func testFeedIgnoresUnknownType() throws {
        let st = CarStates()
        // 未知类型不得改变任何状态
        st.feed([0x7F, 1, 2, 3], now: now())
        XCTAssertNil(st.engineOn(now: now()))
        XCTAssertNil(st.driverDoorOpen(now: now()))
    }

    func testFeedShortPayload() throws {
        let st = CarStates()
        // 过短载荷不得崩
        for n in 0...3 {
            st.feed([UInt8](repeating: 0x23, count: n), now: now())
        }
        XCTAssertNil(st.engineOn(now: now()))
    }

    func testReset() throws {
        let st = CarStates()
        st.feed(payload(0x23), now: now())
        st.reset()
        XCTAssertNil(st.engineOn(now: now()))
        XCTAssertNil(st.powered(now: now()))
    }

    // MARK: - 引擎/门状态

    func testEngineOnRequiresFresh() throws {
        let st = CarStates()
        st.feed(payload(0x23, fill: 0xFF), now: now())
        // 过了新鲜窗口必须失效，不能返回旧值
        XCTAssertNil(st.engineOn(now: now() + 3600),
                     "过期状态必须返回 nil")
    }

    func testPoweredRequiresFresh() throws {
        let st = CarStates()
        XCTAssertNil(st.powered(now: now()), "无数据时必须 nil")
        // powerGear 只接受 1..9（Android `setPower23` 同样只认这个区间），
        // 所以这里必须放合法档位，不能拿 0xFF 之类的填充值糊弄。
        var p = payload(0x23, fill: 0x00)
        p[2] = 3
        st.feed(p, now: now())
        XCTAssertNotNil(st.powered(now: now()))
        XCTAssertEqual(st.powered(now: now()), true)
    }

    /// 非法档位必须判为「未知」而不是「已熄火」，否则会把在跑的车当成停车。
    func testPoweredRejectsOutOfRangeGear() throws {
        let st = CarStates()
        var p = payload(0x23, fill: 0xFF)
        p[2] = 0xFF
        st.feed(p, now: now())
        XCTAssertNil(st.powered(now: now()), "档位越界应返回 nil 而非 false")
        XCTAssertNil(st.powerGear, "越界值不应进入 powerGear")
    }

    func testBrakeDownRequiresFresh() throws {
        let st = CarStates()
        XCTAssertNil(st.brakeDown(now: now()))
        st.feed(payload(0x23, fill: 0xFF), now: now())
        XCTAssertNotNil(st.brakeDown(now: now()))
    }

    func testDriverDoorOpenIsTriState() throws {
        let st = CarStates()
        XCTAssertNil(st.driverDoorOpen(now: now()), "无数据时必须 nil")
        st.feed(payload(0x28), now: now())
        let v = st.driverDoorOpen(now: now())
        if let b = v {
            XCTAssertTrue(b == true || b == false)
        }
        // 门状态窗口更短
        XCTAssertNil(st.driverDoorOpen(now: now() + 3600))
    }

    func testLockedFreshUnknownWhenNoData() throws {
        let st = CarStates()
        XCTAssertNil(st.lockedFresh(now: now()))
    }

    func testLockedFreshUnknownSentinel() throws {
        let st = CarStates()
        // 全 0xFF 表示「未知」，应返回 nil 而不是 255
        st.feed(payload(0x23, fill: 0xFF), now: now())
        let v = st.lockedFresh(now: now())
        XCTAssertNil(v, "255 是未知哨兵，必须映射成 nil")
    }

    // MARK: - 门位图

    func testOpenMaskOfUnknown() throws {
        XCTAssertNil(CarStates.openMask(of: CarStates.unknown))
    }

    func testOpenMaskOfZero() throws {
        XCTAssertEqual(CarStates.openMask(of: 0), 0, "全关门应为 0")
    }

    func testDoorsDescriptionNotEmpty() throws {
        let st = CarStates()
        st.feed(payload(0x28), now: now())
        // 描述串必须可读，不能是空的
        XCTAssertFalse(st.doorsDescription(now: now()).isEmpty)
    }

    // MARK: - F23 字段

    func testF23OffsetsNilForShortPayload() throws {
        XCTAssertNil(ByteOffsets.f23PowerGear([]))
        XCTAssertNil(ByteOffsets.f23Doors([0x23]))
    }

    func testF23OffsetsReadableForFullPayload() throws {
        // 注意：不能用一个填充值同时检验所有字段。
        // `f23PowerGear` 只接受 1..9，`fill: 0x5A`(=90) 会让它返回 nil —— 那是**正确**行为，
        // 不是缺陷。所以这里逐字段喂合法值。
        var pl = payload(0x23, fill: 0x5A)
        pl[2] = 5                       // 档位必须落在 1..9
        XCTAssertNotNil(ByteOffsets.f23PowerGear(pl))
        XCTAssertEqual(ByteOffsets.f23PowerGear(pl), 5)
        // 其余字段是裸字节，任意值可读
        XCTAssertNotNil(ByteOffsets.f23NewEnergy(pl))
        XCTAssertNotNil(ByteOffsets.f23SmallSwitch(pl))
        XCTAssertNotNil(ByteOffsets.f23Brake(pl))
    }

    /// 档位越界只影响 powerGear，不应连累其它字段的可读性。
    func testF23GearRangeIsIsolated() throws {
        let pl = payload(0x23, fill: 0x5A)   // 档位=0x5A，越界
        XCTAssertNil(ByteOffsets.f23PowerGear(pl))
        XCTAssertNotNil(ByteOffsets.f23Doors(pl))
        XCTAssertNotNil(ByteOffsets.f23Brake(pl))
    }

    // MARK: - F28 解析

    func testF28ParseNilForWrongLength() throws {
        XCTAssertNil(ByteOffsets.f28Parse([]))
        XCTAssertNil(ByteOffsets.f28Parse([0x28]))
    }

    func testF28ParseAcceptsCorrectShape() throws {
        let r = ByteOffsets.f28Parse(payload(0x28))
        XCTAssertNotNil(r, "12 字节的 0x28 帧应能解析")
    }

    // MARK: - 位域（真实 API：compile 收 span 字符串，read 收字节数组）

    func testBitsCompileSpan() throws {
        let c = try BydBits.compile("f", "2.0-2.7")
        XCTAssertEqual(c.name, "f")
        XCTAssertEqual(c.range.start, 16)   // 2*8 + 0
        XCTAssertEqual(c.range.end, 23)     // 2*8 + 7
        XCTAssertEqual(c.range.width, 8)
    }

    /// 位序关键不变量：abs 的 bit0 对应字节最高位。
    func testBitsReadWholeByte() throws {
        let c = try BydBits.compile("f", "0.0-0.7")
        let v = BydBits.read([0xA5], c.range)
        XCTAssertEqual(v, 0xA5, "整字节读取必须原样返回")
    }

    func testBitsReadHighThreeBits() throws {
        // "0.0-0.2" 取最高 3 位
        let c = try BydBits.compile("f", "0.0-0.2")
        // 0b1010_0000 -> 高 3 位 = 0b101 = 5
        XCTAssertEqual(BydBits.read([0b1010_0000], c.range), 5)
    }

    func testBitsReadAcrossBytes() throws {
        let c = try BydBits.compile("f", "0.0-1.7")
        let v = BydBits.read([0xAB, 0xCD], c.range)
        XCTAssertEqual(v, 0xABCD, "跨字节读取应按 MSB-first 拼接")
    }

    func testBitsReadSingleBit() throws {
        let c = try BydBits.compile("f", "0.0-0.0")
        // 最高位
        XCTAssertEqual(BydBits.read([0x80], c.range), 1)
        XCTAssertEqual(BydBits.read([0x7F], c.range), 0)
    }

    func testBitsReadOutOfRangeNil() throws {
        let c = try BydBits.compile("f", "4.0-4.7")
        // 只有 1 字节，读第 4 字节应返回 nil
        XCTAssertNil(BydBits.read([0x00], c.range))
    }

    func testBitsCompileRejectsBadCoord() throws {
        XCTAssertThrowsError(try BydBits.compile("f", "no-dash"))
        XCTAssertThrowsError(try BydBits.compile("f", "-2.0"))
        XCTAssertThrowsError(try BydBits.compile("f", "a.b-1.0"))
    }

    func testBitsCompileRejectsReversed() throws {
        // 起止颠倒必须抛错
        XCTAssertThrowsError(try BydBits.compile("f", "2.0-1.0"))
    }

    func testBitsCompileRejectsOutOfRange() throws {
        // 字节下标上限 64
        XCTAssertThrowsError(try BydBits.compile("f", "64.0-64.1"))
        // 位下标上限 8
        XCTAssertThrowsError(try BydBits.compile("f", "0.0-0.8"))
    }

    func testBitsReadBySpan() throws {
        // 便捷重载
        XCTAssertEqual(BydBits.read([0xAB, 0xCD], span: "0.0-1.7"), 0xABCD)
        XCTAssertNil(BydBits.read([0x00], span: "0.0-9.0"), "非法 span 返回 nil")
    }

    // MARK: - FieldTable

    func testFieldTableDecode() throws {
        let table = BydBits.FieldTable([
            ("whole", "0.0-0.7"),
            ("low", "0.4-0.7"),
        ])
        let out = table.decode([0b1010_0110])
        XCTAssertEqual(out["whole"], 0b1010_0110)
        // 低 4 位
        XCTAssertEqual(out["low"], 0b0110)
    }

    func testFieldTableCollectsInvalid() throws {
        let table = BydBits.FieldTable([
            ("good", "0.0-0.7"),
            ("bad", "垃圾"),
        ])
        XCTAssertEqual(table.fields.count, 1)
        XCTAssertEqual(table.invalid.count, 1)
        XCTAssertEqual(table.invalid[0].name, "bad")
        // 非法字段解码时被跳过
        XCTAssertNotNil(table.read([0xFF], "good"))
        XCTAssertNil(table.read([0xFF], "bad"))
    }

    func testFieldTableReadMissingName() throws {
        let table = BydBits.FieldTable([("a", "0.0-0.7")])
        XCTAssertNil(table.read([0xFF], "nope"))
    }

    // MARK: - 内置字段表

    func testBuiltinTablesNonEmpty() throws {
        // 表为空说明字段定义整体丢失
        XCTAssertGreaterThan(CarStates.tableF32.fields.count, 0)
        XCTAssertGreaterThan(CarStates.tableF36.fields.count, 0)
    }

    func testBuiltinTablesDecodeFullPayload() throws {
        let pl = payload(0x32, fill: 0x11)
        let out = CarStates.tableF32.decode(pl)
        XCTAssertFalse(out.isEmpty, "32 表应能解出字段")
    }

    // MARK: - 诊断

    func testDiagLogGoesToSink() throws {
        var captured: [String] = []
        let old = Diag.sink
        Diag.sink = { captured.append($0) }
        Diag.log("测试")
        Diag.sink = old
        XCTAssertEqual(captured, ["测试"])
    }
}
