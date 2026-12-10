//
//  MicroGateTests.swift
//  BydCarKeyTests
//
//  MicroUnlockGate 行为测试。
//
//  这个类的所有依赖都是可注入闭包，所以测试不需要任何 BLE 环境，
//  纯把门控条件搭出来即可。每个用例都把 now 显式传入，避免真实时间。
//

import XCTest
@testable import BydCarKey

final class MicroGateTests: XCTestCase {

    // MARK: - 夹具

    /// 可编程的闸门：把控件的所有输入都变成可写变量。
    private final class Rig {
        var enabled = true
        var keySwitch = true
        var authorized = true
        var cloudOnly = false
        var rssi = -60
        var rssiAt: Int64 = 0
        var rssiExitValue = -75
        var locked: Bool? = true
        var powered: Bool? = false
        var engineOn: Bool? = false
        var linkLive = true
        /// 指令名 → 指令码
        var codes: [String: Int] = ["LOCK": 0x07, "UNLOCK": 0x05]
        /// sendNoWait 是否成功
        var sendOK = true
        var pressed = 1

        var fired: [(code: Int, at: Int64)] = []
        var localLockNotes: [(locked: Bool, at: Int64)] = []
        var logs: [String] = []

        let gate = MicroUnlockGate()

        func wire() {
            gate.enabledProvider = { [unowned self] in self.enabled }
            gate.keySwitchOn = { [unowned self] in self.keySwitch }
            gate.isAuthorized = { [unowned self] in self.authorized }
            gate.cloudOnlyMode = { [unowned self] in self.cloudOnly }
            gate.lastRssi = { [unowned self] in self.rssi }
            gate.lastRssiAtMs = { [unowned self] in self.rssiAt }
            gate.rssiExit = { [unowned self] in self.rssiExitValue }
            gate.freshLocked = { [unowned self] _ in self.locked }
            gate.freshPowered = { [unowned self] _ in self.powered }
            gate.freshEngineOn = { [unowned self] _ in self.engineOn }
            gate.isLinkLive = { [unowned self] in self.linkLive }
            gate.codeOf = { [unowned self] name in self.codes[name] ?? 0 }
            gate.sendNoWait = { [unowned self] code in
                guard self.sendOK else { return false }
                self.fired.append((code, self.nowValue))
                return true
            }
            gate.noteLocalLock = { [unowned self] locked, at in
                self.localLockNotes.append((locked, at))
            }
            gate.readPressedValue = { [unowned self] in self.pressed }
            gate.log = { [unowned self] in self.logs.append($0) }
            gate.nowMs = { [unowned self] in self.nowValue }
        }

        var nowValue: Int64 = 1_000_000
        func advance(_ ms: Int64) { nowValue += ms }
    }

    private func makeRig() -> Rig {
        let r = Rig()
        r.wire()
        return r
    }

    // MARK: - 常量

    func testConstants() {
        XCTAssertEqual(MicroUnlockGate.dedupMs, 1_000)
        XCTAssertEqual(MicroUnlockGate.lockFreshMs, 15_000)
        XCTAssertEqual(MicroUnlockGate.powerFreshMs, 15_000)
        XCTAssertEqual(MicroUnlockGate.rssiFreshMs, 30_000)
        XCTAssertEqual(MicroUnlockGate.pendingGiveupMs, 120_000)
        XCTAssertEqual(MicroUnlockGate.prefKeyEnabled, "micro_unlock_enabled")
        XCTAssertEqual(MicroUnlockGate.actionLock, "LOCK")
        XCTAssertEqual(MicroUnlockGate.actionUnlock, "UNLOCK")
        XCTAssertEqual(MicroUnlockGate.invalidRaw, 0xFF)
    }

    // MARK: - 启用开关

    func testDisabledDoesNothing() {
        let r = makeRig()
        r.enabled = false
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertTrue(r.logs.isEmpty)
    }

    func testResetRestoresInitialState() {
        let r = makeRig()
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertNotEqual(r.gate.last23Value, -1)
        r.gate.reset()
        XCTAssertEqual(r.gate.last23Value, -1)
        XCTAssertEqual(r.gate.last28Value, -1)
        XCTAssertEqual(r.gate.last28NotReady, -1)
        XCTAssertEqual(r.gate.lastFireAt, 0)
        XCTAssertEqual(r.gate.pendingAction, "")
        XCTAssertEqual(r.gate.pendingAt, 0)
    }

    // MARK: - 门控：总开关 / 授权 / 云端模式

    func testKeySwitchOffBlocks() {
        let r = makeRig()
        r.keySwitch = false
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertTrue(r.logs.contains { $0.contains("总开关关着") })
    }

    func testUnauthorizedBlocks() {
        let r = makeRig()
        r.authorized = false
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertTrue(r.logs.contains { $0.contains("未授权数字钥匙") })
    }

    func testCloudOnlyBlocks() {
        let r = makeRig()
        r.cloudOnly = true
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertTrue(r.logs.contains { $0.contains("仅云端") })
    }

    // MARK: - 门控：RSSI

    func testRssiBelowExitBlocks() {
        let r = makeRig()
        r.rssi = -90
        r.rssiAt = r.nowValue - 1_000   // 新鲜
        r.rssiExitValue = -75
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertTrue(r.logs.contains { $0.contains("人已离开") })
    }

    func testRssiStaleSkipsRssiGate() {
        let r = makeRig()
        r.rssi = -90
        r.rssiAt = r.nowValue - 60_000  // 超过 30 秒不新鲜
        r.rssiExitValue = -75
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        // RSSI 不新鲜 → 该门不放行拦截 → 继续走到发送
        XCTAssertEqual(r.fired.count, 1)
    }

    func testRssiAbsoluteZeroIsTreatedAsInvalid() {
        let r = makeRig()
        r.rssi = 0
        r.rssiAt = r.nowValue - 1_000
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        // 0 不在 (-127, 0) 开区间内 → 视为无效，不拦截
        XCTAssertEqual(r.fired.count, 1)
    }

    // MARK: - 锁位翻转语义

    func testLockedTrueSendsUnlock() {
        let r = makeRig()
        r.locked = true
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.fired.count, 1)
        XCTAssertEqual(r.fired[0].code, 0x05)   // UNLOCK
        XCTAssertEqual(r.localLockNotes.count, 1)
        XCTAssertFalse(r.localLockNotes[0].locked)
    }

    func testLockedFalseSendsLockWhenEngineOff() {
        let r = makeRig()
        r.locked = false
        r.powered = false
        r.engineOn = false
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.fired.count, 1)
        XCTAssertEqual(r.fired[0].code, 0x07)   // LOCK
        XCTAssertTrue(r.localLockNotes[0].locked)
    }

    func testLockedFalseBlockedWhenEngineRunning() {
        let r = makeRig()
        r.locked = false
        r.powered = true
        r.engineOn = true
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertTrue(r.logs.contains { $0.contains("不锁车") })
    }

    func testLockedFalseAllowsLockWhenPoweredOff() {
        let r = makeRig()
        r.locked = false
        r.powered = false
        r.engineOn = nil       // 引擎判不出，但电源已关 → 允许
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.fired.count, 1)
        XCTAssertEqual(r.fired[0].code, 0x07)
    }

    func testLockedUnknownSendsUnlock() {
        let r = makeRig()
        r.locked = nil
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.fired.count, 1)
        XCTAssertEqual(r.fired[0].code, 0x05)
    }

    // MARK: - 去重

    func testDedupWithinOneSecond() {
        let r = makeRig()
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.fired.count, 1)
        // 500ms 后再触发一次：应被去重
        r.advance(500)
        r.pressed = 0
        r.gate.onSmallSwitch(src: "0x23", value: 0, notReady: false)
        XCTAssertEqual(r.fired.count, 1)
    }

    func testDedupExpiresAfterOneSecond() {
        let r = makeRig()
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.fired.count, 1)
        r.advance(1_001)
        r.pressed = 0
        r.gate.onSmallSwitch(src: "0x23", value: 0, notReady: false)
        XCTAssertEqual(r.fired.count, 2)
    }

    // MARK: - 微动位边沿

    func testInvalidRawValueIgnored() {
        let r = makeRig()
        r.gate.onSmallSwitch(src: "0x23", value: 0xFF, notReady: false)
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertEqual(r.gate.last23Value, -1)   // 哨兵值不写槽位
    }

    func testNoChangeDoesNotFire() {
        let r = makeRig()
        r.pressed = 1
        // 第一次：prev=-1 != 1 → 认作刚按下 → fire
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.fired.count, 1)
        r.advance(2_000)
        // 第二次：prev=1 == 1，value=1 == 1 → 无变化 → 不 fire
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.fired.count, 1)
    }

    func testReleaseEdgeFires() {
        let r = makeRig()
        r.pressed = 1
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.fired.count, 1)
        r.advance(2_000)
        // 松开：prev=1（按下位），value=0 → justReleased
        r.gate.onSmallSwitch(src: "0x23", value: 0, notReady: false)
        XCTAssertEqual(r.fired.count, 2)
    }

    func testNotReadyOnlyBlocks23Source() {
        let r = makeRig()
        r.pressed = 1
        // 0x23 + notReady → 丢弃
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: true)
        XCTAssertTrue(r.fired.isEmpty)
        // 槽位在 notReady 判定**之前**就已写入（smali L462-471 先 sput，L476-480 才判 notReady），
        // 所以 last23Value 应为 1 而不是 -1。
        XCTAssertEqual(r.gate.last23Value, 1, "槽位先写后判，这是 Android 的真实顺序")

        // 0x28 + notReady → 不拦（未被 0x23 分支的 return 命中）
        r.gate.onSmallSwitch(src: "0x28", value: 1, notReady: true)
        XCTAssertEqual(r.fired.count, 1)
        XCTAssertEqual(r.gate.last28Value, 1)
    }

    func testSlotsAreSeparateFor23And28() {
        let r = makeRig()
        r.pressed = 1
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.gate.last23Value, 1)
        XCTAssertEqual(r.gate.last28Value, -1)
        r.advance(2_000)
        r.gate.onSmallSwitch(src: "0x28", value: 1, notReady: false)
        XCTAssertEqual(r.gate.last28Value, 1)
        XCTAssertEqual(r.gate.last23Value, 1)
        // 0x28 的 prev 是 -1 != 1 → 也 fire 一次
        XCTAssertEqual(r.fired.count, 2)
    }

    // MARK: - 0x28 不就绪上报

    /// smali 的判据是字面的「上一次 last28NotReady == 1 且本次 notReady == true」，
    /// 也就是 **连续两次不就绪** 才触发，不是「就绪 → 不就绪」的下落沿。
    /// 第一次 notReady=true 时旧值是初值 -1，不满足；第二次起旧值已是 1，才满足。
    func testFrame28SecondConsecutiveNotReadyFires() {
        let r = makeRig()
        r.gate.onFrame28State(notReady: true)     // 旧值 -1 → 不 fire，槽位写入 1
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertEqual(r.gate.last28NotReady, 1)

        r.advance(2_000)
        r.gate.onFrame28State(notReady: true)     // 旧值 1 且 notReady → fire
        XCTAssertEqual(r.fired.count, 1)
    }

    func testFrame28FirstCallWithNotReadyDoesNotFire() {
        let r = makeRig()
        // prev = -1（初值），不是 1 → 不触发
        r.gate.onFrame28State(notReady: true)
        XCTAssertTrue(r.fired.isEmpty)
    }

    /// 连续上报不就绪时，第二次起每次都尝试 fire，靠 1 秒去重兜底。
    func testFrame28SustainedNotReadyDedupedByOneSecond() {
        let r = makeRig()
        r.gate.onFrame28State(notReady: true)     // 旧 -1，不 fire
        r.advance(2_000)
        r.gate.onFrame28State(notReady: true)     // 旧 1 → fire
        XCTAssertEqual(r.fired.count, 1)

        r.advance(200)                            // 去重窗口内
        r.gate.onFrame28State(notReady: true)     // 想 fire 但被去重拦
        XCTAssertEqual(r.fired.count, 1)

        r.advance(1_000)                          // 越过去重窗口
        r.gate.onFrame28State(notReady: true)
        XCTAssertEqual(r.fired.count, 2)
    }

    /// 中间插入一次 notReady=false 会把槽位清回 0，
    /// 下一次 true 的旧值就是 0，不满足条件 → 不再触发。
    func testFrame28ReadyBetweenNotReadyResets() {
        let r = makeRig()
        r.gate.onFrame28State(notReady: true)     // 槽位 1
        r.advance(2_000)
        r.gate.onFrame28State(notReady: false)    // 旧 1 但新 false → 不 fire，槽位 0
        XCTAssertTrue(r.fired.isEmpty)
        r.advance(2_000)
        r.gate.onFrame28State(notReady: true)     // 旧 0 → 不 fire
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertEqual(r.gate.last28NotReady, 1)
    }

    // MARK: - 链路不就绪：欠账

    func testLinkDownPendsAction() {
        let r = makeRig()
        r.linkLive = false
        r.locked = true
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertEqual(r.gate.pendingAction, "UNLOCK")
        XCTAssertGreaterThan(r.gate.pendingAt, 0)
    }

    func testLinkLiveResendsPending() {
        let r = makeRig()
        r.linkLive = false
        r.locked = true
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.gate.pendingAction, "UNLOCK")

        r.advance(5_000)
        r.linkLive = true
        r.gate.onLinkLive()
        XCTAssertEqual(r.fired.count, 1)
        XCTAssertEqual(r.fired[0].code, 0x05)
        XCTAssertEqual(r.gate.pendingAction, "")
    }

    func testPendingGivesUpAfter120s() {
        let r = makeRig()
        r.linkLive = false
        r.locked = true
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.gate.pendingAction, "UNLOCK")

        r.advance(120_001)
        r.linkLive = true
        r.gate.onLinkLive()
        XCTAssertTrue(r.fired.isEmpty)          // 放弃，不发
        XCTAssertEqual(r.gate.pendingAction, "")
        XCTAssertTrue(r.logs.contains { $0.contains("超过 120 秒") })
    }

    func testLinkLiveNoopWhenNoPending() {
        let r = makeRig()
        r.gate.onLinkLive()
        XCTAssertTrue(r.fired.isEmpty)
    }

    func testLinkLiveClearsPendingWhenDisabled() {
        let r = makeRig()
        r.linkLive = false
        r.locked = true
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertEqual(r.gate.pendingAction, "UNLOCK")

        r.enabled = false
        r.linkLive = true
        r.gate.onLinkLive()
        XCTAssertEqual(r.gate.pendingAction, "")
        XCTAssertTrue(r.fired.isEmpty)
    }

    // MARK: - 发送失败

    func testSendFailurePendsAction() {
        let r = makeRig()
        r.sendOK = false
        r.locked = true
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertEqual(r.gate.pendingAction, "UNLOCK")
        XCTAssertEqual(r.gate.lastFireAt, 0)    // 失败不写 lastFireAt
        XCTAssertTrue(r.logs.contains { $0.contains("写帧未提交") })
    }

    func testCodeZeroLogsAndFails() {
        let r = makeRig()
        r.codes = [:]      // 取不到码
        r.locked = true
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertTrue(r.fired.isEmpty)
        XCTAssertTrue(r.logs.contains { $0.contains("码取不到") })
    }

    // MARK: - 文案

    func testActionCn() {
        let r = makeRig()
        XCTAssertEqual(r.gate.actionCn("LOCK"), "上锁 0x07")
        XCTAssertEqual(r.gate.actionCn("UNLOCK"), "解锁 0x05")
        XCTAssertEqual(r.gate.actionCn("whatever"), "解锁 0x05")
    }

    // MARK: - 诊断

    func testDescribe() {
        let r = makeRig()
        XCTAssertTrue(r.gate.describe().contains("欠账=无"))
        r.linkLive = false
        r.locked = true
        r.gate.onSmallSwitch(src: "0x23", value: 1, notReady: false)
        XCTAssertTrue(r.gate.describe().contains("欠账=UNLOCK"))
    }
}
