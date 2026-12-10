//
//  StillPauseTests.swift
//  BydCarKeyTests
//
//  `StillPauseGuard` 的状态机验收。
//
//  ── 为什么用单例 + 全量重绑 ────────────────────────────────────
//  `StillPauseGuard` 是 `private init` 的单例（Android 侧也是单例）。
//  所以每次测试都在 `setUp` 里把它的全部注入闭包重绑到一个新的 `Rig`。
//  一个测试函数内**只能有一个活的 Rig** —— 两个 Rig 会互相覆盖闭包，
//  而且 `unowned` 引用会在对方释放后悬空。需要两种配置就拆成两个用例。
//
//  ── 为什么数值取这么远 ────────────────────────────────────────
//  重力是低通：`g = g*0.9 + sample*0.1`，差值 `d = sample - g`。
//  对持续不变的 sample，`d` 会按 `0.9^n` 衰减到 0。所以「滞回区」只是
//  过渡态，写用例必须让 `d` 一直留在 0.4~0.9 之间，否则几帧后就滑进
//  `< 0.4` 的静止区。取 ±0.6 的交替偏差可以让 `d` 稳定在 ±0.54 附近。
//

import XCTest
@testable import BydCarKey

final class StillPauseTests: XCTestCase {

    // MARK: - 夹具

    /// 全注入夹具。所有外部依赖都是闭包，不碰 `UserDefaults`、不碰真传感器。
    private final class Rig {
        var stillStopOnValue = true
        var keySwitchOnValue = true
        var autoWantedValue = true
        var screenOnValue = true
        var inBackgroundValue = false
        var nowValue: Int64 = 1_000_000

        var movedCount = 0
        var stillChangedCount = 0
        var motionWakeCount = 0
        var boostActive = false
        var logs: [String] = []

        var guardObj: StillPauseGuard { StillPauseGuard.shared }

        init() {
            let g = StillPauseGuard.shared
            g.stillStopOn = { [unowned self] in self.stillStopOnValue }
            g.isKeySwitchOn = { [unowned self] in self.keySwitchOnValue }
            g.autoWanted = { [unowned self] in self.autoWantedValue }
            g.screenOn = { [unowned self] in self.screenOnValue }
            g.inBackground = { [unowned self] in self.inBackgroundValue }
            g.nowMs = { [unowned self] in self.nowValue }
            g.log = { [unowned self] in self.logs.append($0) }
            g.onMoved = { [unowned self] in self.movedCount += 1 }
            g.onStillStateChanged = { [unowned self] in self.stillChangedCount += 1 }
            g.noteMotionWakeImpl = { [unowned self] in self.motionWakeCount += 1 }
            g.motionBoostActiveImpl = { [unowned self] in self.boostActive }
            // 同步派发通知：Android 是 Handler.post（异步），但测试要同步断言计数，
            // 否则 onMoved/onStillStateChanged 的计数永远读到 0。
            g.notify = { block in block() }
            g.reset()
        }

        func advance(ms: Int64) {
            nowValue += ms
        }

        /// 建立重力基线。首帧只写 `gravity`，不参与判定。
        func primeGravity() {
            guardObj.onSample(x: 0, y: 0, z: 9.8)
        }

        /// 灌 `n` 条「静止」采样：与重力完全重合，`d == 0 < 0.4`。
        /// 每条都推进 1 秒，避免依赖「同一毫秒内多次采样」的假设。
        func feedStill(_ n: Int = 3) {
            for _ in 0..<n {
                guardObj.onSample(x: 0, y: 0, z: 9.8)
                advance(ms: 1_000)
            }
        }

        /// 灌一条确定的「移动」：从基线跳到 z=20，`d = 20 - 10.82 ≈ 9.2 > 0.9`。
        /// 两次即可凑够 `MOVE_SAMPLES == 2`。
        func feedMove() {
            guardObj.onSample(x: 0, y: 0, z: 20)
            guardObj.onSample(x: 0, y: 0, z: 20)
        }
    }

    override func setUp() {
        super.setUp()
        StillPauseGuard.shared.reset()
    }

    override func tearDown() {
        StillPauseGuard.shared.reset()
        super.tearDown()
    }

    // MARK: - 常量

    func testConstantsMatchAndroid() {
        XCTAssertEqual(StillPauseGuard.STILL_MS, 120_000)
        XCTAssertEqual(StillPauseGuard.FULL_STOP_MS, 600_000)
        XCTAssertEqual(StillPauseGuard.MOTION_WAKE_STILL_MS, 10_000)
        XCTAssertEqual(StillPauseGuard.SIG_REARM_GAP_MS, 60_000)
        XCTAssertEqual(StillPauseGuard.MOVE_SAMPLES, 2)
        XCTAssertEqual(StillPauseGuard.STILL_SAMPLES, 3)
        XCTAssertEqual(StillPauseGuard.MOVE_THRESHOLD, 0.9)
        XCTAssertEqual(StillPauseGuard.STILL_THRESHOLD, 0.4)
        XCTAssertEqual(StillPauseGuard.GRAVITY_ALPHA, 0.9)
        XCTAssertEqual(StillPauseGuard.SAMPLE_INTERVAL_SEC, 0.2)
    }

    // MARK: - 三个对外判定

    func testIsDegradedFalseWhenConfigOff() {
        let r = Rig()
        r.stillStopOnValue = false
        XCTAssertFalse(r.guardObj.isDegraded())
    }

    func testIsDegradedFalseWhenKeySwitchOff() {
        let r = Rig()
        r.keySwitchOnValue = false
        XCTAssertFalse(r.guardObj.isDegraded())
    }

    func testIsPausedFalseInitially() {
        let r = Rig()
        XCTAssertFalse(r.guardObj.isPaused())
    }

    func testIsPausedFalseWhenConfigOff() {
        let r = Rig()
        r.stillStopOnValue = false
        r.autoWantedValue = false
        XCTAssertFalse(r.guardObj.isPaused())
    }

    // `stillMsValue()` 需要 `registered == true`，而 `registered` 只能由
    // `register()` 置位 —— 在 macOS 测试机上 `register()` 走 `#else` 分支，
    // 不会置位。所以这里只断言「未注册时恒 0」这一条可验证的性质。

    func testStillMsZeroWhenNotRegistered() {
        let r = Rig()
        XCTAssertEqual(r.guardObj.stillMsValue(), 0)
        r.advance(ms: 200_000)
        XCTAssertEqual(r.guardObj.stillMsValue(), 0)
    }

    func testStillMsZeroWhenStillStopOff() {
        let r = Rig()
        r.stillStopOnValue = false
        XCTAssertEqual(r.guardObj.stillMsValue(), 0)
    }

    // MARK: - 采样状态机

    func testFirstSampleOnlyPrimesGravity() {
        let r = Rig()
        // 首帧无论多大跳变都不该判定为移动（只写 gravity 并 return）
        r.guardObj.onSample(x: 100, y: 100, z: 100)
        XCTAssertEqual(r.movedCount, 0)
    }

    func testBackgroundSamplesIgnored() {
        let r = Rig()
        r.inBackgroundValue = true
        // 后台采样本应完全丢弃，连 gravity 都不更新
        for _ in 0..<10 {
            r.guardObj.onSample(x: 99, y: 99, z: 99)
        }
        XCTAssertEqual(r.movedCount, 0)
        XCTAssertEqual(r.stillChangedCount, 0)
    }

    func testThreeStillSamplesFireStillDetector() {
        let r = Rig()
        r.primeGravity()
        // 第一次 onStillDetected 只写 stillSince 然后 return，不置 degraded
        r.feedStill(3)
        XCTAssertFalse(r.guardObj.degraded)
        XCTAssertEqual(r.stillChangedCount, 0)
    }

    func testTwoStillSamplesDoNotFire() {
        let r = Rig()
        r.primeGravity()
        // 只灌 2 条，凑不到 STILL_SAMPLES == 3
        r.feedStill(2)
        XCTAssertFalse(r.guardObj.degraded)
    }

    // MARK: - 静止 → 降档

    func testTwoMinutesStillSetsDegraded() {
        let r = Rig()
        r.primeGravity()
        r.feedStill(3)                          // 写入 stillSince
        XCTAssertFalse(r.guardObj.degraded)

        r.advance(ms: StillPauseGuard.STILL_MS + 1_000)
        r.feedStill(3)                          // 再判一次，此时超过 2 分钟

        XCTAssertTrue(r.guardObj.degraded, "连续静止 2 分钟应降入省电档")
        XCTAssertFalse(r.guardObj.paused, "还没到 10 分钟，不该暂停采集")
        XCTAssertGreaterThan(r.stillChangedCount, 0)
    }

    func testTenMinutesStillWithNoWantedSetsPaused() {
        let r = Rig()
        r.autoWantedValue = false
        r.primeGravity()
        r.feedStill(3)
        r.advance(ms: StillPauseGuard.FULL_STOP_MS + 1_000)
        r.feedStill(3)

        XCTAssertTrue(r.guardObj.degraded)
        XCTAssertTrue(r.guardObj.paused, "10 分钟且无自动化应暂停采集")
        XCTAssertTrue(r.guardObj.isPaused())
    }

    func testTenMinutesStillWithWantedDoesNotPause() {
        let r = Rig()
        r.autoWantedValue = true                // 还有自动化要做
        r.primeGravity()
        r.feedStill(3)
        r.advance(ms: StillPauseGuard.FULL_STOP_MS + 1_000)
        r.feedStill(3)

        XCTAssertTrue(r.guardObj.degraded)
        XCTAssertFalse(r.guardObj.paused, "还有自动化要做时不该暂停采集")
        XCTAssertFalse(r.guardObj.isPaused())
    }

    func testPausedFlagButAutoWantedStillNotPaused() {
        let r = Rig()
        r.autoWantedValue = false
        r.primeGravity()
        r.feedStill(3)
        r.advance(ms: StillPauseGuard.FULL_STOP_MS + 1_000)
        r.feedStill(3)
        XCTAssertTrue(r.guardObj.paused)

        // 之后自动化又被需要了 → isPaused() 立刻转 false，但标志位保持
        r.autoWantedValue = true
        XCTAssertFalse(r.guardObj.isPaused(), "autoWanted 恢复后不该继续停采")
        XCTAssertTrue(r.guardObj.paused, "标志位本身不清，等移动才清")
    }

    // MARK: - 移动 → 复位

    func testMoveClearsDegraded() {
        let r = Rig()
        r.autoWantedValue = false
        r.primeGravity()
        r.feedStill(3)
        r.advance(ms: StillPauseGuard.STILL_MS + 1_000)
        r.feedStill(3)
        XCTAssertTrue(r.guardObj.degraded)

        r.feedMove()
        XCTAssertFalse(r.guardObj.degraded, "移动应清掉省电档")
        XCTAssertFalse(r.guardObj.paused)
        XCTAssertGreaterThan(r.movedCount, 0)
    }

    func testMoveWithoutPriorStillDoesNotNotify() {
        let r = Rig()
        r.primeGravity()
        // 没有先静止过：stillSince == 0 且 degraded/paused 都 false，
        // onMovedDetected 应在写 stillSince 之后直接 return，不触发回调
        r.feedMove()
        XCTAssertEqual(r.movedCount, 0)
        XCTAssertEqual(r.stillChangedCount, 0)
    }

    // MARK: - 运动唤醒（亮屏/灭屏 + boost）

    func testMoveWakeSuppressedWhenScreenOn() {
        let r = Rig()
        r.screenOnValue = true
        r.boostActive = false
        r.primeGravity()
        r.feedMove()
        XCTAssertEqual(r.motionWakeCount, 0, "亮屏时不该触发运动唤醒")
    }

    func testMoveWakeFiresWhenScreenOff() {
        let r = Rig()
        r.screenOnValue = false
        r.boostActive = false
        r.primeGravity()
        r.feedMove()
        XCTAssertGreaterThan(r.motionWakeCount, 0, "灭屏走动应触发运动唤醒")
    }

    func testMoveWakeSuppressedWhenBoostActive() {
        let r = Rig()
        r.screenOnValue = false
        r.boostActive = true                    // boost 已激活 → 不重复唤醒
        r.primeGravity()
        r.feedMove()
        XCTAssertEqual(r.motionWakeCount, 0, "boost 已激活时不该重复唤醒")
    }

    // MARK: - 显著运动

    func testSignificantMotionInBackgroundOnlyWakes() {
        let r = Rig()
        r.inBackgroundValue = true
        r.screenOnValue = false
        r.guardObj.onSignificantMotion()
        XCTAssertGreaterThan(r.motionWakeCount, 0)
        XCTAssertEqual(r.movedCount, 0, "后台不该走 onMovedDetected")
    }

    func testSignificantMotionForegroundActsAsMove() {
        let r = Rig()
        r.inBackgroundValue = false
        // 前台时 onSignificantMotion 直接走 onMovedDetected。
        // 但 onMovedDetected 在 `stillSince == 0 && !degraded && !paused` 时会
        // 提前 return（没有静止档可退，也就没什么可通知的）——这是 smali
        // L160-167 的原始语义。所以必须先让它进入 degraded 档，
        // 这个用例才真正在测「显著运动能否把它从静止档拉出来」。
        r.primeGravity()
        // 每条静止采样默认推进 1 s；stillSince 在第 3 条（凑满 STILL_SAMPLES）时被写入，
        // 距 120 s 判定点需要约 123 条，这里用 130 留余量。
        r.feedStill(130)
        XCTAssertTrue(r.guardObj.degraded, "前置条件：应已进入省电档")

        let before = r.movedCount
        r.guardObj.onSignificantMotion()
        XCTAssertGreaterThan(r.movedCount, before, "前台显著运动应等同于检测到移动")
        XCTAssertFalse(r.guardObj.degraded, "移动后应退出省电档")
    }

    // MARK: - 复位

    func testResetClearsEverything() {
        let r = Rig()
        r.primeGravity()
        r.feedStill(3)
        r.advance(ms: StillPauseGuard.STILL_MS + 1_000)
        r.feedStill(3)
        XCTAssertTrue(r.guardObj.degraded)

        r.guardObj.reset()
        XCTAssertFalse(r.guardObj.degraded)
        XCTAssertFalse(r.guardObj.paused)
        XCTAssertEqual(r.guardObj.stillMsValue(), 0)
    }

    func testDescribeFormat() {
        let r = Rig()
        let d = r.guardObj.describe()
        XCTAssertTrue(d.hasPrefix("[静止]"))
        XCTAssertTrue(d.contains("正常"))
        XCTAssertTrue(d.contains("采集中"))
        XCTAssertTrue(d.contains("未注册"))
    }

    // MARK: - 采样步进的边界行为

    func testAlternatingHysteresisNeverFires() {
        let r = Rig()
        r.primeGravity()
        // 交替 ±0.6 的偏差：差值稳定在 ±0.54 附近，一直卡在 0.4~0.9 的滞回区，
        // 两个 streak 都涨不起来
        for _ in 0..<40 {
            r.guardObj.onSample(x: 0, y: 0, z: 9.8 + 0.6)
            r.guardObj.onSample(x: 0, y: 0, z: 9.8 - 0.6)
        }
        XCTAssertEqual(r.movedCount, 0, "滞回区的交替采样不该累积到移动阈值")
        XCTAssertEqual(r.stillChangedCount, 0, "滞回区的交替采样不该累积到静止阈值")
    }

    func testMoveBreaksStillStreak() {
        let r = Rig()
        r.primeGravity()
        // 先攒 2 条静止（差一条就够），中间插一条移动把 stillStreak 清零，
        // 再攒 2 条静止仍然不够
        r.guardObj.onSample(x: 0, y: 0, z: 9.8)
        r.guardObj.onSample(x: 0, y: 0, z: 9.8)
        r.guardObj.onSample(x: 0, y: 0, z: 20)
        r.guardObj.onSample(x: 0, y: 0, z: 9.8)
        r.guardObj.onSample(x: 0, y: 0, z: 9.8)
        XCTAssertFalse(r.guardObj.degraded)
    }

    func testLogsAreRecorded() {
        let r = Rig()
        r.autoWantedValue = false
        r.primeGravity()
        r.feedStill(3)
        r.advance(ms: StillPauseGuard.STILL_MS + 1_000)
        r.feedStill(3)
        // 降档必须留下日志（Android 侧 tag 是 "ble/still"）
        XCTAssertTrue(r.logs.contains { $0.contains("省电档") },
                      "降档应记日志，实际：\(r.logs)")
    }
}
