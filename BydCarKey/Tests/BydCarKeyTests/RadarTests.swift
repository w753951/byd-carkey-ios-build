import XCTest
@testable import BydCarKeyCrypto
@testable import BydCarKey

/// 雷达 / 自动判定逻辑测试。
///
/// 这些不变量是最容易在移植中写错的地方：
///   进场/退场迟滞、中值滤波、跳变否决、口袋补偿、链路丢失补锁的闸门顺序。
final class RadarTests: XCTestCase {

    /// 构造一个可控时钟。
    private var clock: TimeInterval = 1000
    /// 收集所有判定结果，用来断言「没有触发动作」。
    private var verdicts: [Verdict] = []

    override func setUp() {
        super.setUp()
        clock = 1000
        verdicts = []
    }

    private func now() -> TimeInterval { clock }
    private func advance(_ s: TimeInterval) { clock += s }

    private func makeJudge() -> BleAutoJudge {
        let config = BleTuneConfig(suiteName: "BydCarKeyTest", prefix: "test.")
        config.seedDefaults()
        let guardEngine = BleAutoGuard(config: config)
        let judge = BleAutoJudge(config: config, guardEngine: guardEngine, states: CarStates())
        judge.isAuthorized = { true }
        judge.isKeySwitchOn = { true }
        judge.onVerdict = { [weak self] v in self?.verdicts.append(v) }
        guardEngine.judge = judge
        return judge
    }

    // MARK: - BleDistance 滤波

    func testDistanceMedian() throws {
        var d = BleDistance()
        for v in [-60, -70, -55, -95, -62] {
            d.feed(v, at: now())
            advance(0.2)
        }
        // 中值应稳定在中间值附近，不被 -95 单点拉走
        let m = try XCTUnwrap(d.median)
        XCTAssertGreaterThan(m, -80, "中值必须抗单点离群")
        XCTAssertLessThan(m, -50)
    }

    func testDistanceAverage() throws {
        var d = BleDistance()
        for v in [-60, -60, -60] {
            d.feed(v, at: now())
            advance(0.2)
        }
        let a = try XCTUnwrap(d.average)
        XCTAssertEqual(Double(a), -60, accuracy: 0.5)
    }

    func testDistanceSampleCap() throws {
        var d = BleDistance()
        for i in 0..<200 {
            d.feed(-50 - (i % 20), at: now())
            advance(0.1)
        }
        // 必须有上界，不能无限增长
        XCTAssertLessThanOrEqual(d.sampleCount, BleDistance.maxSamples)
    }

    func testDistanceReset() throws {
        var d = BleDistance()
        d.feed(-55, at: now())
        d.reset()
        XCTAssertEqual(d.sampleCount, 0)
    }

    func testPocketOffsetClamp() throws {
        var d = BleDistance()
        d.pocketOffsetDb = 999
        XCTAssertLessThanOrEqual(d.effectiveOffsetDb, BleDistance.pocketOffsetRange.upperBound)
        d.pocketOffsetDb = -999
        XCTAssertGreaterThanOrEqual(d.effectiveOffsetDb, BleDistance.pocketOffsetRange.lowerBound)
    }

    func testPocketMaxOffsetClamp() throws {
        var d = BleDistance()
        d.pocketMaxOffsetDb = 999
        XCTAssertLessThanOrEqual(d.effectiveMaxOffsetDb, BleDistance.pocketMaxOffsetRange.upperBound)
    }

    // MARK: - 迟滞

    func testJudgeHysteresisExitBelowEnter() throws {
        let j = makeJudge()
        let th = j.thresholds(now: now())
        // 退场阈值必须低于进场阈值，否则会抖动
        XCTAssertLessThan(th.exit, th.enter, "退场阈值必须比进场更宽松")
    }

    func testJudgeMinGapEnforced() throws {
        // 最小间隔不能在配置层被设成 0。
        // Android 的做法是在 `save()` 里**就地修正**：写入 rssiEnter/rssiExit 时，
        // 若两者差值 < 10，就把"被动的那一侧"改掉再落盘。
        // 所以这里验证的是「写完之后配置本身已自洽」。
        let config = BleTuneConfig(suiteName: "BydCarKeyTest", prefix: "test.")
        config.seedDefaults()
        config.set("ble.rssiEnter", "-70")
        config.set("ble.rssiExit", "-70")
        // 写 ble.rssiExit 触发联动 → 应把 rssiEnter 抬到 -60
        XCTAssertGreaterThanOrEqual(
            config.rssiEnter - config.rssiExit,
            BleTuneConfig.minThresholdGapDb,
            "save 后配置层的进出间隔必须已满足最小间隔"
        )

        let guardEngine = BleAutoGuard(config: config)
        let j = BleAutoJudge(config: config, guardEngine: guardEngine, states: CarStates())
        let th = j.thresholds(now: now())
        XCTAssertGreaterThanOrEqual(
            th.enter - th.exit,
            Int(BleTuneConfig.minThresholdGapDb),
            "进场与退场必须保持最小间隔"
        )
    }

    /// 改进场门限时应拉低退场，而不是反过来动用户刚设的进场值。
    func testThresholdCoerceMovesTheOtherSide() throws {
        let config = BleTuneConfig(suiteName: "BydCarKeyTest", prefix: "test.")
        config.seedDefaults()
        config.set("ble.rssiEnter", "-40")
        config.set("ble.rssiExit", "-45")
        // 用户改的是 rssiExit → 应抬高 rssiEnter 到 -35
        XCTAssertEqual(config.rssiEnter, -35, "改退场时应抬高进场")
        XCTAssertEqual(config.rssiExit, -45, "用户刚设的退场值不能被改")

        config.set("ble.rssiEnter", "-80")
        // 用户改的是 rssiEnter → 应拉低 rssiExit 到 -90
        XCTAssertEqual(config.rssiEnter, -80, "用户刚设的进场值不能被改")
        XCTAssertEqual(config.rssiExit, -90, "改进场时应拉低退场")
    }

    // MARK: - 链式动作

    func testAwayChainKeysNotEmptyWhenConfigured() throws {
        let j = makeJudge()
        // 默认链是 "off,windows"
        let keys = j.awayChainKeys()
        XCTAssertFalse(keys.isEmpty, "默认配置下退场链不应为空")
    }

    func testAwayChainKeysAreKnownTokens() throws {
        let j = makeJudge()
        // 链里的每个 key 必须是实现认识的 token，否则运行时会被静默跳过
        let known: Set<String> = [
            "off", "windows", "lock", "flash", "trunk", "stall",
            "ac_off", "acoff", "sound", "horn",
        ]
        for k in j.awayChainKeys() {
            XCTAssertTrue(known.contains(k), "链 token \(k) 不在已知集合内")
        }
    }

    // MARK: - 跳变否决

    func testJumpRejected() throws {
        let j = makeJudge()
        // 先建立基线
        for _ in 0..<10 {
            j.onSample(rssi: -70, now: now())
            advance(0.2)
        }
        let before = verdicts.count
        // 突然一次 +40dB 的跳变不应立刻被判为「很近」
        j.onSample(rssi: -30, now: now())
        let newOnes = verdicts.dropFirst(before)
        XCTAssertFalse(newOnes.contains { $0.kind == .near },
                       "单点巨幅跳变必须被否决")
    }

    func testOutlierRejected() throws {
        let j = makeJudge()
        for _ in 0..<10 {
            j.onSample(rssi: -70, now: now())
            advance(0.2)
        }
        let before = verdicts.count
        // 一次 +30dB 离群点
        j.onSample(rssi: -40, now: now())
        let newOnes = verdicts.dropFirst(before)
        XCTAssertFalse(newOnes.contains { $0.kind == .near },
                       "离群点必须被过滤")
    }

    // MARK: - 车况驱动

    func testInCarBandSuppressesAutoLock() throws {
        let j = makeJudge()
        // 车内信号（约 -58dB）持续存在时，不应被判成「远离」
        for _ in 0..<5 {
            j.onSample(rssi: BleAutoJudge.Const.inCarBandDb, now: now())
            advance(0.2)
        }
        XCTAssertFalse(verdicts.contains { $0.kind == .away },
                       "车内信号不得触发自动上锁")
    }

    // MARK: - 补锁闸门顺序

    func testCatchUpLockBlockedWhenJustLocked() throws {
        let j = makeJudge()
        // 刚手动锁过
        j.noteManualLock(now: now())
        // 立刻断链，补锁应被「刚锁过」闸门挡下
        let fired = j.catchUpLockAfterLinkLost(now: now())
        XCTAssertFalse(fired, "刚锁过时必须跳过补锁")
    }

    func testCatchUpLockBlockedWhenNotAuthorized() throws {
        let j = makeJudge()
        j.isAuthorized = { false }
        let fired = j.catchUpLockAfterLinkLost(now: now())
        XCTAssertFalse(fired, "未授权时不得补锁")
    }

    func testCatchUpLockBlockedWhenSwitchOff() throws {
        let j = makeJudge()
        j.isKeySwitchOn = { false }
        let fired = j.catchUpLockAfterLinkLost(now: now())
        XCTAssertFalse(fired, "开关关闭时不得补锁")
    }

    // MARK: - 配置钳制

    func testConfigThresholdClamp() throws {
        let config = BleTuneConfig(suiteName: "BydCarKeyTest", prefix: "test.")
        config.seedDefaults()
        config.set("ble.rssiEnter", "-999")
        // 越界配置必须被夹住，不能产生不可能的阈值
        let v = config.rssiEnter
        XCTAssertGreaterThanOrEqual(v, -120)
        XCTAssertLessThanOrEqual(v, 0)
    }

    func testConfigBoolCoerce() throws {
        let config = BleTuneConfig(suiteName: "BydCarKeyTest", prefix: "test.")
        config.seedDefaults()
        // Android `save()` 的 linked 分支只认 `1` 与 `true`（大小写不敏感），
        // 见 smali L2952-2961：
        //   if (value == "1" || value.equals("true", ignoreCase = true)) "1" else "0"
        // 因此 `on` / `yes` 之类**不是**真值，必须归一化为 "0"。
        for s in ["1", "true", "TRUE", "True"] {
            config.set("ble_unlock_enabled", s)
            XCTAssertTrue(config.unlockEnabled, "\(s) 应识别为 true")
        }
        for s in ["0", "false", "FALSE", "off", "on", "yes", "y", ""] {
            config.set("ble_unlock_enabled", s)
            XCTAssertFalse(config.unlockEnabled, "\(s) 不应识别为 true")
        }
    }

    func testWorkPauseWindow() throws {
        let config = BleTuneConfig(suiteName: "BydCarKeyTest", prefix: "test.")
        config.seedDefaults()
        // 关掉时段限制时应始终「不在停采窗口」。
        // 真实键名是 `ble.workPause`（不是 work.pause），拼错会静默回退默认值。
        config.set("ble.workPause", "0")
        XCTAssertFalse(config.inWorkPauseWindow(now: Date(), calendar: Calendar.current))
    }

    func testDumpAllNotEmpty() throws {
        let config = BleTuneConfig(suiteName: "BydCarKeyTest", prefix: "test.")
        config.seedDefaults()
        let dump = config.dumpAll()
        XCTAssertFalse(dump.isEmpty, "配置快照不能为空，否则诊断无从下手")
    }
}
