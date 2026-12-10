import XCTest
@testable import BydCarKeyCrypto
@testable import BydCarKey

/// 配置表测试。
///
/// `BleTuneConfig` 是 41+ 项可调参数的读写层，移植时最容易出现的错误是
/// 键名拼错（读不到默认值）、类型强转失败（返回 0）、范围不夹取。
final class ConfigTests: XCTestCase {

    private var suite: String!

    override func setUp() {
        super.setUp()
        suite = "BydTuneTest." + UUID().uuidString
    }

    override func tearDown() {
        UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
        super.tearDown()
    }

    private func makeConfig() -> BleTuneConfig {
        let c = BleTuneConfig(suiteName: suite, prefix: "c.")
        c.seedDefaults()
        return c
    }

    // MARK: - 表完整性

    func testAllItemsNonEmpty() throws {
        XCTAssertFalse(BleTuneConfig.allItems.isEmpty, "配置表不能为空")
    }

    func testAllItemsHaveUniqueKeys() throws {
        let keys = BleTuneConfig.allItems.map { $0.key }
        XCTAssertEqual(Set(keys).count, keys.count, "配置键必须唯一，否则互相覆盖")
    }

    func testAllItemsHaveTabs() throws {
        for item in BleTuneConfig.allItems {
            XCTAssertFalse(item.tab.isEmpty, "配置项 \(item.key) 缺少分组")
        }
    }

    // MARK: - 默认值播种

    func testSeedDefaultsIdempotent() throws {
        let c = makeConfig()
        let first = c.dumpAll()
        c.seedDefaults()
        let second = c.dumpAll()
        XCTAssertEqual(first, second, "重复播种不得改变任何值")
    }

    func testDumpAllNotEmpty() throws {
        let c = makeConfig()
        XCTAssertFalse(c.dumpAll().isEmpty)
    }

    // MARK: - RSSI 阈值

    func testRssiEnterDefault() throws {
        let c = makeConfig()
        // 默认进场阈值来自 TuneItem 声明：-68（范围 -90..-30）
        XCTAssertEqual(c.rssiEnter, -68)
    }

    func testRssiEnterCoerce() throws {
        let c = makeConfig()
        c.set("ble.rssiEnter", "-65")
        XCTAssertEqual(c.rssiEnter, -65)
        // 非法值必须回落到默认，不能变成 0
        c.set("ble.rssiEnter", "垃圾")
        XCTAssertNotEqual(c.rssiEnter, 0, "解析失败不得变成 0")
    }

    func testRssiExitAccessor() throws {
        let c = makeConfig()
        // 退场阈值应比进场更宽松（更低）
        XCTAssertLessThan(c.rssiExit, c.rssiEnter)
    }

    // MARK: - 布尔强转

    func testBoolTrueVariants() throws {
        let c = makeConfig()
        // 实现只认 "1" 和 "true"（lowercased 比较），与 Android 侧一致
        for s in ["1", "true", "TRUE", "True"] {
            c.set("ble_unlock_enabled", s)
            XCTAssertTrue(c.unlockEnabled, "\(s) 应识别为 true")
        }
    }

    /// "on" / "yes" / "y" 这类口语真值**不被识别**。
    ///
    /// 这是有意保留的严格语义：Android 侧 Item.coerce 同样只认
    /// 1 / 	rue。放宽会让「on」和「off」的成对性变得含糊。
    func testBoolRejectsLooseTrueWords() throws {
        let c = makeConfig()
        for s in ["on", "yes", "y", "T"] {
            c.set("ble_unlock_enabled", s)
            XCTAssertFalse(c.unlockEnabled, "\(s) 不应被识别为 true")
        }
    }

    func testBoolFalseVariants() throws {
        let c = makeConfig()
        for s in ["0", "false", "FALSE", "off", "no", ""] {
            c.set("ble_unlock_enabled", s)
            XCTAssertFalse(c.unlockEnabled, "\(s) 应识别为 false")
        }
    }

    // MARK: - 数值强转

    func testIntAccessor() throws {
        let c = makeConfig()
        // watchdogSec 是 double("scan.watchdogMs") / 1000，
        // 而该键的合法范围是 5000..300000 ms，默认 30000 → 30 秒。
        XCTAssertEqual(c.watchdogSec, 30, accuracy: 0.001)
        c.set("scan.watchdogMs", "60000")
        XCTAssertEqual(c.watchdogSec, 60, accuracy: 0.001)
        c.set("scan.watchdogMs", "abc")
        XCTAssertEqual(c.watchdogSec, 30, accuracy: 0.001, "非法值应回落默认而非 0")
    }

    /// 低于下限必须被夹到下限，而不是原样写入。
    func testIntAccessorClampsLow() throws {
        let c = makeConfig()
        c.set("scan.watchdogMs", "45")     // 远低于下限 5000
        XCTAssertEqual(c.watchdogSec, 5, accuracy: 0.001, "应被夹到下限 5000ms")
    }

    func testDoubleAccessor() throws {
        let c = makeConfig()
        c.set("prox.emaAlpha", "0.35")
        XCTAssertEqual(c.emaAlpha, 0.35, accuracy: 0.0001)
    }

    // MARK: - 键模式

    func testKeyModeDefault() throws {
        let c = makeConfig()
        XCTAssertEqual(c.keyMode, BleTuneConfig.modeBle)
        XCTAssertFalse(c.cloudOnlyMode)
    }

    func testKeyModeSwitch() throws {
        let c = makeConfig()
        c.setKeyMode(BleTuneConfig.modeCloud)
        XCTAssertEqual(c.keyMode, BleTuneConfig.modeCloud)
        XCTAssertTrue(c.cloudOnlyMode, "cloud 模式应判定为仅云端")
    }

    // MARK: - 锁车链

    func testLockChainDefault() throws {
        let c = makeConfig()
        // `lockChain` 返回 [String]，且实现里会把 "off" 这个哨兵过滤掉，
        // 所以默认值 "off,windows" 解析后只剩 ["windows"]。
        XCTAssertEqual(c.lockChain, ["windows"])
        // 原始字符串仍然保留 off 前缀
        XCTAssertEqual(c.string("ble.lockChain"), BleTuneConfig.lockChainDefault)
    }

    func testLockChainCustom() throws {
        let c = makeConfig()
        c.set("ble.lockChain", "off")
        // 全是 off 时解析结果为空数组
        XCTAssertTrue(c.lockChain.isEmpty)
        XCTAssertEqual(c.string("ble.lockChain"), "off")
    }

    func testLockChainMulti() throws {
        let c = makeConfig()
        c.set("ble.lockChain", "windows,ac,trunk")
        XCTAssertEqual(c.lockChain, ["windows", "ac", "trunk"])
    }

    // MARK: - 工作时段

    func testWorkPauseDisabled() throws {
        let c = makeConfig()
        c.set("ble.workPause", "0")
        XCTAssertFalse(c.inWorkPauseWindow(now: Date(), calendar: Calendar.current))
    }

    func testWorkPauseWindowRespectedWhenEnabled() throws {
        let c = makeConfig()
        c.set("ble.workPause", "1")
        c.set("ble.workStart", "00:00")
        c.set("ble.workEnd", "23:59")
        c.set("ble.workDays", "1,2,3,4,5,6,7")
        // 全天覆盖且天天生效时，当前时刻必然落在窗口内
        XCTAssertTrue(c.inWorkPauseWindow(now: Date(), calendar: Calendar.current),
                      "00:00-23:59 全天窗口必须命中")
    }

    func testWorkPauseWindowExcludesWhenNarrowBand() throws {
        let c = makeConfig()
        c.set("ble.workPause", "1")
        // 造一个远离当前的极窄窗口：00:00-00:01 且只在周日
        c.set("ble.workStart", "00:00")
        c.set("ble.workEnd", "00:01")
        c.set("ble.workDays", "1")
        // 用一个确定的周三 12:00 去测
        var comps = DateComponents()
        comps.year = 2024; comps.month = 6; comps.day = 12   // 周三
        comps.hour = 12; comps.minute = 0
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(identifier: "Asia/Shanghai")!
        guard let noon = cal.date(from: comps) else {
            return XCTFail("构造日期失败")
        }
        XCTAssertFalse(c.inWorkPauseWindow(now: noon, calendar: cal),
                       "周三 12:00 不在周日 00:00-00:01 窗口内")
    }

    // MARK: - 范围钳制

    func testPocketOffsetClamped() throws {
        let c = makeConfig()
        c.set("ble.pocketOffsetDb", "999")
        XCTAssertLessThanOrEqual(c.pocketOffsetDb, BleDistance.pocketOffsetRange.upperBound)
    }

    /// 配置层上限是 30（UI 滑杆范围），而 BleDistance 生效时会再夹到 25。
    ///
    /// 这两层有意不同：Android 的 AdvancedConfig 声明 3..30，
    /// 但 BleDistance.effectiveMaxOffsetDb 的权威夹取是 3..25。
    /// 移植时保留了这个不一致，测试把它显式记下来。
    func testPocketMaxOffsetClampedAtConfigLayer() throws {
        let c = makeConfig()
        c.set("ble.pocketMaxOffsetDb", "999")
        XCTAssertEqual(c.pocketMaxOffsetDb, 30, "配置层应夹到声明上限 30")
    }

    func testPocketMaxOffsetClampedAtDistanceLayer() throws {
        let c = makeConfig()
        c.set("ble.pocketMaxOffsetDb", "30")
        XCTAssertEqual(c.pocketMaxOffsetDb, 30)
        // 引擎侧生效值必须再夹到 25
        XCTAssertEqual(BleDistance.pocketMaxOffsetRange.upperBound, 25)
        XCTAssertEqual(BleDistance.pocketMaxOffsetRange.lowerBound, 3)
    }

    // MARK: - 常量

    func testMinThresholdGapPositive() throws {
        XCTAssertGreaterThan(BleTuneConfig.minThresholdGapDb, 0,
                             "最小间隔必须为正，否则阈值会重叠")
    }

    func testStoreNameNotEmpty() throws {
        XCTAssertFalse(BleTuneConfig.storeName.isEmpty)
    }

    func testModeConstantsDistinct() throws {
        XCTAssertNotEqual(BleTuneConfig.modeBle, BleTuneConfig.modeCloud)
    }

    // MARK: - 原始读写

    func testRawRoundTrip() throws {
        let c = makeConfig()
        // set 走 itemIndex 查表，未声明的键直接 return（不写盘）。
        // 所以原始读写只能拿已声明的键验证。
        c.set("ble.rssiEnter", "-75")
        XCTAssertEqual(c.string("ble.rssiEnter"), "-75")
    }

    /// 未声明的键：写入被静默忽略，读取返回空串。
    ///
    /// 这是与 Android AdvancedConfig.setValue 一致的行为 ——
    /// 键必须先在 llItems 里声明过才可写，防止拼错的键悄悄落盘。
    func testUndeclaredKeyIsIgnored() throws {
        let c = makeConfig()
        c.set("自定义键", "自定义值")
        XCTAssertEqual(c.string("自定义键"), "", "未声明键不得写入")
    }

    func testRawMissingReturnsEmpty() throws {
        let c = makeConfig()
        XCTAssertEqual(c.string("根本不存在的键"), "")
    }

    func testTypedAccessorsOnMissingKey() throws {
        let c = makeConfig()
        // 缺失键不得崩，返回零值
        XCTAssertEqual(c.int("不存在"), 0)
        XCTAssertEqual(c.double("不存在"), 0, accuracy: 0.0001)
        XCTAssertFalse(c.bool("不存在"))
    }
}
