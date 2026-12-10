//
//  BleDistance.swift
//  BydCarKey
//
//  RSSI 采样窗口 + 口袋补偿/守卫。对应 Android `BleDistance`（smali 531 行）。
//
//  === 职责（严格对齐 spec_guard.md §3.8）===
//  - 维护最近 15 秒、最多 32 个 RSSI 采样
//  - 口袋翻转时按窗口均值建立基线并清窗，随后延迟 2 秒重新学习
//  - 对外提供两套补偿量：
//      * `unlockPocketCompDb()` 走近解锁用：取「配置偏移」与「学习偏移」的较大值
//      * `lockPocketCompDbValue()` 离开锁车用：**只取配置偏移**，不掺入学习值
//  - 口袋守卫窗：`pocketGuardSec` 秒内不参与判定
//
//  iOS 差异（关键）：Android 用 `Sensor.TYPE_PROXIMITY` / `TYPE_LIGHT` 判断口袋，
//  iOS 没有对应公开 API，替代实现见 `PocketDetector`。
//

import Foundation

/// 单个 RSSI 采样点。对应 `BleDistance$P`。
public struct RssiPoint: Equatable {
    /// 采集时刻（秒）。
    public let t: TimeInterval
    /// 信号强度，负数 dBm。
    public let rssi: Int

    public init(t: TimeInterval, rssi: Int) {
        self.t = t
        self.rssi = rssi
    }
}

/// 距离 / 口袋补偿引擎。
public final class BleDistance {

    // MARK: - 窗口参数

    /// 窗口内最大采样数。对应 `ArrayDeque` 上限 32。
    public static let maxSamples = 32
    /// 采样过期时间：15 秒。
    public static let windowMs: TimeInterval = 15
    /// 学习基线所需延迟：2 秒。
    public static let learnDelayMs: TimeInterval = 2

    // MARK: - 钳制范围（以 getter 为准，不以参数表为准）

    /// `pocketMaxOffsetDb` 有效范围 3..25（参数表写 30，getter 钳 25）。
    public static let pocketMaxOffsetRange = 3...25
    /// `pocketOffsetDb` 有效范围 0..30。
    public static let pocketOffsetRange = 0...30
    /// `pocketGuardSec` 有效范围 0..15。
    public static let pocketGuardRange = 0...15

    // MARK: - 可调参数（由 `BleTuneConfig` 同步进来）

    /// 口袋补偿上限。对应 `pocketMaxOffsetDb`，默认 18。
    public var pocketMaxOffsetDb: Int = 18
    /// 配置的口袋偏移。对应 `pocketOffsetDb`，默认 12。
    public var pocketOffsetDb: Int = 12
    /// 学到的口袋偏移。对应 `pocketLearnedDb`，默认 0。
    public private(set) var pocketLearnedDb: Int = 0
    /// 口袋功能总开关。
    public var pocketEnabled: Bool = true
    /// 上锁口袋补偿开关。对应 `lockPocketComp`，默认开。
    public var lockPocketCompEnabled: Bool = true
    /// 上锁口袋补偿量。对应 `lockPocketCompDb`，默认 7。
    public var lockPocketCompDb: Int = 7
    /// 口袋守卫时长（秒）。对应 `pocketGuardSec`，默认 0（即立即失效）。
    public var pocketGuardSec: Int = 0

    // MARK: - 状态

    private var window: [RssiPoint] = []
    /// 学习触发时刻，0 表示未排定。
    private var learnAt: TimeInterval = 0
    /// 学习基线（窗口均值）。
    private var learnBase: Int = 0
    /// 守卫截止时刻。
    private var guardUntil: TimeInterval = 0
    /// 守卫布防时刻。
    private var guardStartedAt: TimeInterval = 0

    /// 屏幕是否点亮。亮屏时口袋补偿一律为 0（用户正手持看屏）。
    public var screenOn: Bool = true
    /// 当前是否判定在口袋中。
    public private(set) var inPocket: Bool = false

    public init() {}

    // MARK: - 钳制工具

    /// 有效上限。`pocketMaxOffsetDb` 超出 3..25 时按边界取。
    public var effectiveMaxOffsetDb: Int {
        min(max(pocketMaxOffsetDb, Self.pocketMaxOffsetRange.lowerBound),
            Self.pocketMaxOffsetRange.upperBound)
    }

    /// 有效配置偏移。`pocketOffsetDb` 超出 0..30 时按边界取。
    public var effectiveOffsetDb: Int {
        min(max(pocketOffsetDb, Self.pocketOffsetRange.lowerBound),
            Self.pocketOffsetRange.upperBound)
    }

    /// 有效守卫时长（秒）。
    public var effectiveGuardSec: Int {
        min(max(pocketGuardSec, Self.pocketGuardRange.lowerBound),
            Self.pocketGuardRange.upperBound)
    }

    // MARK: - 采样

    /// 投喂一个 RSSI 采样。对应 spec §3.9 步骤 13 的 `BleDistance.feed(judged, now)`。
    public func feed(_ rssi: Int, at now: TimeInterval) {
        window.append(RssiPoint(t: now, rssi: rssi))

        // 丢弃过期样本
        while let first = window.first, now - first.t > Self.windowMs {
            window.removeFirst()
        }
        // 限制容量
        while window.count > Self.maxSamples {
            window.removeFirst()
        }

        tickLearn(now: now)
    }

    /// `feed` 的具名别名，语义相同。
    public func add(rssi: Int, at now: TimeInterval) {
        feed(rssi, at: now)
    }

    /// 当前窗口中位数，无样本时 `nil`。
    public var median: Int? {
        guard !window.isEmpty else { return nil }
        let sorted = window.map(\.rssi).sorted()
        let n = sorted.count
        if n % 2 == 1 { return sorted[n / 2] }
        return (sorted[n / 2 - 1] + sorted[n / 2]) / 2
    }

    /// 当前窗口算术平均值，无样本时 `nil`。口袋翻转基线用。
    public var average: Int? {
        guard !window.isEmpty else { return nil }
        let sum = window.reduce(0) { $0 + $1.rssi }
        return sum / window.count
    }

    /// 样本数，供诊断。
    public var sampleCount: Int { window.count }

    /// 清空全部状态。
    public func reset() {
        window.removeAll(keepingCapacity: true)
        learnAt = 0
        learnBase = 0
        guardUntil = 0
        guardStartedAt = 0
        pocketLearnedDb = 0
    }

    /// 只清窗口。
    private func clearWindow() {
        window.removeAll(keepingCapacity: true)
    }

    // MARK: - 基线学习

    /// 到点后用窗口均值刷新基线。
    ///
    /// 学习偏移 = 新旧基线的绝对差，钳到 `0...effectiveMaxOffsetDb`；
    /// 差值小于 2 dB 视为抖动，不更新。
    private func tickLearn(now: TimeInterval) {
        guard learnAt > 0, now >= learnAt else { return }
        guard let m = average else { return }

        let oldBase = learnBase
        learnBase = m
        learnAt = 0

        // 旧基线为 0 表示首次学习，只建立基线不产生偏移。
        guard oldBase != 0 else { return }

        let delta = abs(m - oldBase)
        if delta >= 2 {
            pocketLearnedDb = min(max(delta, 0), effectiveMaxOffsetDb)
        }
    }

    /// 开始一次基线学习。对应 `learnAt = now + 2000`。
    public func startLearning(now: TimeInterval) {
        learnAt = now + Self.learnDelayMs
    }

    // MARK: - 口袋翻转与守卫

    /// 口袋状态翻转。对应 `onPocketFlip(now)`。
    ///
    /// - 若距上次布防已超过 `guardMs`（或从未布防），重新布防：
    ///   `guardStartedAt = now`、`guardUntil = now + guardMs`
    /// - 同时把当前窗口均值记为 `learnBase`，并清空窗口
    /// - 排定 2 秒后重新学习
    public func onPocketFlip(inPocket newValue: Bool, now: TimeInterval) {
        inPocket = newValue

        let guardMs = TimeInterval(effectiveGuardSec)
        let needArm = guardStartedAt == 0 || (now - guardStartedAt) >= guardMs
        if needArm {
            guardStartedAt = now
            guardUntil = now + guardMs
        }

        // 基线取窗口均值（不是中位数），随后清窗避免旧样本污染。
        if let avg = average {
            learnBase = avg
        }
        clearWindow()
        learnAt = now + Self.learnDelayMs

        Diag.log("[口袋] 状态 → \(newValue ? "口袋中" : "手持")，守卫 \(Int(guardMs))s，基线 \(learnBase) dBm")
    }

    /// 只更新状态不布防。用于传感器首次回调等场景。
    public func setInPocket(_ newValue: Bool) {
        inPocket = newValue
    }

    /// 口袋守卫是否生效。对应 `pocketGuardActive(now)`。
    public func pocketGuardActive(now: TimeInterval) -> Bool {
        pocketEnabled && inPocket && now < guardUntil
    }

    // MARK: - 补偿量

    /// 走近解锁的门限补偿。对应 `unlockPocketCompDb()`。
    ///
    /// 亮屏或非口袋 → 0；否则 `max(配置偏移, 学习偏移)`，两者均钳到上限。
    public func unlockPocketCompDb() -> Int {
        if screenOn { return 0 }
        if !pocketEnabled || !inPocket { return 0 }
        let maxOff = effectiveMaxOffsetDb
        let off = min(effectiveOffsetDb, maxOff)
        let learned = min(max(pocketLearnedDb, 0), maxOff)
        return max(off, learned)
    }

    /// 离开锁车的门限补偿。对应 `lockPocketCompDb()`。
    ///
    /// 与解锁路径不同：**只取配置值**，不掺入学习偏移。
    public func lockPocketCompDbValue() -> Int {
        if screenOn { return 0 }
        if !lockPocketCompEnabled || !inPocket { return 0 }
        return lockPocketCompDb
    }

    /// 口袋状态文案。对应 `getPocketState()`。
    public func pocketStateDescription() -> String {
        if !pocketEnabled { return "关" }
        if !PocketDetector.shared.isAvailable { return "无传感器" }
        return inPocket ? "口袋中" : "手持"
    }

    // MARK: - 阈值比较（便捷封装，判定主体在 BleAutoJudge）

    /// 用补偿后的 RSSI 判断是否达到「靠近」阈值。
    public func isNear(threshold: Int, appliedComp: Int) -> Bool {
        guard let m = median else { return false }
        return m >= threshold - appliedComp
    }

    /// 是否远离。
    public func isFar(threshold: Int, appliedComp: Int) -> Bool {
        guard let m = median else { return true }
        return m < threshold - appliedComp
    }
}
