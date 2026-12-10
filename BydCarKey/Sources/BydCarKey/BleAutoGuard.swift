//
//  BleAutoGuard.swift
//  BydCarKey
//
//  扫描调度 / 建连决策 / 抑制状态机。对应 Android `BleAutoGuard`（smali 3992 行）。
//
//  === 实现依据 ===
//  逐条对齐 `dl_re/spec_guard.md` §2（生命周期）、§4（建连决策）、§5（抑制）、§6（watchdog）。
//
//  === 与 Android 的分工差异（重要）===
//  原实现里 RSSI 平滑流水线在 `BleAutoJudge`，`BleAutoGuard` 只管扫描调度。
//  本文件严格保持这个分工：Guard 不做滤波、不算 EMA、不判解锁，只做
//    「什么时候扫 / 扫多频 / 什么时候建连 / 什么时候不扫」。
//
//  === iOS 行为差异（全部不可移植，逐一标注）===
//  1. `Ly1/a`（扫描器单例）在 iOS 侧对应 `BydBleLink`。Android 有三个扫描档位
//     （远场省电 / 低延迟 / 常规），iOS 的 `CBCentralManager` 只暴露一个
//     `scanForPeripherals`，档位通过「重启扫描的节奏」近似：
//        * 低延迟 → 持续扫描
//        * 常规   → 持续扫描但降低 RSSI 轮询频率
//        * 远场省电 → 周期性停扫（`powerSaveWindow` 开 / 关）
//     这是**有意偏离**，因为 iOS 无法设置扫描窗口与占空比。
//  2. Android 有前台服务 + WakeLock 保证 watchdog 长时间运行；iOS 后台执行受限，
//     watchdog 在后台会被系统合并甚至挂起，故所有定时依赖单 `Timer` 并在
//     `applicationDidBecomeActive` 时补算「跳过的时间」。
//  3. `App.screenOn` 用 `UIScreen.brightness` + 前后台状态近似。
//  4. 抑制源 `WifiPauseGuard` / `StillPauseGuard` 在 iOS 侧改为外部注入布尔，
//     因为 iOS 拿不到「当前是否静止」的可靠系统信号。
//

import Foundation

/// 扫描档位。对应 `Ly1/a$a`。
public enum ScanMode: String {
    /// 远场省电：稀疏扫描。
    case farPowerSave = "e"
    /// 低延迟：持续扫描，最快响应。
    case lowLatency = "f"
    /// 常规。
    case normal = "g"

    public var title: String {
        switch self {
        case .farPowerSave: return "远场省电"
        case .lowLatency: return "低延迟"
        case .normal: return "常规"
        }
    }
}

/// 扫描档位策略：iOS 侧用「扫描开窗/关窗」近似 Android 的扫描占空比。
public struct ScanDuty {
    /// 每轮扫描持续时间（秒）。0 表示持续扫描不停。
    public let onSec: TimeInterval
    /// 每轮停扫持续时间（秒）。0 表示不停扫。
    public let offSec: TimeInterval

    public init(onSec: TimeInterval, offSec: TimeInterval) {
        self.onSec = onSec
        self.offSec = offSec
    }

    public static let continuous = ScanDuty(onSec: 0, offSec: 0)
    /// 远场省电：扫 6 s 停 24 s（30 s 周期，占空 20%）。
    public static let sparse = ScanDuty(onSec: 6, offSec: 24)

    public var isContinuous: Bool { onSec <= 0 }
}

/// 抑制原因。对应 `suppressionReason()` 的返回码。
public enum SuppressReason: Equatable {
    /// 无抑制。
    case none
    /// 工时暂停，附带剩余毫秒。
    case workPause(remainingMs: TimeInterval)
    /// 静止停采。
    case still
    /// WiFi 暂停。
    case wifi

    /// 原因码。`>0` 工时、`-2` 静止、`-3` WiFi、`0` 无。对应 `suppressKey`。
    public var key: Int {
        switch self {
        case .workPause: return 1
        case .still: return 2
        case .wifi: return 3
        case .none: return 0
        }
    }

    public var isSuppressed: Bool {
        if case .none = self { return false }
        return true
    }
}

/// 扫描调度器。
public final class BleAutoGuard {

    // MARK: - 常量（spec §7.1，值以方法体字面量为准）

    public enum Const {
        /// 历史窗口：600 s。
        public static let historyMs: TimeInterval = 600
        /// 历史上限：4000 点。
        public static let historyMax = 4000
        /// 心跳记录上限。
        public static let scanHeartbeatKeep = 120
        /// 心跳周期。
        public static let scanHeartbeatMs: TimeInterval = 10
        /// watchdog 正常拍。
        public static let watchdogNormalMs: TimeInterval = 1
        /// watchdog 压制拍。
        public static let watchdogSuppressedMs: TimeInterval = 5
        /// 远场空闲阈值（`farIdleMs`）。
        public static let farIdleMs: TimeInterval = 180
        /// 近场带 RSSI。
        public static let inCarBandRssi = -58
        /// 近场强帧阈值（`strong20`）。
        public static let strongRssi = -80
        /// 近场重置线。
        public static let nearResetRssi = -88
        /// 快窗时长。
        public static let nearFastWindowMs: TimeInterval = 60
        /// 快窗间隔。
        public static let nearFastGapMs: TimeInterval = 3
        /// 默认 minGap。
        public static let defaultMinGapMs: TimeInterval = 30
        /// 建连失败连击上限。
        public static let connectFailStreakMax = 3
        /// 首次建连超时。
        public static let connectTimeoutFirstMs: TimeInterval = 12
        /// 后续建连超时。
        public static let connectTimeoutLaterMs: TimeInterval = 8
        /// 退避表。
        public static let backoff1Ms: TimeInterval = 15
        public static let backoff2Ms: TimeInterval = 30
        public static let backoff3Ms: TimeInterval = 60
        /// 图表模式退避下限。
        public static let chartBackoffFloorMs: TimeInterval = 60
        /// 预建连阈值。
        public static let preConnectThresholdDbm = -95
        /// 预建连帧龄上限。
        public static let preConnectMaxAgeMs: TimeInterval = 20
        /// 接近阈值补连间隔。
        public static let nearConnectGapMs: TimeInterval = 5
        /// 灭屏走动建连间隔。
        public static let walkConnectGapMs: TimeInterval = 15
        /// 盲建连快/慢阈值。
        public static let blindFastMs: TimeInterval = 15
        public static let blindSlowMs: TimeInterval = 120
        /// 盲建连去重。
        public static let blindConnectGapMs: TimeInterval = 60
        /// 盲建连默认 minGap。
        public static let blindMinGapMs: TimeInterval = 30
        /// 扫描假活：视窗 / 次数 / 冷却。
        public static let fakeAliveWindowMs: TimeInterval = 20
        public static let fakeAliveCount = 5
        public static let fakeAliveCooldownMs: TimeInterval = 20
        /// 扫描自愈：判据 / 次数 / 上限。
        public static let selfHealJudgeMs: TimeInterval = 8
        public static let selfHealCount = 6
        public static let selfHealCapMs: TimeInterval = 60
        /// 过滤降级判据。
        public static let filterFallbackMs: TimeInterval = 30
        /// 重启间隔。
        public static let restartGapMs: TimeInterval = 2
        /// 压制结束快档 / 加速档。
        public static let resumeFastMs: TimeInterval = 10
        public static let resumeBoostMs: TimeInterval = 30
        /// 压制提示去重。
        public static let suppressToastWindowMs: TimeInterval = 1800
        /// 复采时长。
        public static let noSignalProbeMs: TimeInterval = 6
        /// 灭屏诊断间隔 / 保留条数。
        public static let screenDiagGapMs: TimeInterval = 2
        public static let screenDiagKeep = 90
        /// 运动唤醒去重 / 保持 / 复查。
        public static let motionWakeMinGapMs: TimeInterval = 60
        public static let motionWakeHoldMs: TimeInterval = 120
        public static let motionWakeRefreshMs: TimeInterval = 0.5
        /// 静止恢复去重。
        public static let stillResumeGapMs: TimeInterval = 30
        /// 亮屏重置连击去重。
        public static let screenOnResetGapMs: TimeInterval = 300
        /// 亮屏重建扫描去重。
        public static let screenOnRebuildGapMs: TimeInterval = 5
        /// 近场判定帧龄上限。
        public static let nearDecisionMaxAgeMs: TimeInterval = 30
        /// 近场判定无效信号线。
        public static let nearDecisionInvalidRssi = -120
        /// 近场判定带宽钳制。
        public static let nearBandMinDb = 10
        public static let nearBandMaxDb = 20
        /// `nearForConnect` 帧龄上限。
        public static let connectFrameAgeSoftMs: TimeInterval = 20
        public static let connectFrameAgeHardMs: TimeInterval = 60

        // iOS 补充：watchdog 第 4/5 步的兜底窗口。
        // Android 侧这两个方法不带常量名（maybeAwayByState 传
        // 20000/60000/600000/-6/90000/120000，maybeResetUnlockState 传
        // 30000/180000）。这里取「静默多久算走远」与「解锁后多久没动作算过期」
        // 两个主判据，其余分钟级档位留给后续云端补偿路径。
        /// 静默多久触发离车兜底锁车（60 s）。
        public static let awayFallbackMs: TimeInterval = 60
        /// 离车兜底最小间隔（90 s）。
        public static let awayFallbackGapMs: TimeInterval = 90
        /// 解锁后多久无动作算状态过期（30 s）。
        public static let unlockStateResetMs: TimeInterval = 30
        /// 解锁复位最小间隔（180 s）。
        public static let unlockStateResetGapMs: TimeInterval = 180
    }

    // MARK: - 偏好键

    public enum PrefKey {
        public static let alwaysScan = "ble_always_scan"
        public static let fastConnect = "ble_fast_connect"
        public static let screenOffDiag = "ble_screen_off_diag"
        public static let bgLocPromptAt = "ble.bgLoc.promptAt"
        public static let sensorPromptAt = "ble.sensor.promptAt"
    }

    // MARK: - 依赖

    private let config: BleTuneConfig
    private let distanceEngine = BleDistance()

    /// 判定机（弱引用注入，避免循环）。
    public weak var judge: BleAutoJudge?

    /// 扫描控制口。`true` 启动扫描，`false` 停止扫描。
    ///
    /// Guard 不直接持有 `CBCentralManager`：既避免与 `BydBleLink` 循环引用，
    /// 也让「何时扫」与「怎么扫」彻底分开，便于单元测试注入假扫描器。
    public var scanControl: ((Bool) -> Void)?

    // MARK: - 状态（spec §1.1）

    /// 手动模式。`stop()` 置 false；手动时自动重启被禁止。
    public var manual = false
    /// 目标车机 MAC（授权地址）。
    public var targetMac: String = ""
    /// 是否在扫描。
    public private(set) var scanning = false
    /// 本次扫描起点。
    private var scanStartedAt: TimeInterval = 0
    /// 是否已降级为全量扫描。
    public var isFilterFallbackDone: Bool { filterFallbackDone }
    private var filterFallbackDone = false

    /// 扫描帧计数（本周期）。`Ly1/a.d`。
    public private(set) var frameCount = 0
    /// 零帧起点。
    private var zeroFrameSinceAt: TimeInterval = 0

    /// 各类建连时刻。
    private var lastAutoConnectAt: TimeInterval = 0
    private var lastPreConnectAt: TimeInterval = 0
    private var lastBlindConnectAt: TimeInterval = 0
    private var lastWalkConnectAt: TimeInterval = 0
    private var lastTargetSeenAt: TimeInterval = 0
    /// 建连失败连击。
    private var connectFailStreak = 0
    /// 最近一次建连门控结论（诊断文案）。
    public private(set) var lastConnectGate = ""
    /// 发起建连时的帧龄（-1 表示无帧）。
    private var lastConnectFrameAgeMs: TimeInterval = -1

    /// 近场快窗。
    private var nearFastUntil: TimeInterval = 0
    private var wasNearForFast = false

    /// 运动加速截止。
    private var motionBoostUntil: TimeInterval = 0
    private var lastMotionWakeAt: TimeInterval = 0

    /// 亮屏沿。
    private var screenOnPrev = true
    private var lastScreenOnAt: TimeInterval = 0

    /// 压制状态。
    private var wasSuppressed = false
    private var suppressLogKey = 0
    private var resumeFastUntil: TimeInterval = 0
    private var resumeBoostUntil: TimeInterval = 0
    private var lastSuppressedReason: TimeInterval = -Double.greatestFiniteMagnitude

    /// 静止 / WiFi 抑制注入（iOS 无法直接获取，由上层写入）。
    public var injectedStill = false

    /// 外部强制指定 WiFi 暂停。设为 `nil`（默认）时改为实时查询 `WifiPauseGuard`。
    ///
    /// Android 侧 `suppressionReason()` 里写的是
    /// `invoke-virtual v0, WifiPauseGuard;->paused()Z` —— 直接调单例，
    /// 不是读一个布尔字段。这里的 `public var injectedWifiPaused` 只是
    /// 测试用的旁路：`nil` 走真实判定，非 `nil` 直接采信。
    public var injectedWifiPaused: Bool? = nil

    /// WiFi 暂停判定。对应 `BleAutoGuard.wifiPauseActive()`：
    /// ```
    /// fun wifiPauseActive(): Boolean = WifiPauseGuard.paused()
    /// ```
    public func wifiPauseActive() -> Bool {
        if let forced = injectedWifiPaused { return forced }
        return WifiPauseGuard.shared.paused()
    }
    /// 屏幕是否点亮。
    public var screenOn = true
    /// 当前是否已有可用链路（由引擎侧同步）。
    public var linkLive = false
    /// 链路是否处于忙碌态（连接中/发现服务/认证中）。
    public var linkBusy = false
    /// 授权状态。
    public var isAuthorized: () -> Bool = { true }
    /// 凭证是否就绪。
    public var isCredentialReady: () -> Bool = { true }
    /// 钥匙总开关。
    public var isKeySwitchOn: () -> Bool = { true }
    /// 图表模式：有 UI 在消费 RSSI。
    public var chartActive = false
    /// 传感器探测是否可用。
    public var sensorProbeAvailable = true
    /// 临时停车是否生效。由 `CarKeySession` 同步。
    public var tempParkActive = false

    // MARK: - 历史（供波形显示）

    public private(set) var history: [RssiPoint] = []
    /// 扫描心跳记录时刻。
    public private(set) var scanHeartbeats: [TimeInterval] = []
    /// 诊断行。
    public private(set) var diagLines: [String] = []

    // MARK: - 定时器

    private var watchdogTimer: Timer?
    private var heartbeatTimer: Timer?
    private var dutyTimer: Timer?
    private var watchdogScheduled = false

    // MARK: - 回调

    /// 状态文案（对应 `ble.suppressConclusion` 展示）。
    public var onConclusion: ((String) -> Void)?
    /// 扫描档位变化。
    public var onModeChange: ((ScanMode) -> Void)?
    /// 扫描失败。
    public var onScanFailed: ((Int) -> Void)?
    /// 需要发起建连。参数为 (目标标识, 超时秒数)。
    ///
    /// iOS 没有可用的蓝牙 MAC 地址（`CBPeripheral.identifier` 是随机 UUID），
    /// 故 Guard 只把「该连了」这个决策抛给上层，由上层用已缓存的 UUID 去连。
    public var onConnectRequest: ((String, TimeInterval) -> Void)?
    /// 同上，供 `CarKeySession` 直接挂载的别名。
    public var connectRequest: ((String, TimeInterval) -> Void)?

    public init(config: BleTuneConfig = BleTuneConfig()) {
        self.config = config
    }

    /// 距离引擎，供 Judge 与上层共用。
    public var distanceEngineRef: BleDistance { distanceEngine }

    // MARK: - 抑制（spec §5.3）

    /// 当前抑制原因。对应 `suppressionReason()`。
    public func suppressionReason(now: TimeInterval) -> SuppressReason {
        // 1) 工时暂停
        if config.workPause {
            let remain = workPauseRemainingMs(now: now)
            if remain > 0 { return .workPause(remainingMs: remain) }
        }
        // 2) 静止停采（仍在观察离开时不停）
        if config.stillStop, injectedStill {
            let watching = judge?.needsExitWatch ?? false
            if !watching { return .still }
        }
        // 3) WiFi 暂停
        if config.wifiPause, wifiPauseActive() {
            return .wifi
        }
        return .none
    }

    /// 是否正处于抑制中。
    public func suppressedNow() -> Bool {
        suppressionReason(now: nowSeconds()).isSuppressed
    }

    /// 工时暂停剩余毫秒。
    private func workPauseRemainingMs(now: TimeInterval) -> TimeInterval {
        // 用墙钟判断工作时间窗，返回到下班时刻的剩余秒数
        let date = Date()
        guard config.inWorkPauseWindow(now: date) else { return 0 }
        guard let end = workEndToday(from: date) else { return 0 }
        return max(end.timeIntervalSince(date), 0) * 1000
    }

    private func workEndToday(from date: Date) -> Date? {
        let parts = config.workEnd.split(separator: ":")
        guard parts.count == 2,
              let h = Int(parts[0]), let m = Int(parts[1]) else { return nil }
        var cal = Calendar.current
        cal.timeZone = .current
        return cal.date(bySettingHour: h, minute: m, second: 0, of: date)
    }

    /// 应用抑制状态。返回 true 表示已进入抑制（调用方应重排而非继续）。
    private func applySuppression(_ reason: SuppressReason, now: TimeInterval) -> Bool {
        if !reason.isSuppressed {
            suppressLogKey = 0
            if wasSuppressed {
                wasSuppressed = false
                resumeFastUntil = now + Const.resumeFastMs
                resumeBoostUntil = now + Const.resumeBoostMs
                Diag.log("[扫描] 停采结束 → 10s 最高档快速接管")
            }
            updateConclusion(reason: reason)
            return false
        }

        wasSuppressed = true
        if suppressLogKey != reason.key {
            suppressLogKey = reason.key
            Diag.log("[扫描] 进入停采：\(describe(reason))")
        }
        stopScan()
        judge?.onSuppressed()
        stopWatchdog()
        updateConclusion(reason: reason)
        return true
    }

    private func describe(_ reason: SuppressReason) -> String {
        switch reason {
        case .none: return "无"
        case .workPause(let ms): return "工时暂停（剩余 \(Int(ms / 1000))s）"
        case .still: return "静止停采"
        case .wifi: return "WiFi 暂停"
        }
    }

    private func updateConclusion(reason: SuppressReason) {
        switch reason {
        case .none:
            onConclusion?(config.string("ble.suppressConclusion"))
        case .workPause:
            onConclusion?("已暂停 · 上班时间")
        case .still:
            onConclusion?("已暂停 · 静止")
        case .wifi:
            onConclusion?("已暂停 · 指定WiFi")
        }
    }

    // MARK: - 扫描生命周期（spec §2.1 / §2.2）

    /// 启动扫描。对应 `startScan()`。
    public func startScan() {
        let now = nowSeconds()

        // 压制中不启动
        let reason = suppressionReason(now: now)
        if applySuppression(reason, now: now) { return }

        let mode = desiredMode(now: now)
        onModeChange?(mode)

        if let timer = dutyTimer { timer.invalidate(); dutyTimer = nil }

        if scanning {
            // 已在扫描且模式未变则不重启
            Diag.log("[扫描] 已在扫描中，跳过重复启动")
            return
        }

        beginScanCycle(now: now, mode: mode)
        if scanning {
            filterFallbackDone = false
            scanStartedAt = now
            frameCount = 0
            zeroFrameSinceAt = 0
            judge?.reset()
            startWatchdog()
            ensureHeartbeat()
            Diag.log("[扫描] 已启动（\(mode.title)）：\(targetMac.isEmpty ? "未过滤" : "过滤 \(targetMac)")")
        } else {
            Diag.log("[扫描] 启动失败")
        }
    }

    /// 停止扫描。对应 `stop()`。
    public func stop() {
        manual = false
        stopScan()
        stopWatchdog()
        judge?.resetSession(reason: "采集总开关关闭")
        scanning = false
        Diag.log("[扫描] 已停止")
    }

    /// 仅停扫描，不清理状态。
    private func stopScan() {
        dutyTimer?.invalidate(); dutyTimer = nil
        guard scanning else { return }
        scanning = false
        scanControl?(false)
    }

    /// 开始一轮扫描，并按档位排定停扫/续扫。
    private func beginScanCycle(now: TimeInterval, mode: ScanMode) {
        scanning = true
        frameCount = 0
        scanStartedAt = now
        currentMode = mode

        let duty = dutyFor(mode: mode)
        if duty.isContinuous {
            scanControl?(true)
            return
        }

        scanControl?(true)
        // 到点停扫，再等 offSec 续扫
        dutyTimer = scheduleTimer(after: duty.onSec) { [weak self] in
            guard let self = self else { return }
            self.scanControl?(false)
            self.scanning = false
            self.dutyTimer = self.scheduleTimer(after: duty.offSec) { [weak self] in
                guard let self = self else { return }
                guard self.isKeySwitchOn() else { return }
                self.beginScanCycle(now: self.nowSeconds(), mode: self.desiredMode(now: self.nowSeconds()))
            }
        }
    }

    /// 档位 → 扫描占空比。iOS 侧的唯一近似手段。
    private func dutyFor(mode: ScanMode) -> ScanDuty {
        switch mode {
        case .lowLatency: return .continuous
        case .normal: return .continuous
        case .farPowerSave: return .sparse
        }
    }

    /// 扫描失败回报。
    public func noteScanFailed(code: Int) {
        Diag.log("[扫描] 扫描失败 code=\(code)")
        onScanFailed?(code)
    }

    // MARK: - 扫描档位（spec §4.8）

    /// 期望档位。对应 `desiredMode()` 的 12 步阶梯。
    public func desiredMode(now: TimeInterval) -> ScanMode {
        guard config.powerSaveMode else { return .normal }

        if config.bool(PrefKey.alwaysScan) { return .normal }
        if config.bool(PrefKey.fastConnect) { return .lowLatency }
        if chartActive && screenOn { return .lowLatency }

        if let judge = judge {
            if judge.lastSeenAtValue > 0, now - judge.lastSeenAtValue <= 60 {
                return .lowLatency
            }
        }
        if now < resumeFastUntil { return .lowLatency }
        if now < resumeBoostUntil { return .lowLatency }
        if motionBoostActive(now: now) { return .lowLatency }
        if nearDecisionThreshold(now: now) { return .lowLatency }

        // 静止停采生效 → 远场省电
        if config.stillStop, injectedStill { return .farPowerSave }

        if let judge = judge {
            if judge.lastSeenAtValue <= 0 || now - judge.lastSeenAtValue > Const.farIdleMs {
                return .farPowerSave
            }
        } else if now - lastTargetSeenAt > Const.farIdleMs {
            return .farPowerSave
        }
        return .normal
    }

    /// 是否接近判定门限。对应 `nearDecisionThreshold()`。
    public func nearDecisionThreshold(now: TimeInterval) -> Bool {
        if judge?.needsExitWatch == true { return true }
        guard let judge = judge else { return false }
        let rssi = judge.lastRssiValue
        let age = judge.lastRssiAtValue
        guard age > 0 else { return false }
        if now - age > Const.nearDecisionMaxAgeMs { return false }
        if rssi <= Const.nearDecisionInvalidRssi { return false }

        let mid = config.rssiEnter
        let ex = config.rssiExit
        let band = min(max((mid - ex) / 2 + 8, Const.nearBandMinDb), Const.nearBandMaxDb)
        if rssi >= mid - band, rssi <= mid + band { return true }
        if rssi >= ex - band, rssi <= ex + band { return true }
        return false
    }

    /// 近场带。对应 `nearForConnect()`。
    public func nearForConnect(now: TimeInterval) -> Bool {
        guard let judge = judge else { return false }
        let seen = judge.lastSeenAtValue
        guard seen > 0 else { return false }
        let age = now - seen
        let strong = judge.lastRssiValue >= Const.inCarBandRssi
        if age > Const.connectFrameAgeSoftMs, !strong { return false }
        if age > Const.connectFrameAgeHardMs { return false }
        return true
    }

    // MARK: - 建连决策（spec §4）

    /// 自动建连门限（含口袋补偿）。
    public func nearConnectThreshold() -> Int {
        config.rssiEnter - 10 - distanceEngine.unlockPocketCompDb()
    }

    /// 加速建连门限。
    public func nearBoostThreshold() -> Int {
        nearConnectThreshold() - 5
    }

    /// 建连退避。对应 `connectBackoffMs()`。
    public func connectBackoffMs() -> TimeInterval {
        var ms: TimeInterval
        switch connectFailStreak {
        case ..<1: ms = 0
        case 1: ms = Const.backoff1Ms
        case 2: ms = Const.backoff2Ms
        default: ms = Const.backoff3Ms
        }
        if chartActive { ms = max(ms, Const.chartBackoffFloorMs) }
        return ms
    }

    /// 自动建连主门。对应 `maybeConnect(mac, minGap, blind)`。
    @discardableResult
    public func maybeConnect(
        mac: String, now: TimeInterval,
        minGap: TimeInterval = Const.defaultMinGapMs, blind: Bool = false
    ) -> Bool {
        if suppressedNow() {
            Diag.log("[建连] 抑制中，跳过自动建连")
            return false
        }
        if linkLive { return false }
        if linkBusy { return false }

        if !blind, !nearForConnect(now: now) {
            let rssi = judge?.lastRssiValue ?? 0
            Diag.log("[建连] 未进近场带（rssi=\(rssi)），只扫不连")
            return false
        }
        if !isCredentialReady() { return false }

        let frameFresh20: Bool
        let strong20: Bool
        if let judge = judge, judge.lastRssiAtValue > 0 {
            frameFresh20 = now - judge.lastRssiAtValue <= 20
            strong20 = frameFresh20 && judge.lastRssiValue >= Const.strongRssi
        } else {
            frameFresh20 = false
            strong20 = false
        }

        if strong20 {
            if !wasNearForFast {
                connectFailStreak = 0
                nearFastUntil = now + Const.nearFastWindowMs
                Diag.log("[建连] 进入近场带（rssi=\(judge?.lastRssiValue ?? 0)）→ 3 秒快速重试窗口开启")
                wasNearForFast = true
            }
        } else if frameFresh20, let judge = judge, judge.lastRssiValue < Const.nearResetRssi {
            wasNearForFast = false
        }

        let fastWin = strong20 && now < nearFastUntil
        let gap = fastWin ? Const.nearFastGapMs : max(minGap, connectBackoffMs())
        if now - lastAutoConnectAt < gap {
            lastConnectGate = fastWin ? "近场3s" : "退避\(Int(gap))s"
            return false
        }

        lastAutoConnectAt = now
        lastConnectGate = fastWin ? "近场3s·发起" : "发起"
        if let judge = judge, judge.lastRssiAtValue > 0 {
            lastConnectFrameAgeMs = now - judge.lastRssiAtValue
        } else {
            lastConnectFrameAgeMs = -1
        }
        if connectFailStreak < Const.connectFailStreakMax { connectFailStreak += 1 }

        let timeout = connectFailStreak <= 1
            ? Const.connectTimeoutFirstMs : Const.connectTimeoutLaterMs

        Diag.log("[建连] \(lastConnectGate) → \(mac)，超时 \(Int(timeout))s，连击 \(connectFailStreak)")
        onConnectRequest?(mac, timeout)
        connectRequest?(mac, timeout)
        return true
    }

    /// 预建连。对应 `preConnectNow(mac, maxAge, minRssi)`。
    public func preConnectNow(
        mac: String, now: TimeInterval,
        maxAge: TimeInterval = Const.preConnectMaxAgeMs,
        minRssi: Int = Const.preConnectThresholdDbm
    ) {
        if suppressedNow() || !isKeySwitchOn() { return }
        if linkLive || linkBusy { return }
        if !isAuthorized() { return }
        guard let judge = judge else { return }
        guard judge.lastRssiAtValue > 0 else { return }
        let age = now - judge.lastRssiAtValue
        if age > maxAge { return }
        if judge.lastRssiValue < minRssi { return }

        let mac2 = targetMac.isEmpty ? mac : targetMac
        guard !mac2.isEmpty else { return }
        lastPreConnectAt = now
        Diag.log("[建连] 预建连（\(mac2)）：rssi=\(judge.lastRssiValue)，帧龄=\(Int(age))s")
        maybeConnect(mac: mac2, now: now, minGap: Const.nearFastGapMs)
    }

    /// 扫描全量零帧时盲连兜底。对应 `blindConnectIfScanDead(now, force)`。
    public func blindConnectIfScanDead(now: TimeInterval, force: Bool = false) {
        guard scanning else { return }

        if frameCount > 0 {
            zeroFrameSinceAt = 0
            return
        }
        if zeroFrameSinceAt == 0 {
            zeroFrameSinceAt = now
            return
        }

        var thresholdMs = Const.blindSlowMs
        if let judge = judge, judge.lastRssiAtValue > 0,
           now - judge.lastRssiAtValue <= Const.connectFrameAgeHardMs,
           judge.lastRssiValue >= nearConnectThreshold() {
            thresholdMs = Const.blindFastMs
        }
        if now - zeroFrameSinceAt < thresholdMs { return }

        // 过滤模式下必须近场才盲连
        if !filterFallbackDone, !nearForConnect(now: now) { return }
        // 灭屏且无运动加速时不盲连（省电）
        if !screenOn, !motionBoostActive(now: now) { return }

        if linkLive { return }
        if !isAuthorized() { return }
        if now - lastBlindConnectAt < Const.blindConnectGapMs { return }

        let mac = targetMac
        guard !mac.isEmpty else { return }
        lastBlindConnectAt = now
        Diag.log("[建连] 扫描 \(Int(now - zeroFrameSinceAt))s 全量零帧（系统掐了扫描回调）→ 盲连车机兜底")
        maybeConnect(mac: mac, now: now, minGap: Const.blindMinGapMs, blind: true)
    }

    /// 过滤模式下 30 s 零帧则降级为全量扫描。
    public func maybeFallbackFilteredScan(now: TimeInterval) {
        guard !filterFallbackDone, scanning, frameCount == 0 else { return }
        let base = scanStartedAt > 0 ? scanStartedAt : now
        guard now - base >= Const.filterFallbackMs else { return }
        filterFallbackDone = true
        Diag.log("[扫描] 按车机地址过滤 30s 零帧 → 降级为全量扫描（判定仍只认授权 MAC）")
        scanControl?(true)
    }

    /// 停扫一段时间后重启。对应 `restartScanAfterGap()`。
    public func restartScanAfterGap() {
        stopScan()
        stopWatchdog()
        _ = scheduleTimer(after: Const.restartGapMs) { [weak self] in
            guard let self = self else { return }
            guard self.isKeySwitchOn() else { return }
            self.startWatchdog()
            self.startScan()
        }
    }

    // MARK: - 扫描帧入口

    /// 收到一帧扫描上报。由 `CarKeySession` 调用。
    public func onFrame(rssi: Int, at now: TimeInterval) {
        if suppressedNow() { return }
        lastTargetSeenAt = now
        frameCount += 1
        // 收到帧 → 复采窗口立即结束
        noSignalProbeUntil = 0
        recordRssi(now: now, rssi: rssi)
        judge?.onSample(rssi: rssi, now: now)
    }

    /// 记录历史。对应 `recordRssi(now, rssi)`。
    private func recordRssi(now: TimeInterval, rssi: Int) {
        history.append(RssiPoint(t: now, rssi: rssi))
        while let first = history.first, now - first.t > Const.historyMs {
            history.removeFirst()
        }
        while history.count > Const.historyMax {
            history.removeFirst()
        }
    }

    // MARK: - watchdog（spec §6.1）

    /// 启动 watchdog。
    public func startWatchdog() {
        guard !watchdogScheduled else { return }
        watchdogScheduled = true
        scheduleWatchdog(delay: Const.watchdogNormalMs)
    }

    private func stopWatchdog() {
        watchdogScheduled = false
        watchdogTimer?.invalidate(); watchdogTimer = nil
        // 规格 §2：`stopWatchdog()` 必须清掉复采截止时刻
        noSignalProbeUntil = 0
    }

    private func scheduleWatchdog(delay: TimeInterval) {
        guard watchdogScheduled else { return }
        watchdogTimer?.invalidate()
        watchdogTimer = scheduleTimer(after: delay) { [weak self] in
            guard let self = self else { return }
            self.watchdogTick()
        }
    }

    /// 一拍 watchdog。顺序与 spec §6.1 一致。
    private func watchdogTick() {
        let now = nowSeconds()

        // 1. 唤醒锁同步：iOS 无对应能力，扫描期间链路自然保持，
        //    此处只记录诊断（Android `BleWakeLock.sync()`）。
        syncWakeLockDiag(now: now)

        // 2. 开关门控
        guard isKeySwitchOn() else {
            stopScan(); stopWatchdog()
            return
        }

        // 3. 抑制
        let reason = suppressionReason(now: now)
        if applySuppression(reason, now: now) {
            scheduleWatchdog(delay: Const.watchdogSuppressedMs)
            return
        }

        // 4. 离车状态兜底
        maybeAwayByState(now: now)

        // 5. 解锁状态复位
        maybeResetUnlockState(now: now)

        // 6. 无信号复采：长时间零帧 → 开一个短窗口强制连续扫描，
        //    窗口期内不降档，避免「以为车远了其实只是扫描被系统降频」。
        if mayOpenNoSignalProbe(now: now) {
            noSignalProbeUntil = now + Const.noSignalProbeMs
            Diag.log("[扫描] 长时间零帧 → 开启 \(Int(Const.noSignalProbeMs))s 复采窗口")
        }
        if noSignalProbeActive(now: now) {
            if !scanning { startScan() }
            scheduleWatchdog(delay: Const.watchdogNormalMs)
            return
        }

        // 7. 灭屏走动提前建连
        if !screenOn, motionBoostActive(now: now),
           now - lastWalkConnectAt >= Const.walkConnectGapMs {
            lastWalkConnectAt = now
            preConnectNow(mac: targetMac, now: now)
            return scheduleWatchdog(delay: Const.watchdogNormalMs)
        }

        // 8. 提前建连带（maxAge 20 s / 阈值 -95）
        preConnectNow(mac: targetMac, now: now)

        // 9. 接近阈值补连（间隔 5 s）
        if now - lastPreConnectAt >= Const.nearConnectGapMs,
           nearDecisionThreshold(now: now), !linkLive, !linkBusy {
            lastPreConnectAt = now
            maybeConnect(mac: targetMac, now: now, minGap: Const.nearConnectGapMs)
        }

        // 10. 过滤降级
        maybeFallbackFilteredScan(now: now)

        // 11. 盲连兜底
        blindConnectIfScanDead(now: now)

        // 12. 扫描假活检测（20 s 视窗 / 5 次 / 20 s 冷却）
        checkScanHealth(now: now)

        // 13. 扫描自愈重启（8 s 判据 / 6 次 / 60 s 上限）
        maybeSelfHealScan(now: now)

        // 14. 远场省电降档
        maybeDowngradeFarField(now: now)

        // 15. 重排
        scheduleWatchdog(delay: Const.watchdogNormalMs)
    }

    // MARK: - watchdog 各步实现

    /// 第 1 步：唤醒锁诊断。
    ///
    /// Android 用 `BleWakeLock` 保证灭屏后 CPU 不休眠；iOS 没有等价 API，
    /// 靠 `bluetooth-central` 后台模式，因此这里只做记录。
    private func syncWakeLockDiag(now: TimeInterval) {
        if !screenOn, scanning {
            lastWakeLockNote = now
        }
    }

    /// 第 4 步：离车状态兜底。
    ///
    /// 判据：长时间无帧（> `awayFallbackMs`）且判定机认为已在远场，
    /// 则强制走一次退场链，避免停在「已解锁但人已走」的状态。
    private func maybeAwayByState(now: TimeInterval) {
        guard let judge = judge else { return }
        let lastSeen = judge.lastSeenAtValue
        guard lastSeen > 0 else { return }
        let silent = now - lastSeen
        guard silent >= Const.awayFallbackMs else { return }
        guard now - lastAwayFallbackAt >= Const.awayFallbackGapMs else { return }

        // 只有「钥匙在身但车已远」才兜底锁车；未授权/开关关时不动
        guard isAuthorized(), isKeySwitchOn() else { return }
        guard !linkLive, !linkBusy else { return }

        lastAwayFallbackAt = now
        Diag.log("[兜底] 静默 \(Int(silent))s → 触发离车兜底锁车")
        _ = judge.catchUpLockAfterLinkLost(now: now)
    }

    /// 第 5 步：解锁状态复位。
    ///
    /// 解锁后长时间没有后续动作（未上车、未动车），把「已解锁」标记清掉，
    /// 否则下一次靠近会被误判为「已解锁，不再解锁」。
    private func maybeResetUnlockState(now: TimeInterval) {
        guard let judge = judge else { return }
        let unlockedAt = judge.lastUnlockAtValue
        guard unlockedAt > 0 else { return }
        let since = now - unlockedAt
        guard since >= Const.unlockStateResetMs else { return }
        // 车没动、人也不在近场 → 复位
        guard !judge.inCarNow(now: now) else { return }
        guard now - lastUnlockResetAt >= Const.unlockStateResetGapMs else { return }

        lastUnlockResetAt = now
        Diag.log("[状态] 解锁后 \(Int(since))s 无后续动作 → 复位解锁标记")
        judge.resetSession(reason: "解锁状态超时复位")
    }

    /// 第 6 步：无信号复采窗口是否活跃。
    private func noSignalProbeActive(now: TimeInterval) -> Bool {
        guard noSignalProbeUntil > 0 else { return false }
        return now <= noSignalProbeUntil
    }

    /// 第 6 步：是否应当开启一个新的复采窗口。
    ///
    /// 条件：已静默超过 `noSignalProbeMs` 的若干倍，且当前没有窗口在跑。
    private func mayOpenNoSignalProbe(now: TimeInterval) -> Bool {
        guard noSignalProbeUntil == 0 else { return false }
        guard !linkLive, !linkBusy else { return false }
        let lastSeen = judge?.lastSeenAtValue ?? 0
        let anchor = lastSeen > 0 ? lastSeen : scanStartedAt
        guard anchor > 0 else { return false }
        return now - anchor >= Const.noSignalProbeMs * 3
    }

    /// 第 13 步：扫描自愈重启。
    ///
    /// 与第 12 步的「假活」不同：假活判据是「扫着但零帧」，
    /// 自愈判据是「连扫描回调都不来」，即系统层面扫描已死。
    private func maybeSelfHealScan(now: TimeInterval) {
        guard scanning else { return }
        // 只要还有帧进来就不算死
        guard frameCount == 0 else {
            selfHealStreak = 0
            return
        }
        let silent = now - scanStartedAt
        guard silent >= Const.selfHealJudgeMs else { return }

        // 累计判据次数，避免偶发抖动就重启
        if now - lastSelfHealStepAt >= Const.selfHealJudgeMs {
            lastSelfHealStepAt = now
            selfHealStreak += 1
        }
        guard selfHealStreak >= Const.selfHealCount else { return }
        // 距上次重启不足上限则继续等
        guard now - lastSelfHealAt >= Const.selfHealCapMs else { return }

        selfHealStreak = 0
        lastSelfHealAt = now
        Diag.log("[扫描] 自愈：静默 \(Int(silent))s 且无回调 → 重建扫描")
        restartScanAfterGap()
    }

    /// 第 14 步：远场省电降档。
    ///
    /// 档位判据统一由 `desiredMode(now:)` 的阶梯给出，这里只负责
    /// 「发现期望档位和当前档位不一致时，在远场条件下重建扫描周期」。
    /// 不在近场/在途时重建，避免打断正在建立或已建立的链路。
    private func maybeDowngradeFarField(now: TimeInterval) {
        guard scanning else { return }
        guard !linkLive, !linkBusy else { return }
        guard currentMode != .farPowerSave else { return }

        // 只有确实已进入远场才降档：静默超过 `farIdleMs`
        let lastSeen = judge?.lastSeenAtValue ?? 0
        let silent = lastSeen > 0 ? now - lastSeen : now - scanStartedAt
        guard silent >= Const.farIdleMs else { return }

        let want = desiredMode(now: now)
        guard want == .farPowerSave else { return }

        Diag.log("[扫描] 远场静默 \(Int(silent))s → 降档省电")
        onModeChange?(.farPowerSave)
        beginScanCycle(now: now, mode: .farPowerSave)
    }

    /// 扫描健康检查。对应 watchdog 第 12 步。
    private func checkScanHealth(now: TimeInterval) {
        guard scanning, frameCount == 0 else { return }
        let silent = now - scanStartedAt
        if silent >= Const.fakeAliveWindowMs {
            // 假活：重启
            if now - lastRestartAt >= Const.fakeAliveCooldownMs {
                Diag.log("[扫描] 假活检测：静默 \(Int(silent))s 零帧 → 重启扫描")
                lastRestartAt = now
                restartScanAfterGap()
            }
        }
    }

    private var lastRestartAt: TimeInterval = 0

    // MARK: - watchdog 各步状态

    /// 唤醒锁诊断的最后记录时刻。
    private var lastWakeLockNote: TimeInterval = 0
    /// 离车兜底的最后触发时刻。
    private var lastAwayFallbackAt: TimeInterval = 0
    /// 解锁状态复位的最后触发时刻。
    private var lastUnlockResetAt: TimeInterval = 0
    /// 无信号复采窗口截止时刻；`stopWatchdog()` 清零。
    private var noSignalProbeUntil: TimeInterval = 0
    /// 当前扫描档位。
    private var currentMode: ScanMode = .normal
    /// 自愈重启的累计判据次数。
    private var selfHealStreak = 0
    /// 自愈判据的最后采样时刻。
    private var lastSelfHealStepAt: TimeInterval = 0
    /// 自愈重启的最后执行时刻。
    private var lastSelfHealAt: TimeInterval = 0

    // MARK: - 心跳（spec §6.2）

    private func ensureHeartbeat() {
        guard heartbeatTimer == nil else { return }
        heartbeatTimer = scheduleTimer(after: Const.scanHeartbeatMs) { [weak self] in
            guard let self = self else { return }
            self.heartbeatTimer = nil
            self.heartbeatTick()
        }
    }

    private func heartbeatTick() {
        let now = nowSeconds()
        scanHeartbeats.append(now)
        if scanHeartbeats.count > Const.scanHeartbeatKeep {
            scanHeartbeats.removeFirst(scanHeartbeats.count - Const.scanHeartbeatKeep)
        }
        if config.bool(PrefKey.screenOffDiag), !screenOn {
            appendDiag(now: now)
        }
        ensureHeartbeat()
    }

    private func appendDiag(now: TimeInterval) {
        let judge = self.judge
        let line = String(
            format: "%@ rssi=%d frame=%d scanning=%@",
            timeString(now: now),
            judge?.lastRssiValue ?? 0,
            frameCount,
            scanning ? "Y" : "N"
        )
        diagLines.append(line)
        if diagLines.count > Const.screenDiagKeep {
            diagLines.removeFirst(diagLines.count - Const.screenDiagKeep)
        }
    }

    private func timeString(now: TimeInterval) -> String {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f.string(from: Date())
    }

    // MARK: - 运动 / 亮屏

    /// 运动唤醒。对应 `noteMotionWake()`。
    public func noteMotionWake(now: TimeInterval) {
        if now - lastMotionWakeAt < Const.motionWakeMinGapMs { return }
        lastMotionWakeAt = now
        motionBoostUntil = now + Const.motionWakeHoldMs
        Diag.log("[扫描] 运动唤醒 → \(Int(Const.motionWakeHoldMs))s 内优先低延迟")
    }

    /// 运动加速是否生效。
    public func motionBoostActive(now: TimeInterval) -> Bool {
        now < motionBoostUntil
    }

    /// 亮屏。对应 `onScreenOn()`。
    public func onScreenOn(now: TimeInterval) {
        screenOn = true
        if now - lastScreenOnAt > Const.screenOnResetGapMs {
            connectFailStreak = 0
        }
        if now - lastScreenOnAt >= Const.screenOnRebuildGapMs {
            lastScreenOnAt = now
            if !scanning { startScan() }
        }
        distanceEngine.screenOn = true
    }

    /// 灭屏。
    public func onScreenOff(now: TimeInterval) {
        screenOn = false
        distanceEngine.screenOn = false
    }

    /// 静止恢复。对应 `noteStillResumed()`。
    public func noteStillResumed(now: TimeInterval) {
        if now - lastStillResumedAt < Const.stillResumeGapMs { return }
        lastStillResumedAt = now
        Diag.log("[扫描] 静止结束，恢复常规档")
    }

    private var lastStillResumedAt: TimeInterval = 0

    // MARK: - 链路回调（spec §6.4）

    /// 链路状态变化。对应 `setOnPhase`。
    public func onLinkPhaseChanged(live: Bool, busy: Bool, now: TimeInterval) {
        let was = linkLive
        linkLive = live
        linkBusy = busy
        if was && !live {
            if connectFailStreak < Const.connectFailStreakMax { connectFailStreak += 1 }
            Diag.log("[建连] 链路断开（连击 \(connectFailStreak)）")
        } else if live {
            connectFailStreak = 0
            wasNearForFast = false
        }
    }

    /// 是否允许自动重连。对应 `setReconnectAllowed`。
    public func reconnectAllowed() -> Bool {
        if suppressedNow() { return false }
        if !isAuthorized() { return false }
        if !isKeySwitchOn() { return false }
        return true
    }

    /// 是否需要高频 RSSI。对应 `setWantFastRssi`。
    public func wantFastRssi(now: TimeInterval) -> Bool {
        if nearDecisionThreshold(now: now) { return true }
        if judge?.needsExitWatch == true { return true }
        return false
    }

    // MARK: - 诊断

    /// 当前采集状态文案。
    public func conclusionText(now: TimeInterval) -> String {
        let reason = suppressionReason(now: now)
        if reason.isSuppressed { return describe(reason) }
        guard let judge = judge, judge.lastRssiAtValue > 0 else {
            return "采集中 · 等待信号"
        }
        let age = Int(now - judge.lastRssiAtValue)
        return "采集中 · RSSI \(judge.lastRssiValue) dBm（\(age)s 前）"
    }

    /// 档位 + 门控诊断。
    public func modeDescription(now: TimeInterval) -> String {
        "\(desiredMode(now: now).title)｜\(lastConnectGate.isEmpty ? "未建连" : lastConnectGate)"
    }

    /// 清空。
    public func reset() {
        history.removeAll()
        scanHeartbeats.removeAll()
        diagLines.removeAll()
        distanceEngine.reset()
        scanning = false
        frameCount = 0
        zeroFrameSinceAt = 0
        connectFailStreak = 0
        nearFastUntil = 0
        wasNearForFast = false
        motionBoostUntil = 0
        resumeFastUntil = 0
        resumeBoostUntil = 0
        wasSuppressed = false
        suppressLogKey = 0
        filterFallbackDone = false
        lastConnectGate = ""
        lastWakeLockNote = 0
        lastAwayFallbackAt = 0
        lastUnlockResetAt = 0
        selfHealStreak = 0
        lastSelfHealStepAt = 0
        lastSelfHealAt = 0
        currentMode = .normal
        dutyTimer?.invalidate(); dutyTimer = nil
        stopWatchdog()
        heartbeatTimer?.invalidate(); heartbeatTimer = nil
        judge?.reset()
    }

    // MARK: - 工具

    private func nowSeconds() -> TimeInterval {
        ProcessInfo.processInfo.systemUptime
    }

    private func scheduleTimer(after seconds: TimeInterval, _ block: @escaping () -> Void) -> Timer? {
        let t = Timer(timeInterval: max(seconds, 0.01), repeats: false) { _ in block() }
        RunLoop.main.add(t, forMode: .common)
        return t
    }
}
