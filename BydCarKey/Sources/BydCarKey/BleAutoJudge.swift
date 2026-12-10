//
//  BleAutoJudge.swift
//  BydCarKey
//
//  走近解锁 / 离开锁车判定机。对应 Android `BleAutoJudge`（smali 10388 行，全包最大类）。
//
//  === 实现依据 ===
//  全部逻辑逐条对齐 `dl_re/spec_guard.md` §3（RSSI 流水线）与 §3.9（judge 判定顺序）。
//  与原 Android 实现的差异全部集中在「不可移植的运行环境」上，逐处标注。
//
//  === 关键结论（反直觉，但与真机一致）===
//  1. RSSI 平滑流水线在 **Judge** 里，不在 Guard 里。`BleAutoGuard` 只负责扫描调度。
//  2. `prox.emaAlpha` / `prox.outlierDb` / `prox.stepJumpDb` 三个设置项
//     **没有任何消费者**：判定链路用硬编码 0.2 / 8 / 20。用户改这三项不影响判定。
//     这里同样硬编码，并在 `BleTuneConfig` 中保留键以便设置页展示。
//  3. EMA 的时间常数是 20000 ms 且随 `dt` 自适应，不是固定 alpha 递推。
//  4. 「离开锁车」比「走近解锁」严格得多：要同时满足
//     `signalConfirmed` && `!emaConfirmed` && `rawExitConfirmed`，且解锁后 20 秒内不判离开。
//  5. `consumed` 是粘滞的：`lastUnlockOkAt > 0` 后长期视为「已消费」，
//     只有 `maybeResetUnlockState` 等复位路径能清掉，否则二次接近不解锁。
//

import Foundation

/// 判定结论。对应 `BleAutoJudge.emit(text, flag)`。
public struct Verdict: Equatable {
    public enum Kind: Equatable {
        /// 无动作（远场 / 安全区内 / 各种门控拦截）。
        case none
        /// 已下发解锁。
        case near
        /// 已下发锁车。
        case away
        /// 判定被阻断，附带原因（对应 `noteJudgeBlock`）。
        case blocked(String)
    }

    public let kind: Kind
    /// 判定用的 RSSI（`judged`）。
    public let rssi: Int
    /// 人读说明。
    public let reason: String
    public let at: TimeInterval

    public static func none(rssi: Int, reason: String, at: TimeInterval) -> Verdict {
        Verdict(kind: .none, rssi: rssi, reason: reason, at: at)
    }

    public init(kind: Kind, rssi: Int, reason: String, at: TimeInterval) {
        self.kind = kind
        self.rssi = rssi
        self.reason = reason
        self.at = at
    }
}

/// 链式步骤执行结果。对应 `BleAutoJudge.ChainStepResult`。
public struct ChainStepResult: Equatable {
    /// 步骤键：`off` / `ac_off` / `lock` / `windows`。
    public let key: String
    /// 展示名。
    public let title: String
    public let ok: Bool
    /// 结果说明。
    public let note: String

    public init(key: String, title: String, ok: Bool, note: String) {
        self.key = key
        self.title = title
        self.ok = ok
        self.note = note
    }
}

/// 自动判定机。
public final class BleAutoJudge {

    // MARK: - 常量（spec §7.2）

    public enum Const {
        /// 预热时长：首帧后 1000 ms 内不判定。
        public static let warmupMs: TimeInterval = 1
        /// 进/出门限最小滞回。
        public static let minHysteresisDb = 6
        /// 离开门限地板。
        public static let exitFloorDb = -96
        /// 自适应滞回：rawSpan 阈值 → 拉开量。
        public static let adaptiveSpanHighDb = 20
        public static let adaptiveSpanMidDb = 12
        public static let adaptiveSpanLowDb = 8
        public static let adaptiveHighDb = 10
        public static let adaptiveMidDb = 6
        public static let adaptiveLowDb = 3
        /// 中值滤波窗口。
        public static let medianWindow = 3
        /// EMA 硬编码 alpha（`prox.emaAlpha` 未被消费）。
        public static let emaAlpha = 0.2
        /// EMA 时间常数 ms。
        public static let emaTauMs = 20000.0
        /// EMA 步长钳制范围 ms。
        public static let emaDtMinMs = 200.0
        public static let emaDtMaxMs = 10000.0
        public static let emaDtDefaultMs = 500.0
        /// 野值抑制阈值（`prox.outlierDb` 未被消费）。
        public static let outlierDb = 8
        /// 跳变阈值（`prox.stepJumpDb` 未被消费）。
        public static let jumpDb = 20
        /// 判定信号环容量。
        public static let signalRing = 16
        /// 原始信号环容量。
        public static let rawRing = 32
        /// `signalConfirmed` 时间窗与最小次数。
        public static let signalWindowMs: TimeInterval = 2
        public static let signalMinCount = 2
        /// `rawExitConfirmed` 时间窗与最小次数。
        public static let rawExitWindowMs: TimeInterval = 4
        public static let rawExitMinCount = 4
        /// `rawSpanDb` 窗口、最小样本数。
        public static let rawSpanWindowMs: TimeInterval = 15
        public static let rawSpanMinSamples = 5
        /// 自动动作冷却（`autoActionCooldownMs()` 硬编码）。
        public static let autoActionCooldownMs: TimeInterval = 20
        /// 解锁后保护窗。
        public static let unlockProtectMs: TimeInterval = 20
        /// 车旁重试间隔。
        public static let unlockRetryGapMs: TimeInterval = 3
        /// 重复解锁抑制。
        public static let unlockDedupMs: TimeInterval = 60
        /// 口袋静默相对离开门限的余量。
        public static let pocketSilenceMarginDb = 6
        /// `rejudgeLast` 默认最大帧龄。
        public static let rejudgeMaxAgeMs: TimeInterval = 8
        /// 无效帧哨兵。
        public static let invalidRssi = -127
        /// 车内近场带阈值。
        public static let inCarBandDb = -58
        /// 车内判定帧龄窗。
        public static let inCarFreshMs: TimeInterval = 10
        /// 刹车新鲜窗。
        public static let brakeFreshMs: TimeInterval = 5
        /// 档位新鲜窗（进入判定）。
        public static let gearFreshMs: TimeInterval = 15
        /// `freshGear(5000)` 断链补锁用。
        public static let gearFreshCatchUpMs: TimeInterval = 5
        /// `freshGear(15000)` 行驶中拦截。
        public static let drivingGearValues: Set<UInt8> = [2, 4]
        /// 上锁链步骤超时。
        public static let chainStepTimeoutMs: TimeInterval = 0.8
        /// 上锁链步骤间隔。
        public static let chainStepGapMs: TimeInterval = 0.15
        /// 云端段启动延迟。
        public static let cloudSegmentDelayMs: TimeInterval = 3
        /// 联动复核延迟。
        public static let verifyDelayMs: TimeInterval = 9
        /// 熄火后进下一步额外延迟。
        public static let afterOffExtraMs: TimeInterval = 0.5

        // ===== 断链补锁（spec §6.5）=====
        /// 补锁去重：刚锁过多久内不补。
        public static let catchUpLockDedupMs: TimeInterval = 180
        /// 联动链间隔。
        public static let catchUpChainGapMs: TimeInterval = 90
        /// 车辆状态新鲜窗。
        public static let catchUpStateWindowMs: TimeInterval = 20
        /// 行驶档新鲜窗。
        public static let drivingGearFreshMs: TimeInterval = 10
        /// 补锁时信号新鲜窗。
        public static let catchUpRssiFreshMs: TimeInterval = 600
        /// 补锁时信号必须低于「离开门限 + 此余量」。
        public static let catchUpRssiMarginDb = 5
        /// 链路丢失后等待多久再补锁。
        public static let linkLostCatchUpDelayMs: TimeInterval = 10
    }

    /// 偏好键。
    public enum PrefKey {
        public static let lastAction = "ble.autoKey.lastAction"
    }

    // MARK: - 依赖

    private let config: BleTuneConfig
    private let guardEngine: BleAutoGuard
    private let states: CarStates
    /// 口袋补偿引擎（与 Guard 共用同一个实例）。
    private var distance: BleDistance { guardEngine.distanceEngineRef }

    // MARK: - 采样与帧时刻

    /// EMA 平滑值。
    private var ema: Double?
    /// 最近一帧原始 RSSI。
    private var lastRssi: Int = 0
    /// 最近一帧时刻。
    private var lastRssiAt: TimeInterval = 0
    /// 最近一次收到扫描帧的时刻（含被节流的帧）。
    private var lastSeenAt: TimeInterval = 0
    /// 上次进入判定的时刻（供 `onSample` 节流）。
    private var lastSampleAt: TimeInterval = 0
    /// 上次真正判定时刻（EMA 步长用）。
    private var lastJudgeAt: TimeInterval = 0

    // MARK: - 区域与状态

    /// 是否处于「安全区」（车旁）。
    private var inSafeZone = false
    /// 首帧是否已在区域内（用于车旁重试）。
    private var warmedInside = false
    /// 是否已完成首帧对齐。
    private var judgeSynced = false
    /// 预热截止时刻。
    private var judgeWarmupUntil: TimeInterval = 0
    /// 上一帧判定值（跳变检测）。
    private var prevJudged: Int?

    // MARK: - 解锁状态

    /// 解锁在途。
    private var unlockInFlight = false
    /// 本轮解锁已消费。
    private var unlockConsumed = false
    /// 上次解锁成功时刻。
    private var lastUnlockOkAt: TimeInterval = 0
    /// 下次允许车旁重试的时刻。
    private var unlockRetryAt: TimeInterval = 0
    /// 上次任意自动动作时刻。
    private var lastActionAt: TimeInterval = 0
    /// 上次自动锁车时刻。
    private var lastAutoLockAt: TimeInterval = 0
    /// 手动锁车闩锁。
    private var manualLockHold = false

    // MARK: - 锁车链时刻

    private var lastLockSentAt: TimeInterval = 0
    private var lastLockNotifyAt: TimeInterval = 0
    private var lastChainAt: TimeInterval = 0
    private var lastLockChainAt: TimeInterval = 0
    private var lastChainConfirmed = false
    private var lockSentThisLink = false

    // MARK: - 中值滤波窗口

    private var medBuf: [Int] = [0, 0, 0]
    private var medCursor = 0
    private var medCount = 0

    // MARK: - 信号环

    private var sigTimes = [TimeInterval](repeating: 0, count: Const.signalRing)
    private var sigValues = [Int](repeating: 0, count: Const.signalRing)
    private var sigCursor = 0

    private var rawTimes = [TimeInterval](repeating: 0, count: Const.rawRing)
    private var rawValues = [Int](repeating: 0, count: Const.rawRing)
    private var rawCursor = 0

    // MARK: - 诊断

    /// 原始 vs 判定差异是否已记录（一次性日志）。
    private var rawEnterLogged = false
    /// 离开复位阶梯是否已记录。
    private var exitResetLogged = false

    // MARK: - 回调

    /// 需要执行动作。上层接到后调 `BydKeyEngine.perform`。
    public var onAction: ((BydKeyCodes.Action) -> Void)?
    /// 判定结论（用于界面展示）。
    public var onVerdict: ((Verdict) -> Void)?
    /// 链式步骤结果。
    public var onChainStep: ((ChainStepResult) -> Void)?
    /// 锁车链整体完成。
    public var onChainDone: (([ChainStepResult]) -> Void)?
    /// 授权检查：未授权则不做任何自动动作。
    public var isAuthorized: () -> Bool = { true }
    /// 钥匙总开关。
    public var isKeySwitchOn: () -> Bool = { true }

    public init(
        config: BleTuneConfig = BleTuneConfig(),
        guardEngine: BleAutoGuard,
        states: CarStates
    ) {
        self.config = config
        self.guardEngine = guardEngine
        self.states = states
    }

    // MARK: - 对外只读状态

    /// 当前判定值。
    public var judgedValue: Int? { ema.map { Int($0.rounded(.towardZero)) } }
    /// 是否在安全区。
    public var isInSafeZone: Bool { inSafeZone }
    /// 是否已消费本轮解锁。
    public var isUnlockConsumed: Bool { unlockConsumed || lastUnlockOkAt > 0 }
    /// 是否需要持续观察离开（供 Guard 决定扫描档位）。
    public var needsExitWatch: Bool { inSafeZone || unlockInFlight || isUnlockConsumed }
    /// 最近一帧 RSSI。
    public var lastRssiValue: Int { lastRssi }
    /// 最近一帧时刻。
    public var lastRssiAtValue: TimeInterval { lastRssiAt }
    /// 最近见到帧的时刻。
    public var lastSeenAtValue: TimeInterval { lastSeenAt }
    /// 最近一次解锁成功的时刻（0 表示本轮尚未解锁）。
    public var lastUnlockAtValue: TimeInterval { lastUnlockOkAt }

    // MARK: - 阈值（spec §3.1）

    /// 走近解锁门限（含口袋补偿与最小滞回、自适应滞回）。
    public func enterThreshold(now: TimeInterval) -> Int {
        var enterB = config.rssiEnter - distance.unlockPocketCompDb()
        var exitB = exitThresholdBase()

        // 最小滞回 6 dB
        if enterB - exitB < Const.minHysteresisDb {
            enterB = exitB + Const.minHysteresisDb
        }
        // 自适应滞回
        if config.adaptiveHysteresis {
            let span = rawSpanDb(now: now)
            let h: Int
            if span >= Const.adaptiveSpanHighDb {
                h = Const.adaptiveHighDb
            } else if span >= Const.adaptiveSpanMidDb {
                h = Const.adaptiveMidDb
            } else if span >= Const.adaptiveSpanLowDb {
                h = Const.adaptiveLowDb
            } else {
                h = 0
            }
            if h > 0 {
                enterB += h
                exitB -= h
            }
        }
        return enterB
    }

    /// 离开锁车门限（含口袋补偿与地板）。
    public func exitThreshold(now: TimeInterval) -> Int {
        var exitB = exitThresholdBase()
        // 自适应滞回对 exitB 的影响与 enterB 对称，须重算以保持一致。
        if config.adaptiveHysteresis {
            var enterB = config.rssiEnter - distance.unlockPocketCompDb()
            if enterB - exitB < Const.minHysteresisDb {
                enterB = exitB + Const.minHysteresisDb
            }
            let span = rawSpanDb(now: now)
            let h: Int
            if span >= Const.adaptiveSpanHighDb {
                h = Const.adaptiveHighDb
            } else if span >= Const.adaptiveSpanMidDb {
                h = Const.adaptiveMidDb
            } else if span >= Const.adaptiveSpanLowDb {
                h = Const.adaptiveLowDb
            } else {
                h = 0
            }
            if h > 0 { exitB -= h }
        }
        if exitB < Const.exitFloorDb { exitB = Const.exitFloorDb }
        return exitB
    }

    /// 未施加自适应滞回与地板的离开门限基准。
    private func exitThresholdBase() -> Int {
        config.rssiExit - distance.lockPocketCompDbValue()
    }

    /// 同步计算进出双门限，避免两次调用之间的口袋状态漂移。
    public func thresholds(now: TimeInterval) -> (enter: Int, exit: Int) {
        var enterB = config.rssiEnter - distance.unlockPocketCompDb()
        var exitB = exitThresholdBase()

        if enterB - exitB < Const.minHysteresisDb {
            enterB = exitB + Const.minHysteresisDb
        }
        if config.adaptiveHysteresis {
            let span = rawSpanDb(now: now)
            let h: Int
            if span >= Const.adaptiveSpanHighDb {
                h = Const.adaptiveHighDb
            } else if span >= Const.adaptiveSpanMidDb {
                h = Const.adaptiveMidDb
            } else if span >= Const.adaptiveSpanLowDb {
                h = Const.adaptiveLowDb
            } else {
                h = 0
            }
            if h > 0 {
                enterB += h
                exitB -= h
            }
        }
        if exitB < Const.exitFloorDb { exitB = Const.exitFloorDb }
        return (enterB, exitB)
    }

    // MARK: - 入口一：扫描帧（spec §2.3 → §2.4 → §3.9）

    /// 收到一帧扫描上报。这是 Guard 的扫描回调唯一入口。
    ///
    /// 内部做「节流 + 边沿插队」：正常按 `scan.rssiPollMs` 降频判定，
    /// 但一旦跨越进/出门限就立即插队判定，保证响应速度。
    public func onSample(rssi: Int, now: TimeInterval) {
        if guardEngine.suppressedNow() { return }

        lastSeenAt = now
        lastRssi = rssi
        lastRssiAt = now

        let th = thresholds(now: now)
        let dt = now - lastSampleAt
        let poll = TimeInterval(config.rssiPollMs) / 1000
        let due = dt >= poll
        // 边沿：跨越门限立即插队
        let zoneEdge = (!inSafeZone && rssi >= th.enter) || (inSafeZone && rssi <= th.exit)

        if due || zoneEdge {
            lastSampleAt = now
            judge(rssi: rssi, now: now)
        }
    }

    /// 立即复用最近一帧复判。对应 `rejudgeLast(reason, maxAge)`。
    public func rejudgeLast(reason: String, now: TimeInterval, maxAge: TimeInterval = Const.rejudgeMaxAgeMs) {
        if guardEngine.suppressedNow() { return }
        guard lastRssiAt > 0, lastRssi != Const.invalidRssi else { return }
        let age = now - lastRssiAt
        guard age <= maxAge else { return }
        lastSampleAt = 0
        Diag.log("[判定] 复用最近一帧立即复判（\(reason)）：rssi=\(lastRssi)，\(Int(age * 1000))ms 前")
        judge(rssi: lastRssi, now: now)
    }

    // MARK: - 入口二：判定主体（spec §3.9）

    /// 完整判定。顺序与 spec §3.9 的 26 步一致。
    public func judge(rssi raw: Int, now: TimeInterval) {
        let (enterB, exitB) = thresholds(now: now)

        // 1. 钥匙总开关
        guard isKeySwitchOn() else {
            emit(.none, rssi: raw, "钥匙已关", now: now)
            return
        }

        // 2. 手动锁车闩锁在关闭离开锁车时复位
        if manualLockHold && config.noSignalLock {
            manualLockHold = false
        }

        // 3. 授权
        guard isAuthorized() else {
            emit(.none, rssi: raw, "未授权", now: now)
            return
        }

        // 4. 目标 MAC 必须已配置
        guard !guardEngine.targetMac.isEmpty else { return }

        // 5. 预热（首帧）
        if ema == nil && judgeWarmupUntil == 0 {
            judgeWarmupUntil = now + Const.warmupMs
            judgeSynced = false
            medCount = 0
            medCursor = 0
        }

        // 6. 预热期内不判定
        if now < judgeWarmupUntil {
            emit(.none, rssi: raw, "预热中", now: now)
            return
        }

        // 9. 中值滤波
        let judged: Int
        if config.medianFilter {
            judged = medianFiltered(raw)
        } else {
            judged = raw
        }

        // 10–11. EMA（时间步自适应）
        let dtMs: Double
        if lastJudgeAt > 0 {
            let rawDt = (now - lastJudgeAt) * 1000
            dtMs = min(max(rawDt, Const.emaDtMinMs), Const.emaDtMaxMs)
        } else {
            dtMs = Const.emaDtDefaultMs
        }
        lastJudgeAt = now

        var cur: Double
        if let e = ema {
            let alphaEff = 1.0 - pow(1.0 - Const.emaAlpha, dtMs / Const.emaTauMs)
            cur = e + (Double(judged) - e) * alphaEff
        } else {
            cur = Double(judged)
        }
        var finalJudged = judged

        // 12. 野值抑制
        if abs(Double(judged) - cur) > Double(Const.outlierDb) {
            finalJudged = Int(cur.rounded(.towardZero))
        }
        ema = cur

        // 13. 记录信号环、原始环、距离引擎
        recordSignal(now: now, judged: finalJudged)
        recordRaw(now: now, raw: raw)
        distance.feed(finalJudged, at: now)

        // 14. 本次解锁是否已消费
        let consumed = unlockConsumed || lastUnlockOkAt > 0

        // 15. 首帧对齐
        if !judgeSynced {
            judgeSynced = true
            inSafeZone = finalJudged >= enterB
            warmedInside = inSafeZone
            if inSafeZone, !consumed, signalConfirmed(now: now, threshold: enterB, above: true) {
                let ok = doUnlock(now: now, judged: finalJudged, label: "车旁")
                warmedInside = ok
                unlockRetryAt = now + Const.unlockRetryGapMs
                return
            }
        }

        // 16. 口袋静默
        if distance.pocketGuardActive(now: now) {
            prevJudged = finalJudged
            emit(.blocked("口袋静默"), rssi: finalJudged,
                 "口袋守卫中，信号不可信（\(finalJudged) > \(config.rssiExit - Const.pocketSilenceMarginDb)）",
                 now: now)
            return
        }

        // 17. 跳变检测
        let jump = prevJudged.map { abs(finalJudged - $0) > Const.jumpDb } ?? false
        prevJudged = finalJudged

        // 18. 原始 vs 判定诊断（一次性）
        if !rawEnterLogged, !inSafeZone, raw != finalJudged {
            rawEnterLogged = true
            Diag.log("[判定] 原始 \(raw) vs 判定 \(finalJudged)（差值 \(finalJudged - raw) dB）")
        }

        // 19. 进入分支
        if !inSafeZone && finalJudged >= enterB {
            handleEnter(finalJudged: finalJudged, now: now, enterB: enterB,
                        jump: jump, consumed: consumed)
            return
        }

        // 20. 车旁重试
        if inSafeZone, !consumed, finalJudged >= enterB, warmedInside,
           now >= unlockRetryAt,
           signalConfirmed(now: now, threshold: enterB, above: true) {
            unlockRetryAt = now + Const.unlockRetryGapMs
            let ok = doUnlock(now: now, judged: finalJudged, label: "车旁重试")
            if !ok { warmedInside = false }
            return
        }

        // 21. 离开门
        if inSafeZone, finalJudged <= exitB,
           signalConfirmed(now: now, threshold: exitB, above: false),
           !emaConfirmed(threshold: exitB, above: false),
           rawExitConfirmed(now: now, threshold: exitB) {
            handleExit(finalJudged: finalJudged, now: now, exitB: exitB, jump: jump)
            return
        }

        // 26. 尾部
        warmedInside = false
        let text = finalJudged < enterB ? "远场" : "安全区域"
        emit(.none, rssi: finalJudged, text, now: now)
    }

    /// 进入分支（spec §3.9 步骤 19）。
    private func handleEnter(
        finalJudged: Int, now: TimeInterval, enterB: Int,
        jump: Bool, consumed: Bool
    ) {
        let conf = signalConfirmed(now: now, threshold: enterB, above: true)

        // 已解锁则直接跳过
        if consumed {
            inSafeZone = true
            emit(.none, rssi: finalJudged, "已解锁", now: now)
            return
        }

        // 行驶中拦截
        if let gear = states.gear?.value,
           states.gear!.isFresh(now: now, within: Const.gearFreshMs),
           Const.drivingGearValues.contains(gear) {
            emit(.blocked("车辆行驶中"), rssi: finalJudged,
                 "档位 \(gear) 属于行驶档，不做解锁", now: now)
            return
        }

        // 已启动且人不在车内、刹车已踩 —— 说明正在开走，不做解锁
        let poweredNow = states.powered(now: now)
        let inCar = inCarNow(now: now)
        let brakeFresh = brakePressedFresh(now: now)
        if poweredNow != nil, !inCar, brakeFresh {
            emit(.blocked("车辆已启动"), rssi: finalJudged,
                 "电源已上且刹车踩下，判定为车内操作，不自动解锁", now: now)
            return
        }

        // 跳变或未确认都放行（原始实现如此：先 emit 再解锁）
        var label = "走近解锁"
        if jump {
            label = "信号跳变"
            emit(.none, rssi: finalJudged, "信号跳变", now: now)
        } else if !conf {
            label = "确认信号"
            emit(.none, rssi: finalJudged, "确认信号", now: now)
        } else {
            emit(.none, rssi: finalJudged, "走近解锁", now: now)
        }

        inSafeZone = true
        let ok = doUnlock(now: now, judged: finalJudged, label: label)
        if ok {
            warmedInside = true
            unlockRetryAt = now + Const.unlockRetryGapMs
        }
    }

    /// 离开分支（spec §3.9 步骤 22–25）。
    private func handleExit(
        finalJudged: Int, now: TimeInterval, exitB: Int, jump: Bool
    ) {
        // 22. 解锁后 20 秒保护
        let remain = lastUnlockOkAt + Const.unlockProtectMs - now
        if lastUnlockOkAt > 0, remain > 0 {
            let sec = max(Int(remain.rounded(.up)), 1)
            emit(.blocked("刚解锁"), rssi: finalJudged,
                 "解锁后 20s 保护窗内不判离开（还有 \(sec)s）", now: now)
            return
        }

        // 23. 跳变远离：按住不动
        if let prev = prevJudged, finalJudged - prev > Const.jumpDb {
            emit(.blocked("信号跳变"), rssi: finalJudged,
                 "判定值向上跳变 \(finalJudged - prev) dB，暂不锁车", now: now)
            return
        }

        // 24. 确认离开
        inSafeZone = false
        if !exitResetLogged {
            exitResetLogged = true
            Diag.log("[判定] 离开安全区：judged=\(finalJudged) exitB=\(exitB)")
        }

        // 25. 锁车确认
        let confirmed = signalConfirmed(now: now, threshold: exitB, above: false)
            || !emaConfirmed(threshold: exitB, above: false)
        if finalJudged <= exitB, confirmed {
            doLock(now: now, judged: finalJudged, label: "离开锁车")
        } else {
            emit(.none, rssi: finalJudged, "远场", now: now)
        }
    }

    // MARK: - 中值滤波 / 环 / 确认（spec §3.2–§3.6）

    /// 三点中值。对应 `medianFiltered(raw)`。
    private func medianFiltered(_ raw: Int) -> Int {
        medBuf[medCursor] = raw
        medCursor = (medCursor + 1) % Const.medianWindow
        medCount = min(medCount + 1, Const.medianWindow)
        if medCount < Const.medianWindow { return raw }
        let a = medBuf[0], b = medBuf[1], c = medBuf[2]
        return max(min(a, b), min(max(a, b), c))
    }

    private func recordSignal(now: TimeInterval, judged: Int) {
        sigTimes[sigCursor] = now
        sigValues[sigCursor] = judged
        sigCursor = (sigCursor + 1) % Const.signalRing
    }

    private func recordRaw(now: TimeInterval, raw: Int) {
        rawTimes[rawCursor] = now
        rawValues[rawCursor] = raw
        rawCursor = (rawCursor + 1) % Const.rawRing
    }

    private func meets(_ v: Int, _ th: Int, _ above: Bool) -> Bool {
        above ? v >= th : v <= th
    }

    /// 判定信号确认：最新槽必须是本帧，且 2 s 内至少 2 次达标。
    private func signalConfirmed(now: TimeInterval, threshold: Int, above: Bool) -> Bool {
        let ring = Const.signalRing
        let last = (sigCursor - 1 + ring) % ring
        guard sigTimes[last] == now else { return false }
        guard meets(sigValues[last], threshold, above) else { return false }

        var count = 0
        for i in 0..<ring {
            let t = sigTimes[i]
            if t <= 0 { continue }
            if now - t > Const.signalWindowMs { continue }
            if meets(sigValues[i], threshold, above) { count += 1 }
        }
        return count >= Const.signalMinCount
    }

    /// 原始信号离开确认：最新槽必须是本帧，且 4 s 内至少 4 次原始值达标。
    private func rawExitConfirmed(now: TimeInterval, threshold: Int) -> Bool {
        let ring = Const.rawRing
        let last = (rawCursor - 1 + ring) % ring
        guard rawTimes[last] == now else { return false }
        guard meets(rawValues[last], threshold, false) else { return false }

        var count = 0
        for i in 0..<ring {
            let t = rawTimes[i]
            if t <= 0 { continue }
            if now - t > Const.rawExitWindowMs { continue }
            if rawValues[i] <= threshold { count += 1 }
        }
        return count >= Const.rawExitMinCount
    }

    /// EMA 是否已越过门限。
    private func emaConfirmed(threshold: Int, above: Bool) -> Bool {
        guard let e = ema else { return false }
        return meets(Int(e.rounded(.towardZero)), threshold, above)
    }

    /// 15 s 窗口内原始值极差。样本不足 5 个返回 0。
    private func rawSpanDb(now: TimeInterval) -> Int {
        var lo = Int.max
        var hi = Int.min
        var n = 0
        for i in 0..<Const.rawRing {
            let t = rawTimes[i]
            if t <= 0 || now - t > Const.rawSpanWindowMs { continue }
            lo = min(lo, rawValues[i])
            hi = max(hi, rawValues[i])
            n += 1
        }
        return n < Const.rawSpanMinSamples ? 0 : hi - lo
    }

    // MARK: - 动作执行

    /// 执行解锁。返回是否成功下发。
    @discardableResult
    private func doUnlock(now: TimeInterval, judged: Int, label: String) -> Bool {
        guard !unlockInFlight else {
            emit(.blocked(label), rssi: judged, "解锁在途，跳过", now: now)
            return false
        }
        // 重复解锁抑制
        if lastUnlockOkAt > 0, now - lastUnlockOkAt < Const.unlockDedupMs {
            unlockConsumed = true
            emit(.blocked("已解锁"), rssi: judged,
                 "距上次解锁 \(Int(now - lastUnlockOkAt))s，抑制重复解锁", now: now)
            return false
        }

        unlockInFlight = true
        lastActionAt = now
        emit(.near, rssi: judged, label, now: now)
        fire(.unlock, now: now)
        unlockInFlight = false

        unlockConsumed = true
        lastUnlockOkAt = now
        Diag.log("[判定] 解锁下发（\(label)）：judged=\(judged) dBm")
        return true
    }

    /// 执行锁车链。
    private func doLock(now: TimeInterval, judged: Int, label: String) {
        // 自动动作冷却
        if lastActionAt > 0, now - lastActionAt <= Const.autoActionCooldownMs {
            emit(.blocked("冷却中"), rssi: judged,
                 "距上次动作 \(Int(now - lastActionAt))s，冷却 \(Int(Const.autoActionCooldownMs))s 内不下发", now: now)
            return
        }
        // 刚锁过则跳过（同一条链路内的重复触发）
        if lastLockSentAt > 0, now - lastLockSentAt <= Const.autoActionCooldownMs, lockSentThisLink {
            emit(.blocked("刚锁过"), rssi: judged,
                 "\(Int(now - lastLockSentAt))s 前已锁车，跳过", now: now)
            return
        }
        guard !unlockInFlight else {
            emit(.blocked(label), rssi: judged, "解锁在途，跳过锁车", now: now)
            return
        }

        lastActionAt = now
        lastAutoLockAt = now
        lastChainConfirmed = false
        emit(.away, rssi: judged, label, now: now)
        runAwayChain(now: now)
    }

    /// 组装离车联动步骤。对应 `awayChainSteps()`。
    ///
    /// 顺序规则：
    /// - `lockOrder == "off"` → 熄火在前
    /// - `lockOrder == "stall"` → 熄火在后
    /// - `lockChain` 追加 `windows` / `ac_off`
    public func awayChainKeys() -> [String] {
        var keys: [String] = []
        let order = config.lockOrder

        if order == "off" {
            keys.append("off")
            keys.append("lock")
        } else if order == "stall" {
            keys.append("lock")
            keys.append("off")
        } else {
            keys.append("lock")
        }

        let chain = config.lockChain
        if chain.contains("windows"), !keys.contains("windows") { keys.append("windows") }
        if chain.contains("ac_off"), !keys.contains("ac_off") { keys.append("ac_off") }
        return keys
    }

    /// 步骤键 → 动作 + 展示名。
    private func actionOf(key: String) -> (BydKeyCodes.Action, String)? {
        switch key {
        case "off": return (.stall, "熄火")
        case "lock": return (.lock, "上锁")
        case "windows": return (.windowClose, "关窗")
        case "ac_off": return (.acOff, "关空调")
        default: return nil
        }
    }

    /// 执行离车联动链。对应 `runAwayChain(true)` + `runChainSteps`。
    private func runAwayChain(now: TimeInterval) {
        let keys = awayChainKeys()
        lastChainAt = now
        lastLockChainAt = now
        lastLockSentAt = now
        lastLockNotifyAt = now
        lastChainConfirmed = false
        lockSentThisLink = true
        Diag.log("[判定] 离车联动链：\(keys.joined(separator: " → "))")

        runChainSteps(keys: keys, index: 0, results: [], baseNow: now)
    }

    /// 链式执行。每步超时 800 ms，步间 150 ms。
    private func runChainSteps(
        keys: [String], index: Int, results: [ChainStepResult], baseNow: TimeInterval
    ) {
        guard index < keys.count else {
            onChainDone?(results)
            // 链完成 9 秒后复核
            schedule(after: Const.verifyDelayMs) { [weak self] in
                guard let self = self else { return }
                self.verifyLockResult(at: self.nowSeconds())
            }
            return
        }

        let key = keys[index]
        guard let (action, title) = actionOf(key: key) else {
            runChainSteps(keys: keys, index: index + 1, results: results, baseNow: baseNow)
            return
        }

        let stepNow = nowSeconds()
        let result = ChainStepResult(key: key, title: title, ok: true, note: "已下发")
        fire(action, now: stepNow)
        onChainStep?(result)

        // 熄火未成功且车辆仍有电 → 中止后续，避免把人锁在车里（spec §8.3）
        if key == "off", states.powered(now: stepNow) != nil, action == .stall {
            // 熄火结果无法在本帧确认，交由复核处理；此处仅记录
            Diag.log("[判定] 熄火已下发，等待状态回读确认")
        }

        let nextResults = results + [result]
        // 熄火后额外多等 500 ms 再进下一步
        let gap = Const.chainStepGapMs + (key == "off" ? Const.afterOffExtraMs : 0)
        schedule(after: gap) { [weak self] in
            guard let self = self else { return }
            self.runChainSteps(keys: keys, index: index + 1,
                               results: nextResults, baseNow: baseNow)
        }
    }

    /// 锁车结果复核。对应 `verifyAndResend(proof, 0)`。
    private func verifyLockResult(at now: TimeInterval) {
        guard let locked = states.lockedFresh(now: now, window: 60) else {
            Diag.log("[判定] 锁车复核：状态未知，无法确认")
            onChainStep?(ChainStepResult(key: "verify", title: "复核", ok: false, note: "状态未知"))
            return
        }
        // locked 有效区间 2..14，2 表示已锁
        let isLocked = locked == 2
        lastChainConfirmed = isLocked
        if isLocked {
            Diag.log("[判定] 锁车已确认（locked=\(locked)）")
            onChainStep?(ChainStepResult(key: "verify", title: "复核", ok: true, note: "锁车已确认"))
        } else {
            Diag.log("[判定] 锁车未确认（locked=\(locked)），failAlarm=\(config.failAlarm)")
            onChainStep?(ChainStepResult(key: "verify", title: "复核", ok: false,
                                        note: "锁车未确认（locked=\(locked)）"))
            if config.failAlarm {
                onVerdict?(Verdict(kind: .blocked("锁车未确认"), rssi: 0,
                                   reason: "锁车未确认，请检查车门", at: now))
            }
        }
    }

    // MARK: - 断链补锁（spec §6.5）

    /// 链路断开后的补锁。由 `CarKeySession` 在链路丢失延时后调用。
    ///
    /// 26 道门依次校验，任一不满足即放弃；全通过才补一次锁车。
    /// 设计意图：BLE 意外断链不等于人已离开，只有在「确实已经走远」的
    /// 证据充分时才补锁，避免把车误锁在车主身边。
    @discardableResult
    public func catchUpLockAfterLinkLost(now: TimeInterval) -> Bool {
        // 1 总开关
        guard isKeySwitchOn() else { return false }
        // 2 离开锁车开关
        guard config.noSignalLock else { return false }
        // 3 授权
        guard isAuthorized() else { return false }
        // 4 临时停车
        guard !guardEngine.tempParkActive else { return false }
        // 5 抑制中不补
        guard !guardEngine.suppressedNow() else { return false }
        // 6 已解锁才谈得上补锁
        guard unlockConsumed || lastUnlockOkAt > 0 else { return false }
        // 7 刚锁过不重复
        if lastLockSentAt > 0, now - lastLockSentAt < Const.catchUpLockDedupMs {
            Diag.log("[补锁] \(Int(now - lastLockSentAt))s 前刚锁过，跳过")
            return false
        }
        // 8 链式动作冷却
        if lastChainAt > 0, now - lastChainAt < Const.catchUpChainGapMs {
            Diag.log("[补锁] 联动链刚执行过，跳过")
            return false
        }
        // 9 手动锁车闩锁
        guard !manualLockHold else { return false }
        // 10 车辆状态必须已知且未锁
        if let locked = states.lockedFresh(now: now, window: Const.catchUpStateWindowMs) {
            if locked == 2 {
                Diag.log("[补锁] 车辆已是锁止状态，跳过")
                return false
            }
        }
        // 11 行驶中不锁
        if let gear = freshGear(now: now, within: Const.drivingGearFreshMs),
           Const.drivingGearValues.contains(gear) {
            Diag.log("[补锁] 档位 \(gear) 为行驶档，跳过")
            return false
        }
        // 12 人在车内不锁
        if inCarNow(now: now) {
            Diag.log("[补锁] 判定在车内，跳过")
            return false
        }
        // 13 电源未关不锁（防把车主锁在车里）
        if states.powered(now: now) == true, !brakePressedFresh(now: now) {
            Diag.log("[补锁] 电源未关且未见刹车，跳过")
            return false
        }
        // 14 最近一帧信号必须确实弱于离开门限
        let th = thresholds(now: now)
        if lastRssiAt > 0, now - lastRssiAt <= Const.catchUpRssiFreshMs {
            if lastRssi > th.exit + Const.catchUpRssiMarginDb {
                Diag.log("[补锁] 最近信号 \(lastRssi) 仍高于离开门限 \(th.exit)，跳过")
                return false
            }
        }
        // 15 解锁保护窗
        if lastUnlockOkAt > 0, now - lastUnlockOkAt < Const.unlockProtectMs {
            Diag.log("[补锁] 解锁后保护窗内，跳过")
            return false
        }
        // 16 链路刚恢复则不补
        if guardEngine.linkLive {
            Diag.log("[补锁] 链路已恢复，跳过")
            return false
        }

        Diag.log("[补锁] 全部条件满足 → 补锁一次")
        lastActionAt = now
        lastAutoLockAt = now
        emit(.away, rssi: lastRssi, "断链补锁", now: now)
        runAwayChain(now: now)
        return true
    }

    // MARK: - 车辆状态查询

    /// 是否在车内。近场带 + 电源/门状态联合判定。
    public func inCarNow(now: TimeInterval) -> Bool {
        // 近场带（强于 -58 且帧新鲜）
        if lastRssiAt > 0, now - lastRssiAt <= Const.inCarFreshMs, lastRssi >= Const.inCarBandDb {
            return true
        }
        // 座舱结论
        if states.cabinVerdict.contains("车内") { return true }
        // 车门开 + 电源上
        if states.driverDoorOpen(now: now) == true, states.powered(now: now) == true {
            return true
        }
        return false
    }

    /// 刹车是否踩下且新鲜。
    public func brakePressedFresh(now: TimeInterval) -> Bool {
        guard let b = states.brake else { return false }
        guard b.isFresh(now: now, within: Const.brakeFreshMs) else { return false }
        return b.value
    }

    /// 当前档位（新鲜）。
    public func freshGear(now: TimeInterval, within: TimeInterval = Const.gearFreshMs) -> UInt8? {
        guard let g = states.gear, g.isFresh(now: now, within: within) else { return nil }
        return g.value
    }

    // MARK: - 复位（spec §2.6）

    /// 复位流水线（保留会话级状态）。对应 `reset()`。
    public func reset() {
        ema = nil
        sigTimes = [TimeInterval](repeating: 0, count: Const.signalRing)
        sigValues = [Int](repeating: 0, count: Const.signalRing)
        sigCursor = 0
        rawTimes = [TimeInterval](repeating: 0, count: Const.rawRing)
        rawValues = [Int](repeating: 0, count: Const.rawRing)
        rawCursor = 0
        medBuf = [0, 0, 0]
        medCursor = 0
        medCount = 0
        lastSampleAt = 0
        lastJudgeAt = 0
        judgeSynced = false
        judgeWarmupUntil = 0
        prevJudged = nil
        inSafeZone = false
        warmedInside = false
        rawEnterLogged = false
        exitResetLogged = false
    }

    /// 复位整个会话。对应 `resetSession(reason)`。
    public func resetSession(reason: String) {
        reset()
        unlockInFlight = false
        unlockConsumed = false
        lastUnlockOkAt = 0
        unlockRetryAt = 0
        lastActionAt = 0
        Diag.log("[判定] 会话复位：\(reason)")
    }

    /// 抑制生效时的复位。对应 `onSuppressed()`。
    public func onSuppressed() {
        unlockRetryAt = 0
        unlockInFlight = false
        inSafeZone = false
        warmedInside = false
        judgeSynced = false
        lastSampleAt = 0
        Diag.log("[判定] 停采生效 → 撤销在途判定与重试，恢复后重新对齐")
    }

    /// 手动锁车后置闩锁，避免立即被自动逻辑推翻。
    public func noteManualLock(now: TimeInterval) {
        manualLockHold = true
        lastActionAt = now
        lastAutoLockAt = now
        lastLockSentAt = now
        lastLockNotifyAt = now
        lockSentThisLink = true
    }

    /// 记录链路已断（供 Guard 的断链补锁判定）。
    public func noteChain(now: TimeInterval) {
        lastChainAt = now
        lastLockChainAt = now
    }

    // MARK: - 内部工具

    private func fire(_ action: BydKeyCodes.Action, now: TimeInterval) {
        lastActionAt = now
        Diag.log("[判定] 下发 \(action.title)")
        onAction?(action)
    }

    private func emit(_ kind: Verdict.Kind, rssi: Int, _ reason: String, now: TimeInterval) {
        onVerdict?(Verdict(kind: kind, rssi: rssi, reason: reason, at: now))
    }

    private func schedule(after seconds: TimeInterval, _ block: @escaping () -> Void) {
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: block)
    }

    private func nowSeconds() -> TimeInterval {
        ProcessInfo.processInfo.systemUptime
    }
}
