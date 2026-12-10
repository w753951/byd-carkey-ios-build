//
//  StillPauseGuard.swift
//  BydCarKey
//
//  静止省电档。对应 `StillPauseGuard`（Android smali 575 行 + 加速度监听器 210 行）。
//
//  ── Android 原实现 ──────────────────────────────────────────────
//  用 `SensorManager` 注册 `TYPE_ACCELEROMETER`（采样 200000 μs = 200 ms），
//  再做 `TYPE_SIGNIFICANT_MOTION` 触发式传感器（灭屏时靠它感知走动）。
//  收到的加速度与低通「重力」比较，差值模长 > 0.9 记一次移动、
//  < 0.4 记一次静止，各连续若干次后触发状态机：
//    连续静止 2 分钟  → degraded = true（扫描降省电档，采集与直连不变）
//    连续静止 10 分钟且未开自动化 → paused = true（暂停蓝牙采集）
//    任何一次移动      → 清 degraded/paused、清静止计时、给 BleAutoGuard 上 boost
//
//  ── iOS 差异 ────────────────────────────────────────────────────
//  1. 没有 `TYPE_SIGNIFICANT_MOTION`。用 `CMMotionActivityManager` 的
//     `startActivityUpdates` 近似：`stationary == false` 就当显著运动。
//     该 API 在 iOS 上只在设备解锁状态下持续回调，后台行为比 Android 弱。
//  2. `CMMotionManager` 后台不给数据（`isDeviceMotionAvailable` 为 true，
//     但进后台后 `startDeviceMotionUpdates` 的回调会停）。所以 iOS 侧
//     只能在「前台 + 亮屏」期间积累静止计时，进后台时把 degraded/paused
//     的判定冻结在当前值，不在后台推进。
//  3. 没有加速度传感器（模拟器/macOS）→ `available == false`，
//     `degraded()`/`paused()` 永远 false，行为回到未启用状态。
//
//  也就是说：**这个类在 iOS 上是一个「尽力而为」的省电提示**，不是硬约束。
//  `BleAutoGuard` 拿到 degraded/paused 后会降低扫描占空比，但不会因此
//  丢掉近场直连能力 —— 与 Android 的语义保持一致。
//

import Foundation

#if os(iOS)
import CoreMotion
#endif

#if canImport(UIKit)
import UIKit
#endif

public final class StillPauseGuard {

    // MARK: - 单例

    public static let shared = StillPauseGuard()

    // MARK: - 常量（DEX 提取，与 Android 一致）

    /// 连续静止多久降入省电档。
    public static let STILL_MS: Int64 = 120_000
    /// 连续静止多久暂停采集（还需「未开自动化」）。
    public static let FULL_STOP_MS: Int64 = 600_000
    /// 移动后给 `BleAutoGuard` 的运动 boost 窗口。
    public static let MOTION_WAKE_STILL_MS: Int64 = 10_000
    /// 显著运动传感器重新武装的最小间隔。
    public static let SIG_REARM_GAP_MS: Int64 = 60_000
    /// 连续多少次采样判为「移动」才认。
    public static let MOVE_SAMPLES = 2
    /// 连续多少次采样判为「静止」才认。
    public static let STILL_SAMPLES = 3
    /// 移动判定阈值：与重力的差值模长（m/s²）。
    public static let MOVE_THRESHOLD: Float = 0.9
    /// 静止判定阈值。
    public static let STILL_THRESHOLD: Float = 0.4
    /// 重力低通系数：`g = g * GRAVITY_ALPHA + sample * (1 - GRAVITY_ALPHA)`。
    public static let GRAVITY_ALPHA: Float = 0.9
    /// 加速度采样周期（秒）。Android 传 200000 μs。
    public static let SAMPLE_INTERVAL_SEC: TimeInterval = 0.2

    // MARK: - 注入

    /// 读取 `StillPauseGuard.stillStopOn` 配置。
    public var stillStopOn: () -> Bool = { true }
    /// 读取钥匙总开关。
    public var isKeySwitchOn: () -> Bool = { true }
    /// 读取 `BleAutoGuard.wanted()`（是否还有要自动化的事）。
    public var autoWanted: () -> Bool = { true }
    /// 读取屏幕是否亮着。
    public var screenOn: () -> Bool = { true }
    /// 是否在后台。后台不推进静止计时（iOS 传感器不给数据）。
    public var inBackground: () -> Bool = { false }
    /// 移动发生时通知 `BleAutoGuard`。
    public var onMoved: (() -> Void)?
    /// 静止档变化时通知（degraded / paused 任一变化都会触发）。
    public var onStillStateChanged: (() -> Void)?
    /// 日志。
    public var log: (String) -> Void = { Diag.log($0) }
    /// 当前毫秒时间戳。
    public var nowMs: () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
    /// 通知派发方式。
    ///
    /// Android 用 `App.handler.post { ... }`（主线程消息队列，异步）。
    /// iOS 默认等价于 `DispatchQueue.main.async`。
    /// 测试里换成同步执行，否则 `onMoved` / `onStillStateChanged`
    /// 的计数断言会永远读到 0 —— 那是**测量方式**问题，不是状态机问题。
    public var notify: (@escaping () -> Void) -> Void = { DispatchQueue.main.async(execute: $0) }

    // MARK: - 状态

    /// 是否已降到省电档。
    public private(set) var degraded = false
    /// 是否已暂停采集。
    public private(set) var paused = false
    /// 是否已注册传感器。
    public private(set) var registered = false
    /// 重力低通向量。
    private var gravity = [Float](repeating: 0, count: 3)
    private var gravityReady = false
    private var moveStreak = 0
    private var stillStreak = 0
    /// 最近一次判定「移动」的时刻（ms）。0 表示未知。
    private var moveSince: Int64 = 0
    /// 静止起始时刻（ms）。0 表示当前不在静止。
    private var stillSince: Int64 = 0
    /// 显著运动最近武装时刻（ms）。
    private var sigRearmAt: Int64 = 0
    private var sigRegistered = false

    #if os(iOS)
    private let motion = CMMotionManager()
    private let activity = CMMotionActivityManager()
    private let motionQueue = OperationQueue()
    #endif

    private init() {
        #if os(iOS)
        motionQueue.name = "byd.still.motion"
        motionQueue.maxConcurrentOperationCount = 1
        motionQueue.qualityOfService = .utility
        #endif
    }

    // MARK: - 对外的三个只读判定

    /// 是否处于「省电档」。对应 Android `degraded()`。
    ///
    /// 三个条件同时成立才为真：配置开着、钥匙开着、真的 degraded。
    public func isDegraded() -> Bool {
        guard stillStopOn() else { return false }
        guard isKeySwitchOn() else { return false }
        return degraded
    }

    /// 是否处于「暂停采集」。对应 Android `paused()`。
    ///
    /// 需要配置开启 **且** paused **且** 当前确实没自动化要做。
    ///
    /// 注意第三个条件：`autoWanted()` 返回 false 才允许 paused 生效。
    /// 也就是说只要还有自动化的事要做，即使 paused 标志为真也不真的停采。
    public func isPaused() -> Bool {
        guard stillStopOn() else { return false }
        guard paused else { return false }
        return !autoWanted()
    }

    /// 当前已静止多久（毫秒）。未注册或不在静止时返回 0。
    public func stillMsValue() -> Int64 {
        guard stillStopOn() else { return 0 }
        guard registered else { return 0 }
        guard stillSince > 0 else { return 0 }
        let d = nowMs() - stillSince
        return d > 0 ? d : 0
    }

    // MARK: - 传感器生命周期

    /// 按当前条件启停传感器。幂等，可频繁调用。
    ///
    /// 开启条件（对应 smali `sync()`）：
    ///   (stillStopOn && keySwitchOn) 或 (keySwitchOn && autoWanted && !screenOn)
    ///
    /// 第二个条件的意思是：**灭屏但还有自动化任务时也要监测**，
    /// 这样屏幕黑了以后走动仍能唤醒扫描。
    public func sync() {
        let stopOn = stillStopOn()
        let keyOn = isKeySwitchOn()

        // 是否需要显著运动监测：灭屏 + 钥匙开 + 还有自动化要做
        let wantSig = keyOn && autoWanted() && !screenOn()
        syncSignificantMotion(wantSig)

        let want: Bool
        if stopOn && keyOn {
            want = true
        } else if keyOn && autoWanted() && !screenOn() {
            want = true
        } else {
            want = false
        }

        if !want {
            if registered {
                unregister()
            }
            reset()
            return
        }

        if registered {
            return
        }
        register()
    }

    /// 停止监测并清空状态。
    public func stop() {
        if registered {
            unregister()
        }
        reset()
    }

    // MARK: - 注册 / 注销

    private func register() {
        #if os(iOS)
        guard motion.isAccelerometerAvailable else {
            log("[静止] 设备无加速度传感器，静止停采不生效")
            return
        }
        motion.accelerometerUpdateInterval = StillPauseGuard.SAMPLE_INTERVAL_SEC
        motion.startAccelerometerUpdates(to: motionQueue) { [weak self] data, _ in
            guard let self = self, let data = data else { return }
            // 回调在后台队列，状态机必须在主线程跑（与 Android 的
            // SensorManager.registerListener(..., handler) 用主线程 Handler 对应）
            let a = data.acceleration
            DispatchQueue.main.async {
                self.onSample(x: Float(a.x), y: Float(a.y), z: Float(a.z))
            }
        }
        registered = true
        reset()
        log("[静止] 监测已开启：连续静止 2 分钟降省电档，10 分钟且无自动化则暂停采集")
        #else
        log("[静止] 当前平台无加速度传感器，静止停采不生效")
        #endif
    }

    private func unregister() {
        #if os(iOS)
        motion.stopAccelerometerUpdates()
        if sigRegistered {
            activity.stopActivityUpdates()
            sigRegistered = false
            sigRearmAt = 0
        }
        #endif
        registered = false
        reset()
    }

    /// 显著运动监测的启停。
    ///
    /// Android 用 `TYPE_SIGNIFICANT_MOTION` 的一次性触发传感器，
    /// 触发后要等 `SIG_REARM_GAP_MS` 才能重新武装。
    /// iOS 用 `CMMotionActivityManager` 持续回调，没有「一次性」语义，
    /// 所以这里保留 rearm 间隔作为节流，避免走动时疯狂触发。
    private func syncSignificantMotion(_ want: Bool) {
        #if os(iOS)
        if !want {
            if sigRegistered {
                activity.stopActivityUpdates()
                sigRegistered = false
                sigRearmAt = 0
                log("[静止] 显著运动监测已解除")
            }
            return
        }

        if sigRegistered {
            return
        }

        let now = nowMs()
        if now < sigRearmAt {
            return
        }

        guard CMMotionActivityManager.isActivityAvailable() else {
            return
        }

        activity.startActivityUpdates(to: motionQueue) { [weak self] act in
            guard let self = self, let act = act else { return }
            // 只关心「非静止」，且要节流
            guard !act.stationary else { return }
            let t = self.nowMs()
            guard t >= self.sigRearmAt else { return }
            self.sigRearmAt = t + StillPauseGuard.SIG_REARM_GAP_MS
            DispatchQueue.main.async {
                self.onSignificantMotion()
            }
        }
        sigRegistered = true
        log("[静止] 显著运动监测已武装（灭屏可感知走动）")
        #else
        _ = want
        #endif
    }

    // MARK: - 采样状态机

    /// 一条加速度采样。对应 smali `listener$1.onSensorChanged`。
    ///
    /// 算法：
    ///   1. 首帧直接写入 gravity，不判定；
    ///   2. 之后 `gravity = gravity*0.9 + sample*0.1`；
    ///   3. `diff = sample - gravity`（**用更新后的 gravity**），
    ///      `norm = sqrt(dx²+dy²+dz²)`；
    ///   4. `norm > 0.9` → moveStreak+1，stillStreak 清零；
    ///      `norm < 0.4` → stillStreak+1，moveStreak 清零；
    ///      两者之间 → 两个 streak 都不动（滞回区）；
    ///   5. `moveStreak >= 2` → 清零并 `onMoved()`；
    ///      `stillStreak >= 3` → 清零并 `onStill()`。
    ///
    /// 注意第 3 步的减法出现在 gravity 更新**之后**，所以差值会偏小一点点。
    /// 这是 Android 的原始行为（smali 指令顺序如此），不去"修正"。
    public func onSample(x: Float, y: Float, z: Float) {
        // 后台不推进：iOS 后台不给加速度，贸然推进会把"没数据"误判成"静止"
        if inBackground() {
            return
        }

        if !gravityReady {
            gravity[0] = x
            gravity[1] = y
            gravity[2] = z
            gravityReady = true
            return
        }

        let a = StillPauseGuard.GRAVITY_ALPHA
        let b = 1 - a
        gravity[0] = gravity[0] * a + x * b
        gravity[1] = gravity[1] * a + y * b
        gravity[2] = gravity[2] * a + z * b

        let dx = x - gravity[0]
        let dy = y - gravity[1]
        let dz = z - gravity[2]
        let norm = (dx * dx + dy * dy + dz * dz).squareRoot()

        if norm > StillPauseGuard.MOVE_THRESHOLD {
            moveStreak += 1
            stillStreak = 0
        } else if norm < StillPauseGuard.STILL_THRESHOLD {
            stillStreak += 1
            moveStreak = 0
        }
        // 滞回区：两个 streak 都保持不变

        if moveStreak >= StillPauseGuard.MOVE_SAMPLES {
            moveStreak = 0
            onMovedDetected()
        } else if stillStreak >= StillPauseGuard.STILL_SAMPLES {
            stillStreak = 0
            onStillDetected()
        }
    }

    // MARK: - 移动

    /// 对应 smali `onMoved()`。
    ///
    /// 逻辑（逐条对应）：
    ///   1. `now = currentTimeMillis()`
    ///   2. `moveSince == 0` → 写入 now
    ///   3. `stillMs = stillSince > 0 ? now - stillSince : 0`
    ///   4. `moveMs = now - moveSince`
    ///   5. **亮屏** 且 `stillMs < 10s` 且 `moveMs < 10s` 且 `!motionBoostActive()`
    ///      → `noteMotionWake()`（短时间内的抖动不反复唤醒）
    ///   6. `stillSince == 0` 且 `!degraded` 且 `!paused` → 直接 return（无变化）
    ///   7. 清 `stillSince`；若 `!degraded && !paused` → return
    ///   8. 清 `degraded`/`paused`，记日志，异步通知
    ///
    /// 第 5 步的 `!screenOn` 判断在 smali 里是 `if-nez v6, +019h`
    /// —— `screenOn == false` 时跳过唤醒。iOS 侧保留同样条件。
    private func onMovedDetected() {
        let now = nowMs()

        if moveSince == 0 {
            moveSince = now
        }

        let stillMs: Int64 = stillSince > 0 ? (now - stillSince) : 0
        let moveMs: Int64 = now - moveSince

        // 短时抖动不重复唤醒
        if !screenOn()
            && stillMs < StillPauseGuard.MOTION_WAKE_STILL_MS
            && moveMs < StillPauseGuard.MOTION_WAKE_STILL_MS
            && !motionBoostActive() {
            noteMotionWake()
        }

        if stillSince == 0 && !degraded && !paused {
            return
        }

        stillSince = 0
        if !degraded && !paused {
            return
        }

        degraded = false
        paused = false
        log("[静止] 检测到移动/拿起，退出静止省电档并重置静止计时")
        notify { [weak self] in
            guard let self = self else { return }
            self.onMoved?()
            self.onStillStateChanged?()
        }
    }

    // MARK: - 静止

    /// 对应 smali `onStill()`。
    ///
    /// 逻辑：
    ///   1. `moveSince = 0`
    ///   2. `now = currentTimeMillis()`
    ///   3. `stillSince == 0` → 写入 now 并 return（刚开始静止，还没到判定点）
    ///   4. `paused` 已经为真 → return
    ///   5. `stillMs = now - stillSince`
    ///   6. 若 `!degraded && stillMs >= 120s` → degraded = true
    ///   7. 若 `!paused && stillMs >= 600s && !autoWanted()` → paused = true
    ///   8. 第 6/7 步任一成立 → 异步通知
    private func onStillDetected() {
        moveSince = 0
        let now = nowMs()

        if stillSince == 0 {
            stillSince = now
            return
        }

        if paused {
            return
        }

        let stillMs = now - stillSince
        var changed = false

        if !degraded && stillMs >= StillPauseGuard.STILL_MS {
            degraded = true
            log("[静止] 手机连续静止 2 分钟，扫描降至省电档（采集与直连保持）")
            changed = true
        }

        if !paused && stillMs >= StillPauseGuard.FULL_STOP_MS && !autoWanted() {
            paused = true
            log("[静止] 手机连续静止 10 分钟且未开自动化，暂停蓝牙采集")
            changed = true
        }

        if changed {
            notify { [weak self] in
                self?.onStillStateChanged?()
            }
        }
    }

    /// 显著运动触发（Android 是 `TriggerEventListener` 回调）。
    /// 语义上等价于「检测到移动」，但跳过 streak 累积。
    public func onSignificantMotion() {
        if inBackground() {
            // 显著运动本来就是为后台准备的，所以这里不因后台而丢弃，
            // 但只做唤醒，不推进静止判定。
            noteMotionWake()
            return
        }
        onMovedDetected()
    }

    // MARK: - 与 BleAutoGuard 的联动

    /// 通知 `BleAutoGuard` 有运动。由宿主注入实际实现。
    public var noteMotionWakeImpl: (() -> Void)?
    /// 查询 `BleAutoGuard.motionBoostActive()`。
    public var motionBoostActiveImpl: (() -> Bool)?

    private func noteMotionWake() {
        noteMotionWakeImpl?()
    }

    private func motionBoostActive() -> Bool {
        motionBoostActiveImpl?() ?? false
    }

    // MARK: - 清空

    /// 对应 smali `reset()`。只清采样与状态，不动 `registered`。
    public func reset() {
        gravityReady = false
        gravity = [Float](repeating: 0, count: 3)
        stillStreak = 0
        moveStreak = 0
        moveSince = 0
        stillSince = 0
        degraded = false
        paused = false
    }

    // MARK: - 诊断

    public func describe() -> String {
        let deg = degraded ? "省电档" : "正常"
        let pse = paused ? "停采" : "采集中"
        let st = registered ? "已注册" : "未注册"
        return "[静止] \(st) \(deg) \(pse) 已静止 \(stillMsValue() / 1000) 秒"
    }
}
