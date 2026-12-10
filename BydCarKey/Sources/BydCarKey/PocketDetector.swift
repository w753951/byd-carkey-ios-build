//
//  PocketDetector.swift
//  BydCarKey
//
//  口袋检测 —— iOS 平台适配层。
//
//  === 为什么需要这一层 ===
//  Android 侧用 `Sensor.TYPE_PROXIMITY`（值 8）或 `Sensor.TYPE_LIGHT`（值 5）
//  判断手机是否在口袋：贴近时 proximity 返回接近值、light 返回接近 0 lux。
//  iOS 完全没有公开的接近传感器读数 API：
//  - `UIDevice.proximityState` 只在通话场景由系统接管，平时读取不可靠
//  - 光感没有公开接口
//  - `CMMotionActivity` 只给运动分类，不给遮挡状态
//
//  因此口袋补偿无法 1:1 移植。这里给出三级降级方案，
//  由 `PocketStrategy` 选择，默认用「屏幕状态 + 运动静止」推断。
//

import Foundation
#if canImport(UIKit)
import UIKit
#endif
#if os(iOS)
import CoreMotion
#endif

/// 口袋检测可用性与策略。
public enum PocketStrategy: String {
    /// 无可用传感器（Android 侧 "无传感器"）。
    case unavailable
    /// 仅用屏幕亮灭推断：屏幕灭视为可能入袋。
    case screenOnly
    /// 屏幕 + 运动状态：屏幕灭且静止超过阈值视为入袋。
    case screenAndMotion
    /// 外部注入（调试/测试用）。
    case injected
}

/// 口袋检测器。
///
/// 与 Android 的区别写在这里，避免上层代码误以为行为一致。
public final class PocketDetector {

    public static let shared = PocketDetector()

    /// 当前策略。
    public private(set) var strategy: PocketStrategy = .unavailable
    /// 传感器是否可用（Android 侧 `ensureSensor()` 的等价物）。
    public var isAvailable: Bool { strategy != .unavailable }

    /// 判定回调：入袋 / 出袋。
    public var onFlip: ((Bool) -> Void)?

    /// 静止多久算入袋（秒）。默认 20 秒，对应 `StillPauseGuard.STILL_MS` 量级。
    public var stillEnterSec: TimeInterval = 20
    /// 多久没动判定为静止。默认 2 分钟，对应 `StillPauseGuard.FULL_STOP_MS` 的一半。
    public var stillThresholdSec: TimeInterval = 120

    private var lastScreenOn: Bool = true
    private var lastMotionAt: TimeInterval = 0
    private var currentInPocket: Bool = false
    /// `CMMotionManager` 只在 iOS/tvOS/watchOS 上可用；
    /// macOS 能 `canImport(CoreMotion)` 但类型本身标记了
    /// `@available(macOS, unavailable)`，所以守卫必须用 `os(iOS)` 而不是
    /// `canImport(CoreMotion)`，否则 macOS 构建会报
    /// `'CMMotionManager' is unavailable in macOS`。
    #if os(iOS)
    private var motionManager: CMMotionManager?
    #endif

    private init() {}

    // MARK: - 启动

    /// 按平台能力选择策略并启动。
    ///
    /// 调用时机：进入后台扫描前。iOS 后台执行受限，
    /// 因此建议只在「已有活跃 BLE 连接」时启用本检测。
    public func start() {
        #if os(iOS)
        if CMMotionManager().isDeviceMotionAvailable {
            strategy = .screenAndMotion
            startMotion()
        } else {
            strategy = .screenOnly
        }
        startScreenObserving()
        #elseif canImport(UIKit)
        strategy = .screenOnly
        startScreenObserving()
        #else
        strategy = .unavailable
        #endif

        Diag.log("[口袋] iOS 策略=\(strategy.rawValue)（无 proximity 传感器，补偿精度低于 Android）")
    }

    public func stop() {
        #if os(iOS)
        motionManager?.stopDeviceMotionUpdates()
        motionManager = nil
        #endif
    }

    // MARK: - 注入（调试/测试）

    /// 直接注入口袋状态。`strategy` 会切到 `.injected`。
    public func inject(inPocket: Bool, now: TimeInterval) {
        strategy = .injected
        if currentInPocket != inPocket {
            currentInPocket = inPocket
            onFlip?(inPocket)
        }
    }

    // MARK: - 屏幕

    #if canImport(UIKit)
    private func startScreenObserving() {
        lastScreenOn = UIScreen.main.isBrightnessActive
        // 只用一定会有的应用生命周期通知。
        // 刻意不用 UIScreen.brightnessDidChangeNotification：
        // 它是 macOS(AppKit) 侧的 API，iOS 上并不保证存在，
        // 而这段代码在 macOS 构建时被 #if 排除，CI 才会第一次暴露。
        // 屏幕亮度的变化改为在 evaluate() 里每次读 brightness 覆盖。
        for name in [UIApplication.didBecomeActiveNotification,
                     UIApplication.willResignActiveNotification,
                     UIApplication.didEnterBackgroundNotification,
                     UIApplication.willEnterForegroundNotification] {
            NotificationCenter.default.addObserver(
                self,
                selector: #selector(screenDidChange),
                name: name,
                object: nil
            )
        }
    }

    @objc private func screenDidChange() {
        evaluate(now: nowSec())
    }
    #endif

    // MARK: - 运动

    #if os(iOS)
    private func startMotion() {
        let m = CMMotionManager()
        guard m.isDeviceMotionAvailable else {
            strategy = .screenOnly
            return
        }
        motionManager = m
        lastMotionAt = nowSec()

        m.deviceMotionUpdateInterval = 1.0
        m.startDeviceMotionUpdates(to: .main) { [weak self] motion, _ in
            guard let self = self, let motion = motion else { return }
            // 用重力方向变化 + 加速度幅值判定「有移动」
            let a = motion.userAcceleration
            let magnitude = sqrt(a.x * a.x + a.y * a.y + a.z * a.z)
            if magnitude > 0.05 {
                self.lastMotionAt = self.nowSec()
                self.evaluate(now: self.nowSec())
            }
        }
    }
    #endif

    // MARK: - 判定

    /// 重新评估口袋状态并触发翻转回调。
    public func evaluate(now: TimeInterval) {
        guard strategy == .screenAndMotion || strategy == .screenOnly else { return }

        var newInPocket = false
        if !screenIsOn() {
            switch strategy {
            case .screenOnly:
                newInPocket = true
            case .screenAndMotion:
                let stillFor = now - lastMotionAt
                newInPocket = stillFor >= stillEnterSec
            default:
                break
            }
        }

        if newInPocket != currentInPocket {
            currentInPocket = newInPocket
            Diag.log("[口袋] iOS 推断翻转 → \(newInPocket ? "口袋中" : "手持")")
            onFlip?(newInPocket)
        }
    }

    private func screenIsOn() -> Bool {
        #if canImport(UIKit)
        return UIScreen.main.isBrightnessActive
        #else
        return true
        #endif
    }

    private func nowSec() -> TimeInterval {
        ProcessInfo.processInfo.systemUptime
    }
}

#if canImport(UIKit)
private extension UIScreen {
    /// 屏幕是否点亮。
    ///
    /// iOS 没有公开的「屏幕亮度」读取 API（`UIScreen.brightness` 是
    /// AppKit 侧的概念，iOS 上不存在，写了会直接编译失败）。
    /// 因此改用两个一定存在的信号：
    ///   1) `applicationState == .active` —— 后台或被覆盖时不算点亮；
    ///   2) `isCaptured == false` —— 被录屏/镜像时视作非正常使用状态。
    /// 锁屏时 App 必然进后台，所以 1) 已经覆盖了「入袋锁屏」的主场景。
    var isBrightnessActive: Bool {
        UIApplication.shared.applicationState == .active && !isCaptured
    }
}
#endif
