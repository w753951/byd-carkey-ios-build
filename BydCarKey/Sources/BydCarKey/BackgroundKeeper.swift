//
//  BackgroundKeeper.swift
//  BydCarKey
//
//  后台保活。对应 Android 侧的白名单常驻，但在 iOS 上要用完全不同的机制。
//
//  === 为什么不能照搬 Android ===
//  Android 靠前台服务 + 白名单让进程一直活着；iOS 没有这个能力。
//  唯一可行的路子是把 App 变成系统认可的「后台蓝牙客户端」，
//  并叠几层唤醒源，让系统在合适的时机主动把进程叫醒。
//
//  === 本实现叠的四层（按可靠性从高到低）===
//
//  1) bluetooth-central 后台模式 + state restoration
//     · Info.plist 声明 UIBackgroundModes
//     · CBCentralManager 带 RestoreIdentifier
//     · 实现 willRestoreState 委托
//     这三件已在 BydBleLink 里做好了，是**最可靠**的一层：
//     系统会在蓝牙事件发生时把 App 从挂起状态唤醒，即使它已被回收。
//
//  2) 保持一个活跃的 BLE 连接
//     系统对「已连接外设」的 App 优先级远高于「只扫描」的 App。
//     只要还连着车机，后台时间就基本不受限。这是最关键的行为差异。
//
//  3) 显著位置变化监听（第二唤醒源）
//     蓝牙被系统降频时，位置变化仍能唤醒进程，从而重新拉起扫描。
//     只在越狱设备上真正持续生效（未越狱会按系统策略节流）。
//
//  4) 后台任务续期（beginBackgroundTask）
//     每次被唤醒后申请一段后台执行时间，把该做的判定/连接走完，
//     不要让进程刚醒就被挂起。这是"每次唤醒都能干完活"的保障。
//
//  === 诚实边界 ===
//  · iOS 永远不给"永不挂起"的保证。所以本类是**提高存活率**，不是"绝不掉线"。
//  · com.apple.private.* 那几个 entitlement 在 XinaA15 上大概率生效，
//    但不是 Apple 公开契约，行为可能随系统版本变化。所以必须能自检：
//    见 `diagnose()`，它会把每层是否真的在工作报告出来。
//  · 真正的"永久保活"在 iOS 上不存在。声称做到的都是骗人的。
//

import Foundation
import CoreBluetooth
import CoreLocation
#if os(iOS)
import UIKit
#endif

/// 保活层的工作状态（用于界面上那一行「守护中 / 未启动」）。
public enum KeepAliveState: Equatable {
    /// 未启用。
    case off
    /// 已启用，但当前没有任何活跃连接（最脆弱）。
    case scanningOnly
    /// 已连接车机，后台优先级最高。
    case connected
    /// 系统明确回收/挂起过，正在恢复。
    case recovering

    public var text: String {
        switch self {
        case .off: return "未启动"
        case .scanningOnly: return "守护中 · 仅扫描"
        case .connected: return "守护中 · 已连接"
        case .recovering: return "恢复中"
        }
    }

    /// 越接近 connected，后台存活时间越长。
    public var quality: Int {
        switch self {
        case .connected: return 3
        case .recovering: return 2
        case .scanningOnly: return 1
        case .off: return 0
        }
    }
}

/// 后台保活管理器。
///
/// 与 `CarKeySession` 配合：会话负责协议与判定，本类只负责"别让进程死掉"。
public final class BackgroundKeeper: NSObject {

    // MARK: - 对外

    public private(set) var state: KeepAliveState = .off {
        didSet {
            guard oldValue != state else { return }
            let s = state
            DispatchQueue.main.async { [weak self] in self?.onState?(s) }
        }
    }

    public var onState: ((KeepAliveState) -> Void)?
    public var onLog: ((String) -> Void)?

    /// 是否已启用。
    public private(set) var enabled = false

    // MARK: - 内部

    #if os(iOS)
    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid
    #endif
    private var locationManager: CLLocationManager?
    /// 最近一次被系统唤醒的时间，用于诊断。
    private var lastWakeAt: Date?
    /// 被挂起/恢复次数（诊断用）。
    private var recoverCount = 0
    /// 观察者令牌。
    private var observers: [NSObjectProtocol] = []

    public override init() {
        super.init()
    }

    deinit {
        stop()
        observers.forEach { NotificationCenter.default.removeObserver($0) }
    }

    private func log(_ s: String) {
        let sink = onLog
        DispatchQueue.main.async { sink?("[保活] " + s) }
    }

    // MARK: - 启停

    /// 启用保活。
    /// - Parameter wantLocationWake: 是否叠加位置唤醒（第二路唤醒源）。
    public func start(wantLocationWake: Bool = true) {
        guard !enabled else { return }
        enabled = true
        recoverCount = 0
        log("启用后台保活")

        registerLifecycleObservers()
        // 立刻申请一次后台时间，避免刚启用就被挂起
        beginBackgroundTask(reason: "启用保活")

        if wantLocationWake {
            startLocationWake()
        }

        state = .scanningOnly
        diagnoseEntitlements()
    }

    public func stop() {
        guard enabled else { return }
        enabled = false
        endBackgroundTask()
        locationManager?.stopMonitoringSignificantLocationChanges()
        locationManager?.delegate = nil
        locationManager = nil
        observers.forEach { NotificationCenter.default.removeObserver($0) }
        observers.removeAll()
        state = .off
        log("已关闭后台保活")
    }

    // MARK: - 状态同步（由会话调用）

    /// 会话的连接状态变化时同步过来。
    /// 已连接 → 后台优先级最高，这是"最不容易被杀"的状态。
    public func notifyLinkConnected() {
        guard enabled else { return }
        if state != .connected {
            log("已连接车机 → 后台优先级提升")
        }
        state = .connected
        // 连接状态是保活的黄金期，不申请后台时间（会占配额），
        // 因为系统本身就会优待已连接外设的 App。
    }

    public func notifyLinkDisconnected() {
        guard enabled else { return }
        log("连接断开 → 退化为仅扫描，尽快重建连接")
        state = .scanningOnly
        // 断连后必须在后台时间里尽快重连，否则容易被回收
        beginBackgroundTask(reason: "断连后重连")
    }

    /// 被系统挂起后又恢复。
    public func notifyRecovered() {
        guard enabled else { return }
        recoverCount += 1
        lastWakeAt = Date()
        state = .recovering
        log("进程被唤醒（第 \(recoverCount) 次），重新申请后台时间")
        beginBackgroundTask(reason: "恢复后收尾")
        // 恢复后 3 秒回到常态，避免一直显示"恢复中"
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self = self, self.enabled else { return }
            if self.state == .recovering { self.state = .scanningOnly }
        }
    }

    // MARK: - 后台任务续期

    private func beginBackgroundTask(reason: String) {
        #if os(iOS)
        // `UIApplication.shared` 只在主线程合法。本类由会话/定位回调驱动，
        // 不能假设调用方一定在主线程 —— 一旦在后台线程碰它，
        // 轻则断言失败，重则直接崩。统一在主线程执行。
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.beginBackgroundTask(reason: reason) }
            return
        }
        guard backgroundTask == .invalid else { return }
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: reason) { [weak self] in
            // 到期回调：必须在几毫秒内结束，否则被强杀
            self?.log("后台时间到期（\(reason)）")
            self?.endBackgroundTask()
        }
        if backgroundTask != .invalid {
            log("已申请后台时间：\(reason)")
        }
        #endif
    }

    private func endBackgroundTask() {
        #if os(iOS)
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.endBackgroundTask() }
            return
        }
        guard backgroundTask != .invalid else { return }
        UIApplication.shared.endBackgroundTask(backgroundTask)
        backgroundTask = .invalid
        #endif
    }

    // MARK: - 生命周期观察

    private func registerLifecycleObservers() {
        #if os(iOS)
        let nc = NotificationCenter.default
        // 进后台：申请后台时间把手上的活干完
        observers.append(nc.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil, queue: .main
        ) { [weak self] _ in
            self?.log("进入后台")
            self?.beginBackgroundTask(reason: "进后台收尾")
        })

        // 回前台：结束后台任务，恢复常态
        observers.append(nc.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil, queue: .main
        ) { [weak self] _ in
            guard let self = self else { return }
            self.log("回到前台")
            self.endBackgroundTask()
            if self.state == .recovering { self.state = .scanningOnly }
        })
        #endif
    }

    // MARK: - 位置唤醒（第二路）

    private func startLocationWake() {
        // === 致命坑：没声明 location 后台模式就设这个属性 → 直接闪退 ===
        //
        // `allowsBackgroundLocationUpdates = true` 在 Info.plist 的
        // UIBackgroundModes 不含 "location" 时会抛
        // NSInternalInconsistencyException（"must have the location value
        // in the UIBackgroundModes array"），这是**未捕获的 ObjC 异常**，
        // Swift 的 do/catch 接不住 —— 表现为点开关瞬间闪退。
        //
        // 所以这里必须先查 Info.plist 再决定，不能无条件设 true。
        #if os(iOS)
        let modes = Bundle.main.object(forInfoDictionaryKey: "UIBackgroundModes") as? [String] ?? []
        let hasLocationMode = modes.contains("location")
        #endif

        let m = CLLocationManager()

        // delegate 必须**先设**：`requestWhenInUseAuthorization()` 会同步回调
        // `didChangeAuthorization`，delegate 若还是 nil，这次回调直接丢失，
        // 后续授权通过也就不会自动拉起监听。
        m.delegate = self
        m.desiredAccuracy = kCLLocationAccuracyHundredMeters
        m.pausesLocationUpdatesAutomatically = false

        let st = m.authorizationStatus
        if st == .notDetermined {
            m.requestWhenInUseAuthorization()
        }

        #if os(iOS)
        // 只有真的声明了 location 后台模式才允许设这个属性。
        // 没声明时不设 —— 显著位置变化在**前台**仍然能工作（只是后台唤醒弱），
        // 总比闪退好。这条路径在当前 plist 下就是实际生效的那条。
        if hasLocationMode {
            m.allowsBackgroundLocationUpdates = true
        } else {
            log("未声明 location 后台模式 → 跳过 allowsBackgroundLocationUpdates（避免闪退）")
        }
        #endif

        // 显著位置变化：耗电极低，但能把进程唤醒。
        // 这是 iOS 10 起就有的接口，不需要 location 后台模式也能调。
        m.startMonitoringSignificantLocationChanges()

        locationManager = m
        log("位置唤醒已开启（显著位置变化）")
    }

    // MARK: - 诊断

    /// 检查各层是否真的生效。界面上那行状态要能反映真实情况，
    /// 而不是只显示一个乐观的"守护中"。
    public func diagnose() -> [String] {
        var out: [String] = []
        out.append("当前状态：\(state.text)")

        #if os(iOS)
        // 同 beginBackgroundTask：`UIApplication.shared` 必须主线程访问。
        // diagnose() 会被 1 Hz 的 UI 定时器调用，正常在主线程；
        // 但要有保护，否则某次后台回调顺手调一下就崩。
        if Thread.isMainThread {
            let bg = UIApplication.shared.backgroundTimeRemaining
            if bg.isFinite && bg < 100000 {
                out.append(String(format: "剩余后台时间：%.0f 秒", bg))
            } else {
                out.append("剩余后台时间：无限（entitlement 生效）")
            }
        }
        out.append("位置授权：\(Self.describeAuth(locationManager?.authorizationStatus ?? .notDetermined))")
        #endif

        out.append("被唤醒次数：\(recoverCount)")
        if let t = lastWakeAt {
            let f = DateFormatter()
            f.dateFormat = "HH:mm:ss"
            out.append("最近唤醒：\(f.string(from: t))")
        }
        return out
    }

    /// 检查 jetsam / 后台 task 等私有 entitlement 是否被系统接受。
    private func diagnoseEntitlements() {
        #if os(iOS)
        guard Thread.isMainThread else {
            DispatchQueue.main.async { [weak self] in self?.diagnoseEntitlements() }
            return
        }
        let bg = UIApplication.shared.backgroundTimeRemaining
        if bg.isFinite && bg < 100000 {
            log(String(format: "后台时间受限：约 %.0f 秒（私有 entitlement 未生效，靠 bluetooth-central 兜底）", bg))
        } else {
            log("后台时间不受限：私有 entitlement 已生效")
        }
        #endif
    }

    private static func describeAuth(_ st: CLAuthorizationStatus) -> String {
        switch st {
        case .notDetermined: return "未决定"
        case .restricted: return "受限"
        case .denied: return "已拒绝"
        // authorizedAlways / authorizedWhenInUse 在 macOS 上标了 unavailable，
        // 而这个文件会被 SwiftPM 在 macOS 上编译（跑单测），必须用 os(iOS) 守卫。
        // 用 canImport(UIKit) 会踩坑：macOS 上 canImport 为真但枚举值不可用。
        #if os(iOS)
        case .authorizedAlways: return "始终允许"
        case .authorizedWhenInUse: return "使用期间"
        #else
        case .authorizedAlways: return "已授权"
        #endif
        @unknown default: return "未知"
        }
    }
}

// MARK: - CLLocationManagerDelegate

extension BackgroundKeeper: CLLocationManagerDelegate {

    public func locationManager(_ manager: CLLocationManager,
                                didUpdateLocations locations: [CLLocation]) {
        // 位置变化 = 一次免费的唤醒。这里不做业务，只用来续命。
        notifyRecovered()
    }

    public func locationManager(_ manager: CLLocationManager,
                                didChangeAuthorization status: CLAuthorizationStatus) {
        log("定位授权变化：\(Self.describeAuth(status))")
        // 同 describeAuth：authorizedWhenInUse 在 macOS 上不可用，
        // 而本文件要被 macOS 编译，必须守卫。
        var granted = false
        #if os(iOS)
        granted = (status == .authorizedAlways || status == .authorizedWhenInUse)
        #else
        granted = (status == .authorizedAlways)
        #endif
        if granted {
            manager.startMonitoringSignificantLocationChanges()
        }
    }

    public func locationManager(_ manager: CLLocationManager,
                                didFailWithError error: Error) {
        // 定位失败不影响蓝牙主链路，只记一笔
        log("定位失败：\(error.localizedDescription)")
    }
}
