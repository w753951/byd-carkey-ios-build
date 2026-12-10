//
//  SessionModel.swift
//  BydCarKeyApp
//
//  SwiftUI 与 CarKeySession 之间的唯一桥接层。
//
//  设计要点：
//  - 所有 UI 可观察状态用 @Published 暴露，Session 的回调统一归约到这里；
//  - 日志走环形缓冲，避免长时间运行把内存吃满（Android 侧是列表 + 上限）；
//  - 不在 UI 线程做协议运算：会话内部已自行调度，这里只做转发。
//

import Foundation
import Combine
import BydCarKey

/// 一条日志。
struct LogLine: Identifiable, Equatable {
    let id = UUID()
    let at: Date
    let text: String

    /// 时分秒，够用且不占宽度。
    var stamp: String {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f.string(from: at)
    }
}

/// SwiftUI 与 CarKeySession 之间的桥接层。
///
/// 刻意不加 @MainActor：会话回调来自蓝牙队列，标注 actor 会让所有
/// 跨队列调用点都要 await，反而更容易在 Swift 5 语言模式下报隔离错误。
/// 这里统一用 DispatchQueue.main.async 切线程，语义清晰且没有版本陷阱。
final class SessionModel: ObservableObject {

    // MARK: - 会话

    /// 会话实例。App 全生命周期唯一。
    let session = CarKeySession()
    /// 配置读写（与会话共享同一份 UserDefaults 域）。
    var config: BleTuneConfig { session.config }
    /// 凭证存储。
    var store: CarKeyStore { session.store }

    // MARK: - 可观察状态

    @Published private(set) var running = false
    @Published private(set) var linkText = "空闲"
    @Published private(set) var engineText = "未连接"
    @Published private(set) var scanModeText = "—"
    @Published private(set) var verdict = ""
    @Published private(set) var lastRssi: Int?
    @Published private(set) var latestAction = ""
    @Published private(set) var logs: [LogLine] = []

    /// 车辆状态摘要，由会话的 CarStates 快照生成。
    @Published private(set) var carSummary = "尚未收到车况帧"

    /// 日志上限。500 条足够观察一次完整握手。
    private let maxLogs = 500
    /// 日志批量刷新节流：高频 RSSI 日志太多，逐条刷新会卡 UI。
    private var pendingFlush = false

    // MARK: - 生命周期

    /// 首次出现时装配回调。重复调用无副作用。
    func bootstrap() {
        guard !bootstrapped else { return }
        bootstrapped = true

        session.onEvent = { [weak self] event in
            guard let self = self else { return }
            // 会话可能在任意线程回调，统一切回主线程再改 @Published
            DispatchQueue.main.async { self.reduce(event) }
        }

        session.onLog = { [weak self] msg in
            guard let self = self else { return }
            DispatchQueue.main.async { self.appendLog(msg) }
        }

        appendLog("界面已就绪")
        refreshSnapshot()
    }

    private var bootstrapped = false

    // MARK: - 事件归约

    private func reduce(_ event: SessionEvent) {
        switch event {
        case .link(let s):
            linkText = s.description
        case .engine(let s):
            engineText = s.description
        case .scanMode(let m):
            scanModeText = m.title
        case .verdict(let v):
            verdict = Self.describe(v)
        case .action(let a):
            latestAction = a.title
            appendLog("已执行动作：\(a.title)")
        case .chainStep(let step):
            appendLog("链式步骤：\(step.title) \(step.ok ? "成功" : "失败") · \(step.note)")
        case .carState(let text):
            carSummary = text
        case .log(let text):
            appendLog(text)
        }
        refreshSnapshot()
    }

    /// Verdict 是结构体（kind / rssi / reason / at），直接渲染关键字段。
    private static func describe(_ v: Verdict) -> String {
        let kind: String
        switch v.kind {
        case .none: kind = "无动作"
        case .near: kind = "近场解锁"
        case .away: kind = "远离上锁"
        case .blocked(let why): kind = "阻断(\(why))"
        }
        return "\(kind) · rssi=\(v.rssi) · \(v.reason)"
    }

    // MARK: - 操作

    func toggleRunning() {
        if running {
            session.stop()
            running = false
            appendLog("自动化已停止")
        } else {
            session.start()
            running = true
            appendLog("自动化已启动")
        }
        refreshSnapshot()
    }

    func perform(_ action: BydKeyCodes.Action) {
        session.perform(action)
    }

    func rejudge() {
        session.rejudge(reason: "手动重新判定")
    }

    // MARK: - 日志

    func appendLog(_ text: String) {
        logs.append(LogLine(at: Date(), text: text))
        if logs.count > maxLogs {
            logs.removeFirst(logs.count - maxLogs)
        }
    }

    func clearLogs() {
        logs.removeAll(keepingCapacity: true)
    }

    // MARK: - 快照

    /// 从会话的 CarStates 生成一行人类可读摘要。
    private func refreshSnapshot() {
        let now = ProcessInfo.processInfo.systemUptime
        let states = session.states

        // 判定器里存的是经 EMA/中值/离群过滤后的有效值，比原始广播 RSSI 稳。
        lastRssi = session.judge.judgedValue

        var parts: [String] = []
        parts.append("锁：\(Self.lockText(states.lockedFresh(now: now)))")

        if let powered = states.powered(now: now) {
            parts.append("电源：\(powered ? "ON" : "OFF")")
        }
        if let engine = states.engineOn(now: now) {
            parts.append("引擎：\(engine ? "运行" : "停止")")
        }
        if let brake = states.brakeDown(now: now) {
            parts.append("刹车：\(brake ? "踩下" : "松开")")
        }
        if let door = states.driverDoorOpen(now: now) {
            parts.append("主驾门：\(door ? "开" : "关")")
        }

        let doors = states.doorsDescription(now: now)
        if !doors.isEmpty {
            parts.append(doors)
        }

        carSummary = parts.joined(separator: "  ")
    }

    private static func lockText(_ v: UInt8?) -> String {
        guard let v = v else { return "未知" }
        if v == CarStates.unknown { return "未知" }
        return v == 0 ? "已上锁" : "未上锁"
    }
}
