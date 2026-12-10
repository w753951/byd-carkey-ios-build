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
import CoreLocation
import SwiftUI
import BydCarKey

/// 一条日志。
struct LogLine: Identifiable, Equatable {
    let id = UUID()
    let at: Date
    let text: String

    /// 时分秒。DateFormatter 创建很贵，必须复用同一个实例。
    private static let fmt: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    var stamp: String { LogLine.fmt.string(from: at) }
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
    /// 最近一次判定结果（结构体），供蓝牙页顶部卡片使用。
    @Published private(set) var lastVerdict: Verdict?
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
        reloadAuthorization()
        refreshLocationAuthorization()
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
            lastVerdict = v
        case .action(let a):
            latestAction = a.title
            appendLog("已执行动作：\(a.title)")
        case .chainStep(let step):
            appendLog("链式步骤：\(step.title) \(step.ok ? "成功" : "失败") · \(step.note)")
        case .carState(let text):
            setIfChanged(\.carSummary, text)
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

    /// 启动/停止采集。
    ///
    /// 关键修正：原实现无条件把 running 置 true，但 session.start() 在
    /// 凭证缺失/总开关关闭时会静默失败并提前 return —— 于是界面显示
    /// 红色「停止采集」，实际什么都没在采。现在按真实返回值更新状态，
    /// 失败时明确告诉用户缺什么。
    func toggleRunning() {
        if running {
            session.stop()
            running = false
            lastStartError = nil
            appendLog("采集已停止")
        } else {
            let ok = session.start()
            running = ok
            if ok {
                lastStartError = nil
                appendLog("采集已启动")
            } else {
                let why = session.lastStartFailure ?? "未知原因"
                lastStartError = why
                appendLog("采集未能启动：\(why)")
            }
        }
        refreshSnapshot()
    }

    /// 最近一次启动失败的原因（界面用来提示缺什么）。
    @Published private(set) var lastStartError: String?

    func perform(_ action: BydKeyCodes.Action) {
        // 蓝牙优先且蓝牙在线 → 走本地；否则回落厂家云端。
        // Android 点「寻车/启动/熄火锁车」时其实走的是云端（WatchCloud），
        // 本地 BLE 只是「已连接时更快」的快路径。
        let preferBLE = config.keyMode == BleTuneConfig.modeBle
        if preferBLE && session.engine.state.isLive {
            session.perform(action)
            appendLog("[动作] \(action.title) → 蓝牙")
            return
        }
        guard let cmd = BydWatchCommandType.from(action) else {
            session.perform(action)
            appendLog("[动作] \(action.title) → 蓝牙（无云端映射）")
            return
        }
        guard session.cloudReady else {
            appendLog("⚠ 云端不可用（缺 watchImei/encryToken/VIN），只能走蓝牙")
            session.perform(action)
            return
        }
        appendLog("[动作] \(action.title) → 厂家云端 \(cmd.rawValue)")
        session.performCloud(cmd) { [weak self] r in
            DispatchQueue.main.async {
                switch r {
                case .success(let d):
                    self?.appendLog("✓ \(action.title) 云端已受理 \(BydWatchCloudControl.briefResult(d))")
                case .failure(let e):
                    self?.appendLog("✗ \(action.title) 云端失败：\(e)")
                }
            }
        }
    }

    // MARK: - 熄火锁车（链式）

    /// 「熄火锁车」一键链：熄火 → 锁车 → 关车窗。
    ///
    /// Android 侧这个按钮不是单发一条指令，而是按顺序下发三条并在中间留出
    /// 车机执行余量。iOS 侧同样必须串行 —— 三条指令并发到云端，服务端会
    /// 按 requestSerial 排序但不保证执行顺序，锁车可能抢在熄火前面，
    /// 结果就是「锁了车但发动机还开着」。
    ///
    /// 日志首行固定为 `熄火锁车：熄火 → 锁车 → 关车窗，已开始`，
    /// 这是需求里点名的文案，斜杠对齐别改。
    func performStallLockChain() {
        // 用 action 名而不是手写 commandType：
        // smali `WatchCloud.CMD_TYPE` 里 `off` 和 `ac_off` 都指向 CLOSEAIR
        // （`off` 分支直接复用 v4 寄存器），这里必须走 `off` 这条语义。
        let steps: [(String, String)] = [
            ("熄火", "off"),
            ("锁车", "lock"),
            ("关车窗", "windows"),
        ]
        appendLog("熄火锁车：熄火 → 锁车 → 关车窗，已开始")
        chainRunning = true

        // 蓝牙在线且偏好蓝牙：三步都走本地。本地帧是定长写特征值，
        // 天然串行，但仍然要留间隔，否则车机会丢帧。
        let preferBLE = config.keyMode == BleTuneConfig.modeBle
        if preferBLE && session.engine.state.isLive {
            appendLog("[链] 走蓝牙串行下发")
            runChainBLE(steps: steps, index: 0)
            return
        }

        guard session.cloudReady else {
            appendLog("⚠ 云端不可用（缺 watchImei/encryToken/VIN），改走蓝牙")
            runChainBLE(steps: steps, index: 0)
            return
        }
        appendLog("[链] 走厂家云端串行下发")
        runChainCloud(steps: steps, index: 0)
    }

    /// 云端串行链。每步等上一次 `remoteControl` 返回再发下一步，
    /// 步间额外 400 ms —— 云端受理到车机执行有一段延迟，
    /// 连发太快服务端会把后续指令判成重复请求。
    private func runChainCloud(steps: [(String, String)], index: Int) {
        guard index < steps.count else {
            chainRunning = false
            appendLog("✓ 熄火锁车链全部下发完成")
            return
        }
        let (title, actionName) = steps[index]
        guard let cmd = BydWatchCommandType.fromAction(actionName) else {
            appendLog("⚠ \(title) 无云端映射，跳过")
            runChainCloud(steps: steps, index: index + 1)
            return
        }
        session.performCloud(cmd) { [weak self] r in
            DispatchQueue.main.async {
                guard let self = self else { return }
                switch r {
                case .success(let d):
                    self.appendLog("✓ \(title) 已受理 \(BydWatchCloudControl.briefResult(d))")
                case .failure(let e):
                    // 熄火失败就不往下锁车 —— 发动机还转着锁车毫无意义，
                    // 而且可能把车主锁在车外。
                    self.appendLog("✗ \(title) 失败：\(e)")
                    if index == 0 {
                        self.chainRunning = false
                        self.appendLog("⚠ 熄火未成功，已中止后续锁车/关窗")
                        return
                    }
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
                    self.runChainCloud(steps: steps, index: index + 1)
                }
            }
        }
    }

    /// 蓝牙串行链。本地帧无回执，只能靠固定间隔保证不丢。
    private func runChainBLE(steps: [(String, String)], index: Int) {
        guard index < steps.count else {
            chainRunning = false
            appendLog("✓ 熄火锁车链全部下发完成")
            return
        }
        let (title, actionName) = steps[index]
        let action: BydKeyCodes.Action
        switch actionName {
        case "off": action = .stall
        case "lock": action = .lock
        default: action = .windowClose
        }
        session.perform(action)
        appendLog("[链] \(title) → 蓝牙")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            self?.runChainBLE(steps: steps, index: index + 1)
        }
    }
    /// 熄火锁车链是否正在执行。用来禁用按钮，防止连点造成两条链交错下发。
    @Published private(set) var chainRunning: Bool = false

    /// 云端控车是否可用（界面用来显示提示）。
    var cloudReady: Bool { session.cloudReady }

    /// 供界面展示的云端状态刷新计数。
    @Published private(set) var cloudTick: Int = 0

    /// 凭证/云会话变更后调用，让界面重算云端徽标。
    func refreshCloudState() {
        cloudTick &+= 1
    }

    func rejudge() {
        session.rejudge(reason: "手动重新判定")
    }

    // MARK: - 日志

    /// 追加日志。
    ///
    /// 关键：不能每来一条就改 @Published logs —— 那会让日志页整表重建，
    /// RSSI 高频日志时直接把界面拖死。改为先进缓冲，最多 4 Hz 合并刷新一次。
    func appendLog(_ text: String) {
        pendingLogs.append(LogLine(at: Date(), text: text))
        if pendingLogs.count > maxLogs { pendingLogs.removeFirst(pendingLogs.count - maxLogs) }
        scheduleLogFlush()
    }

    private var pendingLogs: [LogLine] = []

    private func scheduleLogFlush() {
        guard !pendingFlush else { return }
        pendingFlush = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.25) { [weak self] in
            guard let self = self else { return }
            self.pendingFlush = false
            guard !self.pendingLogs.isEmpty else { return }
            var merged = self.logs
            merged.append(contentsOf: self.pendingLogs)
            self.pendingLogs.removeAll(keepingCapacity: true)
            if merged.count > self.maxLogs { merged.removeFirst(merged.count - self.maxLogs) }
            self.logs = merged
        }
    }

    func clearLogs() {
        pendingLogs.removeAll(keepingCapacity: true)
        logs = []
    }

    // MARK: - 快照

    /// 从会话的 CarStates 生成一行人类可读摘要。
    private func refreshSnapshot() {
        let now = ProcessInfo.processInfo.systemUptime
        let states = session.states

        // 判定器里存的是经 EMA/中值/离群过滤后的有效值，比原始广播 RSSI 稳。
        setIfChanged(\.lastRssi, session.judge.judgedValue)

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

        setIfChanged(\.carSummary, parts.joined(separator: "  "))

        // 扫描档位与采集状态也要按值判重，否则每秒都会触发重绘
        setIfChanged(\.collectStateText, computeCollectStateText())
        setIfChanged(\.collectStateDetail, computeCollectStateDetail())
        setIfChanged(\.authBadgeText, isAuthorized ? "已授权" : "未授权")
        setIfChanged(\.stateSummaryLine, computeStateSummaryLine())
    }

    /// 只在值真的变化时才发布，把 1 Hz 全量重绘压到几乎为零。
    private func setIfChanged<V: Equatable>(_ keyPath: ReferenceWritableKeyPath<SessionModel, V>, _ value: V) {
        if self[keyPath: keyPath] != value {
            self[keyPath: keyPath] = value
        }
    }

    private static func lockText(_ v: UInt8?) -> String {
        guard let v = v else { return "未知" }
        if v == CarStates.unknown { return "未知" }
        return v == 0 ? "已上锁" : "未上锁"
    }

    // MARK: - 蓝牙页派生状态
    //
    // 关键：这些值**不能**在 body 里现算。
    // 原实现每个属性都现读 Keychain / 现调 CarStates，body 每秒重算一次，
    // 就是卡顿与闪烁的根源。改为：
    //   · 缓存值用 @Published 存；
    //   · 只在 refreshSnapshot() 里更新，并逐项判重；
    //   · 界面直接读缓存。

    /// 顶部授权胶囊文案。
    @Published private(set) var authBadgeText: String = "未授权"
    /// 采集状态短文案（未采集/采集中/已暂停）。
    @Published private(set) var collectStateText: String = "未采集"
    /// 采集状态详细说明。
    @Published private(set) var collectStateDetail: String = ""
    /// 一行状态摘要。
    @Published private(set) var stateSummaryLine: String = ""

    /// 总开关（缓存，避免 body 里回 Keychain）。
    @Published private(set) var keySwitchOn: Bool = true
    /// 是否已授权（总开关 + 凭证齐备）。
    @Published private(set) var isAuthorized: Bool = false

    /// 采集状态圆点颜色。
    var collectDotColor: Color {
        if !isAuthorized || !running { return .gray }
        return collectStateText == "采集中" ? .green : .orange
    }

    /// 顶部三项指标文案。
    var verdictKindText: String {
        guard let v = lastVerdict else { return "—" }
        switch v.kind {
        case .none: return "无动作"
        case .near: return "近场"
        case .away: return "远场"
        case .blocked: return "已阻断"
        }
    }

    var judgedText: String {
        guard let r = lastRssi else { return "-- dBm" }
        return "\(r) dBm"
    }

    // MARK: 车辆页展示用的派生文案

    /// 车辆标题：优先用户起的名字，否则用默认名。
    var vehicleTitle: String {
        let n = UserDefaults.standard.string(forKey: "user.carName") ?? ""
        return n.isEmpty ? "我的比亚迪" : n
    }

    var lockStateText: String {
        guard let v = session.states.lockedFresh(now: ProcessInfo.processInfo.systemUptime) else { return "未知" }
        if v == CarStates.unknown { return "未知" }
        return v == 0 ? "已上锁" : "未上锁"
    }

    var powerStateText: String {
        guard let v = session.states.powered(now: ProcessInfo.processInfo.systemUptime) else { return "未知" }
        return v ? "ON" : "OFF"
    }

    var doorStateText: String {
        guard let v = session.states.driverDoorOpen(now: ProcessInfo.processInfo.systemUptime) else { return "未知" }
        return v ? "开" : "关"
    }
    // MARK: 计算（只在 refreshSnapshot 里调）

    private func computeCollectStateText() -> String {
        if !isAuthorized { return "未采集 · 未授权" }
        if !running { return "未采集 · 未启动" }
        let now = ProcessInfo.processInfo.systemUptime
        let text = session.guardEngine.conclusionText(now: now)
        return text.hasPrefix("采集中") ? "采集中" : text
    }

    private func computeCollectStateDetail() -> String {
        let now = ProcessInfo.processInfo.systemUptime
        var lines: [String] = []
        lines.append(session.guardEngine.conclusionText(now: now))

        switch session.guardEngine.suppressionReason(now: now) {
        case .none:
            break
        case .workPause(let ms):
            lines.append("上班时间暂停中，剩余 \(Int(ms / 1000)) 秒")
        case .still:
            lines.append("手机静止，已停采省电")
        case .wifi:
            lines.append("已连接指定 WiFi，已停采省电")
        }

        lines.append("扫描档：\(scanModeText)")
        if let r = lastRssi {
            let enter = session.judge.enterThreshold(now: now)
            let exit = session.judge.exitThreshold(now: now)
            lines.append("判定值 \(r) dBm（进入 \(enter) / 离开 \(exit)）")
        } else {
            // 采集中但一直没有 RSSI —— 这是最常见的「采集没反应」。
            // 明确区分三种原因，不然用户只能猜是蓝牙坏了还是没走近。
            if running {
                lines.append("尚未收到车机信号。可能原因：\n"
                             + "· 距离太远（先在车旁 2 米内）\n"
                             + "· 车机蓝牙已休眠（拉一下门把手/按一下钥匙唤醒）\n"
                             + "· 车机未广播 BYD 服务（见消息页 [扫描] 日志）")
            } else {
                lines.append("尚未收到 RSSI 采样")
            }
        }
        return lines.joined(separator: "\n")
    }

    private func computeStateSummaryLine() -> String {
        let unlock = lastVerdict == nil ? "·" : "✓"
        let lock = latestAction.isEmpty ? "·" : "✓"
        let key = isAuthorized ? "✓" : "✗"
        return "钥匙\(key) 授权\(key) 解锁\(unlock) 锁车\(lock) · \(collectStateText)"
    }

    /// 定时器驱动。内部逐项判重，值没变就不触发任何重绘。
    func tick() {
        refreshSnapshot()
        refreshLocationAuthorization()
        refreshKeepAlive()
    }

    /// 进页面时立刻算一次。
    func refreshNow() {
        reloadAuthorization()
        refreshLocationAuthorization()
        refreshSnapshot()
    }

    /// 重新读取授权态（写凭证后必须调一次）。
    func reloadAuthorization() {
        keySwitchOn = store.enabled
        isAuthorized = store.enabled && store.key() != nil
        authBadgeText = isAuthorized ? "已授权" : "未授权"
        let bt = store.mac()
        if boundTarget != bt { boundTarget = bt }
        refreshSnapshot()
    }

    // MARK: - 操作

    /// 总开关。关闭时顺带停会话，否则扫描还在跑。
    func setKeySwitch(_ on: Bool) {
        store.enabled = on
        keySwitchOn = on
        if !on && running {
            session.stop()
            running = false
            appendLog("总开关关闭，已停止采集")
        }
        appendLog(on ? "总开关已打开" : "总开关已关闭")
        reloadAuthorization()
    }

    /// 控制模式：蓝牙优先 / 仅云端。
    func setControlMode(ble: Bool) {
        config.setKeyMode(ble ? BleTuneConfig.modeBle : BleTuneConfig.modeCloud)
        appendLog(ble ? "控制模式：蓝牙优先" : "控制模式：仅云端")
        // 只改这一个值，不必整页重算
        setIfChanged(\.configVersion, configVersion &+ 1)
    }

    /// 配置变更计数：界面靠它感知设置页的改动，而不必每秒重读。
    @Published private(set) var configVersion: Int = 0

    /// 直接写单个布尔参数（来自蓝牙页开关）。
    func setTuneBool(_ key: String, _ on: Bool) {
        config.set(key, on ? "1" : "0")
        configVersion &+= 1
        refreshSnapshot()
    }

    // MARK: - 后台保活

    /// 保活层状态文案。
    @Published private(set) var keepAliveText: String = "未启动"
    /// 保活诊断信息（展开看具体哪层在工作）。
    @Published private(set) var keepAliveDiag: [String] = []

    /// 启用/关闭后台保活。
    func setKeepAlive(_ on: Bool) {
        let k = session.keeper
        if on {
            k.onState = { [weak self] st in
                DispatchQueue.main.async { self?.keepAliveText = st.text }
            }
            // 保活层自己的日志必须转进主日志流，否则出问题时
            // 用户只能看到「未启动」，看不到为什么 —— 这正是之前
            // 点开关闪退却查不出线索的原因。
            k.onLog = { [weak self] line in
                self?.appendLog(line)
            }
            k.start()
            appendLog("后台保活已启用")
        } else {
            k.stop()
            k.onLog = nil
            appendLog("后台保活已关闭")
        }
        refreshKeepAlive()
    }

    /// 刷新保活状态与诊断。
    func refreshKeepAlive() {
        let k = session.keeper
        let t = k.state.text
        if keepAliveText != t { keepAliveText = t }
        let d = k.diagnose()
        if keepAliveDiag != d { keepAliveDiag = d }
    }

    var keepAliveOn: Bool { session.keeper.enabled }
    // MARK: - 扫描与绑定（「添加车辆」用）

    /// 已绑定的目标车辆名（空表示未绑定）。
    @Published private(set) var boundTarget: String = ""
    /// 扫描中标记。
    @Published private(set) var discovering = false

    /// 开始裸扫描，把发现到的设备回调出去。
    /// 这条路径不需要凭证，也不需要云端 —— 纯 CoreBluetooth。
    func beginDiscovery(_ onDevice: @escaping (DiscoveredDevice) -> Void) {
        guard !discovering else { return }
        discovering = true
        session.onDiscoverDevice = { dev in
            DispatchQueue.main.async { onDevice(dev) }
        }
        session.startDiscovery()
        appendLog("开始搜索周边蓝牙设备")
    }

    func endDiscovery() {
        guard discovering else { return }
        discovering = false
        session.onDiscoverDevice = nil
        session.stopDiscovery()
        appendLog("已停止搜索")
    }

    /// 绑定目标车辆。
    func bindTarget(_ dev: DiscoveredDevice) {
        session.bindTarget(dev)
        boundTarget = dev.name ?? dev.id.uuidString
        appendLog("已绑定车辆：\(boundTarget)")
        refreshSnapshot()
    }

    /// 主动试连一次（验证绑定是否有效）。
    func connectBound() {
        session.connectBoundTarget()
        appendLog("正在连接已绑定车辆…")
    }
    // MARK: - 扫码授权落库

    /// 把扫码授权拿到的凭证写入本机。
    /// 写完立刻重算授权态，界面上「未授权」会马上变成「已授权」。
    func saveQrCredential(dkHex: String, mac: String, vin: String) {
        store.setMode(.dk)
        store.setDkHex(dkHex.trimmingCharacters(in: .whitespacesAndNewlines))
        if !mac.isEmpty { store.setMac(mac) }
        if !vin.isEmpty { store.setVin(vin) }
        // 授权后默认打开总开关
        store.enabled = true
        reloadAuthorization()
        appendLog("扫码授权完成，已切换到新协议（DK）")
        if store.key() == nil {
            appendLog("警告：凭证校验未通过，请检查 DK 是否为 32 位十六进制")
        }
    }

    // MARK: - 定位

    private let locationManager = CLLocationManager()
    /// 定位授权（缓存，避免 body 里 new 一个 CLLocationManager）。
    @Published private(set) var locationAuthorized: Bool = true

    func refreshLocationAuthorization() {
        let st = locationManager.authorizationStatus
        let ok = (st == .authorizedWhenInUse || st == .authorizedAlways)
        if locationAuthorized != ok { locationAuthorized = ok }
    }

    /// 跳到本 App 的系统设置页。
    func openLocationSettings() {
        appendLog("请到 设置 → 隐私 → 定位服务 打开本 App 的定位权限")
        #if os(iOS)
        if let url = URL(string: UIApplication.openSettingsURLString) {
            UIApplication.shared.open(url, options: [:], completionHandler: nil)
        }
        #endif
    }
}
