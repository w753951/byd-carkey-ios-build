//
//  CarKeySession.swift
//  BydCarKey
//
//  统一门面：把链路、引擎、扫描调度、判定机、车辆状态串成一条可用流程。
//
//  典型用法：
//  ```swift
//  let session = CarKeySession()
//  session.onLog = { print($0) }
//  session.start()
//  ```
//
//  === 数据流（严格按 spec_guard.md 的分工）===
//  ```
//  BydBleLink --扫描帧--> BleAutoGuard.onFrame(rssi:)
//                              |
//                              +--> BleAutoJudge.onSample(rssi:)   ← 平滑 + 判定都在这
//                              |        |
//                              |        +--> onVerdict  界面展示
//                              |        +--> onAction   → BydKeyEngine.perform
//                              |
//                              +--> history（波形）
//
//  BydBleLink --通知帧--> BydKeyEngine.handleNotify --> CarStates.feed
//  BleAutoGuard --onConnectRequest--> session 用缓存的 UUID 发起连接
//  BleAutoGuard --scanControl--> session 启停 BydBleLink 扫描
//  ```
//

import Foundation

/// 会话对外事件。
public enum SessionEvent {
    /// 链路状态。
    case link(LinkState)
    /// 引擎状态。
    case engine(EngineState)
    /// 判定结论。
    case verdict(Verdict)
    /// 已发出动作。
    case action(BydKeyCodes.Action)
    /// 链式步骤。
    case chainStep(ChainStepResult)
    /// 车辆状态变化描述。
    case carState(String)
    /// 扫描档位。
    case scanMode(ScanMode)
    /// 日志。
    case log(String)
}

/// 车钥匙会话门面。
public final class CarKeySession {

    // MARK: - 组成

    public let config: BleTuneConfig
    public let store: CarKeyStore
    public let link: BydBleLink
    public let guardEngine: BleAutoGuard
    public let judge: BleAutoJudge
    public let engine: BydKeyEngine
    public let states: CarStates
    /// 后台保活。会话负责把链路状态同步给它。
    public let keeper = BackgroundKeeper()

    // MARK: - 状态

    /// 是否已启动。
    public private(set) var running = false
    /// 口袋检测。
    private let pocket = PocketDetector.shared
    /// 已缓存的设备 UUID（iOS 无 MAC，只能用 `CBPeripheral.identifier`）。
    private var cachedPeripheralID: UUID?
    /// 已忽略的非目标 BLE 设备计数（诊断用，低频打印）。
    private var nonTargetSightings = 0
    /// 链路超时定时器。
    private var connectTimeoutTimer: Timer?
    /// 上一次链路是否可用（用于识别断开沿）。
    private var wasLive = false
    /// 断链补锁定时器。
    private var catchUpTimer: Timer?

    // MARK: - 回调

    public var onEvent: ((SessionEvent) -> Void)?
    /// 发现蓝牙设备（扫描页用）。
    public var onDiscoverDevice: ((DiscoveredDevice) -> Void)?
    /// 直接拿日志。
    public var onLog: ((String) -> Void)? {
        didSet {
            Diag.sink = { [weak self] msg in
                self?.onLog?(msg)
                self?.onEvent?(.log(msg))
            }
        }
    }

    // MARK: - 初始化

    public init(
        config: BleTuneConfig = BleTuneConfig(),
        store: CarKeyStore = CarKeyStore()
    ) {
        self.config = config
        self.store = store
        self.link = BydBleLink()
        self.guardEngine = BleAutoGuard(config: config)
        // 车况缓存必须三方共享：引擎写入，Judge 读门/锁/挡位，Session 对外快照。
        let sharedStates = CarStates()
        self.states = sharedStates
        self.engine = BydKeyEngine(link: link, config: config,
                                   store: store, states: sharedStates)
        self.judge = BleAutoJudge(config: config, guardEngine: guardEngine,
                                  states: sharedStates)

        guardEngine.judge = judge
        guardEngine.targetMac = store.mac()
        wire()
    }

    private func wire() {
        // ===== 链路（Session 是唯一持有者，事件再转发给引擎） =====
        link.onStateChange = { [weak self] s in
            guard let self = self else { return }
            // 链路状态同步给保活层：已连接时后台优先级最高
            if case .ready = s { self.keeper.notifyLinkConnected() }
            if case .idle = s { self.keeper.notifyLinkDisconnected() }
            self.onEvent?(.link(s))
            // 引擎要跟踪链路相位来做握手/重连判定
            self.engine.onLinkPhase(s)
            let live = s.isReady
            let busy: Bool
            switch s {
            case .connecting, .discoveringServices, .discoveringCharacteristics, .subscribing:
                busy = true
            default:
                busy = false
            }
            self.guardEngine.onLinkPhaseChanged(
                live: live, busy: busy, now: self.now()
            )
            if !live && !busy {
                self.cancelConnectTimeout()
            }
            // 断链延时补锁（spec §6.5）
            if !live && !busy && self.wasLive {
                self.scheduleCatchUpLock()
            }
            self.wasLive = live
        }

        link.onRssi = { [weak self] rssi in
            guard let self = self else { return }
            // 引擎自己也在轮询 RSSI；这里保证引擎的会话级记录被更新
            self.engine.onLinkRssi(rssi)
            self.feedRssi(rssi)
        }

        link.onDiscover = { [weak self] dev in
            guard let self = self else { return }
            // === 关键过滤：只把「本车」的广播喂进判定流水线 ===
            //
            // 原来这里无条件 `feedRssi(dev.rssi)` —— 附近任何一个 BLE 设备
            // （耳机、手环、别人手机、iPad）的 RSSI 都会被当成车机信号，
            // 于是「判定值」永远在跳，走近车也不会正确地翻到「近」。
            //
            // iOS 的 CoreBluetooth **不暴露外设 MAC 地址**（隐私设计），
            // 所以不能按 MAC 匹配。可行的判据只有两个：
            //   1) 广播里带 BYD 私有服务 UUID —— 最可靠
            //   2) 设备名匹配 —— 兜底
            //
            // 两者都不满足的设备一律丢弃，不进判定、不更新 RSSI 历史。
            let isByd = dev.hasBydService
            let nameOK: Bool = {
                guard let n = dev.name, !n.isEmpty else { return false }
                let u = n.uppercased()
                return u.contains("BYD") || u.contains("QIN") || u.contains("DI")
            }()

            if isByd || nameOK {
                // 记住目标设备 UUID（同一外设的 identifier 在本机稳定）
                if self.cachedPeripheralID == nil {
                    self.cachedPeripheralID = dev.id
                    Diag.log("[扫描] 锁定目标：\(dev.name ?? "未命名") rssi=\(dev.rssi)"
                             + "\(isByd ? "（含 BYD 服务）" : "（按名称匹配）")")
                }
                self.feedRssi(dev.rssi)
            } else {
                // 非目标设备：只做低频诊断，避免刷屏
                self.nonTargetSightings += 1
                if self.nonTargetSightings % 20 == 1 {
                    Diag.log("[扫描] 已忽略 \(self.nonTargetSightings) 个非车机设备"
                             + "（示例：\(dev.name ?? "未命名") rssi=\(dev.rssi)，"
                             + "无 BYD 服务）")
                }
            }
            // 上抛给界面：扫描页需要设备列表才能让用户挑车
            self.onDiscoverDevice?(dev)
        }

        // 收包必须交给引擎：它是唯一的协议解析者
        link.onNotify = { [weak self] bytes in
            self?.engine.onNotify(bytes)
        }

        link.onReady = { [weak self] _, _ in
            self?.engine.onLinkReady()
        }

        link.onError = { msg in
            Diag.log("[链路] 错误：\(msg)")
        }

        // ===== 扫描调度 =====
        guardEngine.scanControl = { [weak self] start in
            guard let self = self else { return }
            if start {
                self.link.startScan(withServiceFilter: !self.guardEngine.isFilterFallbackDone)
            } else {
                self.link.stopScan()
            }
        }

        guardEngine.onConnectRequest = { [weak self] _, timeout in
            guard let self = self else { return }
            guard let id = self.cachedPeripheralID else {
                Diag.log("[建连] 尚未发现目标设备，暂不建连")
                return
            }
            self.link.connect(id)
            self.startConnectTimeout(seconds: timeout)
        }
        guardEngine.onModeChange = { [weak self] mode in
            self?.onEvent?(.scanMode(mode))
        }

        guardEngine.onConclusion = { [weak self] text in
            self?.onEvent?(.carState(text))
        }

        // ===== 引擎 =====
        engine.onStateChange = { [weak self] s in
            self?.onEvent?(.engine(s))
        }

        // 连接态 RSSI 来自引擎的轮询（iOS 已连接后没有广播，只能主动读）
        engine.onRssiSample = { [weak self] rssi, at in
            guard let self = self else { return }
            self.feedRssi(rssi, at: at)
        }

        // 引擎判定链路丢失 → 交给雷达做断链补锁
        engine.onLinkLost = { [weak self] status in
            guard let self = self else { return }
            Diag.log("[会话] 引擎报告链路丢失 status=\(status)，触发断链补锁")
            self.wasLive = true   // 让下一轮 idle 回调进入补锁分支
        }

        engine.onAuthResult = { [weak self] ok in
            guard let self = self else { return }
            if ok {
                Diag.log("[会话] 数字钥匙认证通过，蓝牙直控可用")
            } else {
                Diag.log("[会话] 数字钥匙认证失败")
            }
        }

        // 引擎重连需要 UUID，只有 Session 的扫描缓存知道
        engine.requestReconnect = { [weak self] in
            guard let self = self, let id = self.cachedPeripheralID else { return false }
            self.link.connect(id)
            self.startConnectTimeout(seconds: BleAutoGuard.Const.connectTimeoutLaterMs)
            return true
        }

        // 引擎 RSSI 轮询需要知道当前是否处于近场/省电模式
        engine.wantFastRssi = { [weak self] in
            guard let self = self else { return false }
            return self.guardEngine.wantFastRssi(now: self.now())
        }
        engine.slowRssi = { [weak self] in
            guard let self = self else { return false }
            return !self.guardEngine.wantFastRssi(now: self.now())
        }
        engine.reconnectAllowed = { [weak self] in
            self?.guardEngine.reconnectAllowed() ?? false
        }

        // ===== 判定 =====
        judge.onVerdict = { [weak self] v in
            self?.onEvent?(.verdict(v))
        }

        judge.onAction = { [weak self] action in
            guard let self = self else { return }
            self.onEvent?(.action(action))
            self.engine.perform(action)
        }

        judge.onChainStep = { [weak self] step in
            self?.onEvent?(.chainStep(step))
        }

        judge.isAuthorized = { [weak self] in
            self?.store.enabled ?? false
        }

        judge.isKeySwitchOn = { [weak self] in
            self?.store.enabled ?? false
        }

        guardEngine.isAuthorized = { [weak self] in
            self?.store.enabled ?? false
        }

        guardEngine.isKeySwitchOn = { [weak self] in
            self?.store.enabled ?? false
        }

        guardEngine.isCredentialReady = { [weak self] in
            self?.store.credential() != nil
        }

        // ===== 口袋 =====
        pocket.onFlip = { [weak self] inPocket in
            guard let self = self else { return }
            self.guardEngine.distanceEngineRef.onPocketFlip(
                inPocket: inPocket, now: self.now()
            )
        }
    }

    // MARK: - 启停

    /// 启动会话。
    ///
    /// 依次：检查总开关 → 加载凭证 → 检查临时停车 → 激活蓝牙 → 启动扫描调度。
    /// - Returns: 是否真的启动了。返回 false 时 lastStartFailure 给出原因。
    @discardableResult
    public func start() -> Bool {
        if running { return true }

        guard store.enabled else {
            lastStartFailure = "总开关已关闭"
            Diag.log("[会话] 车钥匙总开关已关闭")
            return false
        }
        guard let cred = store.credential() else {
            lastStartFailure = "凭证不完整（需先填 DK 或老协议 uid+密码）"
            Diag.log("[会话] 凭证不完整，无法启动：\n\(store.describe())")
            return false
        }
        guard !store.tempParkActive(now: Date().timeIntervalSince1970) else {
            lastStartFailure = "临时停车生效中"
            Diag.log("[会话] 临时停车生效中，暂停自动功能")
            return false
        }
        lastStartFailure = nil

        running = true
        link.activate()
        pocket.start()

        // 抑制源同步，顺序对齐 Android `BleAutoGuard.ensure()`：
        //   StillPauseGuard.sync() → WifiPauseGuard.sync() → suppressionReason()
        // 两者都必须在 startScan() 之前完成，否则首轮扫描不会被抑制。
        StillPauseGuard.shared.sync()
        WifiPauseGuard.shared.sync()

        // 引擎先握手认证，拿到会话密钥
        engine.start(credential: cred)

        // 扫描调度接管：由 Guard 决定什么时候扫、扫多频
        guardEngine.reset()
        guardEngine.tempParkActive = false
        guardEngine.startScan()

        Diag.log("[会话] 已启动，模式=\(cred.mode.rawValue)，目标=\(guardEngine.targetMac)")

        // 启动即开保活：iOS 上不叠这一层，锁屏后很快会被降频
        keeper.onLog = { msg in Diag.log(msg) }
        keeper.start()
        return true
    }

    /// 上一次 start() 失败的原因。成功后清空。
    public private(set) var lastStartFailure: String?

    // MARK: - 扫描与绑定（供「添加车辆」流程使用）

    /// 开始裸扫描（不启动判定链，只用来列设备）。
    /// 与 start() 的区别：不需要凭证，也不跑自动逻辑。
    public func startDiscovery() {
        link.activate()
        link.allowDuplicates = true
        link.startScan(withServiceFilter: false)
        Diag.log("[扫描] 开始搜索周边蓝牙设备")
    }

    /// 停止裸扫描。
    public func stopDiscovery() {
        link.stopScan()
        Diag.log("[扫描] 停止搜索")
    }

    /// 选定目标车辆（记住 UUID），后续判定/连接都指向它。
    public func bindTarget(_ dev: DiscoveredDevice) {
        cachedPeripheralID = dev.id
        let desc = dev.name ?? dev.id.uuidString
        store.setMac(desc)
        Diag.log("[绑定] 目标车辆设为 \(desc)  rssi=\(dev.rssi)")
    }

    /// 当前绑定的目标标识（界面展示用）。
    public var boundTargetName: String {
        store.mac()
    }

    /// 主动连接当前目标（绑定后手动验证用）。
    public func connectBoundTarget() {
        guard let id = cachedPeripheralID else {
            Diag.log("[连接] 还没有绑定目标车辆")
            return
        }
        link.connect(id)
    }
    public func stop() {
        running = false
        keeper.stop()
        cancelConnectTimeout()
        catchUpTimer?.invalidate(); catchUpTimer = nil
        guardEngine.stop()
        pocket.stop()
        engine.stop()
        // 注销两个抑制源，避免离开会话后仍在轮询
        WifiPauseGuard.shared.stop()
        StillPauseGuard.shared.stop()
        judge.resetSession(reason: "会话停止")
        Diag.log("[会话] 已停止")
    }

    /// 手动执行一个动作（绕过自动判定）。
    public func perform(_ action: BydKeyCodes.Action) {
        engine.perform(action)
        // 手动锁车要置闩锁，避免自动逻辑立刻推翻
        if action == .lock {
            judge.noteManualLock(now: now())
        }
    }

    // MARK: - 云端控车

    /// 云端控车是否可用（会话齐全）。
    public var cloudReady: Bool { store.watchSession() != nil }

    /// 云端通道的一次性客户端。每次现建，避免复用陈旧 token。
    private func makeCloudClient() -> BydWatchCloudControl? {
        guard let s = store.watchSession() else { return nil }
        return BydWatchCloudControl(session: s)
    }

    /// 走厂家云端下发一条控车指令。
    ///
    /// 这是 Android 点「寻车 / 启动 / 熄火锁车」时真正走的路径：
    /// `WatchCloud.command` → `watch/control/rc/remoteControl`。
    ///
    /// 与蓝牙路径的分工：蓝牙优先模式先试本地 BLE，失败或未连接时回落云端；
    /// 仅云端模式直接走这里。
    public func performCloud(_ command: BydWatchCommandType,
                             params: String? = nil,
                             completion: ((Result<[String: Any], Error>) -> Void)? = nil) {
        guard let client = makeCloudClient() else {
            let e = BydWatchCtrlError.noSession(
                "缺 watchImei / encryToken / VIN，无法走云端")
            Diag.log("[云端] \(e)")
            completion?(.failure(e))
            return
        }
        let pwd = store.commandPwd()
        Diag.log("[云端] 下发 \(command.rawValue)"
                 + (pwd.isEmpty ? "（无 PIN）" : "（带 PIN）"))

        // 不捕获 self：把要用的东西先取成局部常量，避免 Swift 并发检查
        // 因为 CarKeySession 非 Sendable 而报警告。
        Task {
            let result: Result<[String: Any], Error>
            do {
                let r = try await client.command(command,
                                                 commandPwd: pwd,
                                                 params: params,
                                                 poll: true)
                result = .success(r)
            } catch {
                result = .failure(error)
            }
            DispatchQueue.main.async {
                switch result {
                case .success(let r):
                    Diag.log("[云端] \(command.rawValue) 已受理 "
                             + BydWatchCloudControl.briefResult(r))
                case .failure(let e):
                    Diag.log("[云端] \(command.rawValue) 失败：\(e)")
                }
                completion?(result)
            }
        }
    }

    /// 手动执行一个动作：蓝牙优先时先试本地，失败再回落云端。
    public func performAction(_ action: BydKeyCodes.Action,
                              preferBLE: Bool,
                              completion: ((String) -> Void)? = nil) {
        guard let cmd = BydWatchCommandType.from(action) else {
            perform(action)
            completion?("本地")
            return
        }
        if preferBLE && engine.state.isLive {
            perform(action)
            completion?("蓝牙")
            return
        }
        Diag.log("[动作] \(action.title) 走厂家云端")
        performCloud(cmd) { r in
            switch r {
            case .success: completion?("云端")
            case .failure: completion?("云端失败")
            }
        }
    }

    /// 立即复用最近一帧复判（例如界面切回前台）。
    public func rejudge(reason: String) {
        judge.rejudgeLast(reason: reason, now: now())
    }

    // MARK: - 生命周期事件（由宿主 App 调用）

    /// 进入前台。
    public func didBecomeActive() {
        guard running else { return }
        let t = now()
        guardEngine.onScreenOn(now: t)
        // 后台定时器会被系统合并，回到前台立刻补一次判定
        rejudge(reason: "回到前台")
    }

    /// 退到后台。
    public func didEnterBackground() {
        guard running else { return }
        guardEngine.onScreenOff(now: now())
    }

    /// 系统报告屏幕熄灭。
    public func screenDidTurnOff() {
        guardEngine.onScreenOff(now: now())
    }

    /// 系统报告屏幕点亮。
    public func screenDidTurnOn() {
        guardEngine.onScreenOn(now: now())
    }

    /// 检测到手机运动（iOS 无静止传感器的可靠替代）。
    public func motionDetected() {
        guard running else { return }
        guardEngine.injectedStill = false
        guardEngine.noteMotionWake(now: now())
    }

    /// 静止状态注入。
    public func setStill(_ still: Bool) {
        guardEngine.injectedStill = still
        if !still { guardEngine.noteStillResumed(now: now()) }
    }

    /// WiFi 暂停状态同步。
    ///
    /// `nil` 表示「交给 `WifiPauseGuard` 自己判定」—— 这是默认且推荐的方式，
    /// 与 Android 侧 `suppressionReason()` 直接调 `WifiPauseGuard.paused()` 一致。
    ///
    /// 传入具体的 `Bool` 只在测试或外部已自行判定时使用，
    /// 会覆盖守卫的内部判定。
    public func setWifiPaused(_ paused: Bool?) {
        guardEngine.injectedWifiPaused = paused
    }

    /// 同步 WiFi 守卫状态（注册/注销 + 迁移旧列表）。
    ///
    /// 对应 `BleAutoGuard.ensure()` 里对 `WifiPauseGuard.sync()` 的调用。
    public func syncWifiPause() {
        WifiPauseGuard.shared.sync()
    }

    // MARK: - 内部

    /// RSSI 统一入口。噪声过滤后交给 Guard。
    private func feedRssi(_ rssi: Int, at: TimeInterval? = nil) {
        guard rssi != 0, rssi != 127 else { return }
        guard running else { return }
        guardEngine.onFrame(rssi: rssi, at: at ?? now())
    }

    private func startConnectTimeout(seconds: TimeInterval) {
        cancelConnectTimeout()
        connectTimeoutTimer = Timer.scheduledTimer(
            withTimeInterval: max(seconds, 1), repeats: false
        ) { [weak self] _ in
            guard let self = self else { return }
            guard !self.link.state.isReady else { return }
            Diag.log("[建连] 超时 \(Int(seconds))s，断开重试")
            self.link.disconnect()
            self.guardEngine.restartScanAfterGap()
        }
    }

    private func cancelConnectTimeout() {
        connectTimeoutTimer?.invalidate(); connectTimeoutTimer = nil
    }

    /// 排定断链延时补锁。链路若在此前恢复则自动作废。
    private func scheduleCatchUpLock() {
        catchUpTimer?.invalidate()
        catchUpTimer = Timer.scheduledTimer(
            withTimeInterval: BleAutoJudge.Const.linkLostCatchUpDelayMs, repeats: false
        ) { [weak self] _ in
            guard let self = self else { return }
            guard self.running else { return }
            // 期间只要链路恢复就放弃补锁
            guard !self.link.state.isReady else {
                Diag.log("[补锁] 链路已自行恢复，放弃补锁")
                return
            }
            self.judge.catchUpLockAfterLinkLost(now: self.now())
        }
    }

    private func now() -> TimeInterval {
        ProcessInfo.processInfo.systemUptime
    }

    // MARK: - 诊断

    /// 生成一份完整诊断快照。
    public func diagnosticSnapshot() -> String {
        let t = now()
        let th = judge.thresholds(now: t)
        return """
        === 会话诊断 ===
        运行: \(running)
        链路: \(link.state.description)
        引擎: \(engine.state.description)
        档位: \(guardEngine.modeDescription(now: t))
        采集: \(guardEngine.conclusionText(now: t))
        口袋: \(pocket.strategy.rawValue) / \(guardEngine.distanceEngineRef.pocketStateDescription())
        门限: 进 \(th.enter) / 出 \(th.exit) dBm
        判定: \(judge.judgedValue.map(String.init) ?? "—")（安全区 \(judge.isInSafeZone ? "是" : "否")）
        补偿: 解锁 \(guardEngine.distanceEngineRef.unlockPocketCompDb()) / 上锁 \(guardEngine.distanceEngineRef.lockPocketCompDbValue()) dB
        样点: \(guardEngine.distanceEngineRef.sampleCount)
        车门: \(states.doorsDescription(now: t))
        座舱: \(states.cabinVerdict)

        === 凭证 ===
        \(store.describe())
        """
    }
}
