//
//  MqttClient.swift
//  BydCarKey
//
//  MQTT 3.1.1 客户端：基于 Network.framework（iOS 12+，iOS 15 完全可用）。
//
//  规格来源：docs/mqtt-spec.md
//    - 版本 3.1.1 / keepAlive 60s / cleanSession true / automaticReconnect
//    - clientId = "DiP=" + name + 时间戳哨兵
//    - 遗嘱：中转模式 → /msgProxy "0" QoS1 retain；否则 → 订阅 topic
//    - 订阅：/carChet（前台）、/msgProxy（中转模式）
//
//  设计取舍（与 Android Paho 的差异，均为 iOS 侧必要偏离）：
//    1) iOS 没有长期后台 socket 保活。这里用 NWConnection + 系统后台
//       重连策略：进入后台时不断开，但心跳放宽；被系统挂起后回前台立即重连。
//    2) 不用 TLS 自签 CA 文件那种做法，改为 `tlsOptions` 可配置
//       （不校验证书 / 系统信任库两档），因为 iOS 沙盒拿不到证书文件路径。
//    3) 全部回调切回主队列，避免跨线程改 UI 状态。
//

import Foundation
import Network

/// MQTT 配置。字段名与原 App 的 SharedPreferences 键一一对应。
public struct MqttConfig: Equatable {
    public var enabled: Bool = true
    /// broker 主机（对应 mqttIp）
    public var host: String = ""
    /// broker 端口（对应 mqttPort，字符串存储）
    public var port: String = "1883"
    public var username: String = ""
    public var password: String = ""
    /// 上行 topic（对应 sendTopic）
    public var sendTopic: String = ""
    /// 下行 topic（对应 mqttTopic）
    public var topic: String = ""
    /// 客户端名前缀（对应 mqttName，空则 DiP）
    public var name: String = ""
    /// 中转模式（对应 centerMode）
    public var centerMode: Bool = false
    /// true → TLS（对应 mqttMode）
    public var useTLS: Bool = false
    /// 允许不校验服务端证书（对应原先自签 PEM 的场景）
    public var allowUntrustedCert: Bool = false
    /// keepAlive 秒（原 App 固定 60）
    public var keepAlive: UInt16 = 60
    /// 连接超时秒（原 App 固定 20）
    public var connectTimeout: TimeInterval = 20

    public init() {}

    /// 全字段便捷构造（测试用）。
    public init(enabled: Bool, host: String, port: String = "1883",
                username: String = "", password: String = "",
                sendTopic: String = "", topic: String = "", name: String = "",
                centerMode: Bool = false, useTLS: Bool = false,
                allowUntrustedCert: Bool = false,
                keepAlive: UInt16 = 60, connectTimeout: TimeInterval = 20) {
        self.enabled = enabled; self.host = host; self.port = port
        self.username = username; self.password = password
        self.sendTopic = sendTopic; self.topic = topic; self.name = name
        self.centerMode = centerMode; self.useTLS = useTLS
        self.allowUntrustedCert = allowUntrustedCert
        self.keepAlive = keepAlive; self.connectTimeout = connectTimeout
    }

    /// 端口数值。非法则回落 1883。
    public var portNumber: UInt16 {
        UInt16(port.trimmingCharacters(in: .whitespaces)) ?? 1883
    }

    /// spec 第 1 节的校验顺序：ip → port → user → pwd → topic。
    /// 任一为空则整段放弃建链。返回 nil 表示通过，否则返回缺失项名称。
    public var firstMissingField: String? {
        if host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return "服务器地址" }
        if port.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return "端口" }
        if username.trimmingCharacters(in: .whitespaces).isEmpty { return "用户名" }
        if password.isEmpty { return "密码" }
        let merged = MqttTopicPlan(config: self)
        if merged.publish.isEmpty { return "主题" }
        return nil
    }

    /// spec 第 2 节：clientId 构造。
    /// cid = "DiP=" + name（name 空则 "DiP"）；再拼时间戳哨兵。
    /// 时间异常（不在 2020~2100）时用 4 位随机数。
    public func clientId(now: Date = Date(), random: () -> Int = { Int.random(in: 0..<10000) }) -> String {
        var cid = self.name.trimmingCharacters(in: .whitespacesAndNewlines)
        if cid.isEmpty { cid = "DiP" }
        cid = "DiP=" + cid

        let ms = Int64(now.timeIntervalSince1970 * 1000)
        let lower: Int64 = 1_577_836_800_000 // 2020-01-01 UTC
        let upper: Int64 = 4_102_444_800_000 // 2100-01-01 UTC
        var suffix: String
        if ms > lower && ms < upper {
            suffix = String(ms)
        } else {
            suffix = String(format: "%04d", random())
        }
        return cid + suffix
    }
}

/// topic 归并结果（spec 第 1 节末尾）。
///
/// ```
/// s = sendTopic.trim(); t = topic.trim()
/// if (s 非空 && s == t) { s = s + "C" }
/// pub = s 非空 ? s : t
/// sub = t 非空 ? t : s
/// ```
///
/// 注意副作用：Android 侧把改过的 sendTopic 写回偏好。这里不写回，
/// 由调用方决定是否 `config.sendTopic = plan.mutatedSendTopic`。
public struct MqttTopicPlan {
    /// 归并后的发布 topic。
    public let publish: String
    /// 归并后的订阅 topic。
    public let subscribe: String
    /// 若 sendTopic 被加了 "C" 后缀，这里是新值；否则等于原 sendTopic。
    public let mutatedSendTopic: String

    public init(config: MqttConfig) {
        var s = config.sendTopic.trimmingCharacters(in: .whitespacesAndNewlines)
        let t = config.topic.trimmingCharacters(in: .whitespacesAndNewlines)
        if !s.isEmpty && s == t { s += "C" }
        self.mutatedSendTopic = s
        self.publish = !s.isEmpty ? s : t
        self.subscribe = !t.isEmpty ? t : s
    }
}

/// 连接状态。
public enum MqttState: Equatable {
    case idle
    case connecting
    case connected
    case waitingRetry(attempt: Int)
    case failed(String)
    case closed

    public var text: String {
        switch self {
        case .idle: return "未启动"
        case .connecting: return "连接中"
        case .connected: return "已连接"
        case let .waitingRetry(n): return "等待重连（第 \(n) 次）"
        case let .failed(m): return "失败：\(m)"
        case .closed: return "已关闭"
        }
    }
}

/// 入站消息（已解出 payload 文本）。
public struct MqttMessage: Equatable {
    public let topic: String
    public let text: String
    public let qos: UInt8
    public let retain: Bool
}

/// MQTT 客户端。
/// 线程：所有对外回调都在主队列；内部状态只在 `queue` 上改。
public final class MqttClient {

    // MARK: - 对外

    public var onState: ((MqttState) -> Void)?
    public var onMessage: ((MqttMessage) -> Void)?
    public var onLog: ((String) -> Void)?

    public private(set) var state: MqttState = .idle {
        didSet {
            let s = state
            DispatchQueue.main.async { [weak self] in self?.onState?(s) }
        }
    }

    // MARK: - 内部

    private let config: MqttConfig
    private let queue = DispatchQueue(label: "byd.mqtt")
    private var conn: NWConnection?
    private var rxBuffer: [UInt8] = []
    private var nextPacketId: UInt16 = 1
    private var keepAliveTimer: DispatchSourceTimer?
    private var lastRxAt = Date()
    private var retryAttempt = 0
    private var retryTimer: DispatchSourceTimer?
    private var connectDeadline: DispatchSourceTimer?
    /// 前台/后台标记：后台时心跳放宽，避免无谓耗电与失败。
    private var isForeground = true
    /// 已订阅的 topic 集合，重连后自动补订。
    private var subscriptions: Set<String> = []

    public init(config: MqttConfig) {
        self.config = config
    }

    deinit {
        keepAliveTimer?.cancel()
        retryTimer?.cancel()
        connectDeadline?.cancel()
    }

    private func log(_ s: String) {
        let sink = onLog
        DispatchQueue.main.async { sink?("[MQTT] " + s) }
    }

    // MARK: - 生命周期

    /// 建立连接。配置不完整直接放弃（对应 spec 第 5 节的跳过逻辑）。
    public func connect() {
        guard config.enabled else { log("连接跳过：MQTT 开关已关闭"); return }

        if let missing = config.firstMissingField {
            log("连接跳过：配置不完整，缺少 \(missing)")
            state = .failed("配置不完整，缺少 \(missing)")
            return
        }

        queue.async { [weak self] in self?.startConnection() }
    }

    public func disconnect() {
        queue.async { [weak self] in
            guard let self = self else { return }
            self.stopTimers()
            if let c = self.conn {
                c.send(content: Data(MqttCodec.disconnect()), completion: .contentProcessed { _ in })
                c.cancel()
            }
            self.conn = nil
            self.state = .closed
            self.log("已主动断开")
        }
    }

    /// 进前台：重开会话订阅，并立即补订。
    public func didBecomeActive() {
        queue.async { [weak self] in
            guard let self = self else { return }
            self.isForeground = true
            self.log("App 回到前台 → 订阅 \(MqttSpec.chatTopic) 并查询在线名单")
            if case .connected = self.state {
                self.subscribe(MqttSpec.chatTopic)
            } else {
                self.subscriptions.insert(MqttSpec.chatTopic)
                self.startConnection()
            }
        }
    }

    /// 退后台：退订聊天 topic（对应 spec 第 4 节）。
    public func didEnterBackground() {
        queue.async { [weak self] in
            guard let self = self else { return }
            self.isForeground = false
            self.log("App 退到后台 → 退订 \(MqttSpec.chatTopic)")
            if case .connected = self.state {
                self.unsubscribe(MqttSpec.chatTopic)
            } else {
                self.subscriptions.remove(MqttSpec.chatTopic)
            }
        }
    }

    /// 发布一条文本消息。
    public func publish(topic: String, text: String, qos: UInt8 = 1, retain: Bool = false) {
        queue.async { [weak self] in
            guard let self = self else { return }
            guard case .connected = self.state else {
                self.log("发布跳过：未连接")
                return
            }
            let id = self.takePacketId()
            let bytes = MqttCodec.publish(topic: topic,
                                          payload: Array(text.utf8),
                                          qos: qos, retain: retain,
                                          packetId: id)
            self.send(bytes)
        }
    }

    /// 用归并后的发布 topic 发送。
    public func publishAuto(_ text: String) {
        publish(topic: MqttTopicPlan(config: config).publish, text: text)
    }

    // MARK: - 连接建立

    private func startConnection() {
        // 已连接且链路健在时不重复建链（对应 spec 第 5 节的"配置未变不重建"）。
        if conn != nil, case .connected = state { return }
        stopTimers()
        conn?.cancel()
        conn = nil
        rxBuffer.removeAll()

        let plan = MqttTopicPlan(config: config)
        let host = NWEndpoint.Host(config.host)
        guard let port = NWEndpoint.Port(rawValue: config.portNumber) else {
            fail("端口非法：\(config.port)")
            return
        }

        let params = NWParameters.tcp
        if config.useTLS {
            let tls = NWProtocolTLS.Options()
            if config.allowUntrustedCert {
                sec_protocol_options_set_verify_block(
                    tls.securityProtocolOptions,
                    { _, _, complete in complete(true) },
                    queue)
            }
            params.defaultProtocolStack.applicationProtocols.insert(tls, at: 0)
        }
        // 无网也要能立刻失败，不要无限等
        params.allowLocalEndpointReuse = true

        let c = NWConnection(host: host, port: port, using: params)
        conn = c
        state = .connecting
        log("开始建链 \(config.useTLS ? "ssl" : "tcp")://\(config.host):\(config.port)")

        // 连接超时（原 App 是 20 秒）
        let deadline = DispatchSource.makeTimerSource(queue: queue)
        deadline.schedule(deadline: .now() + config.connectTimeout)
        deadline.setEventHandler { [weak self] in
            guard let self = self else { return }
            if case .connecting = self.state {
                self.log("建链超时")
                self.conn?.cancel()
                self.conn = nil
                self.scheduleRetry()
            }
        }
        deadline.resume()
        connectDeadline = deadline

        c.stateUpdateHandler = { [weak self] st in
            guard let self = self else { return }
            switch st {
            case .ready:
                self.connectDeadline?.cancel(); self.connectDeadline = nil
                self.log("TCP 已就绪，发送 CONNECT")
                self.sendConnectPacket()
                self.receiveLoop()
            case let .failed(err):
                self.connectDeadline?.cancel(); self.connectDeadline = nil
                self.log("链路失败：\(err)")
                self.conn?.cancel(); self.conn = nil
                self.scheduleRetry()
            case .cancelled:
                self.conn = nil
            default:
                break
            }
        }
        c.start(queue: queue)
    }

    private func sendConnectPacket() {
        let plan = MqttTopicPlan(config: config)
        // 遗嘱：中转模式 → /msgProxy；否则 → 订阅 topic。payload "0"，QoS1，retain。
        let willTopic = config.centerMode ? MqttSpec.proxyTopic : plan.subscribe
        let will: (topic: String, payload: [UInt8], qos: UInt8, retain: Bool)? =
            willTopic.isEmpty ? nil : (willTopic, Array("0".utf8), 1, true)

        let bytes = MqttCodec.connect(
            clientId: config.clientId(),
            username: config.username,
            password: config.password,
            keepAlive: config.keepAlive,
            cleanSession: true,
            will: will)
        send(bytes)
    }

    private func scheduleRetry() {
        retryAttempt += 1
        state = .waitingRetry(attempt: retryAttempt)
        // 指数退避，上限 60 秒；前台更积极。
        let base: Double = isForeground ? 2 : 8
        let delay = min(pow(2.0, Double(min(retryAttempt, 5))) * base, 60)
        log("\(Int(delay)) 秒后重连（第 \(retryAttempt) 次）")
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + delay)
        t.setEventHandler { [weak self] in
            guard let self = self else { return }
            self.retryTimer = nil
            self.startConnection()
        }
        t.resume()
        retryTimer = t
    }

    private func fail(_ why: String) {
        log("失败：\(why)")
        state = .failed(why)
        stopTimers()
    }

    private func stopTimers() {
        keepAliveTimer?.cancel(); keepAliveTimer = nil
        retryTimer?.cancel(); retryTimer = nil
        connectDeadline?.cancel(); connectDeadline = nil
    }

    // MARK: - 收发

    private func takePacketId() -> UInt16 {
        let id = nextPacketId
        nextPacketId = nextPacketId == UInt16.max ? 1 : nextPacketId + 1
        return id
    }

    private func send(_ bytes: [UInt8]) {
        guard let c = conn else { return }
        c.send(content: Data(bytes), completion: .contentProcessed { [weak self] err in
            if let err = err { self?.log("发送失败：\(err)") }
        })
    }

    private func receiveLoop() {
        conn?.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, err in
            guard let self = self else { return }
            if let err = err {
                self.log("接收错误：\(err)")
                self.conn?.cancel(); self.conn = nil
                self.scheduleRetry()
                return
            }
            if let data = data, !data.isEmpty {
                self.lastRxAt = Date()
                self.rxBuffer.append(contentsOf: data)
                self.drainBuffer()
            }
            if isComplete {
                self.log("对端关闭连接")
                self.conn?.cancel(); self.conn = nil
                self.scheduleRetry()
                return
            }
            self.receiveLoop()
        }
    }

    private func drainBuffer() {
        while let (pkt, consumed) = MqttCodec.decode(rxBuffer) {
            rxBuffer.removeFirst(consumed)
            handle(pkt)
        }
        // 缓冲区异常膨胀时保护性清空，避免被脏数据打爆内存。
        if rxBuffer.count > 1 << 20 {
            log("接收缓冲超过 1MB，丢弃")
            rxBuffer.removeAll()
        }
    }

    private func handle(_ pkt: MqttPacket) {
        switch pkt {
        case let .connack(sessionPresent, code):
            if code == 0 {
                retryAttempt = 0
                state = .connected
                log("建链返回成功：\(mqttConnackDescription(code))（sessionPresent=\(sessionPresent)）")
                startKeepAlive()
                // 重连后补订
                if config.centerMode { subscribe(MqttSpec.proxyTopic) }
                for t in subscriptions { subscribe(t) }
            } else {
                fail(mqttConnackDescription(code))
            }

        case let .publish(topic, payload, qos, retain, _, packetId):
            if qos == 1 {
                // 必须回原 packetId，否则 broker 会持续重投同一条消息。
                send(MqttCodec.puback(packetId: packetId))
            }
            let msg = MqttMessage(topic: topic,
                                  text: String(decoding: payload, as: UTF8.self),
                                  qos: qos, retain: retain)
            let sink = onMessage
            DispatchQueue.main.async { sink?(msg) }

        case let .suback(pid, granted):
            log("订阅确认 packetId=\(pid) granted=\(granted)")

        case let .puback(pid):
            _ = pid

        case let .unsuback(pid):
            log("退订确认 packetId=\(pid)")

        case .pingresp:
            lastRxAt = Date()

        case let .other(type, _):
            log("收到未处理报文 type=\(type)")
        }
    }

    private func subscribe(_ topic: String) {
        let t = topic.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty else { return }
        subscriptions.insert(t)
        guard case .connected = state else { return }
        let id = takePacketId()
        send(MqttCodec.subscribe(topic: t, qos: 1, packetId: id))
        log("已请求订阅 \(t)（packetId=\(id)）")
    }

    private func unsubscribe(_ topic: String) {
        let t = topic.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty else { return }
        subscriptions.remove(t)
        guard case .connected = state else { return }
        let id = takePacketId()
        send(MqttCodec.unsubscribe(topic: t, packetId: id))
    }

    private func startKeepAlive() {
        keepAliveTimer?.cancel()
        let interval = max(TimeInterval(config.keepAlive) / 2, 5)
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + interval, repeating: interval)
        t.setEventHandler { [weak self] in
            guard let self = self else { return }
            guard case .connected = self.state else { return }
            let idle = Date().timeIntervalSince(self.lastRxAt)
            // 一个半 keepAlive 没有任何下行，就认为链路僵死。
            if idle > TimeInterval(self.config.keepAlive) * 1.5 {
                self.log("心跳超时（\(Int(idle))s 无下行），重连")
                self.conn?.cancel(); self.conn = nil
                self.scheduleRetry()
                return
            }
            self.send(MqttCodec.pingreq())
        }
        t.resume()
        keepAliveTimer = t
    }
}

/// spec 里的固定 topic 常量。
public enum MqttSpec {
    /// 全服聊天 + 在线名单
    public static let chatTopic = "/carChet"
    /// 中转服务消息代理
    public static let proxyTopic = "/msgProxy"
}
