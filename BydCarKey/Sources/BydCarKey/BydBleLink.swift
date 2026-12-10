//
//  BydBleLink.swift
//  BydCarKey
//
//  CoreBluetooth 链路层。
//
//  === 与 Android 的根本差异 ===
//  Android 侧 `BydKeyEngine` 用 `BluetoothGatt` 精确控制 MTU、连接间隔，
//  并能持续后台扫描。iOS 的 CoreBluetooth：
//  - 不能设 MTU（系统自动协商，通常 185+）
//  - 不能设连接间隔
//  - 后台扫描必须声明 `bluetooth-central` 后台模式，且**不能带 service 过滤之外的自定义**
//  - 后台时 `CBAdvertisementDataLocalNameKey` 不投递
//  - 单次连接在后台上限约 10 秒无活动即被系统回收
//  因此时序层不能照抄 Android 的固定延迟，必须改成「事件驱动 + 超时保护」。
//

import BydCarKeyCrypto
import Foundation
import CoreBluetooth

/// 链路状态。
public enum LinkState: Equatable {
    case idle
    case scanning
    case connecting(peripheral: UUID)
    case discoveringServices(peripheral: UUID)
    case discoveringCharacteristics(peripheral: UUID)
    case subscribing(peripheral: UUID)
    case ready(peripheral: UUID)
    case disconnecting(peripheral: UUID)
    case failed(String)

    public var isReady: Bool {
        if case .ready = self { return true }
        return false
    }

    public var description: String {
        switch self {
        case .idle: return "空闲"
        case .scanning: return "扫描中"
        case .connecting(let u): return "连接中 \(u.uuidString.prefix(8))"
        case .discoveringServices: return "发现服务"
        case .discoveringCharacteristics: return "发现特征"
        case .subscribing: return "订阅通知"
        case .ready(let u): return "已就绪 \(u.uuidString.prefix(8))"
        case .disconnecting: return "断开中"
        case .failed(let m): return "失败: \(m)"
        }
    }
}

/// 扫描到的设备。
public struct DiscoveredDevice: Equatable {
    public let id: UUID
    public let name: String?
    public let rssi: Int
    /// 广播里是否带 BYD 服务 UUID，用于快速筛车。
    public let hasBydService: Bool
    public let at: TimeInterval

    public init(id: UUID, name: String?, rssi: Int, hasBydService: Bool, at: TimeInterval) {
        self.id = id
        self.name = name
        self.rssi = rssi
        self.hasBydService = hasBydService
        self.at = at
    }
}

/// CoreBluetooth 链路驱动。
///
/// 只负责「连接、发现、订阅、收发字节」，不含协议语义。
/// 协议状态机在 `BydKeyEngine`。
public final class BydBleLink: NSObject {

    // MARK: - 回调

    /// 链路状态变化。
    public var onStateChange: ((LinkState) -> Void)?
    /// 发现设备（每次广播回调一次）。
    public var onDiscover: ((DiscoveredDevice) -> Void)?
    /// 收到通知数据。
    public var onNotify: (([UInt8]) -> Void)?
    /// 特征就绪，可开始协议握手。参数为 (写特征, 通知特征)。
    public var onReady: ((CBCharacteristic, CBCharacteristic) -> Void)?
    /// 错误。
    public var onError: ((String) -> Void)?
    /// RSSI 更新（连接态读 RSSI 或广播态）。
    public var onRssi: ((Int) -> Void)?

    // MARK: - 状态

    public private(set) var state: LinkState = .idle {
        didSet {
            if state != oldValue {
                Diag.log("[链路] \(oldValue.description) → \(state.description)")
                onStateChange?(state)
            }
        }
    }

    private var central: CBCentralManager!
    private var peripheral: CBPeripheral?
    private var writeChar: CBCharacteristic?
    private var notifyChar: CBCharacteristic?

    /// 目标车机 UUID。设置后只连该设备。
    public var targetPeripheralID: UUID?
    /// 目标 MAC 对应的名字（iOS 无法读 MAC，只能靠名字或 UUID 匹配）。
    public var targetNamePrefix: String?

    /// 扫描是否允许重复上报。
    public var allowDuplicates = true

    /// 就绪超时（秒）。iOS 上发现服务可能很慢。
    public var readyTimeoutSec: TimeInterval = 15
    private var readyTimer: Timer?

    /// 无应答写窗口满时挂起的帧。
    private var pendingWrite: [UInt8]?
    private var pendingWriteRetries = 0
    /// CCCD 写完后固定延时启动协议握手（对齐 Android 120 ms）。
    private var authStartTimer: Timer?
    /// 认证启动延时。
    private static let authStartDelaySec: TimeInterval = 0.120

    // MARK: - 生命周期

    public override init() {
        super.init()
    }

    /// 启动（首次会弹权限框）。
    public func activate() {
        if central == nil {
            // 后台恢复标识：必须与 Info.plist 的 bluetooth-central 配套
            central = CBCentralManager(
                delegate: self,
                queue: .main,
                options: [CBCentralManagerOptionRestoreIdentifierKey: "com.bydcarkey.central"]
            )
        }
    }

    public var isPoweredOn: Bool {
        central?.state == .poweredOn
    }

    // MARK: - 扫描

    /// 开始扫描。
    ///
    /// - Parameter withServiceFilter: 是否用 BYD 服务 UUID 过滤。
    ///   后台扫描**必须**为 true，否则 iOS 直接不投递。
    public func startScan(withServiceFilter: Bool = true) {
        activate()
        guard let central = central, central.state == .poweredOn else {
            Diag.log("[链路] 蓝牙未就绪，无法扫描（state=\(central?.state.rawValue ?? -1)）")
            return
        }

        let services: [CBUUID]? = withServiceFilter
            ? [CBUUID(string: BydKeyCodes.uuidServiceByd)]
            : nil

        central.scanForPeripherals(
            withServices: services,
            options: [CBCentralManagerScanOptionAllowDuplicatesKey: allowDuplicates]
        )
        state = .scanning
    }

    public func stopScan() {
        central?.stopScan()
        if case .scanning = state { state = .idle }
    }

    // MARK: - 连接

    public func connect(_ id: UUID) {
        activate()
        guard let central = central, central.state == .poweredOn else {
            state = .failed("蓝牙未就绪")
            return
        }
        guard let p = central.retrievePeripherals(withIdentifiers: [id]).first else {
            state = .failed("找不到外设 \(id.uuidString.prefix(8))")
            return
        }

        central.stopScan()
        peripheral = p
        p.delegate = self
        state = .connecting(peripheral: id)
        central.connect(p, options: nil)
        startReadyTimer()
    }

    public func disconnect() {
        readyTimer?.invalidate(); readyTimer = nil
        if let p = peripheral {
            state = .disconnecting(peripheral: p.identifier)
            central?.cancelPeripheralConnection(p)
        } else {
            state = .idle
        }
    }

    // MARK: - 发送

    /// 发送一帧。
    ///
    /// 对应 Android `writeFrame`，语义要点（据 `spec_engine.md` §6.1）：
    /// - **协议帧固定 20 字节，一帧一次写，不分片**。Android 侧全量检索
    ///   `maximumWriteValueLength` / `requestMtu` / `createFirstFrame` 等
    ///   零命中，确认无分片、无 MTU 协商、无序号流控。这里若按 MTU 切片，
    ///   车机会把每个分片当独立帧解析失败。
    /// - **写类型固定 `WRITE_TYPE_NO_RESPONSE`**，iOS 对应 `.withoutResponse`。
    /// - 失败重试 3 次（Android 间隔 90 ms；iOS 用异步链式重试）。
    ///
    /// - Returns: 是否已成功交给系统发出。
    @discardableResult
    public func send(_ data: [UInt8]) -> Bool {
        guard let p = peripheral, let ch = writeChar else {
            Diag.log("[链路] 发送失败：特征未就绪")
            return false
        }
        guard state.isReady else {
            Diag.log("[链路] 发送失败：链路未就绪（\(state.description)）")
            return false
        }

        // 无应答写必须检查流控窗口，否则会被系统静默丢弃
        let type = writeType(for: ch)
        if type == .withoutResponse, !p.canSendWriteWithoutResponse {
            // 挂起等 peripheralIsReady，最多 3 次
            if pendingWriteRetries >= 3 {
                Diag.log("[链路] 发送失败：无应答写窗口持续不可用")
                pendingWrite = nil
                pendingWriteRetries = 0
                return false
            }
            pendingWrite = data
            Diag.log("[链路] 写窗口满，挂起 \(data.count)B 等 peripheralIsReady")
            return true   // 已受理，稍后真正发出
        }

        Diag.log("[链路] → \(Bytes.toHex(data))")
        p.writeValue(Data(data), for: ch, type: type)
        return true
    }

    /// 按特征属性选写类型。
    ///
    /// 车机特征声明的是 `PROPERTY_WRITE`(8)，但 Android 强制
    /// `setWriteType(1)`(NO_RESPONSE)。iOS 下 `.withoutResponse` 更快且
    /// 不需要等 `didWriteValueFor`；若特征不支持无应答写则退回有应答。
    private func writeType(for ch: CBCharacteristic) -> CBCharacteristicWriteType {
        ch.properties.contains(.writeWithoutResponse) ? .withoutResponse : .withResponse
    }

    /// 写窗口就绪，补发挂起的帧。
    public func peripheralIsReady(toSendWriteWithoutResponse peripheral: CBPeripheral) {
        guard let data = pendingWrite else { return }
        pendingWrite = nil
        pendingWriteRetries += 1
        Diag.log("[链路] 写窗口恢复，补发 \(data.count)B（第 \(pendingWriteRetries) 次）")
        send(data)
    }

    /// 主动读一次 RSSI。iOS 允许在已连接状态周期性读取。
    public func readRssi() {
        peripheral?.readRSSI()
    }

    // MARK: - 超时

    private func startReadyTimer() {
        readyTimer?.invalidate()
        readyTimer = Timer.scheduledTimer(withTimeInterval: readyTimeoutSec, repeats: false) { [weak self] _ in
            guard let self = self else { return }
            guard !self.state.isReady else { return }
            Diag.log("[链路] 就绪超时 \(self.readyTimeoutSec)s")
            self.onError?("连接就绪超时")
            self.disconnect()
        }
    }
}

// MARK: - CBCentralManagerDelegate

extension BydBleLink: CBCentralManagerDelegate {

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        switch central.state {
        case .poweredOn:
            Diag.log("[链路] 蓝牙已开启")
        case .poweredOff:
            Diag.log("[链路] 蓝牙已关闭")
            state = .failed("蓝牙已关闭")
        case .unauthorized:
            Diag.log("[链路] 未授权蓝牙")
            state = .failed("未授权蓝牙权限")
        case .unsupported:
            state = .failed("设备不支持 BLE")
        case .resetting:
            Diag.log("[链路] 蓝牙重置中")
        case .unknown:
            break
        @unknown default:
            break
        }
    }

    /// 后台被系统恢复。
    public func centralManager(
        _ central: CBCentralManager,
        willRestoreState dict: [String: Any]
    ) {
        if let peripherals = dict[CBCentralManagerRestoredStatePeripheralsKey] as? [CBPeripheral],
           let p = peripherals.first {
            Diag.log("[链路] 系统恢复外设 \(p.identifier.uuidString.prefix(8))")
            peripheral = p
            p.delegate = self
            if p.state == .connected {
                p.discoverServices([CBUUID(string: BydKeyCodes.uuidServiceByd)])
                state = .discoveringServices(peripheral: p.identifier)
            }
        }
    }

    public func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        let services = (advertisementData[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID]) ?? []
        let hasByd = services.contains { $0.uuidString.uppercased() == BydKeyCodes.uuidServiceByd.uppercased() }
        let name = (advertisementData[CBAdvertisementDataLocalNameKey] as? String) ?? peripheral.name

        let dev = DiscoveredDevice(
            id: peripheral.identifier,
            name: name,
            rssi: RSSI.intValue,
            hasBydService: hasByd,
            at: ProcessInfo.processInfo.systemUptime
        )
        onRssi?(RSSI.intValue)
        onDiscover?(dev)

        // 已指定目标则自动连接
        if let target = targetPeripheralID, dev.id == target, !state.isReady {
            if case .connecting = state { return }
            connect(dev.id)
            return
        }
        // 按名字前缀匹配
        if let prefix = targetNamePrefix, let n = name, n.hasPrefix(prefix), !state.isReady {
            if case .connecting = state { return }
            connect(dev.id)
        }
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        Diag.log("[链路] 已连接 \(peripheral.identifier.uuidString.prefix(8))")
        state = .discoveringServices(peripheral: peripheral.identifier)
        peripheral.delegate = self
        peripheral.discoverServices([CBUUID(string: BydKeyCodes.uuidServiceByd)])
    }

    public func centralManager(
        _ central: CBCentralManager,
        didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        let m = error?.localizedDescription ?? "未知原因"
        Diag.log("[链路] 连接失败: \(m)")
        state = .failed("连接失败: \(m)")
        onError?(m)
    }

    public func centralManager(
        _ central: CBCentralManager,
        didDisconnectPeripheral peripheral: CBPeripheral,
        error: Error?
    ) {
        readyTimer?.invalidate(); readyTimer = nil
        writeChar = nil
        notifyChar = nil
        self.peripheral = nil

        if let e = error {
            Diag.log("[链路] 意外断开: \(e.localizedDescription)")
            state = .failed("断开: \(e.localizedDescription)")
        } else {
            Diag.log("[链路] 主动断开")
            state = .idle
        }
    }
}

// MARK: - CBPeripheralDelegate

extension BydBleLink: CBPeripheralDelegate {

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        if let e = error {
            state = .failed("发现服务失败: \(e.localizedDescription)")
            return
        }

        // 对应 `pickService`：优先精确匹配原厂服务 UUID，
        // 找不到则退化为「首个以 4259 开头的服务」。
        let all = peripheral.services ?? []
        let want = BydKeyCodes.uuidServiceByd.uppercased()
        var picked = all.first { $0.uuid.uuidString.uppercased() == want }
        if picked == nil {
            picked = all.first { $0.uuid.uuidString.uppercased().hasPrefix("4259") }
            if picked != nil {
                Diag.log("[链路] 未精确匹配原厂服务，退化用 \(picked!.uuid.uuidString)")
            }
        }
        guard picked != nil else {
            state = .failed("未找到原厂钥匙服务 42594420-…")
            return
        }

        // 对应 `pickChar`：Android 遍历**所有** service 的所有 characteristic，
        // 不限定 0002/0003 挂在哪个服务下。iOS 若只发现主服务的特征会漏。
        state = .discoveringCharacteristics(peripheral: peripheral.identifier)
        peripheral.discoverCharacteristics(nil, for: picked!)

        // 其余服务也一并发现，供全局特征搜索使用
        for svc in all where svc.uuid != picked!.uuid {
            peripheral.discoverCharacteristics(nil, for: svc)
        }
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: Error?
    ) {
        if let e = error {
            Diag.log("[链路] 服务 \(service.uuid.uuidString) 发现特征失败: \(e.localizedDescription)")
            return
        }
        // 全局累积特征后再判定，避免因分多次回调而误判「缺特征」
        for ch in service.characteristics ?? [] {
            let u = ch.uuid.uuidString.uppercased()
            if u == BydKeyCodes.uuidSend.uppercased() { writeChar = ch }
            if u == BydKeyCodes.uuidRecv.uppercased() { notifyChar = ch }
        }

        // 只有两个特征都到齐才推进，否则等下一个服务的回调
        guard let w = writeChar, let n = notifyChar else { return }

        state = .subscribing(peripheral: peripheral.identifier)
        peripheral.setNotifyValue(true, for: n)

        // 对应 Android：写 CCCD 后**不等** onDescriptorWrite，
        // 固定 120 ms 后无条件开始认证握手。
        // 若 notify 状态回调先到则取消该定时器提前触发；否则靠它兜底。
        authStartTimer?.invalidate()
        authStartTimer = Timer.scheduledTimer(
            withTimeInterval: Self.authStartDelaySec, repeats: false
        ) { [weak self] _ in
            guard let self = self else { return }
            self.tryBecomeReady(w: w, n: n)
        }
    }

    /// 条件成立则进入 ready。幂等，可被 notify 回调与定时器双方触发。
    private func tryBecomeReady(w: CBCharacteristic, n: CBCharacteristic) {
        guard case .subscribing(let pid) = state else { return }
        readyTimer?.invalidate(); readyTimer = nil
        authStartTimer?.invalidate(); authStartTimer = nil
        state = .ready(peripheral: pid)
        onReady?(w, n)
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateNotificationStateFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        if let e = error {
            state = .failed("订阅通知失败: \(e.localizedDescription)")
            return
        }
        guard characteristic.isNotifying, let w = writeChar else {
            state = .failed("通知未生效或缺写特征")
            return
        }
        readyTimer?.invalidate(); readyTimer = nil
        authStartTimer?.invalidate(); authStartTimer = nil
        if case .ready = state { return }
        state = .ready(peripheral: peripheral.identifier)
        onReady?(w, characteristic)
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        if let e = error {
            Diag.log("[链路] 收包错误: \(e.localizedDescription)")
            return
        }
        guard let d = characteristic.value else { return }
        let bytes = [UInt8](d)
        Diag.log("[链路] ← \(Bytes.toHex(bytes))")
        onNotify?(bytes)
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didReadRSSI RSSI: NSNumber,
        error: Error?
    ) {
        if error == nil {
            onRssi?(RSSI.intValue)
        }
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didWriteValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        if let e = error {
            Diag.log("[链路] 写失败: \(e.localizedDescription)")
        }
    }
}
