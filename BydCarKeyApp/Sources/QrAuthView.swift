//
//  QrAuthView.swift
//  BydCarKeyApp
//
//  扫码授权页。对应 Android 的 `QrAuthUi`。
//
//  === 为什么需要这一页 ===
//  用户当前这台车是**老协议**绑定：`carkey_mode=legacy`，凭证是
//  `uid11 + 28 位十六进制蓝牙密码 + 车辆 MAC`。iOS 之前完全没有扫码路径，
//  只能手抄凭证。这里把 Android 的完整扫码链路补上：
//  ```
//  创建二维码 → 手机 App 扫码确认 → 轮询状态 → 换令牌 → 拉钥匙材料 → 落盘
//  ```
//
//  === 兼容性 ===
//  部署目标 iOS 15：用 NavigationView + navigationBarTrailing，
//  不用 NavigationStack / topBarTrailing / presentationDetents。
//

import SwiftUI
import UIKit
import CoreImage
import BydCarKey

// MARK: - 扫码流程状态

/// 扫码授权阶段。对应 Android `WatchQrService` 的 flow 步骤。
enum QrPhase: Equatable {
    case idle
    case creating
    case waitingScan
    case waitingConfirm
    case fetchingToken
    case fetchingKey
    case done
    case failed(String)

    var title: String {
        switch self {
        case .idle: return "未开始"
        case .creating: return "正在创建二维码…"
        case .waitingScan: return "等待手机扫码"
        case .waitingConfirm: return "已扫码，等待确认"
        case .fetchingToken: return "正在换取令牌…"
        case .fetchingKey: return "正在拉取钥匙材料…"
        case .done: return "授权完成"
        case .failed(let m): return "失败：\(m)"
        }
    }

    var isBusy: Bool {
        switch self {
        case .creating, .waitingScan, .waitingConfirm, .fetchingToken, .fetchingKey:
            return true
        default:
            return false
        }
    }
}

// MARK: - 视图模型

/// 扫码授权的状态机。所有网络调用都在后台队列，状态回主线程。
final class QrAuthModel: ObservableObject {

    @Published private(set) var phase: QrPhase = .idle
    @Published private(set) var qrUuid = ""
    @Published private(set) var qrImage: UIImage?
    @Published private(set) var material: WatchKeyMaterial?
    @Published private(set) var log: [String] = []
    /// 会话文本框（可直接粘贴 Android 导出的 `ble_watch_session` JSON）。
    @Published var sessionJSON = ""

    private var client: WatchQrClient?
    private var pollWork: DispatchWorkItem?
    private let queue = DispatchQueue(label: "qr.auth", qos: .userInitiated)

    /// 轮询上限：约 2 分钟。Android 侧也是这个量级。
    private let pollInterval: TimeInterval = 2.0
    private let pollMaxTries = 60

    // MARK: - 生命周期

    deinit {
        pollWork?.cancel()
    }

    private func note(_ s: String) {
        DispatchQueue.main.async {
            self.log.append(s)
            if self.log.count > 200 { self.log.removeFirst(self.log.count - 200) }
        }
    }

    private func setPhase(_ p: QrPhase) {
        DispatchQueue.main.async { self.phase = p }
    }

    /// 从文本解析会话。返回是否成功。
    @discardableResult
    func applySession(_ text: String) -> Bool {
        guard let s = WatchSession.fromAndroidJSON(text) else {
            setPhase(.failed("会话 JSON 解析失败"))
            return false
        }
        do {
            try s.validate()
        } catch {
            setPhase(.failed("\(error)"))
            return false
        }
        sessionJSON = text
        note("会话已载入：objective=\(s.objective) channel=\(s.appChannel)")
        setPhase(.idle)
        return true
    }

    /// 用当前 `CarKeyStore` 里已知的信息预填一份会话骨架。
    ///
    /// 这里只填能从本地推出来的字段；`watchImei` / `passWord` / `signToken`
    /// 必须来自 Android 导出的会话，无法凭空生成。
    func prefillFromStored(store: CarKeyStore, baseURL: String) {
        var s = WatchSession()
        s.objective = store.vin()
        s.model = ""
        _ = baseURL
        let obj: [String: Any] = [
            "watch_imei": "",
            "identifier": "",
            "identifier_type": "0",
            "objective": s.objective,
            "vehicle_brand": "1",
            "app_channel": "99",
            "app_version": "580",
            "soft_type": "0",
            "terminal_type": "1",
            "pass_word": "",
            "auto_type": "",
            "energy_type": "",
            "tbox_version": "",
            "plate": "",
            "model": "",
            "time_base": 0,
            "sign_token": "",
            "encry_token": "",
        ]
        if let d = try? JSONSerialization.data(
            withJSONObject: obj,
            options: [.prettyPrinted, .sortedKeys]
        ) {
            sessionJSON = String(decoding: d, as: UTF8.self)
        }
        note("已按本地 VIN 预填会话骨架，请补齐 watchImei / passWord")
    }

    // MARK: - 主动作

    /// 开始扫码。
    func start(baseURL: String) {
        pollWork?.cancel()
        guard let s = WatchSession.fromAndroidJSON(sessionJSON) else {
            setPhase(.failed("会话 JSON 无效"))
            return
        }
        do {
            try s.validate()
        } catch {
            setPhase(.failed("\(error)"))
            return
        }

        let c = WatchQrClient(baseURL: baseURL, session: s)
        c.onLog = { [weak self] m in self?.note(m) }
        client = c
        setPhase(.creating)
        note("开始创建二维码，主机 \(baseURL)")

        queue.async { [weak self] in
            guard let self = self else { return }
            do {
                let uuid = try c.createQrCode()
                DispatchQueue.main.async {
                    self.qrUuid = uuid
                    self.qrImage = Self.makeQR(uuid)
                }
                self.setPhase(.waitingScan)
                self.note("二维码已生成 uuid=\(uuid)")
                self.beginPolling(client: c, uuid: uuid)
            } catch {
                self.setPhase(.failed("\(error)"))
                self.note("创建失败：\(error)")
            }
        }
    }

    /// 取消并复位。
    func cancel() {
        pollWork?.cancel()
        pollWork = nil
        client = nil
        setPhase(.idle)
        note("已取消")
    }

    // MARK: - 轮询

    private func beginPolling(client c: WatchQrClient, uuid: String) {
        schedulePoll(client: c, uuid: uuid, tryIndex: 0, confirmed: false)
    }

    private func schedulePoll(
        client c: WatchQrClient,
        uuid: String,
        tryIndex: Int,
        confirmed: Bool
    ) {
        guard tryIndex < pollMaxTries else {
            setPhase(.failed("等待扫码超时"))
            note("轮询 \(pollMaxTries) 次仍未确认，放弃")
            return
        }
        let work = DispatchWorkItem { [weak self] in
            guard let self = self else { return }
            self.queue.async {
                var nowConfirmed = confirmed
                do {
                    let resp = try c.qrCodeStatus(qrUuid: uuid)
                    if !confirmed, WatchQrClient.isConfirmed(resp) {
                        nowConfirmed = true
                        self.setPhase(.waitingConfirm)
                        self.note("状态已确认，开始换令牌")
                    }
                } catch {
                    self.note("状态查询失败（继续重试）：\(error)")
                }

                if nowConfirmed {
                    self.finish(client: c, uuid: uuid)
                    return
                }
                // 未确认：继续排队
                self.schedulePoll(
                    client: c, uuid: uuid,
                    tryIndex: tryIndex + 1, confirmed: nowConfirmed
                )
            }
        }
        pollWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + pollInterval, execute: work)
    }

    // MARK: - 收尾

    private func finish(client c: WatchQrClient, uuid: String) {
        setPhase(.fetchingToken)
        do {
            _ = try c.getToken(qrUuid: uuid)
            note("令牌已获取")
        } catch {
            setPhase(.failed("换令牌失败：\(error)"))
            note("换令牌失败：\(error)")
            return
        }

        setPhase(.fetchingKey)
        do {
            let m = try c.fetchKeyMaterial()
            DispatchQueue.main.async { self.material = m }
            note("钥匙材料：MAC=\(m.bluetoothMacAddress) "
                 + "pwd=\(m.blueToothPassword.isEmpty ? "空" : "\(m.blueToothPassword.count) 字符") "
                 + "协议=\(m.isNewProtocol ? "新(DK)" : "老(密码)")")
            setPhase(.done)
        } catch {
            setPhase(.failed("拉取钥匙材料失败：\(error)"))
            note("拉取钥匙材料失败：\(error)")
        }
    }

    // MARK: - 落盘

    /// 把拉到的钥匙材料写进 `CarKeyStore`。
    ///
    /// 字段映射严格照 Android `WatchQrService.saveKey`：
    /// ```
    /// bluetoothMacAddress   → ble_target_mac
    /// blueToothPassword     → ble_watch_pwd   （28 hex，直接存，不 MD5）
    /// vin                   → ble_watch_vin
    /// empowerBluetoothKeyNo → ble_key_no
    /// authBluetoothProtocol → carkey_mode
    /// ```
    @discardableResult
    func saveToStore(_ store: CarKeyStore) -> String {
        guard let m = material else { return "还没有钥匙材料" }

        if !m.bluetoothMacAddress.isEmpty {
            store.setMac(m.bluetoothMacAddress)
        }
        if !m.vin.isEmpty {
            store.setVin(m.vin)
        }
        if m.empowerBluetoothKeyNo >= 0 {
            store.setKeyNo(m.empowerBluetoothKeyNo)
        }

        // 蓝牙密码：Android 存的是 28 位十六进制原文
        if !m.blueToothPassword.isEmpty {
            let trimmed = m.blueToothPassword
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .uppercased()
            if trimmed.count == 28,
               trimmed.allSatisfy({ $0.isHexDigit }) {
                store.setPasswordHex(trimmed)
            } else {
                // 非 28 hex：按 Android 的兜底，当明文密码走 MD5
                store.setPassword(trimmed)
            }
        }

        // 协议模式
        store.setMode(m.protocolMode)

        let modeText = m.protocolMode == .legacy ? "老协议" : "新协议(DK)"
        var msg = "已保存：\(modeText)"
        if !store.hasPassword() { msg += " · 缺少蓝牙密码" }
        if m.protocolMode == .legacy, store.uid11().isEmpty {
            msg += " · 老协议还需要填 11 位手机号"
        }
        return msg
    }

    // MARK: - 二维码生成

    /// 用 CoreImage 生成二维码图片。纯本地，不依赖网络图床。
    static func makeQR(_ text: String) -> UIImage? {
        let data = Data(text.utf8)
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let out = filter.outputImage else { return nil }

        // 放大到 ~240pt，避免模糊
        let scale = 240.0 / max(out.extent.width, out.extent.height)
        let scaled = out.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let ctx = CIContext()
        guard let cg = ctx.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

// MARK: - 页面

/// 扫码授权页。
struct QrAuthView: View {

    @ObservedObject var model: SessionModel
    @StateObject private var qr = QrAuthModel()

    @State private var baseURL = "https://dilinkwatchapp-cn.byd.auto"
    @State private var showSessionEditor = false
    @State private var toast = ""

    var body: some View {
        NavigationView {
            Form {
                sessionSection
                qrSection
                resultSection
                logSection
            }
            .navigationTitle("扫码授权")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("会话") { showSessionEditor = true }
                }
            }
            .sheet(isPresented: $showSessionEditor) {
                sessionEditor
            }
        }
        .navigationViewStyle(.stack)
        .onAppear {
            if qr.sessionJSON.isEmpty {
                qr.prefillFromStored(store: model.store, baseURL: baseURL)
            }
        }
    }

    // MARK: 会话

    private var sessionSection: some View {
        Section(
            header: Text("云会话"),
            footer: Text("watchImei / passWord 必须来自 Android 端导出的会话，无法本地生成。"
                         + "点右上角「会话」粘贴 `ble_watch_session` 的 JSON 即可。")
        ) {
            TextField("云主机", text: $baseURL)
                .font(.callout.monospaced())
                .textInputAutocapitalization(.never)
                .disableAutocorrection(true)
                .keyboardType(.URL)

            HStack {
                Text("当前车辆").foregroundColor(.secondary)
                Spacer()
                Text(model.store.vin().isEmpty ? "未设置" : model.store.vin())
                    .font(.callout.monospaced())
            }
            HStack {
                Text("会话状态").foregroundColor(.secondary)
                Spacer()
                Text(sessionReady ? "已就绪" : "未载入")
                    .foregroundColor(sessionReady ? .green : .orange)
            }
        }
    }

    private var sessionReady: Bool {
        guard let s = WatchSession.fromAndroidJSON(qr.sessionJSON) else { return false }
        return (try? s.validate()) != nil
    }

    // MARK: 二维码

    private var qrSection: some View {
        Section(header: Text("二维码")) {
            if let img = qr.qrImage {
                HStack {
                    Spacer()
                    Image(uiImage: img)
                        .interpolation(.none)
                        .resizable()
                        .frame(width: 220, height: 220)
                    Spacer()
                }
                if !qr.qrUuid.isEmpty {
                    Text(qr.qrUuid)
                        .font(.caption2.monospaced())
                        .foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                }
            }

            HStack {
                Text("阶段").foregroundColor(.secondary)
                Spacer()
                Text(qr.phase.title)
                    .font(.callout)
                    .foregroundColor(phaseColor)
                    .multilineTextAlignment(.trailing)
            }

            if qr.phase.isBusy {
                Button(role: .destructive) {
                    qr.cancel()
                } label: {
                    HStack {
                        Spacer()
                        Text("取消").bold()
                        Spacer()
                    }
                }
            } else {
                Button {
                    qr.start(baseURL: baseURL)
                } label: {
                    HStack {
                        Spacer()
                        Text("生成二维码并等待扫码").bold()
                        Spacer()
                    }
                }
                .disabled(!sessionReady)
            }
        }
    }

    private var phaseColor: Color {
        switch qr.phase {
        case .done: return .green
        case .failed: return .red
        case .idle: return .secondary
        default: return .blue
        }
    }

    // MARK: 结果

    @ViewBuilder
    private var resultSection: some View {
        if let m = qr.material {
            Section(
                header: Text("钥匙材料"),
                footer: Text("老协议靠 MAC + 蓝牙密码；新协议靠 DK。"
                             + "保存后回到「状态」页启动自动化。")
            ) {
                row("蓝牙 MAC", m.bluetoothMacAddress)
                row("蓝牙密码", m.blueToothPassword.isEmpty
                    ? "空"
                    : "\(m.blueToothPassword.prefix(6))… (\(m.blueToothPassword.count) 字符)")
                row("协议", m.isNewProtocol ? "新协议 (DK)" : "老协议 (密码)")
                row("钥匙编号", m.empowerBluetoothKeyNo >= 0
                    ? "\(m.empowerBluetoothKeyNo)" : "—")
                row("VIN", m.vin.isEmpty ? "—" : m.vin)
                if !m.phoneCands.isEmpty {
                    row("候选手机号", m.phoneCands.joined(separator: ", "))
                }

                Button {
                    toast = qr.saveToStore(model.store)
                    model.appendLog(toast)
                } label: {
                    HStack {
                        Spacer()
                        Text("写入凭证").bold()
                        Spacer()
                    }
                }

                if !toast.isEmpty {
                    Text(toast)
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }
        }
    }

    private func row(_ k: String, _ v: String) -> some View {
        HStack(alignment: .top) {
            Text(k).foregroundColor(.secondary)
            Spacer()
            Text(v)
                .multilineTextAlignment(.trailing)
                .font(.callout.monospaced())
        }
    }

    // MARK: 日志

    private var logSection: some View {
        Section(header: Text("过程日志")) {
            if qr.log.isEmpty {
                Text("尚无记录")
                    .font(.caption)
                    .foregroundColor(.secondary)
            } else {
                ForEach(Array(qr.log.enumerated()), id: \.offset) { _, line in
                    Text(line)
                        .font(.caption2.monospaced())
                }
            }
        }
    }

    // MARK: 会话编辑器

    private var sessionEditor: some View {
        NavigationView {
            VStack(alignment: .leading, spacing: 10) {
                Text("粘贴 Android 端 `ble_watch_session` 的 JSON：")
                    .font(.caption)
                    .foregroundColor(.secondary)

                TextEditor(text: $qr.sessionJSON)
                    .font(.caption.monospaced())
                    .textInputAutocapitalization(.never)
                    .disableAutocorrection(true)
                    .border(Color.gray.opacity(0.3))

                HStack {
                    Button("从本地 VIN 预填") {
                        qr.prefillFromStored(store: model.store, baseURL: baseURL)
                    }
                    Spacer()
                    // Button.bold()/Button.fontWeight() 都是 iOS 16+ 的 View 扩展。
                    // iOS 15 唯一可行写法：把加粗放进 Text label（Text.bold() 是 13+）。
                    Button {
                        if qr.applySession(qr.sessionJSON) {
                            showSessionEditor = false
                        }
                    } label: {
                        Text("应用").bold()
                    }
                }
            }
            .padding()
            .navigationTitle("云会话")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("关闭") { showSessionEditor = false }
                }
            }
        }
        .navigationViewStyle(.stack)
    }
}
