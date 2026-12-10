//
//  ContentView.swift
//  BydCarKeyApp
//
//  主界面。三个标签页：
//  1) 状态：链路/引擎/车况/实时 RSSI，以及启动停止、手动重新判定；
//  2) 控制：12 个车控动作；
//  3) 日志：凭证录入与会话日志。
//
//  兼容性：部署目标 iOS 15。因此全部避开 iOS 16 才有的 API——
//  用 NavigationView 而不是 NavigationStack，用 .navigationBarTrailing
//  而不是 .topBarTrailing。TrollStore 覆盖的机型跨度大，不能假定系统很新。
//
//  这一层只做展示与转发，所有判定与协议都在库里。
//

import SwiftUI
import BydCarKey

struct ContentView: View {

    @ObservedObject var model: SessionModel

    var body: some View {
        TabView {
            StatusTab(model: model)
                .tabItem { Label("状态", systemImage: "car.fill") }

            ControlTab(model: model)
                .tabItem { Label("控制", systemImage: "dot.radiowaves.left.and.right") }

            // 扫码授权：补齐 Android 的 QR 链路（iOS 之前完全没有）
            QrAuthView(model: model)
                .tabItem { Label("扫码", systemImage: "qrcode.viewfinder") }

            LogTab(model: model)
                .tabItem { Label("日志", systemImage: "text.alignleft") }
        }
    }
}

// MARK: - 状态页

private struct StatusTab: View {

    @ObservedObject var model: SessionModel

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("链路")) {
                    row("蓝牙", model.linkText)
                    row("引擎", model.engineText)
                    row("扫描档", model.scanModeText)
                    row("RSSI", model.lastRssi.map { "\($0) dBm" } ?? "—")
                    row("判定", model.verdict.isEmpty ? "—" : model.verdict)
                    row("动作", model.latestAction.isEmpty ? "—" : model.latestAction)
                }

                Section(header: Text("车况")) {
                    Text(model.carSummary)
                        .font(.callout)
                        .foregroundColor(.secondary)
                }

                Section(header: Text("自动化"),
                        footer: Text("启动后会话会按配置的 RSSI 门限自动近场解锁 / 远离上锁。"
                                     + "需要允许蓝牙权限，否则扫描不会开始。")) {
                    Button {
                        model.toggleRunning()
                    } label: {
                        HStack {
                            Spacer()
                            Text(model.running ? "停止自动化" : "启动自动化")
                                .bold()
                            Spacer()
                        }
                    }
                    .foregroundColor(model.running ? .red : .accentColor)

                    Button("手动重新判定") { model.rejudge() }
                }
            }
            .navigationTitle("BYD 车钥匙")
        }
        .navigationViewStyle(.stack)
    }

    private func row(_ k: String, _ v: String) -> some View {
        HStack(alignment: .top) {
            Text(k).foregroundColor(.secondary)
            Spacer()
            Text(v)
                .multilineTextAlignment(.trailing)
                .font(.callout.monospacedDigit())
        }
    }
}

// MARK: - 控制页

private struct ControlTab: View {

    @ObservedObject var model: SessionModel

    /// 两列网格。
    private let cols = [GridItem(.flexible()), GridItem(.flexible())]

    var body: some View {
        NavigationView {
            ScrollView {
                LazyVGrid(columns: cols, spacing: 12) {
                    ForEach(BydKeyCodes.Action.allCases, id: \.self) { action in
                        Button {
                            model.perform(action)
                        } label: {
                            VStack(spacing: 6) {
                                Image(systemName: icon(for: action))
                                    .font(.title2)
                                Text(action.title)
                                    .font(.callout)
                            }
                            .frame(maxWidth: .infinity, minHeight: 76)
                        }
                        // 解锁是高风险动作，Android 侧也标 danger
                        .foregroundColor(action.isDanger ? .orange : .accentColor)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(action.isDanger ? Color.orange : Color.accentColor,
                                        lineWidth: 1)
                        )
                    }
                }
                .padding()

                Text("动作需要数字钥匙认证通过（引擎显示「已认证」）后才有效。")
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .padding(.horizontal)
                    .padding(.bottom, 24)
            }
            .navigationTitle("车控")
        }
        .navigationViewStyle(.stack)
    }

    private func icon(for a: BydKeyCodes.Action) -> String {
        switch a {
        case .unlock: return "lock.open"
        case .lock: return "lock"
        case .trunk, .openRearDoor: return "car.rear"
        case .closeRearDoor: return "car.rear.and.tire.marks"
        case .windowClose: return "arrow.up.square"
        case .acOn, .acOff: return "snowflake"
        case .stall: return "power"
        case .startEngine: return "key.fill"
        case .flashLight: return "light.max"
        case .searchAuto: return "location.magnifyingglass"
        }
    }
}

// MARK: - 日志页

private struct LogTab: View {

    @ObservedObject var model: SessionModel

    var body: some View {
        NavigationView {
            List {
                Section(header: Text("凭证")) {
                    CredentialSection(model: model)
                }

                ImportSection(model: model)

                Section(header: Text("会话日志")) {
                    if model.logs.isEmpty {
                        Text("暂无日志").foregroundColor(.secondary)
                    } else {
                        ForEach(model.logs) { line in
                            HStack(alignment: .top, spacing: 8) {
                                Text(line.stamp)
                                    .font(.caption2.monospacedDigit())
                                    .foregroundColor(.gray)
                                Text(line.text)
                                    .font(.caption.monospaced())
                            }
                        }
                    }
                }
            }
            .navigationTitle("日志")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("清空") { model.clearLogs() }
                }
            }
        }
        .navigationViewStyle(.stack)
    }
}

// MARK: - 凭证录入

/// 凭证录入。DK 模式需要 32 位十六进制 DK + MAC；老协议需要 11 位 uid + 密码。
private struct CredentialSection: View {

    @ObservedObject var model: SessionModel

    @State private var dkHex = ""
    @State private var mac = ""
    @State private var vin = ""
    @State private var uid = ""
    @State private var password = ""
    @State private var mode: BydKeyCodes.ProtocolMode = .dk
    @State private var message = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Picker("协议", selection: $mode) {
                Text("新协议 (DK)").tag(BydKeyCodes.ProtocolMode.dk)
                Text("老协议 (密码)").tag(BydKeyCodes.ProtocolMode.legacy)
            }
            .pickerStyle(SegmentedPickerStyle())
            .onChange(of: mode) { m in
                model.store.setMode(m)
            }

            if mode == .dk {
                field("DK (32 位十六进制)", $dkHex)
                field("车辆 MAC", $mac)
            } else {
                field("手机号 / 用户标识 (11 位)", $uid)
                field("密码", $password)
            }

            field("VIN (可空)", $vin)

            HStack {
                Button("保存") { save() }
                Spacer()
                Text(message)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
        .textInputAutocapitalization(.never)
        .disableAutocorrection(true)
        .onAppear(perform: load)
    }

    private func field(_ title: String, _ binding: Binding<String>) -> some View {
        TextField(title, text: binding)
            .font(.callout.monospaced())
            .textFieldStyle(RoundedBorderTextFieldStyle())
    }

    private func load() {
        let store = model.store
        dkHex = store.dkHex()
        mac = store.mac()
        vin = store.vin()
        uid = store.uid11()
        mode = store.mode()
    }

    private func save() {
        let store = model.store
        store.setMode(mode)
        store.setVin(vin)
        if mode == .dk {
            store.setDkHex(dkHex.trimmingCharacters(in: .whitespacesAndNewlines))
            store.setMac(mac.trimmingCharacters(in: .whitespacesAndNewlines))
            message = store.hasDk ? "已保存 DK" : "DK 格式不正确（需 32 位十六进制）"
        } else {
            store.setUid11(uid.trimmingCharacters(in: .whitespacesAndNewlines))
            store.setPassword(password)
            message = store.hasLegacy ? "已保存老协议凭证" : "uid 或密码不完整"
        }
        model.appendLog(message)
    }
}

// MARK: - Android 凭证一键导入

/// 把 Android 端已绑定好的凭证粘进来，直接可用。
///
/// 用户当前这台车在 MuMu 里是**老协议**绑定，扫码拿不到可用的钥匙材料，
/// 但凭证本身已经在 Android 上拿到了。把 `credentials_extracted.json`
/// 或 `ble_watch_session` 的 JSON 粘进这里即可，不必重新授权。
private struct ImportSection: View {

    @ObservedObject var model: SessionModel

    @State private var json = ""
    @State private var report: ImportReport?
    @State private var showEditor = false
    /// 摄像头扫码导入。原来那个「扫码」标签页是**生成**二维码给手表扫，
    /// 走云端授权；这里才是用手机摄像头**读**凭证二维码，两条路完全不同。
    @State private var showScanner = false

    var body: some View {
        Section(
            header: Text("从 Android 导入"),
            footer: Text("粘贴 Android 端导出的 `credentials_extracted.json`，"
                         + "或 `ble_watch_session` 的 JSON。"
                         + "老协议会写入 MAC / 11 位标识 / 28 位十六进制蓝牙密码。")
        ) {
            HStack {
                Text("当前状态").foregroundColor(.secondary)
                Spacer()
                Text(statusText)
                    .font(.callout)
                    .foregroundColor(statusOK ? .green : .orange)
            }
            HStack {
                Text("密码来源").foregroundColor(.secondary)
                Spacer()
                Text(model.store.pwdSource())
                    .font(.caption.monospaced())
            }

            Button {
                json = CredentialImport.templateJSON(
                    vin: model.store.vin(),
                    mac: model.store.mac()
                )
                showEditor = true
            } label: {
                HStack {
                    Spacer()
                    Text("粘贴凭证 JSON").bold()
                    Spacer()
                }
            }

            // 扫二维码导入：手机上省掉手抄 28 位十六进制
            Button {
                showScanner = true
            } label: {
                HStack {
                    Spacer()
                    Text("扫码导入").bold()
                    Spacer()
                }
            }

            if let r = report {
                ForEach(Array(r.steps.enumerated()), id: \.offset) { _, s in
                    Text("· \(s)")
                        .font(.caption2.monospaced())
                        .foregroundColor(.secondary)
                }
                if r.legacyReady {
                    Text("已就绪：回到「状态」页启动自动化即可。")
                        .font(.caption)
                        .foregroundColor(.green)
                }
            }
        }
        .sheet(isPresented: $showEditor) {
            NavigationView {
                VStack(spacing: 10) {
                    TextEditor(text: $json)
                        .font(.caption.monospaced())
                        .textInputAutocapitalization(.never)
                        .disableAutocorrection(true)
                        .border(Color.gray.opacity(0.3))
                    HStack {
                        Button("清空") { json = "" }
                        Spacer()
                        // iOS 15 兼容性坑：Button 上的 .bold() 和 .fontWeight() 都是
                        // View 扩展，只在 iOS 16+ 可用。唯一 13+ 可用的写法是把
                        // 加粗放在 Text 上（Text.bold()），所以这里用 label 形式。
                        Button {
                            let r = CredentialImport.apply(json: json, to: model.store)
                            report = r
                            model.appendLog("导入凭证：\(r.legacyReady ? "成功" : "不完整")")
                            showEditor = false
                        } label: {
                            Text("导入").bold()
                        }
                    }
                }
                .padding()
                .navigationTitle("导入凭证")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .navigationBarLeading) {
                        Button("关闭") { showEditor = false }
                    }
                }
            }
            .navigationViewStyle(.stack)
        }
        // 摄像头扫码：AVFoundation 全屏取景，扫到 JSON 立即导入并回显结果
        .sheet(isPresented: $showScanner) {
            ScanImportView(model: model)
        }
    }

    private var statusOK: Bool { model.store.hasLegacy || model.store.hasDk }

    private var statusText: String {
        if model.store.hasLegacy { return "老协议可用" }
        if model.store.hasDk { return "DK 可用" }
        return "凭证不完整"
    }
}
