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

    /// 只持有引用，不订阅 @Published。
    /// 之前这里是 @ObservedObject —— model 任何一个 @Published 变化
    /// 都会让 ContentView 重建，进而四个 Tab 全部重建，
    /// 这是整体卡顿与闪烁的主因。订阅下沉到各 Tab 内部。
    let model: SessionModel

    var body: some View {
        TabView {
            // 严格对齐 Android 的四页：车辆 / 蓝牙 / 消息 / 用户。
            VehicleTabView(model: model)
                .tabItem { Label("车辆", systemImage: "car.fill") }

            BleTabView(model: model)
                .tabItem { Label("蓝牙", systemImage: "antenna.radiowaves.left.and.right") }

            MessageTabView(model: model)
                .tabItem { Label("消息", systemImage: "ellipsis.bubble") }

            UserTabView(model: model)
                .tabItem { Label("用户", systemImage: "person.crop.circle") }
        }
    }
}

// MARK: - 消息页

struct MessageTabView: View {

    @ObservedObject var model: SessionModel

    var body: some View {
        NavigationView {
            List {
                Section(header: Text("凭证")) {
                    CredentialSection(model: model)
                }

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
            .navigationTitle("消息")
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
    /// 扫码导入面板。用摄像头**读**凭证二维码，省掉手抄 28 位十六进制。
    @State private var showScanner = false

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
                field("密码 或 28 位载荷", $password)
            }

            field("VIN (可空)", $vin)

            HStack {
                Button("保存") { save() }
                Spacer()
                Text(message)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }

            // 扫码导入：把已绑定好的车钥匙凭证整包写进本机。
            // 注意这跟「扫码授权」是两回事 —— 那个是生成二维码给手表扫，
            // 这个是用手机摄像头读一张凭证二维码。
            Button {
                showScanner = true
            } label: {
                HStack {
                    Spacer()
                    Text("扫码导入").font(.body.bold())
                    Spacer()
                }
            }
            .buttonStyle(BorderlessButtonStyle())
            .padding(.vertical, 6)
        }
        .textInputAutocapitalization(.never)
        .disableAutocorrection(true)
        .onAppear(perform: load)
        .sheet(isPresented: $showScanner) {
            ScanImportView(model: model)
        }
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
            // hasDk / hasLegacy 是 StoredKey 的成员，不是 CarKeyStore 的。
            // store.key() 会按当前 mode 校验完整性，用它判断最准确。
            message = (store.key() != nil) ? "已保存 DK" : "DK 格式不正确（需 32 位十六进制）"
        } else {
            store.setUid11(uid.trimmingCharacters(in: .whitespacesAndNewlines))
            // 关键分叉：手输的可能是 28 位十六进制载荷，也可能是明文口令。
            // 前者必须走 setPasswordHex（不做 MD5），后者才走 setPassword。
            // 一刀切都走 setPassword 就会对载荷二次哈希，车上必然认证失败。
            let p = password.trimmingCharacters(in: .whitespacesAndNewlines)
            let isHexPayload = (p.count == 28) && p.allSatisfy { $0.isHexDigit }
            if isHexPayload {
                store.setPasswordHex(p)
            } else if !p.isEmpty {
                store.setPassword(p)
            }
            message = (store.key() != nil)
                ? "已保存老协议凭证（密码来源：\(store.pwdSource())）"
                : "uid 或密码不完整"
        }
        model.appendLog(message)
    }
}
