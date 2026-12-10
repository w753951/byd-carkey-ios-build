//
//  ScanBindSheet.swift
//  BydCarKeyApp
//
//  「添加车辆」——真正可用的蓝牙扫描与绑定页。
//
//  === 这里和上一版的区别 ===
//  上一版那个「添加车辆」按钮只往日志写一行字，等于不能点。
//  现在它是完整的可用流程：
//
//    点开 → 立即开始扫描 → 实时列出周边设备（名称 / RSSI / 是否带 BYD 服务）
//         → 点某个设备 → 绑定为控车目标 → 可立即试连
//
//  这条路径**不需要云端**，只用 CoreBluetooth，所以现在就能用。
//
//  === 为什么能当"添加车辆"用 ===
//  iOS 上没有车辆 VIN 可拿，判定与连接都靠 CBPeripheral.identifier（随机 UUID）
//  和广播信号。所以"添加车辆"在 iOS 侧的等价操作就是：
//    记住这台车的蓝牙标识 → 后续按 RSSI 判定走近/远离
//  这正是本页做的事。
//

import SwiftUI
import BydCarKey

struct ScanBindSheet: View {

    @ObservedObject var model: SessionModel
    @Environment(\.presentationMode) private var presentationMode

    /// 扫到的设备，按 RSSI 降序（最近的在上面）。
    @State private var devices: [DiscoveredDevice] = []
    /// 是否在扫描。
    @State private var scanning = false
    /// 已点选的设备（确认后绑定）。
    /// 待确认绑定的设备。alert(item:) 需要 Identifiable，而 DiscoveredDevice
    /// 是库里的结构体不能加协议，所以用 isPresented + 可选值组合。
    @State private var picking: DiscoveredDevice?
    @State private var showBindAlert = false
    /// 绑定成功后提示。
    @State private var boundName: String?

    var body: some View {
        NavigationView {
            List {
                Section {
                    HStack {
                        Circle()
                            .fill(scanning ? Color.green : Color.gray)
                            .frame(width: 8, height: 8)
                        Text(scanning ? "正在搜索周边蓝牙设备…" : "未在搜索")
                            .font(.callout)
                        Spacer()
                        Text("\(devices.count) 台")
                            .font(.caption).foregroundColor(.secondary)
                    }
                    .padding(.vertical, 2)
                } footer: {
                    Text("把手机靠近车辆，等它出现在列表里。RSSI 越接近 0 说明离得越近。")
                }

                Section(header: Text("找到的设备")) {
                    if devices.isEmpty {
                        HStack {
                            Spacer()
                            VStack(spacing: 8) {
                                ProgressView()
                                Text(scanning ? "搜索中…" : "点下方按钮开始搜索")
                                    .font(.caption).foregroundColor(.secondary)
                            }
                            .padding(.vertical, 24)
                            Spacer()
                        }
                    } else {
                        ForEach(devices, id: \.id) { dev in
                            Button {
                                picking = dev
                                showBindAlert = true
                            } label: {
                                deviceRow(dev)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }

                if let name = boundName {
                    Section(header: Text("已绑定")) {
                        HStack {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundColor(.green)
                            Text(name).font(.callout)
                            Spacer()
                        }
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("添加车辆")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(scanning ? "停止" : "开始") {
                        if scanning { stop() } else { start() }
                    }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("完成") {
                        stop()
                        presentationMode.wrappedValue.dismiss()
                    }
                }
            }
            .onAppear(perform: start)
            .onDisappear(perform: stop)
            .alert(isPresented: $showBindAlert) {
                // 先算好字符串再交给 Alert，避免 Text 里嵌套可选链导致类型推断失败。
                var msg = ""
                if let d = picking {
                    let name = d.name ?? "未知"
                    let svc = d.hasBydService
                        ? "广播里带 BYD 服务标识"
                        : "广播里没有 BYD 服务标识，可能不是车机"
                    msg = "名称：" + name + "\nRSSI：" + String(d.rssi) + " dBm\n" + svc
                }
                return Alert(
                    title: Text("绑定这台车？"),
                    message: Text(msg),
                    primaryButton: .default(Text("绑定")) {
                        if let d = picking { bind(d) }
                    },
                    secondaryButton: .cancel(Text("取消"))
                )
            }
        }
        .navigationViewStyle(.stack)
    }

    // MARK: 行

    private func deviceRow(_ dev: DiscoveredDevice) -> some View {
        HStack(spacing: 12) {
            Image(systemName: dev.hasBydService ? "car.fill" : "dot.radiowaves.left.and.right")
                .foregroundColor(dev.hasBydService ? .accentColor : .secondary)
                .frame(width: 22)

            VStack(alignment: .leading, spacing: 2) {
                Text(dev.name ?? "未命名设备")
                    .font(.callout)
                    .foregroundColor(.primary)
                Text(dev.id.uuidString.prefix(18) + "…")
                    .font(.caption2.monospaced())
                    .foregroundColor(.secondary)
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 2) {
                Text("\(dev.rssi)")
                    .font(.callout.monospacedDigit())
                    .foregroundColor(signalColor(dev.rssi))
                Text(signalText(dev.rssi))
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
        }
        .contentShape(Rectangle())
    }

    private func signalColor(_ rssi: Int) -> Color {
        if rssi >= -60 { return .green }
        if rssi >= -75 { return .orange }
        return .secondary
    }

    private func signalText(_ rssi: Int) -> String {
        if rssi >= -60 { return "很近" }
        if rssi >= -75 { return "中等" }
        if rssi >= -90 { return "较远" }
        return "很远"
    }

    // MARK: 动作

    private func start() {
        devices = []
        scanning = true
        // 会话把发现到的设备抛上来，这里按 RSSI 排序去重
        model.beginDiscovery { dev in
            if let i = devices.firstIndex(where: { $0.id == dev.id }) {
                devices[i] = dev
            } else {
                devices.append(dev)
            }
            devices.sort { $0.rssi > $1.rssi }
            if devices.count > 60 { devices.removeLast(devices.count - 60) }
        }
    }

    private func stop() {
        scanning = false
        model.endDiscovery()
    }

    private func bind(_ dev: DiscoveredDevice) {
        model.bindTarget(dev)
        boundName = dev.name ?? dev.id.uuidString
        picking = nil
        // 绑定后停扫，省电
        stop()
    }
}
