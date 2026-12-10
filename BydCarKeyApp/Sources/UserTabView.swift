//
//  UserTabView.swift
//  BydCarKeyApp
//
//  「用户」页 —— 对齐 Android 侧截图的分组结构：
//
//  ┌ 顶部车辆卡：未添加车辆 / 切换车辆
//  ├ 车辆与钥匙：车辆管理 · 扫码授权钥匙 · 车牌号 · 车辆名称
//  ├ 应用常驻：守护中·白名单未加
//  └ 显示与控制：主题 · HUD 设置
//
//  === 诚实边界 ===
//  · 车辆管理 / 车牌号 / 车辆名称 需要云端账号数据（BydCloud 未通），
//    现在点开可编辑但只存本地，不会同步到 BYD 账号。
//  · 应用常驻在 iOS 上是**不存在**的能力（iOS 不允许常驻后台进程）。
//    这里改成「后台蓝牙保活」，并如实说明它与 Android 常驻的区别，
//    不假装成同一个东西。
//  · HUD 设置：原 App 是把车况投到车载 HUD；iOS 侧没有对应硬件通道，
//    改为「前台常亮显示」这个能做且有意义的替代。
//

import SwiftUI
import BydCarKey

struct UserTabView: View {

    @ObservedObject var model: SessionModel

    /// 车牌号（本地）。
    @AppStorage("user.plate") private var plate: String = ""
    /// 车辆名称（本地）。
    @AppStorage("user.carName") private var carName: String = ""
    /// 深色主题（跟随系统为默认）。
    @AppStorage("user.darkMode") private var darkMode: Bool = true
    /// 前台常亮。
    @AppStorage("user.keepAwake") private var keepAwake: Bool = false

    @State private var editing: EditTarget?
    @State private var showQrAuth = false
    @State private var showScan = false
    /// 导出凭证用。导出内容等价于车钥匙，弹窗里明示了这一点。
    @State private var showExport = false

    private enum EditTarget: String, Identifiable {
        case plate, carName
        var id: String { rawValue }
        var title: String { self == .plate ? "车牌号" : "车辆名称" }
        var placeholder: String { self == .plate ? "如 粤B12345" : "如 我的车" }
    }

    var body: some View {
        NavigationView {
            List {
                Section {
                    vehicleRow
                }

                Section(header: Text("车辆与钥匙")) {
                    Button {
                        showScan = true
                    } label: {
                        rowContent(icon: "car.2",
                                   title: "车辆管理",
                                   value: model.boundTarget.isEmpty ? "0 辆 · 去添加" : "1 辆",
                                   valueColor: model.boundTarget.isEmpty ? .orange : .secondary)
                    }
                    .buttonStyle(.plain)

                    Button {
                        showQrAuth = true
                    } label: {
                        rowContent(icon: "qrcode.viewfinder",
                                   title: "扫码授权钥匙",
                                   value: model.isAuthorized ? "已授权" : "未授权",
                                   valueColor: model.isAuthorized ? .green : .secondary)
                    }
                    .buttonStyle(.plain)

                    Button {
                        showExport = true
                    } label: {
                        rowContent(icon: "square.and.arrow.up.on.square",
                                   title: "导出凭证",
                                   value: model.cloudReady ? "含云端会话" : "仅蓝牙",
                                   valueColor: model.cloudReady ? .green : .secondary)
                    }
                    .buttonStyle(.plain)

                    Button {
                        editing = .plate
                    } label: {
                        rowContent(icon: "rectangle.and.text.magnifyingglass",
                                   title: "车牌号",
                                   value: plate.isEmpty ? "未设置 · 去填写" : plate,
                                   valueColor: plate.isEmpty ? .orange : .secondary)
                    }
                    .buttonStyle(.plain)

                    Button {
                        editing = .carName
                    } label: {
                        rowContent(icon: "car.side",
                                   title: "车辆名称",
                                   value: carName.isEmpty ? "未命名 · 点此填写" : carName,
                                   valueColor: carName.isEmpty ? .orange : .secondary)
                    }
                    .buttonStyle(.plain)
                }

                Section(header: Text("应用常驻")) {
                    HStack {
                        Label("后台蓝牙保活", systemImage: "cpu")
                        Spacer()
                        Text(model.keepAliveText)
                            .font(.callout)
                            .foregroundColor(keepAliveColor)
                        Toggle("", isOn: Binding(
                            get: { model.keepAliveOn },
                            set: { model.setKeepAlive($0) }
                        ))
                        .labelsHidden()
                    }

                    ForEach(Array(model.keepAliveDiag.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption2.monospaced())
                            .foregroundColor(.secondary)
                    }

                    Text("iOS 没有 Android 那种白名单常驻。这里靠四层叠加提高存活率："
                         + "蓝牙后台模式与状态恢复、保持活跃连接、显著位置变化唤醒、后台任务续期。"
                         + "被系统彻底杀掉（比如手动上滑）后需要重新打开一次 App。")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Section(header: Text("显示与控制")) {
                    HStack {
                        Label("深色外观", systemImage: "paintbrush")
                        Spacer()
                        Toggle("", isOn: $darkMode).labelsHidden()
                    }

                    HStack {
                        Label("前台常亮", systemImage: "rectangle.inset.filled")
                        Spacer()
                        Toggle("", isOn: $keepAwake).labelsHidden()
                    }

                    Text("原 App 的「HUD 设置」是把车况投到车载 HUD，"
                         + "iOS 侧没有这条硬件通道；这里换成前台常亮显示车况。")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }

                Section {
                    rowContent(icon: "info.circle", title: "关于",
                               value: "比亚迪钥匙 1.0", valueColor: .secondary)
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("用户")
            .navigationBarTitleDisplayMode(.inline)
        }
        .navigationViewStyle(.stack)
        .preferredColorScheme(darkMode ? .dark : .light)
        .sheet(item: $editing) { which in
            TextEditSheet(title: which.title,
                          placeholder: which.placeholder,
                          initial: which == .plate ? plate : carName) { v in
                if which == .plate { plate = v } else { carName = v }
            }
        }
        .sheet(isPresented: $showScan) {
            ScanBindSheet(model: model)
        }
        .sheet(isPresented: $showQrAuth) {
            NavigationView { QrAuthSheet(model: model) }
                .navigationViewStyle(.stack)
        }
        .sheet(isPresented: $showExport) {
            NavigationView { CredentialExportSheet(store: model.store) }
                .navigationViewStyle(.stack)
        }
    }

    private var keepAliveColor: Color {
        if model.keepAliveText.contains("已连接") { return .green }
        if model.keepAliveText.contains("守护中") || model.keepAliveText.contains("恢复") { return .orange }
        return .secondary
    }

    // MARK: 行件

    private var vehicleRow: some View {
        HStack(spacing: 12) {
            RoundedRectangle(cornerRadius: 8)
                .fill(Color(.tertiarySystemFill))
                .frame(width: 44, height: 44)
                .overlay(Image(systemName: "car.side.fill").foregroundColor(.accentColor))

            VStack(alignment: .leading, spacing: 3) {
                Text(carName.isEmpty
                     ? (model.boundTarget.isEmpty ? "未添加车辆" : model.boundTarget)
                     : carName)
                    .font(.headline)
                HStack(spacing: 4) {
                    Circle().fill(model.isAuthorized ? Color.green : Color.gray)
                        .frame(width: 6, height: 6)
                    Text(model.isAuthorized ? "已授权 · 可开始控车"
                         : (model.boundTarget.isEmpty ? "添加车辆后开始控车" : "已绑定 · 待授权"))
                        .font(.caption2).foregroundColor(.secondary)
                }
            }
            Spacer()
            Button {
                showScan = true
            } label: {
                Text("切换车辆").font(.callout).foregroundColor(.accentColor)
            }
            .buttonStyle(.plain)
        }
        .padding(.vertical, 4)
    }


    private func rowContent(icon: String, title: String, value: String,
                            valueColor: Color) -> some View {
        HStack {
            Label(title, systemImage: icon)
            Spacer()
            Text(value).font(.callout).foregroundColor(valueColor)
                .lineLimit(1).minimumScaleFactor(0.8)
            Image(systemName: "chevron.right")
                .font(.caption2).foregroundColor(.secondary)
        }
        .foregroundColor(.primary)
        .contentShape(Rectangle())
    }
}

// MARK: - 文本编辑面板

private struct TextEditSheet: View {

    let title: String
    let placeholder: String
    let initial: String
    let onSave: (String) -> Void

    @Environment(\.presentationMode) private var presentationMode
    @State private var text = ""

    var body: some View {
        NavigationView {
            Form {
                Section {
                    TextField(placeholder, text: $text)
                        .disableAutocorrection(true)
                }
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("取消") { presentationMode.wrappedValue.dismiss() }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("保存") {
                        onSave(text.trimmingCharacters(in: .whitespacesAndNewlines))
                        presentationMode.wrappedValue.dismiss()
                    }
                }
            }
            .onAppear { text = initial }
        }
        .navigationViewStyle(.stack)
    }
}
