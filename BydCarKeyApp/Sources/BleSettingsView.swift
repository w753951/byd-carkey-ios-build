//
//  BleSettingsView.swift
//  BydCarKeyApp
//
//  蓝牙参数设置界面 —— 逐项对齐 Android 侧的「蓝牙设置」四个分页。
//
//  数据来源有两个，刻意分工明确：
//    · BleTuneConfig.allItems / tabs  —— 参数定义（标题、类型、范围、单位、说明、选项）
//    · BleTuneConfig.string/set       —— 读写与范围裁剪
//  界面层不硬编码任何参数细节，全部从 allItems 渲染。
//  这样以后加参数只改 BleTuneConfig，界面自动跟上。
//
//  iOS 15 兼容：用 NavigationView + navigationBarTrailing，
//  不用 NavigationStack / topBarTrailing / presentationDetents。
//  输入框用 TextField 而非 iOS 16 的 Stepper 组合，避免可用性标注问题。
//

import SwiftUI
import BydCarKey

// MARK: - 设置主页（四个分页）

struct BleSettingsView: View {

    @ObservedObject var model: SessionModel

    /// 当前分页 id（tune/near/far/misc/scan/chime）。
    /// 对应截图里顶部的四个胶囊：波形调整 / 走近解锁 / 离开锁车 / 抑制。
    @State private var tab: String = "tune"

    /// 编辑中的值。key → 字符串。
    /// 只在「保存」时写回配置，这样用户可以改一半反悔。
    @State private var draft: [String: String] = [:]
    /// 是否已从配置初始化 draft。
    @State private var loaded = false
    /// 保存后的轻提示。
    @State private var toast: String?
    /// 多选编辑目标。
    private enum MultiEdit: String, Identifiable { case days, wifi
        var id: String { rawValue } }
    @State private var editingMulti: MultiEdit?
    /// 周边 / 已保存的 SSID 候选。
    @State private var ssidCandidates: [String] = []

    var body: some View {
        VStack(spacing: 0) {
            tabBar
            Divider()
            ScrollView {
                VStack(spacing: 16) {
                    ForEach(items, id: \.key) { (item: TuneItem) in
                        row(for: item)
                    }
                    if tab == "misc" {
                        collectionStateCard
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 14)
            }
            bottomBar
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("蓝牙设置")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear(perform: loadDraft)
        .sheet(item: $editingMulti) { which in
            if which == .days {
                DayPickerSheet(text: Binding(
                    get: { draft["ble.workDays"] ?? "1,2,3,4,5" },
                    set: { draft["ble.workDays"] = $0 }
                ))
            } else {
                WifiPickerSheet(
                    candidates: ssidCandidates,
                    current: Binding(
                        get: { draft["ble.wifiPauseList"] ?? "" },
                        set: { draft["ble.wifiPauseList"] = $0 }
                    )
                )
            }
        }
    }

    /// 收集 SSID 候选：已保存的 + 系统当前连着的（iOS 上很可能拿不到）。
    private func loadSsidCandidates() {
        var set = Set<String>()
        for line in (draft["ble.wifiPauseList"] ?? "").split(separator: "\n") {
            let c = BleTuneConfig.cleanSsid(String(line))
            if !c.isEmpty { set.insert(c) }
        }
        for s in WifiPauseGuard.shared.knownSsids() where !s.isEmpty {
            set.insert(s)
        }
        ssidCandidates = set.sorted()
    }

    // MARK: 分页

    private var tabBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 10) {
                ForEach(Array(BleTuneConfig.tabs.enumerated()), id: \.offset) { pair in
                    let t = pair.element
                    Button {
                        tab = t.id
                    } label: {
                        Text(t.title)
                            .font(.subheadline)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 9)
                            .background(
                                Capsule().fill(tab == t.id
                                    ? Color.accentColor
                                    : Color(.secondarySystemBackground))
                            )
                            .foregroundColor(tab == t.id ? .white : .primary)
                    }
                    .buttonStyle(TapFeedbackStyle())
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
        }
        .background(Color(.systemGroupedBackground))
    }

    /// 当前分页要显示的参数，保持 allItems 的声明顺序。
    private var items: [TuneItem] {
        BleTuneConfig.allItems.filter { $0.tab == tab }
    }

    // MARK: 单行渲染

    @ViewBuilder
    private func row(for item: TuneItem) -> some View {
        switch item.kind {
        case .bool:   boolRow(item)
        case .int:    numberRow(item, isDouble: false)
        case .double: numberRow(item, isDouble: true)
        case .choice: choiceRow(item)
        case .info:   infoRow(item)
        }
    }

    /// 开关行。
    private func boolRow(_ item: TuneItem) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 3) {
                Text(item.title).font(.body)
                if !item.desc.isEmpty {
                    Text(item.desc)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 12)
            Toggle("", isOn: Binding(
                get: { (draft[item.key] ?? item.defaultValue) == "1" },
                set: { draft[item.key] = $0 ? "1" : "0" }
            ))
            .labelsHidden()
        }
        .padding(.vertical, 10)
        .padding(.horizontal, 14)
        .background(RoundedRectangle(cornerRadius: 12)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    /// 数值行。抽成独立子视图，TextField 绑定**本地** @State，
    /// 避免每敲一个字就改共享 draft 字典 → 整页重建 → 输入框丢焦点。
    private func numberRow(_ item: TuneItem, isDouble: Bool) -> some View {
        NumberRow(
            item: item,
            isDouble: isDouble,
            value: draft[item.key] ?? item.defaultValue,
            onChange: { draft[item.key] = $0 }
        )
    }

    /// 枚举行。ble.workDays 与 ble.wifiPauseList 是多选，走 sheet；
    /// 其余单选项用 Menu，避免 NavigationLink 在多级 Form 里的返回惯性。
    private func choiceRow(_ item: TuneItem) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(item.title).font(.body)
                Spacer()
                if item.key == "ble.workDays" {
                    Button {
                        editingMulti = .days
                    } label: { chevronValue(Self.describeDays(draft[item.key] ?? item.defaultValue)) }
                    .buttonStyle(TapFeedbackStyle())
                } else if item.key == "ble.wifiPauseList" {
                    Button {
                        loadSsidCandidates()
                        editingMulti = .wifi
                    } label: { chevronValue(currentChoiceText(item)) }
                    .buttonStyle(TapFeedbackStyle())
                } else {
                Menu {
                    ForEach(item.options, id: \.value) { opt in
                        Button {
                            draft[item.key] = opt.value
                        } label: {
                            if currentChoiceText(item) == opt.title {
                                Label(opt.title, systemImage: "checkmark")
                            } else {
                                Text(opt.title)
                            }
                        }
                    }
                } label: {
                    chevronValue(currentChoiceText(item))
                }
                }
            }
            if !item.desc.isEmpty {
                Text(item.desc)
                    .font(.caption2)
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 10)
        .padding(.horizontal, 14)
        .background(RoundedRectangle(cornerRadius: 12)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    /// 只读信息行（如「当前采集状态」）。
    private func infoRow(_ item: TuneItem) -> some View {
        HStack {
            Text(item.title).font(.body)
            Spacer()
            Text(model.collectStateText)
                .foregroundColor(.orange)
                .font(.callout)
        }
        .padding(.vertical, 10)
        .padding(.horizontal, 14)
        .background(RoundedRectangle(cornerRadius: 12)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    private func chevronValue(_ text: String) -> some View {
        HStack(spacing: 4) {
            Text(text).foregroundColor(.secondary)
            Image(systemName: "chevron.right")
                .font(.caption2)
                .foregroundColor(.secondary)
        }
    }

    private func currentChoiceText(_ item: TuneItem) -> String {
        let v = draft[item.key] ?? item.defaultValue
        if item.key == "ble.workDays" {
            return Self.describeDays(v)
        }
        if item.key == "ble.wifiPauseList" {
            let n = v.split(separator: "\n").filter { !$0.isEmpty }.count
            return n == 0 ? "未选择（不停采）" : "已选 \(n) 个"
        }
        return item.options.first { $0.value == v }?.title ?? v
    }

    /// `1,2,3,4,5` → `周一、周二、周三、周四、周五`。
    static func describeDays(_ raw: String) -> String {
        let names = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]
        let picked = raw.split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
        guard !picked.isEmpty else { return "未选择" }
        let sorted = picked.sorted()
        if sorted == [1, 2, 3, 4, 5] { return "工作日（周一至周五）" }
        if sorted == [6, 7] { return "周末（周六至周日）" }
        if sorted == [1, 2, 3, 4, 5, 6, 7] { return "每天" }
        return sorted.compactMap { n in (n >= 1 && n <= 7) ? names[n - 1] : nil }
            .joined(separator: "、")
    }

    // MARK: 采集状态卡

    private var collectionStateCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("当前采集状态").font(.headline)
            Text(model.collectStateDetail)
                .font(.caption)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 12)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    // MARK: 底部按钮

    private var bottomBar: some View {
        VStack(spacing: 6) {
            if let t = toast {
                Text(t).font(.caption).foregroundColor(.green)
            }
            HStack(spacing: 12) {
                Button {
                    save()
                } label: {
                    Text("保存")
                        .font(.body.bold())
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                        .background(RoundedRectangle(cornerRadius: 10).fill(Color.accentColor))
                        .foregroundColor(.white)
                }
                .buttonStyle(TapFeedbackStyle())

                Button {
                    restoreDefaults()
                } label: {
                    Text("恢复默认")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                        .background(RoundedRectangle(cornerRadius: 10)
                            .stroke(Color.accentColor, lineWidth: 1))
                        .foregroundColor(.accentColor)
                }
                .buttonStyle(TapFeedbackStyle())
            }
            .padding(.horizontal, 16)
        }
        .padding(.vertical, 10)
        .background(Color(.systemGroupedBackground))
    }

    // MARK: 读写

    /// 把配置读进 draft。只加载当前分页之外的所有项也一起加载，
    /// 否则切换分页时会用默认值覆盖用户已改的值。
    private func loadDraft() {
        guard !loaded else { return }
        loaded = true
        var d: [String: String] = [:]
        for item in BleTuneConfig.allItems where item.kind != .info {
            d[item.key] = model.config.string(item.key)
        }
        draft = d
    }

    /// 保存：逐项写回，由 BleTuneConfig.set 做范围裁剪与联动。
    private func save() {
        for item in BleTuneConfig.allItems where item.kind != .info {
            guard let v = draft[item.key] else { continue }
            model.config.set(item.key, v)
        }
        // 写回后重新读一遍，让裁剪/联动后的真实值反映到界面
        loadDraftReplacing()
        model.appendLog("蓝牙参数已保存")
        showToast("已保存")
    }

    private func loadDraftReplacing() {
        var d: [String: String] = [:]
        for item in BleTuneConfig.allItems where item.kind != .info {
            d[item.key] = model.config.string(item.key)
        }
        draft = d
    }

    private func restoreDefaults() {
        for item in BleTuneConfig.allItems where item.kind != .info {
            model.config.set(item.key, item.defaultValue)
        }
        loadDraftReplacing()
        model.appendLog("蓝牙参数已恢复默认")
        showToast("已恢复默认")
    }

    private func showToast(_ s: String) {
        toast = s
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) {
            if toast == s { toast = nil }
        }
    }
}

// MARK: - 星期多选

/// 对应截图里「自选星期：周一、周二、周三、周四、周五」。
/// 写入格式与 Android 一致：`1,2,3,4,5`（1=周一 … 7=周日）。
struct DayPickerSheet: View {

    @Binding var text: String
    @Environment(\.presentationMode) private var presentationMode

    private let names = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]

    var body: some View {
        List {
            Section(footer: Text("只在「暂停周期」选「自定义」时生效。")) {
                ForEach(1...7, id: \.self) { n in
                    Button {
                        toggle(n)
                    } label: {
                        HStack {
                            Text(names[n - 1]).foregroundColor(.primary)
                            Spacer()
                            if picked.contains(n) {
                                Image(systemName: "checkmark").foregroundColor(.accentColor)
                            }
                        }
                    }
                }
            }
            Section {
                Button("全选工作日") { text = "1,2,3,4,5" }
                Button("全选每天") { text = "1,2,3,4,5,6,7" }
                Button("清空") { text = "" }
            }
        }
        .navigationTitle("自选星期")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button("完成") { presentationMode.wrappedValue.dismiss() }
            }
        }
    }

    private var picked: Set<Int> {
        Set(text.split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) })
    }

    private func toggle(_ n: Int) {
        var set = picked
        if set.contains(n) { set.remove(n) } else { set.insert(n) }
        text = set.sorted().map(String.init).joined(separator: ",")
    }
}

// MARK: - WiFi 多选

/// 对应截图里「停采WiFi：未选择（不停采）」。
/// 存储格式：换行分隔的干净 SSID（`\n` 分隔，与 `BleTuneConfig.wifiPauseList` 一致）。
struct WifiPickerSheet: View {

    let candidates: [String]
    @Binding var current: String
    @Environment(\.presentationMode) private var presentationMode

    /// 手动输入的新 SSID。
    @State private var manual = ""

    var body: some View {
        List {
            Section(header: Text("已选"),
                    footer: Text("iOS 上连接特定 WiFi 时会暂停蓝牙扫描以省电。"
                                 + "读不到 SSID 时不做暂停，属安全降级。")) {
                if selected.isEmpty {
                    Text("未选择（不停采）").foregroundColor(.secondary)
                } else {
                    ForEach(selected, id: \.self) { s in
                        HStack {
                            Text(s)
                            Spacer()
                            Button {
                                remove(s)
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .foregroundColor(.red)
                            }
                            .buttonStyle(TapFeedbackStyle())
                        }
                    }
                }
            }

            Section(header: Text("可选")) {
                if candidates.isEmpty {
                    Text("未获取到周边 WiFi").foregroundColor(.secondary)
                } else {
                    ForEach(candidates.filter { !selected.contains($0) }, id: \.self) { s in
                        Button {
                            add(s)
                        } label: {
                            HStack {
                                Text(s).foregroundColor(.primary)
                                Spacer()
                                Image(systemName: "plus.circle").foregroundColor(.accentColor)
                            }
                        }
                    }
                }
            }

            Section(header: Text("手动添加")) {
                HStack {
                    TextField("WiFi 名称", text: $manual)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    Button("添加") {
                        let c = BleTuneConfig.cleanSsid(manual)
                        if !c.isEmpty { add(c); manual = "" }
                    }
                }
            }
        }
        .navigationTitle("停采 WiFi")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button("完成") { presentationMode.wrappedValue.dismiss() }
            }
        }
    }

    private var selected: [String] {
        current.split(separator: "\n")
            .map { BleTuneConfig.cleanSsid(String($0)) }
            .filter { !$0.isEmpty }
    }

    private func add(_ s: String) {
        var set = Set(selected)
        set.insert(s)
        current = set.sorted().joined(separator: "\n")
    }

    private func remove(_ s: String) {
        var set = Set(selected)
        set.remove(s)
        current = set.sorted().joined(separator: "\n")
    }
}

// MARK: - 数值行

/// 独立子视图，TextField 用本地 @State 缓存输入，
/// 只在输入结束（失焦或回车）时回写给父视图。
/// 这样打字过程不会重建整个设置页，也不会丢焦点。
private struct NumberRow: View {

    let item: TuneItem
    let isDouble: Bool
    let value: String
    let onChange: (String) -> Void

    @State private var text: String = ""
    @State private var initialized = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(item.title).font(.body)
                Spacer(minLength: 8)
                TextField(item.defaultValue, text: $text)
                    .keyboardType(isDouble ? .decimalPad : .numbersAndPunctuation)
                    .multilineTextAlignment(.trailing)
                    .frame(width: 82)
                    .textFieldStyle(RoundedBorderTextFieldStyle())
                    .onChange(of: text) { newValue in
                        // 输入过程只改本地状态；但为了「保存」时能拿到最新值，
                        // 这里也回写一次（回写的是父视图字典，不触发本视图重建）
                        onChange(newValue)
                    }
                if !item.unit.isEmpty {
                    Text(item.unit).font(.caption).foregroundColor(.secondary)
                        .frame(width: 26, alignment: .leading)
                }
                Button("重置") {
                    text = item.defaultValue
                    onChange(item.defaultValue)
                }
                .font(.caption)
                .foregroundColor(.accentColor)
                .buttonStyle(.plain)
            }
            Text("范围 \(item.minValue) ~ \(item.maxValue)")
                .font(.caption2).foregroundColor(.secondary)
            if !item.desc.isEmpty {
                Text(item.desc)
                    .font(.caption2).foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.vertical, 10)
        .padding(.horizontal, 14)
        .background(RoundedRectangle(cornerRadius: 12)
            .fill(Color(.secondarySystemGroupedBackground)))
        .onAppear {
            if !initialized { text = value; initialized = true }
        }
    }
}

// MARK: - 按压反馈

/// 统一的按压反馈。原来的 PlainButtonStyle 完全没有视觉反馈，
/// 加上页面重建时的重绘，很容易让人觉得「点了没反应」。
struct TapFeedbackStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.55 : 1.0)
            .animation(.easeOut(duration: 0.1), value: configuration.isPressed)
    }
}
