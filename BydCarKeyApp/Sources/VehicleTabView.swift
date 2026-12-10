//
//  VehicleTabView.swift
//  BydCarKeyApp
//
//  「车辆」页 —— 对齐 Android 侧截图：
//
//  ┌ 顶部：迪联管家 + MQTT 状态胶囊 + HUD
//  ├ 车辆卡：未添加车辆时显示「添加车辆后查看车辆状态」+ 添加按钮
//  │          已授权后改为车况网格
//  ├ 远程空调卡：温度滑杆 16~32℃ / 风量 1~7 档 / 时长 10~25 分
//  │             内循环 / 前除霜 / 后除霜 / 关闭空调 / 立即开启
//  └ 其他车控（折叠区）：解锁/上锁/尾门/升窗/闪灯/寻车/熄火/启动
//
//  === 诚实边界 ===
//  远程空调的「温度 / 风量 / 时长」在原 App 里是**云端指令参数**，
//  走 BydCloud 的 postSecure。云端链路还没通（扫码授权仍在定位接口），
//  所以这里的滑杆能调、能记住设置，但真正下发会走蓝牙的 acOn/acOff，
//  带不上温度和风量参数。
//  界面上会明确标注「蓝牙通道仅支持开关，温度风量需云端」，不假装支持。
//

import SwiftUI
import BydCarKey

struct VehicleTabView: View {

    @ObservedObject var model: SessionModel

    /// 空调面板状态（本地持久化，重启后保留）。
    @AppStorage("ac.temperature") private var temperature: Double = 24
    @AppStorage("ac.fanLevel") private var fanLevel: Int = 3
    @AppStorage("ac.minutes") private var minutes: Int = 20
    @AppStorage("ac.innerLoop") private var innerLoop: Bool = true
    @AppStorage("ac.frontDefrost") private var frontDefrost: Bool = false
    @AppStorage("ac.rearDefrost") private var rearDefrost: Bool = false

    /// 其他车控是否展开。
    @State private var showMore = false
    /// 扫描绑定页。
    @State private var showScan = false

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 14) {
                    vehicleCard
                    // 熄火锁车一键链放在空调卡上方：这是最高频的离车动作，
                    // 不该埋在「其他车控」折叠区里翻两次才点到。
                    if model.isAuthorized { stallLockButton }
                    acCard
                    moreControls
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("车辆")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    HStack(spacing: 6) {
                        Text("迪联管家").font(.headline)
                    }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    HStack(spacing: 8) {
                        Text("MQTT")
                            .font(.caption2)
                            .padding(.horizontal, 8).padding(.vertical, 3)
                            .background(Capsule().fill(Color(.tertiarySystemFill)))
                            .foregroundColor(.secondary)
                        Text("HUD")
                            .font(.caption2.bold())
                            .padding(.horizontal, 8).padding(.vertical, 3)
                            .background(Capsule().fill(Color(.tertiarySystemFill)))
                    }
                }
            }
        }
        .navigationViewStyle(.stack)
        .sheet(isPresented: $showScan) {
            ScanBindSheet(model: model)
        }
    }

    // MARK: 车辆卡

    private var vehicleCard: some View {
        VStack(spacing: 14) {
            if !model.isAuthorized {
                // 未授权态：和截图一致
                Image(systemName: "car.side")
                    .font(.system(size: 46))
                    .foregroundColor(.secondary.opacity(0.6))
                    .padding(.top, 8)

                Text("添加车辆后查看车辆状态")
                    .font(.callout)
                    .foregroundColor(.secondary)

                Text("靠近车辆后点「添加车辆」，App 会搜索周边蓝牙设备供你选择")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 8)

                Button {
                    showScan = true
                } label: {
                    Text("添加车辆")
                        .font(.callout)
                        .padding(.horizontal, 26)
                        .padding(.vertical, 10)
                        .background(RoundedRectangle(cornerRadius: 9).fill(Color(.tertiarySystemFill)))
                        .foregroundColor(.primary)
                }
                .buttonStyle(TapScaleStyle())

                HStack(spacing: 4) {
                    Image(systemName: "arrow.clockwise").font(.caption2)
                    Text("添加车辆后开始控车").font(.caption2)
                }
                .foregroundColor(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                // 已授权：车况
                HStack(spacing: 12) {
                    Image(systemName: "car.side.fill")
                        .font(.title2).foregroundColor(.accentColor)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(model.vehicleTitle).font(.headline)
                        Text(model.carSummary)
                            .font(.caption).foregroundColor(.secondary)
                            .lineLimit(2)
                    }
                    Spacer()
                }
                Divider()
                LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()),
                                    GridItem(.flexible())], spacing: 12) {
                    statCell("车门锁", model.lockStateText)
                    statCell("电源", model.powerStateText)
                    statCell("主驾门", model.doorStateText)
                }
                Divider()
                cloudBadge
            }
        }
        .frame(maxWidth: .infinity)
        .padding(16)
        .background(RoundedRectangle(cornerRadius: 16)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    /// 云端控车状态。
    ///
    /// Android 的「寻车 / 启动 / 熄火锁车」走的就是厂家云端（WatchCloud），
    /// 不是蓝牙。所以这一行必须显性告诉用户云端到底通不通 ——
    /// 不通的时候按钮点了只会静默失败，光看车况是看不出来的。
    private var cloudBadge: some View {
        HStack(spacing: 8) {
            Image(systemName: model.cloudReady
                  ? "cloud.fill" : "cloud.slash")
                .font(.caption)
                .foregroundColor(model.cloudReady ? .green : .orange)
            Text(model.cloudReady ? "厂家云端已就绪" : "厂家云端未接通")
                .font(.caption)
                .foregroundColor(model.cloudReady ? .secondary : .orange)
            Spacer()
            if !model.cloudReady {
                Text("缺云会话")
                    .font(.caption2)
                    .padding(.horizontal, 7).padding(.vertical, 2)
                    .background(Capsule().fill(Color.orange.opacity(0.15)))
                    .foregroundColor(.orange)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func statCell(_ title: String, _ value: String) -> some View {
        VStack(spacing: 4) {
            Text(title).font(.caption2).foregroundColor(.secondary)
            Text(value).font(.callout.bold()).lineLimit(1).minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity)
        .frame(height: 42)
    }

    // MARK: 远程空调

    private var acCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("远程空调").font(.title3.bold())
                    Text("点开启立即运行 \(minutes) 分钟")
                        .font(.caption2).foregroundColor(.secondary)
                }
                Spacer()
                Text(model.engineText == "已认证" ? "在线" : "未上报")
                    .font(.caption2).foregroundColor(.secondary)
            }

            // 温度
            HStack(spacing: 8) {
                Image(systemName: "snowflake").foregroundColor(.accentColor)
                Text("\(Int(temperature)) °C")
                    .font(.system(size: 30, weight: .bold, design: .rounded))
                    .monospacedDigit()
            }
            TemperatureSlider(value: $temperature)

            // 风量
            HStack(spacing: 6) {
                Image(systemName: "wind").foregroundColor(.secondary)
                Text("\(fanLevel) 档").font(.headline)
            }
            FanLevelBar(level: $fanLevel)

            // 时长
            HStack(spacing: 8) {
                ForEach([10, 15, 20, 25], id: \.self) { m in
                    Button {
                        minutes = m
                    } label: {
                        Text("\(m)分")
                            .font(.callout)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 9)
                            .background(
                                RoundedRectangle(cornerRadius: 8)
                                    .fill(minutes == m ? Color.clear : Color(.tertiarySystemFill))
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 8)
                                    .stroke(minutes == m ? Color.accentColor : Color.clear, lineWidth: 1.5)
                            )
                            .foregroundColor(minutes == m ? .accentColor : .primary)
                    }
                    .buttonStyle(.plain)
                }
            }

            // 内循环 / 除霜
            HStack(spacing: 8) {
                togglePill("内循环", $innerLoop)
                togglePill("前除霜", $frontDefrost)
                togglePill("后除霜", $rearDefrost)
            }

            // 主操作
            HStack(spacing: 10) {
                Button {
                    model.perform(.acOff)
                } label: {
                    Text("关闭空调")
                        .font(.callout)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 13)
                        .background(RoundedRectangle(cornerRadius: 10).fill(Color(.tertiarySystemFill)))
                        .foregroundColor(.primary)
                }
                .buttonStyle(TapScaleStyle())

                Button {
                    model.perform(.acOn)
                } label: {
                    Text("立即开启 · \(minutes)分")
                        .font(.callout.bold())
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 13)
                        .background(RoundedRectangle(cornerRadius: 10).fill(Color.accentColor))
                        .foregroundColor(.white)
                }
                .buttonStyle(TapScaleStyle())
            }

            // 诚实说明
            Text(model.isAuthorized
                 ? "蓝牙通道只能开关空调；温度 / 风量 / 时长需要云端下发，等扫码授权打通后生效。"
                 : "尚未授权，空调指令不会下发。请先在「蓝牙」页完成授权。")
                .font(.caption2)
                .foregroundColor(.orange)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .background(RoundedRectangle(cornerRadius: 16)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    private func togglePill(_ title: String, _ binding: Binding<Bool>) -> some View {
        Button {
            binding.wrappedValue.toggle()
        } label: {
            Text(title)
                .font(.callout)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 9)
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .fill(binding.wrappedValue ? Color.clear : Color(.tertiarySystemFill))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(binding.wrappedValue ? Color.accentColor : Color.clear, lineWidth: 1.5)
                )
                .foregroundColor(binding.wrappedValue ? .accentColor : .primary)
        }
        .buttonStyle(.plain)
    }

    // MARK: 熄火锁车（一键链）

    /// 「熄火锁车」一键链按钮。
    ///
    /// 这是需求点名的入口：一次点击按 **熄火 → 锁车 → 关车窗** 顺序下发，
    /// 而不是让用户自己点三次。串行逻辑在 `SessionModel.performStallLockChain`，
    /// 这里只负责触发与展示执行中状态，避免连点造成两条链交错。
    private var stallLockButton: some View {
        Button {
            guard !model.chainRunning else { return }
            model.performStallLockChain()
        } label: {
            HStack(spacing: 10) {
                Image(systemName: model.chainRunning
                      ? "hourglass" : "power.circle.fill")
                    .font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Text("熄火锁车").font(.body.bold())
                    Text("熄火 → 锁车 → 关车窗")
                        .font(.caption2).foregroundColor(.secondary)
                }
                Spacer()
                if model.chainRunning {
                    Text("执行中").font(.caption2).foregroundColor(.orange)
                }
            }
            .padding(.vertical, 13).padding(.horizontal, 14)
            .frame(maxWidth: .infinity)
            .background(RoundedRectangle(cornerRadius: 12)
                .fill(Color(.tertiarySystemFill)))
            .foregroundColor(.accentColor)
        }
        .buttonStyle(TapScaleStyle())
        .disabled(model.chainRunning)
    }

    // MARK: 其他车控

    private var moreControls: some View {
        VStack(spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.18)) { showMore.toggle() }
            } label: {
                HStack {
                    Text("其他车控").font(.body.bold())
                    Spacer()
                    Image(systemName: showMore ? "chevron.up" : "chevron.down")
                        .font(.caption).foregroundColor(.secondary)
                }
                .padding(14)
                .foregroundColor(.primary)
            }
            .buttonStyle(.plain)

            if showMore {
                Divider()
                LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                    ForEach(Self.moreActions, id: \.self) { a in
                        Button {
                            model.perform(a)
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: Self.icon(for: a)).font(.body)
                                Text(a.title).font(.callout)
                                Spacer()
                            }
                            .padding(.vertical, 11).padding(.horizontal, 12)
                            .background(RoundedRectangle(cornerRadius: 9)
                                .fill(Color(.tertiarySystemFill)))
                            .foregroundColor(a.isDanger ? .orange : .accentColor)
                        }
                        .buttonStyle(TapScaleStyle())
                    }
                }
                .padding(14)
            }
        }
        .background(RoundedRectangle(cornerRadius: 16)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    /// 空调已在上面单独做了，这里排除 acOn/acOff。
    ///
    /// 「熄火」单独拎出去做成一键链（见下方 `stallLockButton`），
    /// 所以这里也排除 `.stall`，否则同一个功能会出现两个入口，
    /// 一个走单发、一个走链，用户分不清为什么结果不一样。
    private static let moreActions: [BydKeyCodes.Action] =
        BydKeyCodes.Action.allCases.filter {
            $0 != .acOn && $0 != .acOff && $0 != .stall
        }

    private static func icon(for a: BydKeyCodes.Action) -> String {
        switch a {
        case .unlock: return "lock.open"
        case .lock: return "lock"
        case .trunk: return "car.rear"
        case .openRearDoor: return "car.rear"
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

// MARK: - 温度滑杆

/// 16~32℃，整度，带渐变轨道与圆形手柄。
/// 用 Slider 而不是自绘：iOS 15 上 Slider 的触摸区域与无障碍支持都更稳。
private struct TemperatureSlider: View {

    @Binding var value: Double

    var body: some View {
        VStack(spacing: 2) {
            ZStack {
                // 轨道：蓝→紫→红
                Capsule()
                    .fill(LinearGradient(
                        colors: [Color.blue, Color.purple, Color.red],
                        startPoint: .leading, endPoint: .trailing))
                    .frame(height: 7)

                // 手柄
                GeometryReader { geo in
                    let ratio = (value - 16) / 16
                    Circle()
                        .stroke(Color.white, lineWidth: 3)
                        .background(Circle().fill(Color(.systemBackground)))
                        .frame(width: 26, height: 26)
                        .position(x: max(13, min(geo.size.width - 13, geo.size.width * ratio)),
                                  y: geo.size.height / 2)
                }
                .frame(height: 26)

                // 透明 Slider 接管手势
                Slider(value: $value, in: 16...32, step: 1)
                    .tint(.clear)
                    .opacity(0.05)
            }
            .frame(height: 30)

            HStack {
                Text("16").font(.caption2).foregroundColor(.secondary)
                Spacer()
                Text("32").font(.caption2).foregroundColor(.secondary)
            }
        }
    }
}

// MARK: - 风量条

private struct FanLevelBar: View {

    @Binding var level: Int

    var body: some View {
        HStack(spacing: 8) {
            ForEach(1...7, id: \.self) { n in
                Button {
                    level = n
                } label: {
                    RoundedRectangle(cornerRadius: 6)
                        .fill(n <= level ? Color.accentColor : Color(.tertiarySystemFill))
                        .frame(height: 26)
                }
                .buttonStyle(.plain)
            }
        }
    }
}

// MARK: - 按压反馈

struct TapScaleStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .opacity(configuration.isPressed ? 0.85 : 1)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}
