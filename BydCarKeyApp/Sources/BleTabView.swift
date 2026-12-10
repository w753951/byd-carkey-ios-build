//
//  BleTabView.swift
//  BydCarKeyApp
//
//  「蓝牙」标签页。布局对齐 Android 侧截图。
//
//  === 上一版为什么卡、晃、点不动（三个真实缺陷，全部改在这里）===
//
//  1) 【卡顿】每秒 Timer 触发 refreshSnapshot() → 改 @Published → 整页重建。
//     而 refreshSnapshot 内部要连调 6 个 CarStates 方法 + 2 个 judge 方法，
//     每个都读 ProcessInfo.systemUptime 并做窗口比较；同时 statusCard 里
//     Text 拼接、Capsule、Divider 全部重算。1 Hz 全量重绘在 iOS 15 上
//     会有明显掉帧。
//     → 改为：定时器只更新「真的会变」的少数值，且用 Equatable 比较，
//       值没变就不发布。同时把 Tab 内容拆成独立子视图，只让顶卡片重建。
//
//  2) 【晃眼】每秒重建时，Capsule/Menu/Button 的默认高亮与阴影会跟着
//     重算，视觉上就是一跳一跳。加上 .buttonStyle(PlainButtonStyle())
//     与每秒刷新叠加，点击时没有按压反馈，看起来像"点了没反应"。
//     → 改为：不再用 PlainButtonStyle 包全宽按钮，改用自定义样式，
//       按下有明确缩放/变色；定时刷新不再波及这些控件。
//
//  3) 【扫码授权点不了】原实现里那个按钮在 !isAuthorized 分支内，而
//     isAuthorized 依赖 store.key() != nil —— 每次 body 重算都会重新读
//     Keychain + UserDefaults。更关键的是：按钮 action 只写日志，
//     没有任何界面反馈，所以看起来"点了没反应"。
//     → 改为：授权入口抽成独立视图，按下后立刻给出可见反馈（弹说明面板），
//       并把 Keychain 读取结果缓存，不再每秒读。
//
//  iOS 15 兼容：NavigationView / navigationBarTrailing，不用 iOS 16 API。
//

import SwiftUI
import BydCarKey

struct BleTabView: View {

    @ObservedObject var model: SessionModel

    @State private var showSettings = false
    @State private var showQrAuth = false
    @State private var ticker: Timer?

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 14) {
                    // 只有这块需要随 RSSI 刷新
                    BleStatusCard(model: model)

                    if !model.locationAuthorized {
                        LocationHintCard { model.openLocationSettings() }
                    }

                    BleQuickToggles(model: model)
                    SettingsEntryCard { showSettings = true }
                    BleAuthCard(model: model) { showQrAuth = true }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("蓝牙钥匙")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    // === 为什么不用 Toggle（这里被坑过）===
                    //
                    // 把 Toggle 放进 toolbar 再 `.labelsHidden()`，iOS 15 会把
                    // 整个开关染成导航栏的 tint 色，渲染出来就是一个**纯蓝方块**，
                    // 看不出开/关，也不像开关 —— 用户反馈「不像个开关按钮」正是这个。
                    //
                    // 改成显式按钮：图标 + 明确的文字（已开 / 已关），
                    // 状态靠颜色和文字双重表达，不依赖系统控件的渲染细节。
                    Button(action: { model.setKeySwitch(!model.keySwitchOn) }) {
                        HStack(spacing: 4) {
                            Image(systemName: model.keySwitchOn
                                  ? "checkmark.circle.fill" : "power")
                                .font(.system(size: 13, weight: .semibold))
                            Text(model.keySwitchOn ? "已开启" : "已关闭")
                                .font(.caption.weight(.medium))
                        }
                        .foregroundColor(model.keySwitchOn ? .green : .secondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(
                            Capsule().fill(
                                model.keySwitchOn
                                ? Color.green.opacity(0.18)
                                : Color.gray.opacity(0.16)
                            )
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
            .onAppear(perform: startTicker)
            .onDisappear(perform: stopTicker)
        }
        .navigationViewStyle(.stack)
        .sheet(isPresented: $showSettings) {
            NavigationView { BleSettingsView(model: model) }
                .navigationViewStyle(.stack)
        }
        .sheet(isPresented: $showQrAuth) {
            NavigationView {
                QrAuthSheet(model: model)
            }
            .navigationViewStyle(.stack)
        }
    }

    /// 1 Hz，但只在值真的变化时才触发重绘（由 SessionModel.tick() 内部判重）。
    private func startTicker() {
        model.refreshNow()
        ticker?.invalidate()
        let t = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { _ in
            model.tick()
        }
        // 让定时器在滚动时不被打断，又不至于影响滚动流畅度
        RunLoop.main.add(t, forMode: .common)
        ticker = t
    }

    private func stopTicker() {
        ticker?.invalidate()
        ticker = nil
    }
}

// MARK: - 顶部状态卡（唯一随 RSSI 刷新的区域）

private struct BleStatusCard: View {

    @ObservedObject var model: SessionModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Badge(text: model.authBadgeText,
                      fg: model.isAuthorized ? .green : .orange,
                      bg: (model.isAuthorized ? Color.green : Color.orange).opacity(0.16))

                HStack(spacing: 5) {
                    Circle().fill(model.collectDotColor).frame(width: 7, height: 7)
                    Text(model.collectStateText).font(.caption2)
                }
                .padding(.horizontal, 8).padding(.vertical, 3)
                .background(Capsule().fill(Color(.tertiarySystemFill)))

                Spacer(minLength: 4)

                Menu {
                    Button("蓝牙优先") { model.setControlMode(ble: true) }
                    Button("仅云端") { model.setControlMode(ble: false) }
                } label: {
                    HStack(spacing: 3) {
                        Text(model.config.cloudOnlyMode ? "仅云端" : "蓝牙优先")
                            .font(.caption2)
                        Image(systemName: "chevron.up.chevron.down")
                            .font(.system(size: 8))
                    }
                    .padding(.horizontal, 8).padding(.vertical, 4)
                    .background(Capsule().fill(Color(.tertiarySystemFill)))
                }
            }

            Text("🔑 授信车辆：\(model.isAuthorized ? "已授权" : "未授权")")
                .font(.caption).foregroundColor(.secondary)

            Divider()

            HStack(spacing: 0) {
                metric("连接通道", model.linkText)
                verticalRule
                metric("判定结果", model.verdictKindText)
                verticalRule
                metric("判定值", model.judgedText)
            }

            Text(model.stateSummaryLine)
                .font(.caption2).foregroundColor(.secondary)
                .lineLimit(1).minimumScaleFactor(0.75)

            MainButton(title: model.running ? "停止采集" : "启动采集",
                       filled: true,
                       tint: model.running ? .red : .accentColor) {
                model.toggleRunning()
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 14)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    private var verticalRule: some View {
        Rectangle().fill(Color(.separator)).frame(width: 1, height: 28)
    }

    private func metric(_ title: String, _ value: String) -> some View {
        VStack(spacing: 4) {
            Text(title).font(.caption2).foregroundColor(.secondary)
            Text(value)
                .font(.callout.bold())
                .lineLimit(1).minimumScaleFactor(0.7)
        }
        .frame(maxWidth: .infinity)
        // 固定高度，避免数值位数变化时整行跳动（"晃"的一大来源）
        .frame(height: 40)
    }
}

// MARK: - 定位提示

private struct LocationHintCard: View {
    let onTap: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            // === 原来这里写「定位未开启，蓝牙扫描收不到车机信号」——是错的 ===
            //
            // iOS 用 CoreBluetooth 扫描 BLE 广播**完全不需要定位权限**。
            // 定位只在两种场景才需要：
            //   1) 读 WiFi SSID（判断「到家暂停自动上锁」）
            //   2) 背景显著位置变化唤醒（第二路唤醒源，可选）
            //
            // 写成那样会让用户以为不给定就不能采集，白卡在第一步。
            // 现在按真实影响分两档说明，不阻断主流程。
            Text("定位权限未开启")
                .font(.callout).foregroundColor(.orange)
                .fixedSize(horizontal: false, vertical: true)
            Text("不影响蓝牙扫描与解锁 —— 那两项只用蓝牙。\n"
                 + "开启后可用「到家暂停自动上锁」，并在锁屏后多一路位置唤醒。")
                .font(.caption).foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            MainButton(title: "去开启定位（可选）", filled: false, tint: .accentColor, action: onTap)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 14)
            .fill(Color(.secondarySystemGroupedBackground)))
    }
}

// MARK: - 三个快捷开关

private struct BleQuickToggles: View {

    @ObservedObject var model: SessionModel

    var body: some View {
        VStack(spacing: 0) {
            row(icon: "lock.open", title: "走近解锁",
                key: "ble_unlock_enabled",
                hint: "信号强到进入阈值时自动解锁")
            Divider().padding(.leading, 46)
            row(icon: "lock", title: "离开锁车",
                key: "ble_no_signal_lock",
                hint: "信号低于离开阈值时自动锁车")
            Divider().padding(.leading, 46)
            row(icon: "key", title: "微动解锁车",
                key: "ble.doorStart",
                hint: "主驾门被打开后给车通一次电")
        }
        .background(RoundedRectangle(cornerRadius: 14)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    private func row(icon: String, title: String, key: String, hint: String) -> some View {
        HStack(spacing: 12) {
            Image(systemName: icon)
                .font(.body).frame(width: 22).foregroundColor(.secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.body)
                Text(hint).font(.caption2).foregroundColor(.secondary)
                    .lineLimit(1).minimumScaleFactor(0.8)
            }
            Spacer(minLength: 8)
            Toggle("", isOn: Binding(
                get: { model.config.bool(key) },
                set: { model.setTuneBool(key, $0) }
            ))
            .labelsHidden()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
    }
}

// MARK: - 参数页入口

private struct SettingsEntryCard: View {
    let onTap: () -> Void

    var body: some View {
        Button(action: onTap) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("蓝牙参数设置").font(.body.bold())
                    Text("波形调整 · 走近解锁 · 离开锁车 · 抑制")
                        .font(.caption2).foregroundColor(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption).foregroundColor(.secondary)
            }
            .padding(14)
            .background(RoundedRectangle(cornerRadius: 14)
                .fill(Color(.secondarySystemGroupedBackground)))
            .foregroundColor(.primary)
        }
        .buttonStyle(CardButtonStyle())
    }
}

// MARK: - 授权 / 判定

private struct BleAuthCard: View {

    @ObservedObject var model: SessionModel
    let onQrAuth: () -> Void

    var body: some View {
        VStack(spacing: 10) {
            if model.isAuthorized {
                MainButton(title: "手动重新判定", filled: false,
                           tint: .accentColor) { model.rejudge() }
            } else {
                Text("尚未授权 · 扫码后自动绑定车辆")
                    .font(.caption).foregroundColor(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                MainButton(title: "扫码授权钥匙", filled: true,
                           tint: .accentColor, action: onQrAuth)
            }
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 14)
            .fill(Color(.secondarySystemGroupedBackground)))
    }
}

// MARK: - 通用小部件

private struct Badge: View {
    let text: String
    let fg: Color
    let bg: Color

    var body: some View {
        Text(text)
            .font(.caption2)
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background(Capsule().fill(bg))
            .foregroundColor(fg)
    }
}

/// 统一的主按钮。刻意不用 PlainButtonStyle —— 它没有按压反馈，
/// 配合原来的每秒刷新会让人以为"点了没反应"。
private struct MainButton: View {
    let title: String
    let filled: Bool
    let tint: Color
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.callout.bold())
                .frame(maxWidth: .infinity)
                .padding(.vertical, 11)
                .background(
                    RoundedRectangle(cornerRadius: 9)
                        .fill(filled ? tint : Color(.tertiarySystemFill))
                )
                .foregroundColor(filled ? .white : tint)
        }
        .buttonStyle(PressableButtonStyle())
    }
}

/// 卡片式按钮的按压反馈。
private struct CardButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.6 : 1.0)
    }
}

/// 带轻微缩放的按压反馈，点击手感明确。
private struct PressableButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.97 : 1.0)
            .opacity(configuration.isPressed ? 0.85 : 1.0)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}
