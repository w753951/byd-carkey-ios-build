//
//  BleTuneConfig.swift
//  BydCarKey
//
//  可调参数配置。对应 `BleTuneConfig`（Android smali 3745 行，41 个参数项）。
//
//  默认值全部来自 smali 中 `Item(...)` 构造的 `default` 实参，
//  已逐项核对，与 App 出厂配置一致。
//

import Foundation

/// 参数值类型。
public enum TuneKind: String {
    /// 整数，带范围。
    case int
    /// 小数，带范围。
    case double
    /// 布尔开关（0/1）。
    case bool
    /// 枚举选项。
    case choice
    /// 只读展示。
    case info
}

/// 单个参数定义。
public struct TuneItem {
    public let key: String
    public let title: String
    public let tab: String
    public let tabTitle: String
    public let kind: TuneKind
    /// 出厂默认值（字符串形式，与 Android 一致）。
    public let defaultValue: String
    public let minValue: String
    public let maxValue: String
    public let unit: String
    public let desc: String
    /// 枚举可选项（key, 显示名）。非 choice 为空。
    public let options: [(value: String, title: String)]

    public init(
        _ key: String, _ title: String, _ tab: String, _ tabTitle: String,
        _ kind: TuneKind, _ def: String, _ minV: String = "", _ maxV: String = "",
        _ unit: String = "", _ desc: String = "",
        _ options: [(String, String)] = []
    ) {
        self.key = key
        self.title = title
        self.tab = tab
        self.tabTitle = tabTitle
        self.kind = kind
        self.defaultValue = def
        self.minValue = minV
        self.maxValue = maxV
        self.unit = unit
        self.desc = desc
        self.options = options
    }
}

/// 配置读写。
///
/// iOS 侧用 `UserDefaults` 替代 Android `SharedPreferences`，
/// 键名保持一致以便从 Android 备份迁移。
public final class BleTuneConfig {

    // MARK: - 常量

    /// SharedPreferences 名（Android 侧）。iOS 侧作为 UserDefaults 的前缀域。
    public static let storeName = "dm_ble_tune"
    /// 默认版本标记键。
    public static let keyDefaultVersion = "__defVer"
    /// 协议模式键。
    public static let keyMode = "ble_key_mode"
    /// 协议模式取值。
    public static let modeBle = "ble"
    public static let modeCloud = "cloud"
    /// 默认进入阈值字符串。
    public static let legacyEnter = "-70"
    /// 默认上锁链。
    public static let lockChainDefault = "off,windows"
    /// 阈值最小间隔。
    public static let minThresholdGapDb = 10

    // MARK: - 全部参数（顺序与 Android 一致）

    public static let allItems: [TuneItem] = [
        // ===== 波形调整 =====
        TuneItem("scan.rssiPollMs", "采样间隔", "tune", "波形调整",
                 .int, "500", "100", "1000", "ms",
                 "每隔多久测一次蓝牙信号。调小反应更快也更费电。"),
        TuneItem("prox.emaAlpha", "信号平滑度", "tune", "波形调整",
                 .double, "0.2", "0.02", "1", "",
                 "只是让波形曲线看起来更顺滑，不影响自动解锁和锁车。"),
        TuneItem("prox.outlierDb", "抗干扰强度", "tune", "波形调整",
                 .int, "8", "2", "30", "",
                 "把波形上明显不合理的点去掉，不影响自动解锁和锁车。"),
        TuneItem("prox.stepJumpDb", "单步跳变门限", "tune", "波形调整",
                 .int, "20", "2", "60", "dBm",
                 "相邻两次读数差得太多时按平滑值来画，只影响波形显示。"),
        TuneItem("prox.medianFilter", "中值滤波", "tune", "波形调整",
                 .bool, "0",
                 "",
                 "",
                 "",
                 "打开后一闪而过的异常会被过滤掉，减少误解锁和误锁车。"),
        TuneItem("prox.adaptiveHysteresis", "自适应滞回", "tune", "波形调整",
                 .bool, "0",
                 "",
                 "",
                 "",
                 "信号忽强忽弱时自动把解锁和锁车的门槛拉开一些。"),
        // ===== 走近解锁 =====
        TuneItem("ble_unlock_enabled", "走近解锁", "near", "走近解锁",
                 .bool, "0",
                 "",
                 "",
                 "",
                 "走近车辆的自动解锁总开关。"),
        TuneItem("ble.nearAction", "走近动作", "near", "走近解锁",
                 .choice, "unlock",
                 "",
                 "",
                 "",
                 "走近判定成功后要做什么。",
                 [("unlock", "只解锁"), ("unlock_ac", "解锁并开空调"), ("unlock_start", "解锁并启动")]),
        TuneItem("ble.unlockSoundVol", "解锁提示音量", "near", "走近解锁",
                 .int, "70", "0", "100", "%",
                 "自动解锁时手机自己播放的提示音音量。"),
        TuneItem("ble.unlockSound", "解锁提示音", "near", "走近解锁",
                 .choice, "rise2",
                 "",
                 "",
                 "",
                 "自动解锁时手机自己播放的提示音。",
                 [("off", "关闭"), ("rise2", "上扬"), ("ding", "叮"), ("double", "双击"),
                  ("water", "水滴"), ("voice_unlocked", "语音·已解锁"), ("system", "系统音")]),
        TuneItem("ble.rssiEnter", "进入阈值", "near", "走近解锁",
                 .int, "-68", "-90", "-30", "dBm",
                 "信号强到这个程度就认为已经走到车边。数值越大越难触发。"),
        TuneItem("ble.pocketEnable", "口袋补偿", "near", "走近解锁",
                 .bool, "1",
                 "",
                 "",
                 "",
                 "手机装在兜里时信号会被挡住，打开后算法会自动放宽。"),
        TuneItem("ble.pocketOffsetDb", "口袋补偿量", "near", "走近解锁",
                 .int, "12", "0", "30", "dB",
                 "口袋补偿的基准放宽量。"),
        TuneItem("ble.pocketMaxOffsetDb", "口袋补偿上限", "near", "走近解锁",
                 .int, "18", "3", "30", "dB",
                 "口袋补偿最多放宽到多少。"),
        TuneItem("ble.pocketGuardSec", "出袋守卫", "near", "走近解锁",
                 .int, "0", "0", "15", "s",
                 "刚从口袋拿出来后暂不判定的时长。"),
        TuneItem("ble.doorStart", "开门启动", "near", "走近解锁",
                 .bool, "0",
                 "",
                 "",
                 "",
                 "走近解锁后如果主驾门被打开，自动给车通一次电。"),
        TuneItem("ble.doorStartCmd", "开门启动指令", "near", "走近解锁",
                 .choice, "power",
                 "",
                 "",
                 "",
                 "只在开门启动打开时生效。",
                 [("power", "上电"), ("ac_on", "上电并开空调")]),
        // ===== 离开锁车 =====
        TuneItem("ble_no_signal_lock", "离开锁车", "far", "离开锁车",
                 .bool, "0",
                 "",
                 "",
                 "",
                 "手机离开车辆、信号低于离开阈值时自动锁车。"),
        TuneItem("ble.rssiExit", "离开阈值", "far", "离开锁车",
                 .int, "-85", "-100", "-40", "dBm",
                 "信号弱到这个程度就认为已经离开。数值越小越难触发。"),
        TuneItem("ble.lockPocketComp", "上锁口袋补偿", "far", "离开锁车",
                 .bool, "1",
                 "",
                 "",
                 "",
                 "手机装兜里时信号被压低，可能导致提前判定离开。"),
        TuneItem("ble.lockPocketCompDb", "上锁口袋补偿量", "far", "离开锁车",
                 .int, "7", "0", "15", "dB",
                 "上锁方向的口袋补偿量。"),
        TuneItem("ble.lockChain", "锁车联动", "far", "离开锁车",
                 .choice, "off,windows",
                 "",
                 "",
                 "",
                 "自动锁车时要连带执行哪些动作，按逗号组合。",
                 [("off", "不联动"), ("windows", "升窗"), ("ac_off", "关空调")]),
        TuneItem("ble.lockOrder", "锁车顺序", "far", "离开锁车",
                 .choice, "off",
                 "",
                 "",
                 "",
                 "自动锁车时先执行熄火还是先锁车。",
                 [("off", "先锁车"), ("stall", "先熄火")]),
        TuneItem("ble.failAlarm", "失败提醒", "far", "离开锁车",
                 .bool, "0",
                 "",
                 "",
                 "",
                 "自动锁车后如果没能确认锁上，手机震动并提示。"),
        TuneItem("ble.lockSoundVol", "上锁提示音量", "far", "离开锁车",
                 .int, "70", "0", "100", "%",
                 "自动上锁时手机自己播放的提示音音量。"),
        TuneItem("ble.lockSound", "上锁提示音", "far", "离开锁车",
                 .choice, "fall2",
                 "",
                 "",
                 "",
                 "自动上锁时手机自己播放的提示音。",
                 [("off", "关闭"), ("fall2", "下降"), ("ding", "叮"), ("double", "双击"),
                  ("water", "水滴"), ("voice_locked", "语音·已上锁"), ("system", "系统音")]),
        TuneItem("ble.lockVibrate", "上锁震动", "far", "离开锁车",
                 .bool, "1",
                 "",
                 "",
                 "",
                 "自动上锁成功那一刻手机震动一下。"),
        // ===== 省电与后台 =====
        TuneItem("ble.stillStop", "静止省电", "misc", "省电与后台",
                 .bool, "1",
                 "",
                 "",
                 "",
                 "手机长时间静止后自动降低扫描频率省电。"),
        TuneItem("ble.powerSaveMode", "省电模式", "misc", "省电与后台",
                 .bool, "1",
                 "",
                 "",
                 "",
                 "控制后台蓝牙扫描怎么省电。"),
        TuneItem("ble.suppressConclusion", "当前采集状态", "misc", "省电与后台",
                 .info, "采集中 · RSSI 扫描",
                 "",
                 "",
                 "",
                 "只做展示，说明后台目前是否在采集以及原因。"),
        TuneItem("ble.workPause", "上班时间暂停", "misc", "省电与后台",
                 .bool, "0",
                 "",
                 "",
                 "",
                 "在设定时段内暂停后台蓝牙扫描以省电。"),
        TuneItem("ble.workMode", "暂停周期", "misc", "省电与后台",
                 .choice, "weekdays",
                 "",
                 "",
                 "",
                 "选择上班时间暂停按哪种日历生效。",
                 [("weekdays", "工作日（周一至周五）"), ("everyday", "每天"), ("custom", "自定义")]),
        TuneItem("ble.workDays", "暂停日", "misc", "省电与后台",
                 .choice, "1,2,3,4,5",
                 "",
                 "",
                 "",
                 "只在暂停周期选自定义时生效。"),
        TuneItem("ble.workStart", "暂停开始", "misc", "省电与后台",
                 .choice, "09:00",
                 "",
                 "",
                 "",
                 "上班时间暂停从几点开始，24 小时制 HH:mm。"),
        TuneItem("ble.workEnd", "暂停结束", "misc", "省电与后台",
                 .choice, "18:00",
                 "",
                 "",
                 "",
                 "上班时间暂停的结束时刻，24 小时制 HH:mm。"),
        TuneItem("ble.wifiPause", "指定WiFi暂停", "misc", "省电与后台",
                 .bool, "0",
                 "",
                 "",
                 "",
                 "手机连接指定 WiFi 时暂停蓝牙扫描省电。"),
        TuneItem("ble.wifiPauseList", "暂停WiFi列表", "misc", "省电与后台",
                 .choice, "",
                 "",
                 "",
                 "",
                 "列表里勾选要暂停的 WiFi，可多选。"),
        // ===== 设备提示音 =====
        TuneItem("dev.onlineSoundVol", "上线提示音量", "chime", "设备提示音",
                 .int, "70", "0", "100", "%",
                 "设备重新连上时手机播放的提示音音量。"),
        TuneItem("dev.onlineSound", "上线提示音", "chime", "设备提示音",
                 .choice, "rise2",
                 "",
                 "",
                 "",
                 "设备重新连上时手机播放的提示音。",
                 [("off", "关闭"), ("rise2", "上扬"), ("ding", "叮"), ("double", "双击"),
                  ("water", "水滴"), ("system", "系统音")]),
        TuneItem("dev.offlineSoundVol", "离线提示音量", "chime", "设备提示音",
                 .int, "70", "0", "100", "%",
                 "设备断开时手机播放的提示音音量。"),
        TuneItem("dev.offlineSound", "离线提示音", "chime", "设备提示音",
                 .choice, "fall2",
                 "",
                 "",
                 "",
                 "设备断开时手机播放的提示音。",
                 [("off", "关闭"), ("fall2", "下降"), ("ding", "叮"), ("double", "双击"),
                  ("water", "水滴"), ("system", "系统音")]),
        // ===== 扫描与链路（高级，对应 spec_guard.md §7）=====
        TuneItem("ble_always_scan", "始终常规扫描", "scan", "扫描与链路",
                 .bool, "0",
                 "",
                 "",
                 "",
                 "打开后不再切到远场省电档，扫描最积极但更耗电。"),
        TuneItem("ble_fast_connect", "快速连接", "scan", "扫描与链路",
                 .bool, "0",
                 "",
                 "",
                 "",
                 "打开后一直保持低延迟档，响应最快也最耗电。"),
        TuneItem("scan.rebuildMinGapMs", "扫描重建间隔", "scan", "扫描与链路",
                 .int, "20000", "1000", "300000", "ms",
                 "两次重建扫描之间至少间隔多久，防止频繁重建拖垮蓝牙。"),
        TuneItem("scan.watchdogMs", "监控周期", "scan", "扫描与链路",
                 .int, "30000", "5000", "300000", "ms",
                 "后台自检的巡检周期。"),
        TuneItem("scan.notifRefreshMs", "通知刷新间隔", "scan", "扫描与链路",
                 .int, "5000", "500", "60000", "ms",
                 "常驻通知更新的频率。"),
        TuneItem("scan.autoActionCooldownMs", "自动动作冷却", "scan", "扫描与链路",
                 .int, "15000", "1000", "300000", "ms",
                 "两次自动动作之间至少间隔多久，防止连发指令。"),
        TuneItem("scan.connLostLockMs", "断链补锁延迟", "scan", "扫描与链路",
                 .int, "60000", "3000", "600000", "ms",
                 "蓝牙链路断开后，等多久仍无信号才补一次锁车。"),
        TuneItem("scan.connWindow", "连接窗口", "scan", "扫描与链路",
                 .int, "20", "5", "60", "s",
                 "判定「链路刚断」的时间窗。"),
    ]

    /// 按 key 建索引。
    public static let itemIndex: [String: TuneItem] = Dictionary(
        uniqueKeysWithValues: allItems.map { ($0.key, $0) }
    )

    /// 分类页。
    public static let tabs: [(id: String, title: String)] = [
        ("tune", "波形调整"),
        ("near", "走近解锁"),
        ("far", "离开锁车"),
        ("misc", "省电与后台"),
        ("scan", "扫描与链路"),
        ("chime", "设备提示音"),
    ]

    // MARK: - 存储

    private let defaults: UserDefaults
    /// 统一前缀，避免与宿主 App 其他键冲突。
    private let prefix: String

    public init(suiteName: String = BleTuneConfig.storeName, prefix: String = "bletune.") {
        self.defaults = UserDefaults(suiteName: suiteName) ?? .standard
        self.prefix = prefix
        // 首次启动写入出厂默认值
        var needsSeed = false
        if defaults.integer(forKey: prefix + Self.keyDefaultVersion) == 0 {
            needsSeed = true
        }
        if needsSeed {
            seedDefaults()
        }
    }

    /// 写入全部出厂默认值。
    ///
    /// 对应 Android 侧 `__defVer` 版本迁移逻辑：版本号不匹配时重写默认值。
    public func seedDefaults() {
        for item in Self.allItems where item.kind != .info {
            defaults.set(item.defaultValue, forKey: prefix + item.key)
        }
        defaults.set(Self.allItems.count, forKey: prefix + Self.keyDefaultVersion)
    }

    // MARK: - 读

    public func string(_ key: String) -> String {
        if let v = defaults.string(forKey: prefix + key) { return v }
        return Self.itemIndex[key]?.defaultValue ?? ""
    }

    public func int(_ key: String) -> Int {
        Int(string(key)) ?? Int(Self.itemIndex[key]?.defaultValue ?? "0") ?? 0
    }

    public func double(_ key: String) -> Double {
        Double(string(key)) ?? Double(Self.itemIndex[key]?.defaultValue ?? "0") ?? 0
    }

    public func bool(_ key: String) -> Bool {
        let v = string(key)
        return v == "1" || v.lowercased() == "true"
    }

    // MARK: - 写

    /// 写入并做范围裁剪。对应 Android 侧 `Item.coerce` 语义。
    public func set(_ key: String, _ value: String) {
        guard let item = Self.itemIndex[key] else { return }
        var v = value

        switch item.kind {
        case .int:
            if let n = Int(v) {
                let lo = Int(item.minValue) ?? Int.min
                let hi = Int(item.maxValue) ?? Int.max
                v = String(min(max(n, lo), hi))
            }
        case .double:
            if let d = Double(v) {
                let lo = Double(item.minValue) ?? -.infinity
                let hi = Double(item.maxValue) ?? .infinity
                v = String(min(max(d, lo), hi))
            }
        case .bool:
            v = boolString(value)
        case .choice, .info:
            break
        }
        defaults.set(v, forKey: prefix + key)

        // ===== 写后联动（逐条对齐 Android `save()` 的尾部处理）=====

        // 1) 门限修正：rssiEnter 夹到 [-90, -30]、rssiExit 夹到 [-100, -40]，
        //    再强制两者至少相差 minThresholdGapDb，否则就地改回去。
        if key == "ble.rssiEnter" || key == "ble.rssiExit" {
            coerceThresholdPair(changedKey: key)
        }

        // 2) 指定 WiFi 列表变更 → 立刻刷新 WifiPauseGuard 的"已选"集合，
        //    并把列表里每个条目 cleanSsid 后灌进去（Android 用的是
        //    `value.split('\n').map { cleanSsid(it) }` 再 rememberSelected）。
        if key == "ble.wifiPauseList" {
            let cleaned = v
                .split(separator: "\n", omittingEmptySubsequences: false)
                .map { Self.cleanSsid(String($0)) }
            WifiPauseGuard.shared.rememberSelected(cleaned)
        }
    }

    /// `rssiEnter` / `rssiExit` 的相互约束。
    ///
    /// 对应 smali L2969-3037：
    /// ```
    /// val enter = (if (key=="ble.rssiEnter") value.toIntOrNull() ?: int(key) else int(key))
    ///             .coerceIn(-90, -30)
    /// val exit  = (if (key=="ble.rssiExit")  value.toIntOrNull() ?: int(key) else int(key))
    ///             .coerceIn(-100, -40)
    /// if (enter - exit < minThresholdGapDb) {
    ///     if (key == "ble.rssiEnter") {
    ///         exit = min(exit, enter - minThresholdGapDb).coerceIn(-100, -40)
    ///     } else {
    ///         enter = max(enter, exit + minThresholdGapDb).coerceIn(-90, -30)
    ///     }
    /// }
    /// ```
    /// 关键语义：**改被动的另一侧，保住用户刚设的值**。
    /// 用户拉高进场门限时，退场门限跟着往下让；反之亦然。
    private func coerceThresholdPair(changedKey: String) {
        let enter = clampInt(int("ble.rssiEnter"), -90, -30)
        let exit = clampInt(int("ble.rssiExit"), -100, -40)

        guard enter - exit < Self.minThresholdGapDb else { return }

        if changedKey == "ble.rssiEnter" {
            // 用户改的是进场 → 拉低退场
            let newExit = clampInt(min(exit, enter - Self.minThresholdGapDb), -100, -40)
            defaults.set(String(newExit), forKey: prefix + "ble.rssiExit")
        } else {
            // 用户改的是退场 → 抬高进场
            let newEnter = clampInt(max(enter, exit + Self.minThresholdGapDb), -90, -30)
            defaults.set(String(newEnter), forKey: prefix + "ble.rssiEnter")
        }
    }

    private func clampInt(_ v: Int, _ lo: Int, _ hi: Int) -> Int {
        min(max(v, lo), hi)
    }

    /// 布尔值归一化为存储串。
    ///
    /// 对应 `BleTuneConfig.save()` 里 `linked` 分支的判定：
    /// ```
    /// val t = (value == "1" || value.equals("true", ignoreCase = true))
    /// prefs.putBoolean(key, t)
    /// return if (t) "1" else "0"
    /// ```
    /// **只认 `1` 与 `true`**。`on` / `yes` / `y` 一律归一化为 `"0"`。
    ///
    /// 这与 `bool(_:)` 读取侧的规则完全一致 —— 两侧必须同构，
    /// 否则 `set("on")` 会存成 `"1"` 却读不回来（或反过来），
    /// 造成「设置看起来生效、实际没生效」的静默 bug。
    private func boolString(_ s: String) -> String {
        let l = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if l == "1" || l == "true" { return "1" }
        return "0"
    }

    // MARK: - 业务便捷读

    /// 采样间隔（毫秒）。
    public var rssiPollMs: Int { int("scan.rssiPollMs") }
    /// EMA 平滑系数。
    public var emaAlpha: Double { double("prox.emaAlpha") }
    /// 离群点门限（dB）。
    public var outlierDb: Int { int("prox.outlierDb") }
    /// 单步跳变门限（dB）。
    public var stepJumpDb: Int { int("prox.stepJumpDb") }
    /// 中值滤波开关。
    public var medianFilter: Bool { bool("prox.medianFilter") }
    /// 自适应滞回开关。
    public var adaptiveHysteresis: Bool { bool("prox.adaptiveHysteresis") }

    /// 走近解锁总开关。
    public var unlockEnabled: Bool { bool("ble_unlock_enabled") }
    /// 走近动作。
    public var nearAction: String { string("ble.nearAction") }
    /// 进入阈值（dBm）。
    public var rssiEnter: Int { int("ble.rssiEnter") }
    /// 离开阈值（dBm）。
    public var rssiExit: Int { int("ble.rssiExit") }
    /// 离开锁车开关。
    public var noSignalLock: Bool { bool("ble_no_signal_lock") }

    /// 口袋功能开关。
    public var pocketEnable: Bool { bool("ble.pocketEnable") }
    /// 口袋偏移量。
    public var pocketOffsetDb: Int { int("ble.pocketOffsetDb") }
    /// 口袋偏移上限。
    public var pocketMaxOffsetDb: Int { int("ble.pocketMaxOffsetDb") }
    /// 口袋守卫秒数。
    public var pocketGuardSec: Int { int("ble.pocketGuardSec") }
    /// 上锁口袋补偿开关。
    public var lockPocketComp: Bool { bool("ble.lockPocketComp") }
    /// 上锁口袋补偿量。
    public var lockPocketCompDb: Int { int("ble.lockPocketCompDb") }

    /// 开门启动开关。
    public var doorStart: Bool { bool("ble.doorStart") }
    /// 开门启动指令。
    public var doorStartCmd: String { string("ble.doorStartCmd") }

    /// 锁车联动列表。
    public var lockChain: [String] {
        string("ble.lockChain").split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && $0 != "off" }
    }
    /// 锁车顺序。
    public var lockOrder: String { string("ble.lockOrder") }
    /// 失败提醒。
    public var failAlarm: Bool { bool("ble.failAlarm") }
    /// 上锁震动。
    public var lockVibrate: Bool { bool("ble.lockVibrate") }
    /// 上锁提示音 id。
    public var lockSound: String { string("ble.lockSound") }
    /// 解锁提示音 id。
    public var unlockSound: String { string("ble.unlockSound") }
    /// 上锁提示音量。
    public var lockSoundVol: Int { int("ble.lockSoundVol") }
    /// 解锁提示音量。
    public var unlockSoundVol: Int { int("ble.unlockSoundVol") }

    /// 静止省电。
    public var stillStop: Bool { bool("ble.stillStop") }
    /// 省电模式。
    public var powerSaveMode: Bool { bool("ble.powerSaveMode") }
    /// 上班时间暂停。
    public var workPause: Bool { bool("ble.workPause") }
    /// 暂停周期。
    public var workMode: String { string("ble.workMode") }
    /// 暂停日（1=周一 … 7=周日）。
    public var workDays: [Int] {
        string("ble.workDays").split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
    }
    /// 暂停开始时刻 "HH:mm"。
    public var workStart: String { string("ble.workStart") }
    /// 暂停结束时刻 "HH:mm"。
    public var workEnd: String { string("ble.workEnd") }
    /// 指定 WiFi 暂停。
    public var wifiPause: Bool { bool("ble.wifiPause") }

    /// 暂停 WiFi 列表。
    ///
    /// 对应 `BleTuneConfig.wifiPauseList()`：
    /// 1. **总开关关闭时直接返回空列表** —— 这是关键语义，
    ///    调用方靠它判断「暂停功能是否生效」，无需再单独读 `wifiPause`。
    /// 2. 按换行符 `\n` 切分（不是逗号！Android 侧 `z0(CharSequence, char[]{'\n'})`）。
    /// 3. 每项过一遍 `cleanSsid` 去掉 UI 标注后缀。
    /// 4. 过滤空项。
    public var wifiPauseList: [String] {
        guard wifiPause else { return [] }
        return string("ble.wifiPauseList")
            .split(separator: "\n", omittingEmptySubsequences: false)
            .map { Self.cleanSsid(String($0)) }
            .filter { !$0.isEmpty }
    }

    /// UI 用语里残留的括号标注，例如 `家里WiFi（已保存）`。
    ///
    /// 对应 `\s*[（(](当前连接|已保存|已选|周边)[）)]\s*$`：
    /// 只匹配**位于末尾**的中文或英文括号标注，且标注内容必须是
    /// 四个候选来源之一。中间出现的括号不受影响。
    private static let ssidTagRE = try! NSRegularExpression(
        pattern: #"\s*[（(](当前连接|已保存|已选|周边)[）)]\s*$"#
    )

    /// 清洗 SSID：去首尾空白，再去掉末尾的来源标注。
    ///
    /// 对应 `BleTuneConfig.cleanSsid(String)`：
    /// ```kotlin
    /// fun cleanSsid(raw: String): String {
    ///     val t = raw.trim()
    ///     return TAG_RE.matcher(t).replaceAll("").trim()
    /// }
    /// ```
    /// 清洗两遍 trim 是必要的：去标注后可能再次露出尾部空白。
    public static func cleanSsid(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let range = NSRange(trimmed.startIndex..<trimmed.endIndex, in: trimmed)
        let cleaned = ssidTagRE.stringByReplacingMatches(
            in: trimmed, options: [], range: range, withTemplate: ""
        )
        return cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// 当前是否处于「上班时间暂停」窗口内。
    ///
    /// Android 侧 `BleAutoGuard` 用同样语义判定：在窗口内则暂停扫描。
    /// 跨零点时段（如 22:00–06:00）需要按「或」逻辑处理。
    public func inWorkPauseWindow(now: Date = Date(), calendar: Calendar = .current) -> Bool {
        guard workPause else { return false }

        let weekday = calendar.component(.weekday, from: now)  // 1=周日
        // Android 侧用 1=周一 … 7=周日，转换
        let isoWeekday = weekday == 1 ? 7 : weekday - 1

        switch workMode {
        case "weekdays":
            guard (1...5).contains(isoWeekday) else { return false }
        case "custom":
            guard workDays.contains(isoWeekday) else { return false }
        case "everyday":
            break
        default:
            return false
        }

        guard let start = Self.minutesOfDay(workStart), let end = Self.minutesOfDay(workEnd) else {
            return false
        }
        let cur = calendar.component(.hour, from: now) * 60 + calendar.component(.minute, from: now)

        if start <= end {
            return cur >= start && cur < end
        }
        // 跨零点
        return cur >= start || cur < end
    }

    /// "HH:mm" → 当日分钟数。
    static func minutesOfDay(_ s: String) -> Int? {
        let p = s.split(separator: ":")
        guard p.count == 2, let h = Int(p[0]), let m = Int(p[1]),
              (0...23).contains(h), (0...59).contains(m) else { return nil }
        return h * 60 + m
    }

    // MARK: - 扫描与链路（对应 spec_guard.md §7）

    /// 是否始终使用常规扫描档。
    public var alwaysScan: Bool { bool("ble_always_scan") }
    /// 是否始终使用低延迟档。
    public var fastConnect: Bool { bool("ble_fast_connect") }
    /// 扫描重建最小间隔（秒）。
    public var rebuildMinGapSec: TimeInterval { double("scan.rebuildMinGapMs") / 1000 }
    /// 后台自检周期（秒）。
    public var watchdogSec: TimeInterval { double("scan.watchdogMs") / 1000 }
    /// 通知刷新间隔（秒）。
    public var notifRefreshSec: TimeInterval { double("scan.notifRefreshMs") / 1000 }
    /// 自动动作冷却（秒）。注意：判定链路实际用硬编码 20 s，
    /// 此项仅供高级用户调整联动链，见 `BleAutoJudge.Const.autoActionCooldownMs`。
    public var autoActionCooldownSec: TimeInterval { double("scan.autoActionCooldownMs") / 1000 }
    /// 断链补锁延迟（秒）。
    public var connLostLockSec: TimeInterval { double("scan.connLostLockMs") / 1000 }
    /// 连接窗口（秒）。
    public var connWindowSec: TimeInterval { double("scan.connWindow") }

    // MARK: - 协议模式

    /// `ble` 或 `cloud`。对应 `cloudOnlyMode()`。
    public var keyMode: String {
        let v = defaults.string(forKey: prefix + Self.keyMode) ?? Self.modeBle
        return v == Self.modeCloud ? Self.modeCloud : Self.modeBle
    }

    /// 是否仅云端模式（此时禁用本地 BLE 判定）。
    public var cloudOnlyMode: Bool { keyMode == Self.modeCloud }

    public func setKeyMode(_ mode: String) {
        defaults.set(mode == Self.modeCloud ? Self.modeCloud : Self.modeBle,
                     forKey: prefix + Self.keyMode)
    }

    // MARK: - 诊断导出

    /// 导出全部当前值，便于日志与问题定位。
    public func dumpAll() -> [String: String] {
        var out: [String: String] = [:]
        for item in Self.allItems {
            out[item.key] = string(item.key)
        }
        out[Self.keyMode] = keyMode
        return out
    }
}
