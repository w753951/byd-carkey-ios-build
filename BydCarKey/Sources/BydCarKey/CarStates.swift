//
//  CarStates.swift
//  BydCarKey
//
//  车辆状态快照。逐段对应 `CarStates`（Android smali 1462 行）。
//
//  设计要点：Android 用大量 `var` + 时间戳字段来表达「这个值多久前更新的」，
//  iOS 侧用 `Sensed<T>` 把「值 + 采集时刻」绑在一起，
//  既避免时间戳与值脱钩，也让「是否新鲜」变成类型层面的显式查询。
//

import BydCarKeyCrypto
import Foundation

/// 带采集时刻的观测值。
public struct Sensed<Value: Equatable>: Equatable {
    /// 观测值。
    public let value: Value
    /// 采集时刻（单调时钟秒）。
    public let at: TimeInterval

    public init(_ value: Value, at: TimeInterval) {
        self.value = value
        self.at = at
    }

    /// 在给定窗口内是否仍然有效。
    ///
    /// 对应 `CarStates.fresh(x, t, win)`：`t <= 0` 或超时都算不新鲜。
    public func isFresh(now: TimeInterval, within window: TimeInterval) -> Bool {
        guard at > 0 else { return false }
        return now - at <= window
    }
}

/// 车辆状态快照。
///
/// 所有字段都可能是「未知」，因此用 `Sensed<T>?`：
/// `nil` 表示从未收到，非 nil 但过期表示曾经收到过。
public final class CarStates {

    // MARK: - 常量（对齐 Android 侧）

    /// 通用新鲜度窗口：15 秒。
    public static let freshMs: TimeInterval = 15
    /// 车门专用窗口：6 秒（车门变化快，要求更新鲜）。
    public static let freshDoorsMs: TimeInterval = 6
    /// 未知哨兵值。
    public static let unknown: UInt8 = 255

    // MARK: - 位域表

    /// 0x32 帧字段表：锁止 / 车窗 / 电源B / 档位。
    public static let tableF32 = BydBits.FieldTable([
        ("locked", "2.0-2.7"),
        ("window", "3.0-3.7"),
        ("powerB", "4.0-4.2"),
        ("gear", "10.0-10.7"),
    ])

    /// 0x36 帧字段表：电源B / 真档位（辅助状态 V3）。
    public static let tableF36 = BydBits.FieldTable([
        ("powerB", "1.0-1.2"),
        ("gear", "2.0-2.3"),
    ])

    // MARK: - 状态字段

    /// 电源档位，来自 0x23 帧（1..9 有效）。
    public private(set) var powerGear: Sensed<UInt8>?
    /// 新能源自动启动状态，来自 0x23 帧。
    public private(set) var newEnergy: Sensed<UInt8>?
    /// 油车自动启动状态，来自 0x23 帧。
    public private(set) var oilAutoStart: Sensed<UInt8>?
    /// 车门原始状态字节，来自 0x23 帧。
    public private(set) var doorsRaw: Sensed<UInt8>?
    /// 微动开关状态，来自 0x23 帧。
    public private(set) var smallSwitch: Sensed<UInt8>?
    /// 刹车状态，来自 0x23 帧 index 6（bit3 为 0 表示踩下）。
    public private(set) var brake: Sensed<Bool>?

    /// 锁止状态，来自 0x32 帧（2..14 有效，15 表示无效）。
    public private(set) var locked: Sensed<UInt8>?
    /// 车窗状态，来自 0x32 帧。
    public private(set) var window: Sensed<UInt8>?
    /// 电源B，来自 0x32 / 0x36 帧。
    public private(set) var powerB: Sensed<UInt8>?
    /// 档位，来自 0x32 / 0x36 帧（1..4 有效）。
    public private(set) var gear: Sensed<UInt8>?

    /// 新能源档位状态，来自 0x28 帧。
    public private(set) var newEnergyGear: Sensed<UInt8>?

    /// 座舱判定结论：车内 / 车外 / 未知。
    public private(set) var cabinVerdict: String = "未知"

    /// 首帧标记，用于只打印一次诊断日志。
    private var first23 = true
    private var first28 = true
    private var first32 = true
    private var first36 = true

    public init() {}

    // MARK: - 分发

    /// 按 `pl[0]` 分发状态帧。对应 `feed(pl)`。
    public func feed(_ pl: [UInt8], now: TimeInterval) {
        guard let type = pl.first else { return }
        switch type {
        case BydKeyCodes.StatusFrameType.f23.rawValue: feed23(pl, now: now)
        case BydKeyCodes.StatusFrameType.f28.rawValue: feed28(pl, now: now)
        case BydKeyCodes.StatusFrameType.f32.rawValue: feed32(pl, now: now)
        case BydKeyCodes.StatusFrameType.f36.rawValue: feed36(pl, now: now)
        default: break
        }
        logCabinDiagnosis(now: now)
    }

    // MARK: - 0x23

    /// 基础状态帧。
    ///
    /// Android 侧从 `AutoStates` 的 JNI 静态字段取 `mPowerGear`
    /// /`mNewEnergyAutoStartState`/`mOilAutoStartState`/`mCarDoorState`
    /// /`mSmallSwitchState`，index 6 为刹车。
    ///
    /// iOS 无法调用该 JNI，因此这里直接从明文 `pl` 按字节位取（见 `ByteOffsets`）。
    /// 实车抓包确认偏移后可只改 `ByteOffsets` 一处。
    private func feed23(_ pl: [UInt8], now: TimeInterval) {
        if first23 {
            first23 = false
            Diag.log("[状态订阅] ✓ 0x23 基础状态首帧 len=\(pl.count) hex=\(Bytes.toHex(pl))")
        }

        if let v = ByteOffsets.f23PowerGear(pl) { powerGear = Sensed(v, at: now) }
        if let v = ByteOffsets.f23NewEnergy(pl) { newEnergy = Sensed(v, at: now) }
        if let v = ByteOffsets.f23OilAutoStart(pl) { oilAutoStart = Sensed(v, at: now) }
        if let v = ByteOffsets.f23Doors(pl) { doorsRaw = Sensed(v, at: now) }
        if let v = ByteOffsets.f23SmallSwitch(pl) { smallSwitch = Sensed(v, at: now) }

        // 刹车：bit3 为 0 表示踩下
        if let raw = ByteOffsets.f23Brake(pl) {
            let down = (raw & 0x08) == 0
            brake = Sensed(down, at: now)
            Diag.log(String(format: "[车内外诊断] 0x23 刹车 %@（i6=0x%02X）", down ? "踩下" : "松开", raw))
        }
    }

    // MARK: - 0x28

    /// 新能源自动状态帧。
    ///
    /// Android 侧调用 `BtJniUtils.parseNTAutoTCPStateUploadResult` 解析，
    /// 并用 `newEnergy != 0xFF && gearState == 0xFF` 触发 `onFrame28State`。
    /// iOS 侧按同样的「无效哨兵」语义实现。
    private func feed28(_ pl: [UInt8], now: TimeInterval) {
        if first28 {
            first28 = false
            Diag.log("[状态订阅] ✓ 0x28 新能源状态首帧 len=\(pl.count) hex=\(Bytes.toHex(pl))")
        }
        guard let parsed = ByteOffsets.f28Parse(pl) else { return }
        newEnergyGear = Sensed(parsed.gear, at: now)
        if parsed.newEnergy != Self.unknown && parsed.gear == Self.unknown {
            Diag.log("[状态订阅] 0x28 新能源档位未就绪（newEnergy=\(parsed.newEnergy)）→ 触发 onFrame28State")
        }
    }

    // MARK: - 0x32

    /// 锁止 / 车窗 / 电源B / 档位帧。
    private func feed32(_ pl: [UInt8], now: TimeInterval) {
        if first32 {
            first32 = false
            Diag.log("[状态订阅] ✓ 0x32 锁止状态首帧 len=\(pl.count) hex=\(Bytes.toHex(pl))")
        }
        let d = Self.tableF32.decode(pl)

        // 锁止：2..14 有效，15 表示无效
        if let v = d["locked"], v >= 2 && v <= 14 {
            locked = Sensed(UInt8(v), at: now)
        }
        if let v = d["window"] {
            window = Sensed(UInt8(v & 0xFF), at: now)
        }
        if let v = d["powerB"] {
            powerB = Sensed(UInt8(v & 0xFF), at: now)
        }
        if let v = d["gear"], v >= 1 && v < 5 {
            gear = Sensed(UInt8(v), at: now)
        }
    }

    // MARK: - 0x36

    /// 辅助状态 V3 帧。
    private func feed36(_ pl: [UInt8], now: TimeInterval) {
        if first36 {
            first36 = false
            Diag.log("[状态订阅] ✓ 0x36 辅助状态V3首帧 len=\(pl.count) hex=\(Bytes.toHex(pl))")
        }
        let d = Self.tableF36.decode(pl)
        // powerB 无条件接受
        if let v = d["powerB"] {
            powerB = Sensed(UInt8(v & 0xFF), at: now)
        }
        // 档位只在 1..4 时接受
        if let v = d["gear"], v >= 1 && v < 5 {
            gear = Sensed(UInt8(v), at: now)
            Diag.log("[状态订阅] 档位(0x36)=\(v)")
        }
    }

    // MARK: - 派生查询

    /// 是否已上电（电源档 >= 2）。对应 `freshPowered`。
    public func powered(now: TimeInterval, window: TimeInterval = freshMs) -> Bool? {
        guard let p = powerGear, p.isFresh(now: now, within: window) else { return nil }
        return p.value >= 2
    }

    /// 引擎是否运行。对应 `setEngine` 的判定。
    public func engineOn(now: TimeInterval, window: TimeInterval = freshMs) -> Bool? {
        guard let p = powerGear, p.isFresh(now: now, within: window) else { return nil }
        if p.value == 1 { return true }
        guard let e = newEnergy, e.isFresh(now: now, within: window) else { return p.value == 1 }
        if e.value == Self.unknown { return nil }
        return (1..<4).contains(Int(e.value))
    }

    /// 刹车是否踩下。
    public func brakeDown(now: TimeInterval, window: TimeInterval = freshMs) -> Bool? {
        guard let b = brake, b.isFresh(now: now, within: window) else { return nil }
        return b.value
    }

    /// 主驾门是否打开（车门窗口 6 秒）。对应 `driverDoorOpen`。
    public func driverDoorOpen(now: TimeInterval) -> Bool? {
        guard let d = doorsRaw, d.isFresh(now: now, within: Self.freshDoorsMs) else { return nil }
        guard let mask = Self.openMask(of: d.value) else { return nil }
        return (mask & 0x01) != 0
    }

    /// 锁止状态是否新鲜。
    public func lockedFresh(now: TimeInterval, window: TimeInterval = freshMs) -> UInt8? {
        guard let l = locked, l.isFresh(now: now, within: window) else { return nil }
        return l.value
    }

    // MARK: - 开门掩码

    /// 开门掩码解析。对应 `openMaskOf(v)`：
    /// - `v &= 0xFF`
    /// - `63 / 127 / 255` 视为无效 → `nil`
    /// - 否则取低 4 位（bit0 主驾 / bit1 副驾 / bit2 左后 / bit3 右后）
    public static func openMask(of v: UInt8) -> UInt8? {
        let b = v
        if b == 63 || b == 127 || b == 255 { return nil }
        return b & 0x0F
    }

    /// 各门开闭的中文摘要。
    public func doorsDescription(now: TimeInterval) -> String {
        guard let d = doorsRaw, d.isFresh(now: now, within: Self.freshDoorsMs) else { return "未知" }
        guard let mask = Self.openMask(of: d.value) else { return "未知" }
        let names = ["主驾门", "副驾门", "左后门", "右后门"]
        var open: [String] = []
        for (i, n) in names.enumerated() where (mask & (1 << UInt8(i))) != 0 {
            open.append(n)
        }
        return open.isEmpty ? "全关" : open.joined(separator: "、") + " 开"
    }

    // MARK: - 座舱判定

    /// 座舱内外判定与日志。对应 `logCabinDiagnosis`。
    ///
    /// 规则：
    /// - 已上电 + 主驾门开 + 刹车踩下 → "车内（刹车踩下）"
    /// - 未上电 + 主驾门开 → "车外（门开未上电）"
    /// - 其余 → "未知"
    private func logCabinDiagnosis(now: TimeInterval) {
        let poweredVal = powered(now: now)
        let doorVal = driverDoorOpen(now: now)
        let brakeVal = brakeDown(now: now)

        var verdict = "未知"
        if poweredVal == true, doorVal == true, brakeVal == true {
            verdict = "车内（刹车踩下）"
        } else if poweredVal == false, doorVal == true {
            verdict = "车外（门开未上电）"
        }

        if verdict != cabinVerdict {
            cabinVerdict = verdict
            Diag.log("[车内外诊断] 结论=\(verdict) 上电=\(desc(poweredVal)) 主驾门=\(desc(doorVal)) 刹车=\(desc(brakeVal))")
        }
    }

    private func desc(_ b: Bool?) -> String {
        guard let b = b else { return "未知" }
        return b ? "是" : "否"
    }

    /// 清空全部状态。对应 Android 侧重置逻辑（换车/断连时调用）。
    public func reset() {
        powerGear = nil; newEnergy = nil; oilAutoStart = nil
        doorsRaw = nil; smallSwitch = nil; brake = nil
        locked = nil; window = nil; powerB = nil; gear = nil
        newEnergyGear = nil
        cabinVerdict = "未知"
        first23 = true; first28 = true; first32 = true; first36 = true
    }
}

// MARK: - 字节偏移

/// 明文状态帧的字段偏移。
///
/// **重要**：Android 侧通过 JNI 静态字段读取这些值，偏移量封装在
/// `libJniBtLib.so` 内部，静态分析未给出可直接引用的常量表。
/// 下列偏移是按帧布局与字段语义推定的可用默认值，
/// 实车抓包后应据实际字节校正（只需改这一个枚举）。
///
/// 帧结构参考：`pl[0]` 为帧类型，`pl[1]` 起为业务数据，
/// `pl[15]` 为 CRC8 覆盖 `pl[0..<15]`（下行 16 字节载荷内），
/// 或 `pl[15]` 之后为尾字节。
public enum ByteOffsets {

    /// 0x23 帧电源档位。
    public static func f23PowerGear(_ pl: [UInt8]) -> UInt8? {
        guard pl.count > 2 else { return nil }
        let v = pl[2]
        // Android 侧 setPower23 只接受 1..9
        return (1..<10).contains(v) ? v : nil
    }

    /// 0x23 帧新能源自动启动状态。
    public static func f23NewEnergy(_ pl: [UInt8]) -> UInt8? {
        guard pl.count > 3 else { return nil }
        return pl[3]
    }

    /// 0x23 帧油车自动启动状态。
    public static func f23OilAutoStart(_ pl: [UInt8]) -> UInt8? {
        guard pl.count > 4 else { return nil }
        return pl[4]
    }

    /// 0x23 帧车门状态。
    public static func f23Doors(_ pl: [UInt8]) -> UInt8? {
        guard pl.count > 5 else { return nil }
        return pl[5]
    }

    /// 0x23 帧微动开关状态。
    public static func f23SmallSwitch(_ pl: [UInt8]) -> UInt8? {
        guard pl.count > 6 else { return nil }
        return pl[6]
    }

    /// 0x23 帧刹车原始字节（bit3 为 0 表示踩下）。
    public static func f23Brake(_ pl: [UInt8]) -> UInt8? {
        guard pl.count > 7 else { return nil }
        return pl[7]
    }

    /// 0x28 帧解析结果。
    public struct F28Parsed {
        public let newEnergy: UInt8
        public let gear: UInt8
    }

    /// 0x28 帧解析。对应 `BtJniUtils.parseNTAutoTCPStateUploadResult`。
    public static func f28Parse(_ pl: [UInt8]) -> F28Parsed? {
        guard pl.count > 2 else { return nil }
        return F28Parsed(newEnergy: pl[1], gear: pl[2])
    }
}

// MARK: - 诊断日志

/// 统一日志出口。Android 侧走 `BleDebugLog`，iOS 侧先走 `os.Logger`，
/// 需要接入界面日志时替换 `sink` 即可。
public enum Diag {
    /// 自定义输出目标。默认打印到标准输出。
    nonisolated(unsafe) public static var sink: (String) -> Void = { print($0) }

    public static func log(_ message: String) {
        sink(message)
    }
}
