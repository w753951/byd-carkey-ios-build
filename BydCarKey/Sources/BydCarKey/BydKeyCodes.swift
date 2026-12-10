//
//  BydKeyCodes.swift
//  BydCarKey
//
//  GATT UUID、时序表、功能码、动作枚举。
//  数值全部来自 `dl_re/consts_all.json` / `dl_re/params.json` 的静态提取，
//  与 Android 侧 `BydKeyCodes` 逐项对应。
//

import Foundation

public enum BydKeyCodes {

    // MARK: - GATT UUID

    /// 比亚迪车钥匙主服务。
    public static let uuidServiceByd = "42594420-4155-544F-E0A9-E50E24DCCA9E"
    /// 写通道（App → 车）。
    public static let uuidSend = "42590002-4155-544F-E0A9-E50E24DCCA9E"
    /// 通知通道（车 → App）。
    public static let uuidRecv = "42590003-4155-544F-E0A9-E50E24DCCA9E"

    /// 标准 GAP 服务（用于读设备名）。
    public static let uuidGapService = "00001800-0000-1000-8000-00805f9b34fb"
    /// 设备名特征。
    public static let uuidDeviceName = "00002a00-0000-1000-8000-00805f9b34fb"
    /// CCCD，开启通知必须写它。
    public static let uuidCCCD = "00002902-0000-1000-8000-00805f9b34fb"

    // MARK: - 时序（毫秒）

    public enum Timing {
        /// 唤醒车端后等待其推送 App 随机数。
        public static let wakeToAppRndMs = 200
        /// 版本协商后等待 KA。
        public static let versionToKaMs = 200
        /// App 随机数重试间隔。
        public static let retryAppRndMs = 200
        /// 二次唤醒间隔。
        public static let secondWakeMs = 200
        /// 二次唤醒后到版本查询。
        public static let secondWakeToVersionMs = 400
        /// 连续发送帧之间的最小间隔。
        public static let sendGapMs = 260
        /// 快节奏步骤间隔。
        public static let stepFastMs = 900
        /// 慢节奏步骤间隔。
        public static let stepSlowMs = 1600
        /// 认证心跳间隔。
        public static let authIntervalMs = 180
        /// 认证超时。
        public static let authTimeoutMs = 15000
        /// 单条命令响应超时。
        public static let cmdTimeoutMs = 8000
    }

    // MARK: - 下行响应码

    /// 下行状态帧类型（明文帧第 3 字节，即 payload[0]）。
    public enum ResponseCode: UInt8 {
        /// 控制应答。
        case ctrl = 36          // 0x24
        /// 微动开关状态。
        case microSwitch = 37   // 0x25
        /// 认证结果。
        case authResult = 43    // 0x2B
        /// 车辆综合状态。
        case carCondition = 61  // 0x3D
    }

    /// 状态订阅帧类型（payload[0]）。`CarStates.feed` 按此分发。
    public enum StatusFrameType: UInt8 {
        case f23 = 0x23   // 35 — 基础状态（电源档/引擎/门/微动/刹车）
        case f28 = 0x28   // 40 — 新能源自动状态
        case f32 = 0x32   // 50 — 锁止/车窗/电源B/档位
        case f36 = 0x36   // 54 — 辅助状态 V3（电源B/真档位）
    }

    // MARK: - 功能码（上行 ctrlFrame 的 funcCode）

    /// 高位功能码，写进 `ctrlFrame.funcCode`。
    public enum FunctionCode: UInt16 {
        case unlock = 9001          // 解锁
        case lock = 9002            // 上锁
        case acOn = 9003            // 开空调
        case find = 9005            // 寻车
        case windowClose = 9007     // 升窗
        case stall = 9008           // 熄火
        case acOff = 9009           // 关空调
        case flash = 9010           // 闪灯
        case trunk = 9011           // 开尾门
        case trunkOpenEle = 9019    // 开电尾门
        case trunkCloseEle = 9020   // 关电尾门
    }

    /// 线上实际字节码（老协议/微动开关路径使用）。
    ///
    /// 注意与 `FunctionCode` 的命名差异：`unlock` 线上是 0x05，`lock` 是 0x07。
    /// `MicroUnlockGate.actionCn` 明确显示 "上锁 0x07" / "解锁 0x05"，
    /// 因此这里以线上字节为准。
    ///
    /// ═══════════════════════════════════════════════════════════════
    /// 取值来源与修正记录
    /// ═══════════════════════════════════════════════════════════════
    ///
    /// 本表来自 `BtJniUtils` 的功能码常量，并用 MuMu 里
    /// `createCtrlCmdFrameWithDefaultUserInfo(pwd, code)` 的
    /// 14 组实测帧（见 `dl_re/dump/avalanche.json` 的 `ctrl` 段）逐一对齐：
    /// 只有出现在实测帧表里的功能码才是车机真正认识的。
    ///
    /// 早期版本有 4 个码是错的，会让车机执行**完全不同的动作**：
    ///
    /// | 成员          | 旧值（错） | 现值（实测） | 后果                     |
    /// |--------------|-----------|-------------|--------------------------|
    /// | `acOff`      | `0x04`    | `0x08`      | 关空调发成了未定义码，无效 |
    /// | `windowClose`| `0x06`    | `0x0C`      | 升窗发成未定义码，无效     |
    /// | `trunk`      | `0x0C`    | `0x1A`      | 开尾门变成了升窗！         |
    /// | `stall`      | `0x10`    | `0x09`      | 熄火发成了转向灯！         |
    ///
    /// 实测帧表的 14 个功能码是：
    /// `2, 3, 5, 7, 8, 9, 10, 12, 16, 22, 24, 26, 64, 67`。
    public enum WireCode: UInt8 {
        /// 启动引擎（不挂挡）。实测帧 `c2`。
        case startEngine = 0x02
        /// 开空调。实测帧 `c3`。
        case acOn = 0x03
        /// 解锁四门。实测帧 `c5`。
        case unlock = 0x05
        /// 上锁。实测帧 `c7`。
        case lock = 0x07
        /// 关空调。实测帧 `c8`。旧值 0x04 错误。
        case acOff = 0x08
        /// 熄火。实测帧 `c9`。旧值 0x10 错误（0x10 是转向灯）。
        case stall = 0x09
        /// 寻车。实测帧 `c10`。
        case searchAuto = 0x0A
        /// 升窗。实测帧 `c12`。旧值 0x06 错误。
        case windowClose = 0x0C
        /// 打左转向。实测帧 `c16`。
        case turnLeft = 0x10
        /// 闪灯。实测帧 `c22`（0x16）。
        case flashLight = 0x16
        /// 关电尾门。实测帧 `c24`（0x18）。
        case closeRearDoor = 0x18
        /// 开电尾门。实测帧 `c26`（0x1A）。旧值 `trunk` 曾误用 0x0C。
        case openRearDoor = 0x1A
        /// 开尾门（语义别名，等同 `openRearDoor`）。
        public static let trunk = WireCode.openRearDoor
        /// 进入 TCP 通道。实测帧 `c64`。
        case tcpEnter = 0x40
        /// 退出 TCP 通道。实测帧 `c67`（0x43）。
        case tcpExit = 0x43
    }

    /// 兼容旧命名的别名表（`BydKeyCodes.commandCodes` 的 fallback 值）。
    public enum LegacyCode: UInt8 {
        case unlock = 0x01   // 与 WireCode.unlock 不同！见类注释
        case startEngine = 0x02
        case acOn = 0x03
        case acOff = 0x04
        case windowClose = 0x06
        case lock = 0x07
        case searchAuto = 0x0A
        case trunk = 0x0C
        case stall = 0x10
        case flashLight = 0x16
        case closeRearDoor = 0x18
        case openRearDoor = 0x1A
    }

    // MARK: - 动作

    /// 用户可触发的车辆动作。`danger` 为 Android 侧风险标记（解锁列为危险）。
    public enum Action: String, CaseIterable {
        case unlock
        case lock
        case trunk
        case windowClose
        case acOn
        case acOff
        case stall
        case startEngine
        case flashLight
        case searchAuto
        case openRearDoor
        case closeRearDoor

        /// 中文显示名。
        public var title: String {
            switch self {
            case .unlock: return "解锁"
            case .lock: return "上锁"
            case .trunk: return "开尾门"
            case .windowClose: return "升窗"
            case .acOn: return "开空调"
            case .acOff: return "关空调"
            case .stall: return "熄火"
            case .startEngine: return "启动"
            case .flashLight: return "闪灯"
            case .searchAuto: return "寻车"
            case .openRearDoor: return "开电尾门"
            case .closeRearDoor: return "关电尾门"
            }
        }

        /// 是否属于高风险动作（Android 侧标 danger）。
        public var isDanger: Bool { self == .unlock }

        /// 线上字节码。
        public var wireCode: UInt8 {
            switch self {
            case .unlock: return WireCode.unlock.rawValue
            case .lock: return WireCode.lock.rawValue
            case .trunk: return WireCode.trunk.rawValue
            case .windowClose: return WireCode.windowClose.rawValue
            case .acOn: return WireCode.acOn.rawValue
            case .acOff: return WireCode.acOff.rawValue
            case .stall: return WireCode.stall.rawValue
            case .startEngine: return WireCode.startEngine.rawValue
            case .flashLight: return WireCode.flashLight.rawValue
            case .searchAuto: return WireCode.searchAuto.rawValue
            case .openRearDoor: return WireCode.openRearDoor.rawValue
            case .closeRearDoor: return WireCode.closeRearDoor.rawValue
            }
        }

        /// 对应的高位功能码（若存在）。
        public var functionCode: FunctionCode? {
            switch self {
            case .unlock: return .unlock
            case .lock: return .lock
            case .trunk: return .trunk
            case .windowClose: return .windowClose
            case .acOn: return .acOn
            case .acOff: return .acOff
            case .stall: return .stall
            case .flashLight: return .flash
            case .searchAuto: return .find
            case .openRearDoor: return .trunkOpenEle
            case .closeRearDoor: return .trunkCloseEle
            case .startEngine: return nil
            }
        }
    }

    // MARK: - 偏好键（与 Android SharedPreferences 同名，便于迁移备份）

    public enum PrefKey {
        public static let carkeyEnabled = "carkey_enabled"
        public static let carkeyAuto = "carkey_auto"
        public static let carkeyMode = "carkey_mode"
        public static let carkeyModePinned = "carkey_mode_pinned"
        public static let bleDkKey = "ble_dk_key"
        public static let bleKaKey = "ble_ka_key"
        public static let bleKdKey = "ble_kd_key"
        public static let bleDkSrc = "ble_dk_src"
        public static let bleSpVehicleBtDks = "ble_sp_vehicle_bt_dks"
        public static let bleKeyNo = "ble_key_no"
        public static let bleKeyNoFp = "ble_key_no_fp"
        public static let bleAuthProto = "ble_auth_proto"
        public static let bleAuthProtoState = "ble_auth_proto_state"
        public static let bleWatchPwd = "ble_watch_pwd"
        public static let bleWatchPhone = "ble_watch_phone"
        public static let bleWatchPhoneCands = "ble_watch_phone_cands"
        public static let bleTargetMac = "ble_target_mac"
        public static let bleCarIdentity = "ble_car_identity"
        public static let bleWatchVin = "ble_watch_vin"
        public static let bleWatchUserId = "ble_watch_user_id"
        public static let bleEncryToken = "ble_encry_token"
        public static let bleSignToken = "ble_sign_token"
        public static let bleProtoMode = "ble_proto_mode"
        public static let bleUidGoodIdx = "ble_uid_good_idx"
        public static let bleDkKaKey = "ble_dk_ka_key"
        public static let bleDkCert = "ble_dk_cert"

        // 老协议
        public static let carkeyVin = "carkey_vin"
        public static let carkeySecret = "carkey_secret"
        public static let carkeyDk = "carkey_dk"
        public static let carkeyUid = "carkey_uid"
        public static let carkeyPwd = "carkey_pwd"
        public static let carkeyMac = "carkey_mac"
        public static let carkeyKeyNo = "carkey_key_no"

        // 临时停车
        public static let tempParkUntil = "carkey.tempParkUntil"
        public static let tempParkPrevKey = "carkey.tempParkPrevKey"
    }

    // MARK: - 协议模式

    public enum ProtocolMode: String {
        /// 新协议，基于 DK 派生会话密钥。
        case dk
        /// 老协议，14 字节 MD5 密码明文帧。
        case legacy
    }
}
