//
//  BydKeyEngine.swift
//  BydCarKey
//
//  BLE 数字钥匙协议状态机：连接 → 握手认证 → LIVE → 控车 → 保活 → 重连。
//
//  本文件严格对齐 `spec_engine.md`（由 `BydKeyEngine` 3540 行 smali 全量还原）：
//    §1  连接与发现         §2  握手时序（DK / 老钥匙两条互斥路径）
//    §3  随机数交换         §4  KA 步骤在老钥匙链路中的位置
//    §5  命令分派与回执     §6  无分片 + 20 字节窗重组
//    §7  版本协商           §8  心跳（RSSI 轮询 + 5 轮状态订阅）
//    §9  重连（3 次，1200/3000 ms）
//
//  === 静态不可还原的部分 ===
//  `BtJniUtils` 的帧构造/解析函数只存在于 `libJniBtLib.so`，该 .so 无符号表、
//  无重定位，静态无法还原。因此「唤醒帧 / 版本帧 / KA 帧 / AppRnd 帧」的字节
//  布局、以及各 `getBtResponseCode*` 应答类型码，只能给出**结构化占位**：
//    - 帧构造集中在 `WireLayout`（全部标注 UNVERIFIED，一处改全改）
//    - 应答类型码集中在 `AuthCodes`（nil = 不校验类型，仅靠结构判定）
//  抓包清单见 `spec_engine.md` §12。凡 `UNVERIFIED` 标记处都必须以真机抓包校准。
//

import Foundation
import BydCarKeyCrypto
#if canImport(Security)
import Security
#endif

// MARK: - 引擎状态

/// 引擎状态。对应 Android `BydKeyEngine.Phase`。
public enum EngineState: Equatable {
    case idle
    case connecting
    case discovering
    case authenticating
    case live
    case reconnecting(Int)
    case failed(String)

    public var isLive: Bool { self == .live }

    /// 对应 `statusText()`。
    public var description: String {
        switch self {
        case .idle: return "未连接"
        case .connecting: return "连接中"
        case .discovering: return "发现服务"
        case .authenticating: return "数字钥匙认证中"
        case .live: return "已认证 · 蓝牙直控就绪"
        case .reconnecting(let n): return "重连中(第\(n)次)"
        case .failed(let m): return "未就绪 · \(m)"
        }
    }

    /// 失败态或空闲态都不接受控车。
    public var isFailed: Bool {
        if case .failed = self { return true }
        return false
    }
}

// MARK: - 凭证

/// 钥匙凭证。
public struct CarKeyCredential {
    /// 32 位十六进制 DK（DK 新钥匙路径）。
    public let dkHex: String
    /// 11 位用户标识（老钥匙路径）。
    public let uid11: String
    /// 14 字节口令载荷（老钥匙路径）。
    public let pwd14: [UInt8]
    /// 协议模式。
    public let mode: BydKeyCodes.ProtocolMode

    public init(dkHex: String, uid11: String, pwd14: [UInt8], mode: BydKeyCodes.ProtocolMode) {
        self.dkHex = dkHex
        self.uid11 = uid11
        self.pwd14 = pwd14
        self.mode = mode
    }

    public var isLegacy: Bool { mode == .legacy }
}

// MARK: - 引擎

/// 数字钥匙协议引擎。
///
/// 线程模型：Android 用一个 `HandlerThread("dm-key")` 串行所有状态读写与定时器。
/// iOS 侧没有等价物，这里把**所有**状态读写与定时器都约束在主线程
/// （`RunLoop.main` + `.common`），CoreBluetooth 回调也在主队列，
/// 因此同样是串行语义，无需加锁。调用方必须在主线程使用本类。
public final class BydKeyEngine {

    // MARK: - 时序常量

    /// 时序常量。全部来自 `spec_engine.md` §10.3。
    public enum Timing {
        /// 新协议密钥与帧布局的换向延时。
        public static let cccdToAuth: TimeInterval = 0.120
        /// 唤醒 → 下一步（两条路径共用）。
        public static let wakeToAppRnd: TimeInterval = 0.200
        /// AppRnd 写出 → 认证帧。
        public static let appRndToAuth: TimeInterval = 0.180
        /// `keyState == 0` 时重发 AppRnd 的延时（只重试一次）。
        public static let zeroRetry: TimeInterval = 2.000
        /// 换下一个 keyNo 候选。
        public static let nextKeyNo: TimeInterval = 0.200
        /// 老钥匙：唤醒① → 唤醒②。
        public static let secondWake: TimeInterval = 0.200
        /// 老钥匙：唤醒② → 版本帧。
        public static let wakeToVersion: TimeInterval = 0.400
        /// 老钥匙：版本 → KA。
        public static let versionToKa: TimeInterval = 0.200
        /// 老钥匙：KA → 用户ID帧。
        public static let kaToUser: TimeInterval = 0.180
        /// 老钥匙：用户ID帧 → 口令帧。
        public static let userToPwd: TimeInterval = 0.180
        /// 老钥匙：口令失败 → 上一组凭据。
        public static let pwdToFallback: TimeInterval = 0.180
        /// 快步骤超时（AppRnd / 版本 / KA）。
        public static let stepFast: TimeInterval = 0.900
        /// 慢步骤超时（认证结果 / 老钥匙认证结果）。
        public static let stepSlow: TimeInterval = 1.600
        /// 认证总超时。
        public static let authDeadline: TimeInterval = 30.0
        /// 链路看门狗：CONNECTING。
        public static let linkConnecting: TimeInterval = 12.0
        /// 链路看门狗：DISCOVERING。
        public static let linkDiscovering: TimeInterval = 20.0
        /// 链路看门狗：AUTHING。
        public static let linkAuthing: TimeInterval = 12.0
        /// 控车回执超时。
        public static let cmdReply: TimeInterval = 8.0
        /// 重连延迟：第 1 次。
        public static let reconnectFirst: TimeInterval = 1.200
        /// 重连延迟：第 2、3 次。
        public static let reconnectLater: TimeInterval = 3.000
        /// RSSI 轮询间隔钳制区间。
        public static let rssiPollRange: ClosedRange<TimeInterval> = 0.300...5.0
        /// 慢速模式下的 RSSI 轮询下限。
        public static let slowRssiFloor: TimeInterval = 2.0
        /// 状态订阅时刻表（相对进入 LIVE）。
        public static let stateSubTimes: [TimeInterval] = [0.800, 12, 45, 150, 300]
        /// 状态订阅 0x36 的附加延迟。
        public static let stateSub36Delay: TimeInterval = 0.600
        /// 状态订阅 0x28 的附加延迟（仅前两轮）。
        public static let stateSub28Delay: TimeInterval = 2.000
        /// 车内驻留判定：点火中。
        public static let dwellEngineOn: TimeInterval = 30.0
        /// 车内驻留判定：熄火。
        public static let dwellEngineOff: TimeInterval = 60.0
        /// 强信号判定余量（相对进入门限）。
        public static let strongSignalMarginDb = 8
        /// 退出强信号的余量。
        public static let weakSignalMarginDb = 2
        /// 最大重连次数。
        public static let maxReconnect = 3
    }

    // MARK: - 不可还原的应答类型码

    /// 车机应答类型码。
    ///
    /// `getBtResponseCode*` 全部来自 `libJniBtLib.so`，静态不可还原。
    /// `nil` 表示**不校验类型**：此时仅靠结构判定（CRC8、结果码、随机数非零等）
    /// 接受应答。这样即使类型码未知也能工作，代价是可能被其它同结构帧误导 ——
    /// 拿到抓包后把真值填进来即可收紧。
    public struct AuthCodes {
        /// `getBtResponseCodeExchangeRandom`。
        public var exchangeRandom: Int?
        /// `getBtResponseCodeNewBtKeyAuth`。
        public var newBtKeyAuth: Int?
        /// `getBtResponseCodeKA`。
        public var ka: Int?
        /// `getBtResponseCodeVersion`。
        public var version: Int?
        /// `getBtResponseCodeBtKeyUserInfo`。
        public var btKeyUserInfo: Int?

        public init(
            exchangeRandom: Int? = nil,
            newBtKeyAuth: Int? = nil,
            ka: Int? = nil,
            version: Int? = nil,
            btKeyUserInfo: Int? = nil
        ) {
            self.exchangeRandom = exchangeRandom
            self.newBtKeyAuth = newBtKeyAuth
            self.ka = ka
            self.version = version
            self.btKeyUserInfo = btKeyUserInfo
        }
    }

    // MARK: - 不可还原的明文帧布局

    /// 明文握手帧布局（唤醒 / 版本 / KA / AppRnd）。
    ///
    /// ── 取证来源 ────────────────────────────────────────────────────
    /// 对 `com.byd.aeri.projectCore.bluetooth.btkey.codec.BtJniUtils` 的
    /// `createWakeUpFrame / createVersionFrame / createKaFrame /
    /// createAppRndFrame` 做运行时采样（Frida，MuMu x86_64 + native-bridge），
    /// 每一帧都与 `BydBleCrypto.crc8` 的实际输出逐字节比对通过。
    ///
    /// ── 关键更正（原实现全错）────────────────────────────────────────
    /// 握手帧**不是** `5B B5`，而是 `5A A5`；opcode 也不是 `E0/E4/E6/E7`，
    /// 而是 `D5/D1/D0/D6`。CRC8 覆盖 `[0..<17)`——**包含 CRC 槽自身**，
    /// 这一点与 `5B B5` 帧的 `[0..<16)` 不同。
    ///
    /// ── 实测字节 ────────────────────────────────────────────────────
    /// ```
    /// 唤醒  5A A5 D5 00 00 F5 FA                       （7 字节，无 CRC）
    /// 版本  5A A5 D1 01 | 13B 随机 | CRC8 | F5 FA       （20 字节）
    /// KA    5A A5 D0 | 12B 随机 | FF FF | CRC8 | F5 FA  （20 字节）
    /// AppRnd 5A A5 D6 | 8B 随机 | keyNo | FF×5 | CRC8 | F5 FA
    /// ```
    ///
    /// 唤醒帧是唯一一个 7 字节的帧：它只有 `5A A5 D5 00 00` + 帧尾，
    /// 既不携带载荷也没有 CRC 槽，与其它三帧结构完全不同。
    ///
    /// 入站应答的字段下标仍为推断值（`UNVERIFIED`），需真车应答抓包校准；
    /// 但出站帧现已与实机字节完全一致。
    public enum WireLayout {
        // MARK: 帧头/帧尾

        /// 握手帧帧头。**不是** `5B B5`。
        public static let header0: UInt8 = 0x5A
        public static let header1: UInt8 = 0xA5
        public static let tail0: UInt8 = 0xF5
        public static let tail1: UInt8 = 0xFA

        /// 明文帧统一长度（唤醒帧除外，它只有 7 字节）。
        public static let frameLength = 20
        /// 唤醒帧长度。
        public static let wakeFrameLength = 7

        /// CRC8 覆盖 `frame[0..<17)`，**包含** CRC 槽自身（下标 17）。
        ///
        /// 这是 `5A A5` 家族特有的覆盖方式：先把 CRC 槽置 0 再算，
        /// 或者等价地——原实现是在 CRC 槽仍为初始值时计算并回填。
        /// 实测验证：`crc8(frame[0..<17)) == frame[17]` 对四种帧全部成立。
        public static let crcCoverLength = 17
        public static let crcIndex = 17

        // MARK: 操作码

        /// 唤醒帧操作码。实测 `5AA5D50000F5FA`。
        public static let opWake: UInt8 = 0xD5
        /// 版本帧操作码。
        public static let opVersion: UInt8 = 0xD1
        /// AppRnd 帧操作码。
        public static let opAppRandom: UInt8 = 0xD6
        /// KA 帧操作码。
        public static let opKa: UInt8 = 0xD0

        // MARK: 出站帧字段偏移（实测确证）

        /// AppRnd 帧中 8 字节随机数的起始下标：`frame[3..<11)`。
        public static let appRandomOffset = 3
        /// AppRnd 随机数长度。
        public static let appRandomLength = 8
        /// AppRnd 帧中 keyNo 的落点：`frame[11]`。
        public static let keyNoIndex = 11

        // MARK: 入站帧字段偏移（UNVERIFIED，待真车应答校准）

        /// 入站随机数应答中车端随机数的起始偏移。
        public static let carRandomOffset = 3
        /// 入站随机数应答中 CRC8 校验结果的下标。
        public static let rndCrc8Index = 1
        /// 入站随机数应答中 keyState 的下标。
        public static let rndKeyStateIndex = 2

        /// 认证结果码所在下标。
        public static let authResultIndex = 1
        /// 版本协商结果所在下标。
        public static let versionIndex = 1
        /// KA 的 g2 所在下标。
        public static let kaG2Index = 1
        /// KA 的 verifyCode 所在下标。
        public static let kaVerifyIndex = 2
        /// 老钥匙用户信息认证结果所在下标。
        public static let userInfoIndex = 1
        /// 控车回执的回显命令码下标。
        public static let ctrlEchoIndex = 1
        /// 控车回执的结果码下标。
        public static let ctrlResultIndex = 2

        // MARK: 帧构造

        /// 唤醒帧：`5A A5 D5 00 00 F5 FA`（常数，7 字节）。
        ///
        /// Android 侧 `createWakeUpFrame()` 对该帧的返回值与
        /// `setBluetoothVersion(0...9)` 无关，多次调用完全一致。
        public static let wakeFrame: [UInt8] = [0x5A, 0xA5, 0xD5, 0x00, 0x00, 0xF5, 0xFA]

        /// 组装一个 20 字节 `5A A5` 明文帧。
        ///
        /// - Parameters:
        ///   - op: 操作码，写在 `frame[2]`。
        ///   - body: 写入 `frame[3...]`，长度不足补 `0x00`。
        ///   - payloadEnd: 载荷结束下标（不含）。此位置之后到 CRC 槽之前保持原值。
        public static func plaintextFrame(op: UInt8, body: [UInt8], fill: UInt8 = 0x00) -> [UInt8] {
            var f = [UInt8](repeating: fill, count: frameLength)
            f[0] = header0
            f[1] = header1
            f[2] = op
            for (i, b) in body.enumerated() {
                let idx = 3 + i
                if idx >= crcIndex { break }
                f[idx] = b
            }
            f[18] = tail0
            f[19] = tail1
            // CRC 覆盖 [0..<17)，含 CRC 槽自身；此时槽内仍是 fill
            f[crcIndex] = CRCChecks.crc8(f, 0, crcCoverLength)
            return f
        }

        /// 版本帧：`5A A5 D1 01` + 13 字节随机 + CRC8 + `F5 FA`。
        ///
        /// `random13` 应传 13 字节随机数；`frame[3]` 固定为 `0x01`（版本号）。
        public static func versionFrame(random13: [UInt8]) -> [UInt8] {
            var body = [UInt8](repeating: 0x00, count: 14)
            body[0] = 0x01
            for i in 0..<min(13, random13.count) {
                body[1 + i] = random13[i]      // body[1] → frame[4]
            }
            return plaintextFrame(op: opVersion, body: body)
        }

        /// KA 帧：`5A A5 D0` + 12 字节随机 + `FF FF` + CRC8 + `F5 FA`。
        public static func kaFrame(random12: [UInt8]) -> [UInt8] {
            var body = [UInt8](repeating: 0x00, count: 14)
            for i in 0..<min(12, random12.count) {
                body[i] = random12[i]          // body[0] → frame[3]
            }
            body[12] = 0xFF                    // frame[15]
            body[13] = 0xFF                    // frame[16]
            return plaintextFrame(op: opKa, body: body)
        }

        /// AppRnd 帧：`5A A5 D6` + 8 字节随机 + keyNo + `FF×5` + CRC8 + `F5 FA`。
        ///
        /// 实测样例：`5AA5D65903C38A796D09EB00FFFFFFFFFF1DF5FA`
        /// → 随机 `5903C38A796D09EB` 在 `[3..<11)`，keyNo `00` 在 `[11]`，
        ///   `[12..<17)` 为 `FF FF FF FF FF`，CRC `1D` 在 `[17]`。
        ///
        /// keyNo=1 时同一随机数对应 `…EB01FFFFFFFFFF34F5FA`，
        /// 即只有 `[11]` 与 CRC 变化 —— 与纯函数构造一致。
        public static func appRandomFrame(keyNo: UInt8, random8: [UInt8]) -> [UInt8] {
            var body = [UInt8](repeating: 0xFF, count: 14)
            for i in 0..<min(8, random8.count) {
                body[i] = random8[i]           // body[0] → frame[3]
            }
            body[8] = keyNo                    // → frame[11]
            // body[9..<14] 保持 0xFF → frame[12..<17)
            return plaintextFrame(op: opAppRandom, body: body)
        }

        /// 取 AppRnd 帧里的随机数（`frame[3..<11)`）。
        public static func appRandom8(of frame: [UInt8]) -> [UInt8]? {
            guard frame.count >= appRandomOffset + appRandomLength else { return nil }
            return Array(frame[appRandomOffset..<(appRandomOffset + appRandomLength)])
        }

        /// 校验一个 `5A A5` 明文帧。
        public static func verifyPlain(_ frame: [UInt8]) -> Bool {
            guard frame.count == frameLength else { return false }
            guard frame[0] == header0, frame[1] == header1 else { return false }
            guard frame[18] == tail0, frame[19] == tail1 else { return false }
            return CRCChecks.crc8(frame, 0, crcCoverLength) == frame[crcIndex]
        }
    }

    // MARK: - 随机数

    /// 生成 n 字节密码学随机数。
    ///
    /// 握手帧里的随机字段用 `SecRandomCopyBytes`；失败时退回
    /// `SystemRandomNumberGenerator`，绝不返回全零。
    static func randomBytes(_ n: Int) -> [UInt8] {
        guard n > 0 else { return [] }
        var out = [UInt8](repeating: 0, count: n)
        #if canImport(Security)
        let status = SecRandomCopyBytes(kSecRandomDefault, n, &out)
        if status == errSecSuccess { return out }
        #endif
        var g = SystemRandomNumberGenerator()
        for i in 0..<n { out[i] = UInt8.random(in: 0...255, using: &g) }
        return out
    }

    // MARK: - 依赖

    public let link: BydBleLink
    public let states: CarStates
    private let assembler = BleFrameAssembler()
    public let config: BleTuneConfig
    /// 钥匙存储。keyNo 学习与老钥匙回退凭据都要落盘，必须与上层用同一个实例。
    public let store: CarKeyStore

    // MARK: - 状态

    public private(set) var state: EngineState = .idle {
        didSet {
            if state != oldValue {
                Diag.log("[引擎] \(oldValue.description) → \(state.description)")
                onStateChange?(state)
            }
        }
    }

    /// 会话密钥（DK 路径派生结果）。
    private var sessionKeys: KeyDerivation.SessionKeys?
    /// 车端随机数 8 字节。
    private var carRandom: [UInt8]?
    /// App 随机数 8 字节。
    private var appRandom: [UInt8]?

    private var credential: CarKeyCredential?

    // MARK: 认证机制（§2）

    /// 会话代次，单调递增，用于作废所有旧的回调。
    private var authSession = 0
    /// 回调令牌，同样用于作废旧 sink。
    private var authToken = 0
    /// 本轮认证是否已有结论。
    private var authDone = false
    /// 认证期间的独占收包出口。
    private var authSink: (([UInt8]) -> Void)?
    private var stepTimer: Timer?
    private var authDeadlineTimer: Timer?
    /// DK 路径的 keyNo 候选。
    private var keyCandidates: [Int] = []
    /// 老钥匙回退用的上一组凭据。
    private var lastGoodUid11: String?
    private var lastGoodPwd14: [UInt8]?

    // MARK: 控车（§5）

    /// 控车序号，首帧为 1，**永不重置**（跨重连持续递增）。
    private var ctrlCounter = 1
    private var cmdCb: ((Bool, String) -> Void)?
    private var expectEcho: Int = -1
    private var cmdTimer: Timer?

    // MARK: 保活（§8）

    private var rssiTimer: Timer?
    private var lastLinkRssi: Int = -127
    private var strongSince: TimeInterval = 0
    private var lastWriteAt: TimeInterval = 0
    private var stateSubRound = 0
    private var stateSubTimer: Timer?
    /// 0x36 / 0x28 的附加帧定时器。
    private var stateSubExtraTimers: [Timer] = []

    // MARK: 链路 / 重连（§9）

    private var reconnectAttempt = 0
    /// 主动断开标记：为真时断链不重连。
    private var explicitStop = false
    private var reconnectTimer: Timer?
    private var linkWatchdogTimer: Timer?

    // MARK: - 回调

    public var onStateChange: ((EngineState) -> Void)?
    /// 认证结果。
    public var onAuthResult: ((Bool) -> Void)?
    /// 控车回执。参数为 (是否成功, 描述)。
    public var onCommandResult: ((Bool, String) -> Void)?
    /// 链路 RSSI 更新（供上层雷达使用）。
    public var onRssiSample: ((Int, TimeInterval) -> Void)?

    // MARK: - 可调参数

    /// 应答类型码。默认全 nil（不校验类型，仅靠结构判定）。
    public var authCodes = AuthCodes()
    /// 是否启用状态订阅。
    public var stateSubEnabled = true
    /// 是否启用 RSSI 轮询。
    public var rssiPollEnabled = true
    /// 由上层注入：是否需要快速 RSSI（雷达近场）。
    public var wantFastRssi: (() -> Bool)?
    /// 由上层注入：是否允许重连（停采/熄屏策略）。
    public var reconnectAllowed: (() -> Bool)?
    /// 由上层注入：慢速 RSSI 模式。
    public var slowRssi: (() -> Bool)?
    /// 记事：keyNo 学到的结果回调，供持久化。
    public var onLearnKeyNo: ((Int) -> Void)?

    // MARK: - 初始化

    public init(
        link: BydBleLink = BydBleLink(),
        config: BleTuneConfig = BleTuneConfig(),
        store: CarKeyStore = CarKeyStore(),
        states: CarStates? = nil
    ) {
        self.link = link
        self.config = config
        self.store = store
        // 必须与上层（Judge / Session）共享同一份车况缓存，
        // 否则引擎收到的状态帧喂进自己的副本，上层永远读不到。
        self.states = states ?? CarStates()
    }

    /// 由持有链路的对象（`CarKeySession`）注入事件。
    ///
    /// 引擎**不直接注册** `link` 的回调：`BydBleLink` 每个事件只有一个闭包槽位，
    /// 若引擎与 Session 都注册会互相覆盖。这里改为显式转发，
    /// Session 是唯一的事件源，负责把与协议相关的事件分发给引擎。
    public func onLinkPhase(_ ls: LinkState) {
        handleLinkState(ls)
    }

    /// 链路就绪，可以开始握手。
    public func onLinkReady() {
        startAuth()
    }

    /// 收到一包通知数据。
    public func onNotify(_ bytes: [UInt8]) {
        handleNotify(bytes)
    }

    /// 链路 RSSI 更新（由 Session 的 `link.onRssi` 转发）。
    public func onLinkRssi(_ rssi: Int) {
        onReadRssi(rssi)
    }

    // MARK: - 会话入口

    /// 设置凭证并等待链路。对应 Android `attach()`。
    ///
    /// **不主动发起连接**：iOS 侧连接时机完全由 `BleAutoGuard` 的扫描/建连
    /// 门控决定（它掌握 RSSI 与省电策略）。引擎只在链路 ready 后开始握手。
    /// 若调用时链路已 ready，则立即开始认证。
    public func start(credential: CarKeyCredential) {
        self.credential = credential
        explicitStop = false
        reconnectAttempt = 0
        cancelReconnect()

        guard !needsDk(credential) else {
            state = .failed("未配置钥匙凭证（老钥匙 uid/密码 | DK 新钥匙）")
            return
        }

        if link.state.isReady {
            startAuth()
        } else {
            state = .connecting
            Diag.log("[引擎] 凭证已装载，等待链路就绪后开始握手")
        }
    }

    /// 凭证是否完整。
    private func needsDk(_ cred: CarKeyCredential) -> Bool {
        switch cred.mode {
        case .dk:
            return !CarKeyStore.isValidDk(cred.dkHex)
        case .legacy:
            return cred.uid11.count < 11 || cred.pwd14.isEmpty
        }
    }

    /// 主动断开并清理。对应 `disconnect()`。
    public func stop() {
        explicitStop = true
        cancelReconnect()
        cancelLinkWatchdog()
        closeGatt()
        state = .idle
        Diag.log("[引擎] 已断开")
    }

    /// 复位全部会话状态。对应 `closeGatt()`（§9.2）。
    ///
    /// **不重置**：`ctrlCounter`、`authSession`、`authDone`、`keyCandidates`。
    private func closeGatt() {
        authSink = nil
        authToken += 1
        cancelStepTimer()
        cancelAuthDeadline()
        stopRssiPoll()
        stopStateSub()
        cmdTimer?.invalidate(); cmdTimer = nil
        cmdCb = nil
        expectEcho = -1
        lastWriteAt = 0
        strongSince = 0
        lastLinkRssi = -127
        assembler.reset()
        // 会话随机数必须复位：重连后要重新交换
        carRandom = nil
        appRandom = nil
        sessionKeys = nil
    }

    // MARK: - 链路相位

    private func handleLinkState(_ ls: LinkState) {
        switch ls {
        case .connecting:
            if state == .idle { state = .connecting }

        case .discoveringServices, .discoveringCharacteristics, .subscribing:
            state = .discovering

        case .ready:
            // 认证启动由 link.onReady 的 120 ms 延时触发
            break

        case .idle, .disconnecting:
            break

        case .failed(let m):
            handleLinkLost(reason: m, status: -1)

        case .scanning:
            break
        }
    }

    /// 断链处理。对应 `onConnectionStateChange$lambda$3`（§9.1）。
    private func handleLinkLost(reason: String, status: Int) {
        closeGatt()

        if !explicitStop && (reconnectAllowed?() ?? true) {
            // 通知上层雷达：链路丢失（供断链补锁）
            onLinkLost?(status)
        }

        guard reconnectAllowed?() ?? true else {
            state = .failed("链路断开（\(reason)）↘ 停采中不重连")
            return
        }
        guard !explicitStop else {
            state = .failed("链路断开（\(reason)）")
            return
        }
        guard reconnectAttempt < Timing.maxReconnect else {
            state = .failed("链路断开（\(reason)）")
            return
        }

        reconnectAttempt += 1
        let delay = reconnectAttempt <= 1 ? Timing.reconnectFirst : Timing.reconnectLater
        state = .reconnecting(reconnectAttempt)
        Diag.log("[引擎] 重连 \(reconnectAttempt)/\(Timing.maxReconnect)，\(Int(delay * 1000))ms 后")

        reconnectTimer?.invalidate()
        reconnectTimer = after(delay) { [weak self] in
            guard let self = self else { return }
            guard self.reconnectAllowed?() ?? true else {
                Diag.log("[引擎] 停采生效，取消本轮重连")
                self.state = .failed("停采中，不再重连")
                return
            }
            guard let go = self.requestReconnect, go() else {
                self.state = .failed("无可用目标设备，无法重连")
                return
            }
        }
    }

    /// 链路丢失通知（供 `CarKeySession` 触发断链补锁）。
    public var onLinkLost: ((Int) -> Void)?
    /// 由上层注入的重连动作。返回是否已发起。
    ///
    /// iOS 侧连接需要 `UUID`，该 `UUID` 由扫描回调发现并缓存在 `CarKeySession`，
    /// 引擎不掌握，因此重连必须回调上层执行。
    public var requestReconnect: (() -> Bool)?

    private func cancelReconnect() {
        reconnectTimer?.invalidate(); reconnectTimer = nil
    }

    // MARK: - 链路看门狗（§2.3）

    private func armLinkWatchdog(phase: EngineState, timeout: TimeInterval) {
        cancelLinkWatchdog()
        linkWatchdogTimer = after(timeout) { [weak self] in
            guard let self = self else { return }
            guard self.state == phase else { return }
            Diag.log("[引擎] 链路看门狗：\(phase.description) 超时 \(Int(timeout))s")
            self.explicitStop = true
            self.cancelReconnect()
            self.closeGatt()
            self.link.disconnect()
            self.state = .failed("链路超时：\(phase.description) \(Int(timeout))s 未就绪")
        }
    }

    private func cancelLinkWatchdog() {
        linkWatchdogTimer?.invalidate(); linkWatchdogTimer = nil
    }

    // MARK: - 认证总入口（§2）

    /// 开始认证。对应 `startAuth()`。
    public func startAuth() {
        guard link.state.isReady else {
            failAuth("链路未就绪")
            return
        }

        authSession += 1
        authDone = false
        detachAuth()
        cancelLinkWatchdog()
        cancelReconnect()
        reconnectAttempt = 0

        state = .authenticating
        armAuthDeadline(authSession)
        armLinkWatchdog(phase: .authenticating, timeout: Timing.linkAuthing)

        guard let cred = credential else {
            failAuth("缺少凭证")
            return
        }
        if cred.isLegacy {
            startLegacyAuth(authSession)
        } else {
            startDkAuth(authSession)
        }
    }

    private func armAuthDeadline(_ session: Int) {
        cancelAuthDeadline()
        authDeadlineTimer = after(Timing.authDeadline) { [weak self] in
            guard let self = self else { return }
            guard self.authSession == session, !self.authDone else { return }
            self.failAuth("认证总超时 \(Int(Timing.authDeadline))s（最后一步未完成）")
        }
    }

    private func cancelAuthDeadline() {
        authDeadlineTimer?.invalidate(); authDeadlineTimer = nil
    }

    private func cancelStepTimer() {
        stepTimer?.invalidate(); stepTimer = nil
    }

    private func detachAuth() {
        authToken += 1
        authSink = nil
        cancelStepTimer()
    }

    /// 挂一个步骤等待。对应 `attachAuth(session, label, timeoutMs, sink)`。
    ///
    /// 三重校验（session / token / authDone）确保旧会话的迟到应答被静默丢弃。
    private func attachAuth(
        _ session: Int,
        label: String,
        timeout: TimeInterval,
        sink: @escaping ([UInt8]) -> Void
    ) {
        detachAuth()
        armAuthDeadline(session)

        authToken += 1
        let token = authToken
        authSink = { [weak self] pl in
            guard let self = self else { return }
            guard self.authSession == session, self.authToken == token, !self.authDone else { return }
            sink(pl)
        }

        stepTimer = after(timeout) { [weak self] in
            guard let self = self else { return }
            guard self.authSession == session, self.authToken == token, !self.authDone else { return }
            self.failAuth("\(label) 超时 \(Int(timeout * 1000))ms 无车机应答")
        }
    }

    private func succeedAuth(_ label: String) {
        guard !authDone else { return }
        authDone = true
        detachAuth()
        cancelAuthDeadline()
        cancelLinkWatchdog()
        reconnectAttempt = 0
        lastWriteAt = now()
        strongSince = 0

        state = .live
        onAuthResult?(true)
        Diag.log("[引擎] ✓ \(label) → LIVE")

        startRssiPoll()
        startStateSub()
    }

    private func failAuth(_ reason: String) {
        guard !authDone else { return }
        authDone = true
        detachAuth()
        cancelAuthDeadline()
        cancelLinkWatchdog()
        onAuthResult?(false)
        state = .failed(reason)
        Diag.log("[引擎] ✗ \(reason)")
    }

    // MARK: - DK 新钥匙路径（§2.1）

    /// keyNo 候选。对应 `keyNoCandidates(int)`。
    ///
    /// 顺序：`[clamp(keyNo, 0, 255), 0, 1, 2, 3]`，去重后取前 5 个。
    public static func keyNoCandidates(_ keyNo: Int) -> [Int] {
        var seen = Set<Int>()
        var out: [Int] = []
        func push(_ v: Int) {
            let c = min(255, max(0, v))
            if seen.insert(c).inserted { out.append(c) }
        }
        push(keyNo)
        for k in 0...3 { push(k) }
        return Array(out.prefix(5))
    }

    private func startDkAuth(_ session: Int) {
        let storedKeyNo = store.keyNo()
        keyCandidates = Self.keyNoCandidates(storedKeyNo)

        let wake = WireLayout.wakeFrame
        guard writeAuth(session, wake, "唤醒帧") else { return }

        after(Timing.wakeToAppRnd) { [weak self] in
            guard let self = self else { return }
            guard self.authSession == session, !self.authDone else { return }
            self.startDkHandshake(session, index: 0, zeroRetries: 0)
        }
    }

    /// 一次 AppRnd 尝试。对应 `startDkHandshake(session, idx, zeroRetries)`。
    private func startDkHandshake(_ session: Int, index: Int, zeroRetries: Int) {
        guard authSession == session, !authDone else { return }
        guard index < keyCandidates.count else {
            failAuth("keyNo 候选全被拒（钥匙未激活）")
            return
        }

        let keyNo = UInt8(truncatingIfNeeded: keyCandidates[index])
        let rnd = KeyDerivation.random8()
        let frame = WireLayout.appRandomFrame(keyNo: keyNo, random8: rnd)
        guard let appRnd = WireLayout.appRandom8(of: frame) else {
            failAuth("AppRnd 帧构造失败")
            return
        }
        appRandom = appRnd

        guard writeAuth(session, frame, "AppRnd(keyNo=\(keyNo))") else { return }

        let expect = authCodes.exchangeRandom
        attachAuth(session, label: "随机数应答", timeout: Timing.stepFast) { [weak self] pl in
            guard let self = self else { return }
            guard Self.typeMatches(pl, expect: expect) else { return }

            guard let rnd = Self.parseVehicleRandom(pl) else {
                self.failAuth("随机数交换失败（帧结构不符）")
                return
            }
            guard rnd.crc8OK else {
                self.failAuth("随机数交换失败 crc8=\(rnd.crc8Raw)")
                return
            }

            switch rnd.keyState {
            case 1:
                self.detachAuth()
                if index > 0 {
                    let learned = self.keyCandidates[index]
                    self.store.setKeyNo(learned)
                    self.onLearnKeyNo?(learned)
                    Diag.log("[引擎] 记住生效 keyNo=\(learned)（已落盘）")
                }
                guard let car = rnd.carRandom else {
                    self.failAuth("会话随机数缺失")
                    return
                }
                self.carRandom = car
                self.after(Timing.appRndToAuth) { [weak self] in
                    guard let self = self else { return }
                    guard self.authSession == session, !self.authDone else { return }
                    self.sendAuthFrame(session, index: index)
                }

            case 0 where zeroRetries < 1:
                self.detachAuth()
                Diag.log("[引擎] keyState=0，\(Int(Timing.zeroRetry * 1000))ms 后重发同 keyNo")
                self.after(Timing.zeroRetry) { [weak self] in
                    guard let self = self else { return }
                    guard self.authSession == session, !self.authDone else { return }
                    self.startDkHandshake(session, index: index, zeroRetries: zeroRetries + 1)
                }

            default:
                self.detachAuth()
                guard index + 1 < self.keyCandidates.count else {
                    self.failAuth("keyNo 候选全被拒（keyState=\(rnd.keyState)）")
                    return
                }
                self.after(Timing.nextKeyNo) { [weak self] in
                    guard let self = self else { return }
                    guard self.authSession == session, !self.authDone else { return }
                    self.startDkHandshake(session, index: index + 1, zeroRetries: 0)
                }
            }
        }
    }

    /// 发认证帧。对应 `sendAuthFrame` / `invoke$lambda$8`。
    private func sendAuthFrame(_ session: Int, index: Int) {
        guard authSession == session, !authDone else { return }
        guard let cred = credential, let car = carRandom, let app = appRandom else {
            failAuth("会话随机数缺失")
            return
        }

        let frame: [UInt8]
        do {
            let keys = try KeyDerivation.derive(dkHex: cred.dkHex, carRandom: car, appRandom: app)
            sessionKeys = keys
            frame = try BydFrame.authFrame(keys: keys, carRandom: car, appRandom: app)
        } catch {
            failAuth("认证帧构造失败：\(error)")
            return
        }

        guard writeAuth(session, frame, "认证帧") else { return }

        let expect = authCodes.newBtKeyAuth
        attachAuth(session, label: "DK 认证结果", timeout: Timing.stepSlow) { [weak self] pl in
            guard let self = self else { return }
            guard Self.typeMatches(pl, expect: expect) else { return }

            guard pl.count > WireLayout.authResultIndex else {
                self.failAuth("认证结果帧过短")
                return
            }
            let result = Int(pl[WireLayout.authResultIndex])
            if result == 1 {
                self.succeedAuth("DK 数字钥匙认证通过")
                return
            }

            // 96 authId/keyNo 不匹配，97 CMAC 失败，其它为解析失败 → 换候选
            self.detachAuth()
            Diag.log("[引擎] DK 认证结果=\(result)（96=keyNo不匹配 97=CMAC失败），换下一个候选")
            guard index + 1 < self.keyCandidates.count else {
                self.failAuth("新钥匙认证结果=\(result)（应为 1）")
                return
            }
            self.after(Timing.nextKeyNo) { [weak self] in
                guard let self = self else { return }
                guard self.authSession == session, !self.authDone else { return }
                self.startDkHandshake(session, index: index + 1, zeroRetries: 0)
            }
        }
    }

    // MARK: - 老钥匙路径（§2.2）

    /// 老钥匙握手入口。对应 `startLegacyAuth(session)`。
    ///
    /// 四步串行：唤醒 ×2 → 版本 → KA → 用户ID + 口令。
    private func startLegacyAuth(_ session: Int) {
        // 唤醒帧是常数 `5A A5 D5 00 00 F5 FA`，两次发送用同一份字节。
        let wake = WireLayout.wakeFrame
        guard writeAuth(session, wake, "唤醒①") else { return }

        after(Timing.secondWake) { [weak self] in
            guard let self = self else { return }
            guard self.authSession == session, !self.authDone else { return }
            // 唤醒② 复用同一份字节（Android 会重新调用 JNI，失败则回落到同一份）
            guard self.writeAuth(session, wake, "唤醒②") else { return }

            self.after(Timing.wakeToVersion) { [weak self] in
                guard let self = self else { return }
                guard self.authSession == session, !self.authDone else { return }
                self.legacyVersion(session)
            }
        }
    }

    /// 版本协商。老钥匙路径独有的一步。
    private func legacyVersion(_ session: Int) {
        let expect = authCodes.version
        attachAuth(session, label: "版本应答", timeout: Timing.stepFast) { [weak self] pl in
            guard let self = self else { return }
            guard Self.typeMatches(pl, expect: expect) else { return }
            guard pl.count > WireLayout.versionIndex else {
                self.failAuth("版本帧过短")
                return
            }
            let ver = Int(pl[WireLayout.versionIndex])
            guard ver == 1 else {
                self.failAuth("版本协商 ver=\(ver)（应为 1）")
                return
            }
            self.detachAuth()
            self.after(Timing.versionToKa) { [weak self] in
                guard let self = self else { return }
                guard self.authSession == session, !self.authDone else { return }
                self.legacyKa(session)
            }
        }

        let frame = WireLayout.versionFrame(random13: Self.randomBytes(13))
        _ = writeAuth(session, frame, "版本帧")
    }

    /// KA 步骤。对应 `legacyKa(session)`。
    ///
    /// Android 拿到 `g2` 后调 `setSocG2` 灌进原生层，供后续原生帧构造使用；
    /// iOS 后续帧由 `LegacyBleFrames` 纯算法构造，**不依赖 g2**，
    /// 因此这里只用 `verifyCode == 0` 作门槛。
    private func legacyKa(_ session: Int) {
        let expect = authCodes.ka
        attachAuth(session, label: "KA 应答", timeout: Timing.stepFast) { [weak self] pl in
            guard let self = self else { return }
            guard Self.typeMatches(pl, expect: expect) else { return }

            guard pl.count > WireLayout.kaVerifyIndex else {
                self.failAuth("KA 应答帧过短")
                return
            }
            let g2 = Int(pl[WireLayout.kaG2Index])
            let verify = Int(pl[WireLayout.kaVerifyIndex])
            guard g2 != 0 && g2 != -1 && verify == 0 else {
                self.failAuth("KA 应答解析失败 g2=\(g2) verify=\(verify)")
                return
            }
            self.detachAuth()
            self.after(Timing.kaToUser) { [weak self] in
                guard let self = self else { return }
                guard self.authSession == session, !self.authDone else { return }
                self.legacyUserPwdAttempt(session, attempt: 0,
                                          uid11: self.credential?.uid11 ?? "",
                                          pwd14: self.credential?.pwd14 ?? [])
            }
        }

        let frame = WireLayout.kaFrame(random12: Self.randomBytes(12))
        _ = writeAuth(session, frame, "KA 帧")
    }

    /// 用户ID帧 + 口令帧。对应 `legacyUserPwdAttempt(session, attempt, uid, pwd)`。
    private func legacyUserPwdAttempt(
        _ session: Int,
        attempt: Int,
        uid11: String,
        pwd14: [UInt8]
    ) {
        guard authSession == session, !authDone else { return }

        let tag = attempt == 0 ? "" : "（上一组凭据）"

        // 用户ID帧：`5B B5 ‖ 16B 密文 ‖ F5 FA`，取自实测帧表。
        //
        // 早期这里调 `LegacyBleFrames.userIdFrame(uid11:)`，发出的是
        // `5B B5 E1 <uid明文> FF FF FF CRC8 F5 FA` —— 明码。车机解不出来，
        // 认证必然失败，表现为「链路已就绪但一控车就断」。
        guard let uidFrame = LegacyBleFrames.tableFrame("uid", pwd14: pwd14) else {
            failAuth("该钥匙的用户ID帧未采集（pwd=\(Bytes.toHex(pwd14))）")
            return
        }
        guard writeAuth(session, uidFrame, "用户ID帧\(tag)") else { return }

        after(Timing.userToPwd) { [weak self] in
            guard let self = self else { return }
            guard self.authSession == session, !self.authDone else { return }

            guard let pwdFrame = LegacyBleFrames.tableFrame("pwd", pwd14: pwd14) else {
                self.failAuth("该钥匙的口令帧未采集")
                return
            }
            guard self.writeAuth(session, pwdFrame, "口令帧\(tag)") else { return }

            let expect = self.authCodes.btKeyUserInfo
            self.attachAuth(session, label: "老钥匙认证结果",
                            timeout: Timing.stepSlow) { [weak self] pl in
                guard let self = self else { return }
                guard Self.typeMatches(pl, expect: expect) else { return }
                guard pl.count > WireLayout.userInfoIndex else {
                    self.failAuth("用户信息应答帧过短")
                    return
                }
                let pass = Int(pl[WireLayout.userInfoIndex])

                if pass == 1 {
                    self.rememberGoodCredential(uid11: uid11, pwd14: pwd14)
                    self.succeedAuth("老钥匙认证通过")
                    return
                }

                self.detachAuth()
                // 回退凭据：优先本进程记住的，其次落盘的（对应 `lastGoodPwd14()`）
                let fallbackPwd = self.lastGoodPwd14 ?? self.store.lastGoodPwd14()
                let fallbackUid = self.lastGoodUid11 ?? self.credential?.uid11 ?? ""
                let differs = fallbackUid != uid11 || fallbackPwd != pwd14
                // 全零的落盘口令是「无记录」的哨兵，不能拿去重试
                let usable = differs && fallbackPwd.contains { $0 != 0 }

                if attempt == 0 && usable {
                    Diag.log("[引擎] 口令认证失败，\(Int(Timing.pwdToFallback * 1000))ms 后用上一组凭据重试")
                    self.after(Timing.pwdToFallback) { [weak self] in
                        guard let self = self else { return }
                        guard self.authSession == session, !self.authDone else { return }
                        self.legacyUserPwdAttempt(session, attempt: 1,
                                                  uid11: fallbackUid, pwd14: fallbackPwd)
                    }
                } else {
                    self.failAuth("老钥匙认证失败 pass=\(pass)（凭据失配）")
                }
            }
        }
    }

    private func rememberGoodCredential(uid11: String, pwd14: [UInt8]) {
        lastGoodUid11 = uid11
        lastGoodPwd14 = pwd14
        store.setLastGoodPwdHex(Bytes.toHex(pwd14))
    }

    // MARK: - 认证期间收包

    /// 写一帧认证报文。对应 `writeAuth(session, frame, label)`。
    private func writeAuth(_ session: Int, _ frame: [UInt8], _ label: String) -> Bool {
        guard authSession == session else { return false }
        guard link.send(frame) else {
            failAuth("\(label) 未写出（链路已失效）")
            return false
        }
        Diag.log("[引擎] → \(label) \(Bytes.toHex(frame))")
        return true
    }

    /// 应答类型码校验。`nil` 表示不校验（仅靠结构判定）。
    private static func typeMatches(_ pl: [UInt8], expect: Int?) -> Bool {
        guard let expect = expect else { return true }
        guard let t = pl.first else { return false }
        return Int(t) == expect
    }

    /// 随机数应答的解析结果。
    private struct VehicleRandom {
        let crc8OK: Bool
        let crc8Raw: Int
        let keyState: Int
        let carRandom: [UInt8]?
    }

    /// 解析车端随机数应答。对应 `parseVehicleRndFrame` + `getCrc8CheckResult` + `getKeyState`。
    private static func parseVehicleRandom(_ pl: [UInt8]) -> VehicleRandom? {
        guard pl.count > WireLayout.rndKeyStateIndex else { return nil }
        let crcRaw = Int(pl[WireLayout.rndCrc8Index])
        let keyState = Int(pl[WireLayout.rndKeyStateIndex])

        var car: [UInt8]?
        let start = WireLayout.carRandomOffset
        let end = start + 8
        if pl.count >= end {
            let slice = Array(pl[start..<end])
            if slice.contains(where: { $0 != 0x00 && $0 != 0xFF }) {
                car = slice
            }
        }
        return VehicleRandom(crc8OK: crcRaw == 1, crc8Raw: crcRaw,
                             keyState: keyState, carRandom: car)
    }

    // MARK: - 收包总入口（§5.1 / §6）

    private func handleNotify(_ bytes: [UInt8]) {
        let frames = assembler.feed(bytes)
        guard !frames.isEmpty else { return }

        // 认证期间独占：不按类型码分派，全部喂给 authSink
        if let sink = authSink {
            for f in frames {
                sink(f.payload)
            }
            return
        }

        for f in frames {
            let pl = f.payload
            // 所有下行帧都参与车辆状态解析
            states.feed(pl, now: now())

            let type = Int(pl[0])
            if type == BydKeyCodes.ResponseCode.ctrl.rawValue {
                onCtrlReply(pl)
            } else if type == BydKeyCodes.ResponseCode.carCondition.rawValue {
                onCarCondition(pl)
            } else {
                Diag.log("[引擎] ← 下行帧 type=0x\(String(format: "%02X", type))")
            }
        }
    }

    // MARK: - 控车（§5）

    /// 发送控车命令并等待回执。
    ///
    /// - Parameters:
    ///   - cmd: 功能码，即 `Action.wireCode`。
    ///   - completion: 结果回调（成功与否 + 描述）。
    public func send(_ cmd: UInt8, completion: ((Bool, String) -> Void)? = nil) {
        guard state.isLive else {
            completion?(false, "直连未就绪（\(state.description)）")
            return
        }
        guard let frame = buildCtrl(cmd) else {
            completion?(false, "控制帧构造失败（凭据/会话随机数不全）")
            return
        }

        cmdCb = completion
        expectEcho = Int(cmd)

        guard link.send(frame) else {
            cmdCb = nil
            expectEcho = -1
            completion?(false, "控制帧没写出去（链路已失效）")
            return
        }
        Diag.log("[引擎] → 控车帧 cmd=0x\(String(format: "%02X", cmd))")

        cmdTimer?.invalidate()
        cmdTimer = after(Timing.cmdReply) { [weak self] in
            guard let self = self else { return }
            guard self.cmdCb != nil else { return }
            self.cmdCb = nil
            self.onCommandResult?(true, "已发出控制帧（车机回执未到，以车况 0x3D 为准）")
            self.cmdCb?(true, "已发出控制帧（车机回执未到，以车况 0x3D 为准）")
        }
    }

    /// 只发不等回执。对应 `sendNoWait(int cmd)`。
    @discardableResult
    public func sendNoWait(_ cmd: UInt8) -> Bool {
        guard state.isLive, let frame = buildCtrl(cmd) else { return false }
        return link.send(frame)
    }

    /// 组控车帧。对应 `buildCtrl(int funcCode)`。
    private func buildCtrl(_ funcCode: UInt8) -> [UInt8]? {
        // 序号 16 位回绕（Android 是 int，但对端只取低 16 位；
        // 这里显式截断，避免长时间运行后与车机序空间错位）。
        let seq = UInt16(truncatingIfNeeded: ctrlCounter)
        ctrlCounter = (ctrlCounter &+ 1) & 0xFFFF

        guard let cred = credential else { return nil }

        if cred.isLegacy {
            // 老协议控制帧：直接把实测帧发出去。
            //
            // 为什么能重放——三条实测事实叠加：
            //   1) `5B B5` 帧内没有 MAC 也没有 CRC（`[2..<18)` 全是密文，
            //      `crc8` 对不上任何位置），车机没有可校验的完整性标签；
            //   2) 密钥是**常量**（`pwd[13]` 单比特翻转时 C1 差 0/64 位），
            //      不随 nonce 或载荷变化；
            //   3) 车机解密后只读 `[1..<3)` 的 LE16 功能码，一次性 nonce
            //      落在没人读的填充区。
            //
            // 早期这里调 `LegacyBleFrames.ctrlFrameCrc(...)`，发的是
            // 明码 + CRC，车机完全解不出来 —— 这就是「帧发出去了车没反应」
            // 的真正根因。
            guard let frame = LegacyBleFrames.ctrlFrame(funcCode: funcCode, pwd14: cred.pwd14) else {
                // 不要把凭据不匹配伪装成网络错误：明确报出来才能定位。
                if !LegacyBleFrames.tableMatches(pwd14: cred.pwd14) {
                    Diag.log("[引擎] 老协议控制帧表与当前凭据不匹配（当前 pwd=\(Bytes.toHex(cred.pwd14))），需重新采帧")
                    onCommandResult?(false, "该钥匙的控制帧未采集，需重新采样")
                } else {
                    Diag.log("[引擎] 老协议控制帧表未收录功能码 0x\(String(format: "%02X", funcCode))")
                    onCommandResult?(false, "该功能（0x\(String(format: "%02X", funcCode))）未采集")
                }
                return nil
            }
            Diag.log("[引擎] 老协议控制帧 功能码=0x\(String(format: "%02X", funcCode)) 帧=\(Bytes.toHex(frame))")
            return frame
        }

        guard let keys = sessionKeys, let car = carRandom, let app = appRandom else { return nil }
        do {
            return try BydFrame.ctrlFrame(
                keys: keys, carRandom: car, appRandom: app,
                funcCode: funcCode, arg5: seq
            )
        } catch {
            Diag.log("[引擎] 控车帧构造失败: \(error)")
            return nil
        }
    }

    /// 控车回执。对应 `onCtrlReply`。
    private func onCtrlReply(_ pl: [UInt8]) {
        guard pl.count > WireLayout.ctrlResultIndex else { return }
        let echo = Int(pl[WireLayout.ctrlEchoIndex])
        let result = Int(pl[WireLayout.ctrlResultIndex])
        Diag.log("[引擎] ← 控车回执 回显=0x\(String(format: "%02X", echo)) 结果=\(result)")

        guard let cb = cmdCb else { return }
        guard expectEcho < 0 || echo == expectEcho else { return }

        cmdCb = nil
        cmdTimer?.invalidate(); cmdTimer = nil

        let ok = result == 1
        let msg = ok
            ? "车机已执行（回执 0x\(String(format: "%02X", echo))）"
            : "车机拒绝执行（结果码=\(result)）"
        onCommandResult?(ok, msg)
        cb(ok, msg)
    }

    /// 车况帧。对应 `onCarCondition`。
    private func onCarCondition(_ pl: [UInt8]) {
        // CarStates 已在总入口喂过；这里只处理「驾驶员开门」触发的驻留退出
        if states.driverDoorOpen(now: now()) == true {
            exitDwell()
        }
    }

    /// 发送车辆动作。上层（`BleAutoJudge`）的入口。
    public func perform(
        _ action: BydKeyCodes.Action,
        completion: ((Bool) -> Void)? = nil
    ) {
        send(action.wireCode) { ok, msg in
            Diag.log("[引擎] \(action.title) → \(ok ? "成功" : "失败")：\(msg)")
            completion?(ok)
        }
    }

    /// 查询车况。对应 `requestStatus(cb)`。
    public func requestStatus() {
        guard state.isLive else { return }
        // 车况查询帧由 JNI 构造，布局不可还原。
        // 已知会以 `0x3D` 车况帧异步回报，这里复用状态订阅里的 0x32 帧触发。
        sendStateSubOne(type: 50, variant: 4)
    }

    // MARK: - RSSI 轮询（§8.1）

    private func startRssiPoll() {
        guard rssiPollEnabled else { return }
        stopRssiPoll()
        scheduleRssiTick()
    }

    private func scheduleRssiTick() {
        rssiTimer?.invalidate()
        let gap = rssiPollGapMs()
        rssiTimer = after(gap) { [weak self] in
            guard let self = self else { return }
            guard self.state.isLive, self.link.state.isReady else { return }
            self.link.readRssi()
            self.scheduleRssiTick()
        }
    }

    /// RSSI 轮询间隔（秒）。对应 `rssiPollGapMs()`。
    private func rssiPollGapMs() -> TimeInterval {
        var gap = TimeInterval(config.rssiPollMs) / 1000
        gap = min(Timing.rssiPollRange.upperBound,
                  max(Timing.rssiPollRange.lowerBound, gap))
        if wantFastRssi?() == true { return gap }
        if !inCarDwell(), slowRssi?() == true {
            return max(gap, Timing.slowRssiFloor)
        }
        return gap
    }

    private func stopRssiPoll() {
        rssiTimer?.invalidate(); rssiTimer = nil
    }

    private func onReadRssi(_ rssi: Int) {
        // 0 与 127 都是无效值（对应 Android `rssi == 0` 丢弃）
        guard rssi != 0, rssi != 127 else { return }
        noteLinkRssi(rssi)
        onRssiSample?(rssi, now())
    }

    /// 记录链路 RSSI 并维护强信号起点。对应 `noteLinkRssi`。
    private func noteLinkRssi(_ rssi: Int) {
        lastLinkRssi = rssi
        let enter = config.rssiEnter
        if rssi >= enter + Timing.strongSignalMarginDb {
            if strongSince <= 0 { strongSince = now() }
        } else if rssi <= enter + Timing.weakSignalMarginDb {
            strongSince = 0
        }
    }

    /// 车内驻留判定。对应 `inCarDwell()`。
    private func inCarDwell() -> Bool {
        guard state.isLive, strongSince > 0 else { return false }
        let limit = states.engineOn(now: now()) == true
            ? Timing.dwellEngineOn
            : Timing.dwellEngineOff
        return now() - strongSince >= limit
    }

    private func exitDwell() {
        strongSince = 0
    }

    // MARK: - 状态订阅（§8.2）

    private func startStateSub() {
        guard stateSubEnabled else { return }
        stopStateSub()
        stateSubRound = 0
        scheduleStateSub(0)
    }

    private func scheduleStateSub(_ index: Int) {
        guard index < Timing.stateSubTimes.count else { return }
        let delay = Timing.stateSubTimes[index]
        stateSubTimer?.invalidate()
        stateSubTimer = after(delay) { [weak self] in
            guard let self = self else { return }
            guard self.state.isLive else {
                Diag.log("[引擎] 状态订阅：链路已不在 LIVE → 停止后续轮次")
                return
            }
            self.stateSubRound = index + 1
            self.sendStateSubFrames()
            self.scheduleStateSub(index + 1)
        }
    }

    private func stopStateSub() {
        stateSubTimer?.invalidate(); stateSubTimer = nil
        for t in stateSubExtraTimers { t.invalidate() }
        stateSubExtraTimers.removeAll()
        stateSubRound = 0
    }

    /// 一轮状态订阅。对应 `sendStateSubFrames()`。
    private func sendStateSubFrames() {
        // 变体 4/5 交替
        let variant: UInt8 = stateSubRound % 2 == 1 ? 4 : 5
        var sent = 0
        if sendStateSubOne(type: 35, variant: variant) { sent += 1 }   // 0x23
        if sendStateSubOne(type: 50, variant: variant) { sent += 1 }   // 0x32
        Diag.log("[引擎] [状态订阅] 第\(stateSubRound)/\(Timing.stateSubTimes.count) 轮 0x23/0x32 已发(\(sent))")

        let round = stateSubRound
        let sid = authSession

        // 600 ms 后补 0x36
        let t36 = after(Timing.stateSub36Delay) { [weak self] in
            guard let self = self else { return }
            guard self.authSession == sid, self.state.isLive else { return }
            _ = self.sendStateSubOne(type: 54, variant: variant)
        }
        stateSubExtraTimers.append(t36)

        // 前两轮额外补 0x28（门位图）
        if round <= 2 {
            let t28 = after(Timing.stateSub28Delay) { [weak self] in
                guard let self = self else { return }
                guard self.authSession == sid, self.state.isLive else { return }
                _ = self.sendStateSubOne(type: 40, variant: variant)
            }
            stateSubExtraTimers.append(t28)
        }
    }

    /// 单个状态订阅帧。对应 `sendStateSubOne(type, variant)`。
    ///
    /// `data12 = [0xD2, 0x01, variant, type, 0x00, 0xFF × 7]`（**已确证**）。
    @discardableResult
    private func sendStateSubOne(type: UInt8, variant: UInt8) -> Bool {
        guard state.isLive else { return false }

        // 老协议不发 DK 风格的状态订阅帧。
        // 对应 `CarKeyEngine.smali:2324`：进入构造分支前先 `isLegacy()` 短路返回。
        // 老钥匙的链路没有会话密钥，硬发 `0xD2` 帧车机不会认，属于无效流量。
        if credential?.isLegacy ?? true {
            Diag.log("[引擎] 状态订阅 0x\(String(format: "%02X", type)) 跳过：老协议无此帧型")
            return false
        }

        guard let keys = sessionKeys, let car = carRandom, let app = appRandom else {
            Diag.log("[引擎] 状态订阅 0x\(String(format: "%02X", type)) 跳过：缺会话随机数/密钥")
            return false
        }

        var data12 = [UInt8](repeating: 0xFF, count: BydFrame.dataLength)
        data12[0] = 0xD2
        data12[1] = 0x01
        data12[2] = variant
        data12[3] = type
        data12[4] = 0x00

        do {
            let frame = try BydFrame.dataFrame(
                keys: keys, carRandom: car, appRandom: app, data12: data12
            )
            guard link.send(frame) else { return false }
            Diag.log("[引擎] → 状态订阅 0x\(String(format: "%02X", type))")
            return true
        } catch {
            Diag.log("[引擎] 状态订阅帧构造失败: \(error)")
            return false
        }
    }

    // MARK: - 工具

    private func after(
        _ seconds: TimeInterval,
        _ block: @escaping () -> Void
    ) -> Timer {
        let t = Timer(timeInterval: max(0, seconds), repeats: false) { _ in block() }
        RunLoop.main.add(t, forMode: .common)
        return t
    }

    private func now() -> TimeInterval {
        ProcessInfo.processInfo.systemUptime
    }

    // MARK: - 诊断

    public func diagnosticSnapshot() -> String {
        var lines: [String] = []
        lines.append("引擎: \(state.description)")
        lines.append("模式: \(credential?.mode.rawValue ?? "-")")
        lines.append("会话: \(authSession) / 已结论=\(authDone)")
        lines.append("控车序号: \(ctrlCounter)")
        lines.append("车端随机数: \(carRandom.map { Bytes.toHex($0) } ?? "-")")
        lines.append("App随机数: \(appRandom.map { Bytes.toHex($0) } ?? "-")")
        lines.append("链路RSSI: \(lastLinkRssi)")
        lines.append("状态订阅轮次: \(stateSubRound)")
        lines.append("重连次数: \(reconnectAttempt)")
        return lines.joined(separator: "\n")
    }
}
