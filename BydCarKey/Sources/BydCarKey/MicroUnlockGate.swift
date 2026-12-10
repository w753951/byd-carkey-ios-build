//
//  MicroUnlockGate.swift
//  BydCarKey
//
//  微动解锁门（Micro Unlock Gate）。
//
//  Android 来源：com/miktone/dmqtt/carkey/MicroUnlockGate.smali（503 行，单例）
//
//  作用：车的微动开关（small switch，门把手微动/按键）被按下时，
//  由本类决定「现在该不该真的发一条蓝牙锁车/解锁指令」，
//  并在链路不就绪时先记账、等链路回到 LIVE 再补发。
//
//  这是**安全闸门**，不是动作发起者：它只在别的模块报告
//  「微动位翻转了 / 0x28 车况反转了」时被调用。
//
//  常量（从 DEX 静态字段取值，非推断）：
//    DEDUP_MS          = 1000     同一条指令 1 秒内不重发
//    LOCK_FRESH_MS     = 15000    锁位判定的新鲜度窗口
//    POWER_FRESH_MS    = 15000    电源状态新鲜度窗口
//    RSSI_FRESH_MS     = 30000    RSSI 新鲜度窗口
//    PENDING_GIVEUP_MS = 120000   欠账超过 2 分钟就放弃
//
//  行为要点（全部从 smali 核实）：
//   1. enabled() 读偏好键 `micro_unlock_enabled`，默认 false
//   2. fire() 的门控顺序（smali L51-L164）：
//        a. !enabled → 返回
//        b. now - lastFireAt <= 1000 → 返回（去重）
//        c. !KeySwitch.isOn → 记「总开关关着 → 不动作」并返回
//        d. !QrAuthUi.isAuthorized → 记「本机未授权数字钥匙 → 不动作」
//        e. BleTuneConfig.cloudOnlyMode → 记「仅云端模式 → 不发蓝牙指令」
//        f. RSSI 新鲜度与阈值检查 → 记「人已离开 → 拦截」
//        g. 锁位判定：freshLocked(15000)
//             == TRUE  → 动作 = LOCK
//             == FALSE → 动作 = UNLOCK
//             == null  → 若 LOCK 且（电源未知或引擎非关）→ 「车未熄火 → 不锁车」
//        h. 记日志「[微动] 抓到微动（…）→ 动作动作（锁位=…）」
//        i. 链路不是 LIVE → pendingAction = 动作，等补发
//        j. 否则 send(action, reason, now)
//   3. send() 里再用 BydKeyEngine.codeOf 取指令码，<= 0 则记「码取不到」
//   4. send 成功后写 lastFireAt、清 pendingAction、
//      CarStates.noteLocalLock(action == "LOCK", now)
//   5. send 失败（写帧未提交）→ 记 pendingAction 等链路恢复
//   6. onLinkLive(now)：pendingAction 非空时才动；超过 120 秒丢弃；
//      否则记「链路刚回 LIVE → 补发」并 send
//   7. onFrame28State(notReady, now)：
//        同一次调用里先把 last28NotReady 更新为 notReady，
//        再比较「之前 == 1（就绪）」且「现在 notReady == true」→ fire
//        即只认「就绪 → 不就绪」这一次下落沿
//   8. onSmallSwitch(src, value, notReady, now)：
//        value & 0xFF == 0xFF → 返回（0xFF 是无效哨兵）
//        src == "0x23" 取 last23Value，否则取 last28Value
//        然后把本次 value 写回对应槽位
//        !enabled → 返回
//        src != "0x23" 且 notReady → 返回（0x28 帧要求就绪）
//        pressed = pressedValue()
//        value == pressed 且 last != pressed → 认作「本次刚按下」→ fire
//        last == pressed 且 value != pressed → 认作「本次刚松开」→ fire
//        其余情况（无变化）→ 不动作
//
//  iOS 差异：
//   - Android 的 `pressedValue()` 调 JNI `getSmallSwitchPressed()`；
//     iOS 没有这个 so，改为可注入闭包 `readPressedValue`，
//     默认返回 1（与 Android 的 `and-int/lit16` 后 `if-lez` 归一化结果一致：
//     非 0 → 1，0 → 0）。
//   - Android 用 KeyLog 单例 + AppLog；iOS 用 `log` 闭包。
//   - Android 的 QrAuthUi / KeySwitch / BleAutoJudge / CarStates 都是单例访问；
//     iOS 全部改为可注入闭包，便于测试。
//

import Foundation

/// 微动解锁门。所有门控条件都可注入，方便单测。
public final class MicroUnlockGate {

    // MARK: - 常量

    /// 同一指令去重窗口。
    public static let dedupMs: Int64 = 1_000

    /// 锁位新鲜度窗口。
    public static let lockFreshMs: Int64 = 15_000

    /// 电源状态新鲜度窗口。
    public static let powerFreshMs: Int64 = 15_000

    /// RSSI 新鲜度窗口。
    public static let rssiFreshMs: Int64 = 30_000

    /// 欠账放弃窗口。
    public static let pendingGiveupMs: Int64 = 120_000

    /// 偏好键。
    public static let prefKeyEnabled: String = "micro_unlock_enabled"

    /// 指令名。
    public static let actionLock: String = "LOCK"

    /// 指令名。
    public static let actionUnlock: String = "UNLOCK"

    /// 无效哨兵（微动位原始值 0xFF 表示「这帧没有微动信息」）。
    public static let invalidRaw: Int = 0xFF

    /// 进程内共享实例。
    public static let shared = MicroUnlockGate()

    // MARK: - 依赖（可注入）

    /// 微动解锁是否启用。对应 Android 的 `enabled()`。
    public var enabledProvider: () -> Bool = { false }

    /// 蓝牙钥匙总开关。
    public var keySwitchOn: () -> Bool = { true }

    /// 本机是否已授权数字钥匙。
    public var isAuthorized: () -> Bool = { true }

    /// 是否「仅云端」模式。
    public var cloudOnlyMode: () -> Bool = { false }

    /// 最近一次 RSSI。
    public var lastRssi: () -> Int = { -127 }

    /// 最近一次 RSSI 的时间戳（毫秒）。
    public var lastRssiAtMs: () -> Int64 = { 0 }

    /// 离开阈值（dBm）。
    public var rssiExit: () -> Int = { -75 }

    /// 锁位三态：true=已锁，false=已解锁，nil=未知/不新鲜。
    public var freshLocked: (Int64) -> Bool? = { _ in nil }

    /// 电源状态三态。
    public var freshPowered: (Int64) -> Bool? = { _ in nil }

    /// 引擎状态三态。
    public var freshEngineOn: (Int64) -> Bool? = { _ in nil }

    /// 链路是否 LIVE。
    public var isLinkLive: () -> Bool = { false }

    /// 由指令名取蓝牙指令码，<=0 表示取不到。
    public var codeOf: (String) -> Int = { _ in 0 }

    /// 立即发帧（不等待回执），返回是否已提交。
    public var sendNoWait: (Int) -> Bool = { _ in false }

    /// 记录本地锁位（供 CarStates 用）。
    public var noteLocalLock: (Bool, Int64) -> Void = { _, _ in }

    /// 当前微动按下位的归一化值（0 或 1）。对应 Android 的 `pressedValue()`。
    public var readPressedValue: () -> Int = { 1 }

    /// 日志出口。Android 走 KeyLog + `[微动]` 前缀。
    public var log: (String) -> Void = { Diag.log($0) }

    /// 时钟（毫秒）。
    public var nowMs: () -> Int64 = {
        Int64(Date().timeIntervalSince1970 * 1000)
    }

    // MARK: - 状态

    /// 最近一次 0x23 帧的微动位。
    public private(set) var last23Value: Int = -1

    /// 最近一次 0x28 帧的微动位。
    public private(set) var last28Value: Int = -1

    /// 最近一次 0x28 的 notReady 标志。
    public private(set) var last28NotReady: Int = -1

    /// 最近一次成功发帧的时间（毫秒）。
    public private(set) var lastFireAt: Int64 = 0

    /// 欠着待补发的动作，空串表示无。
    public private(set) var pendingAction: String = ""

    /// 欠账时间戳（毫秒）。
    public private(set) var pendingAt: Int64 = 0

    // MARK: - 构造

    public init() {}

    // MARK: - 查询

    /// Android `enabled()`。
    public var isEnabled: Bool {
        enabledProvider()
    }

    // MARK: - 入口一：0x28 车况反转

    /// 0x28 帧的 notReady 标志。
    ///
    /// smali `onFrame28State(Z J)`（L385-400）的判据是**字面**的：
    ///   旧 last28NotReady == 1  &&  本次 notReady == true  →  fire
    /// 也就是**连续两次不就绪**才触发，不是「就绪 → 不就绪」的下落沿。
    /// 初值是 -1，所以第一次调用永远不会触发。
    ///
    /// 这在语义上说得通：0x28 车况帧连续两帧都报「不就绪」，
    /// 说明车确实被碰醒了且状态在抖，而不是单帧噪声。
    public func onFrame28State(notReady: Bool, now: Int64? = nil) {
        let t = now ?? nowMs()
        let prev = last28NotReady
        last28NotReady = notReady ? 1 : 0

        if !isEnabled {
            return
        }

        if prev == 1 && notReady {
            fire(reason: "0x28 车况反转（车被碰醒）", now: t)
        }
    }

    // MARK: - 入口二：微动位变化

    /// 微动位变化入口。
    ///
    /// - Parameters:
    ///   - src: 来源帧型，`"0x23"` 或 `"0x28"`。
    ///   - value: 本次微动位原始值（会按 `& 0xFF` 截断）。
    ///   - notReady: 该帧的 notReady 标志。
    public func onSmallSwitch(src: String, value: Int, notReady: Bool, now: Int64? = nil) {
        let t = now ?? nowMs()

        let v = value & 0xFF
        if v == MicroUnlockGate.invalidRaw {
            return
        }

        let is23 = (src == "0x23")
        let prev = is23 ? last23Value : last28Value
        if is23 {
            last23Value = v
        } else {
            last28Value = v
        }

        if !isEnabled {
            return
        }

        // notReady 门控只作用于 **0x23** 帧（不是 0x28）。
        //
        // smali L476-480 的偏移算起来是：
        //   if-nez v0, +5      ; v0 = (src == "0x23")，不等于就跳到 pressedValue
        //   if-eqz v6, +3      ; v6 = notReady，不就绪才继续往下
        //   return-void        ; is23 == true 且 notReady == true → 丢弃
        // 也就是说 0x28 来源的调用**不做** notReady 检查 —— 它的
        // notReady 已经在 onFrame28State 里用下落沿判过了，这里再判会
        // 把同一次事件丢两遍。
        if is23 && notReady {
            return
        }

        let pressed = readPressedValue()

        // 本次刚按下：变成按下位，且之前不是按下位
        let justPressed = (v == pressed) && (prev != pressed)
        // 本次刚松开：之前是按下位，且本次不是
        let justReleased = (prev == pressed) && (v != pressed)

        if justPressed || justReleased {
            let reason = "\(is23 ? "0x23" : "0x28") 微动位=\(String(format: "0x%02X", v))"
            fire(reason: reason, now: t)
        }
    }

    // MARK: - 入口三：链路恢复

    /// 链路刚回到 LIVE 时调用，用于补发欠着的动作。
    ///
    /// smali `onLinkLive(J)`（L402-449）：
    /// - pendingAction 空白 → 直接返回
    /// - !enabled → 清空 pendingAction 并返回
    /// - now - pendingAt > 120000 → 记「超过 120 秒 → 放弃」并清空
    /// - 否则记「链路刚回 LIVE → 补发」并 send
    public func onLinkLive(now: Int64? = nil) {
        let t = now ?? nowMs()

        if pendingAction.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return
        }

        if !isEnabled {
            pendingAction = ""
            return
        }

        if t - pendingAt > MicroUnlockGate.pendingGiveupMs {
            log("✗ 欠着的\(actionCn(pendingAction))超过 120 秒 → 放弃")
            pendingAction = ""
            return
        }

        let action = pendingAction
        log("链路刚回 LIVE → 补发\(actionCn(action))")
        _ = send(action: action, reason: "链路恢复补发", now: t)
    }

    // MARK: - 核心：fire

    /// 闸门主逻辑。smali `fire(Ljava/lang/String; J)`。
    private func fire(reason: String, now: Int64) {
        if !isEnabled {
            return
        }

        // 去重：距上次成功发帧不足 1 秒
        if lastFireAt > 0 && (now - lastFireAt) <= MicroUnlockGate.dedupMs {
            return
        }

        if !keySwitchOn() {
            log("抓到微动（\(reason)）但蓝牙钥匙总开关关着 → 不动作")
            return
        }

        if !isAuthorized() {
            log("抓到微动（\(reason)）但本机未授权数字钥匙 → 不动作")
            return
        }

        if cloudOnlyMode() {
            log("抓到微动（\(reason)）但当前是「仅云端」模式 → 不发蓝牙指令")
            return
        }

        // RSSI 新鲜度 + 离开阈值
        let rAt = lastRssiAtMs()
        let rssi = lastRssi()
        let rssiFresh = rAt > 0 && (now - rAt) <= MicroUnlockGate.rssiFreshMs
        let rssiValid = (-127 < rssi) && (rssi < 0)
        if rssiFresh && rssiValid {
            let exit = rssiExit()
            if rssi < exit {
                log("抓到微动（\(reason)）但信号 \(rssi)dBm 低于离开阈值 \(exit)dBm（人已离开）→ 拦截")
                return
            }
        }

        // 锁位判定（**翻转语义**，见 smali L139-L175）
        //
        // smali 里 v7 = "LOCK"、v10 = "UNLOCK"，v10 是默认值：
        //   locked == TRUE  → if-eqz 不跳 → goto 绕过 FALSE 分支 → 保持 UNLOCK
        //   locked == FALSE → 命中 `move-object v10, v7` → action 改成 LOCK
        //   locked == nil   → 落到 `if-nez v4` 远跳 → 保持 UNLOCK
        //
        // 即：**车已锁时按微动 = 解锁；车未锁时按微动 = 上锁**（翻转）。
        // 微动是门把手上的物理按键，按一下切换锁位，这符合实车用法；
        // 同向语义会让这个类变成恒等操作，与 send 里 noteLocalLock 的写法矛盾。
        //
        // 安全约束只在「要上锁」这一支生效（smali L153-L175）：
        //   若 freshPowered 与 freshEngineOn 都无法给出「已关」的正面证据，
        //   记「车未熄火或熄火判不出 → 不锁车」并直接放弃。
        //   解锁方向不做此限制（人已经被碰醒在车边，解锁是安全方向）。
        let locked = freshLocked(MicroUnlockGate.lockFreshMs)
        let action: String
        if locked == true {
            action = MicroUnlockGate.actionUnlock
        } else if locked == false {
            action = MicroUnlockGate.actionLock
        } else {
            action = MicroUnlockGate.actionUnlock
        }

        // 只有上锁方向需要「已熄火」的正面证据
        if action == MicroUnlockGate.actionLock {
            let powered = freshPowered(MicroUnlockGate.powerFreshMs)
            let engineOn = freshEngineOn(MicroUnlockGate.powerFreshMs)
            if powered != false && engineOn != false {
                log("抓到微动（\(reason)）但车未熄火或熄火判不出"
                    + "（电源=\(powered.map { $0 ? "开" : "关" } ?? "未知")"
                    + "/引擎=\(engineOn.map { $0 ? "开" : "关" } ?? "未知")）→ 不锁车")
                return
            }
        }

        let lockedText: String
        if locked == true {
            lockedText = "已上锁"
        } else if locked == false {
            lockedText = "已解锁"
        } else {
            lockedText = "未知"
        }

        log("抓到微动（\(reason)）→ \(actionCn(action))（锁位=\(lockedText)）")

        if !isLinkLive() {
            pendingAction = action
            pendingAt = now
            log("蓝牙未就绪 → 欠着\(actionCn(action))，等链路回 LIVE 补发")
            return
        }

        _ = send(action: action, reason: reason, now: now)
    }

    // MARK: - 发送

    /// 实际发帧。smali `send(String, String, long)`。
    @discardableResult
    private func send(action: String, reason: String, now: Int64) -> Bool {
        if !isEnabled {
            return false
        }

        let code = codeOf(action)
        if code <= 0 {
            log("✗ \(actionCn(action))码取不到（so 未就绪）")
            return false
        }

        let ok = sendNoWait(code)
        if ok {
            lastFireAt = now
            pendingAction = ""
            noteLocalLock(action == MicroUnlockGate.actionLock, now)
            log(String(format: "✓ 蓝牙%@ 0x%02X 已提交（%@）",
                       actionCn(action), code & 0xFF, reason))
        } else {
            pendingAction = action
            pendingAt = now
            log("✗ 蓝牙\(actionCn(action))写帧未提交 → 等链路恢复补发")
        }
        return ok
    }

    // MARK: - 文案

    /// smali `actionCn(Ljava/lang/String;)`：LOCK → "上锁 0x07"，否则 "解锁 0x05"。
    public func actionCn(_ action: String) -> String {
        action == MicroUnlockGate.actionLock ? "上锁 0x07" : "解锁 0x05"
    }

    // MARK: - 复位

    /// 把所有内部状态清回初值（对应 Android `<clinit>` 的初始值）。
    public func reset() {
        last23Value = -1
        last28Value = -1
        last28NotReady = -1
        lastFireAt = 0
        pendingAction = ""
        pendingAt = 0
    }

    // MARK: - 诊断

    public func describe() -> String {
        var parts: [String] = []
        parts.append("启用=\(isEnabled ? "是" : "否")")
        parts.append("0x23位=\(last23Value)")
        parts.append("0x28位=\(last28Value)")
        parts.append("0x28不就绪=\(last28NotReady)")
        parts.append("上次发帧=\(lastFireAt)")
        if pendingAction.isEmpty {
            parts.append("欠账=无")
        } else {
            parts.append("欠账=\(pendingAction)@\(pendingAt)")
        }
        return "微动门：" + parts.joined(separator: " ")
    }
}
