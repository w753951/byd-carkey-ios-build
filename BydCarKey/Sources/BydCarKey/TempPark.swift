//
//  TempPark.swift
//  BydCarKey
//
//  临时停车模式：临时关闭蓝牙钥匙总开关，到期自动恢复。
//
//  Android 来源：com/miktone/dmqtt/carkey/TempPark.smali（251 行，单例）
//
//  行为要点（全部从 smali 核实，非推断）：
//   1. OPTIONS = [15, 30, 60, 120] 分钟，DEFAULT_MIN = 15
//   2. enable(min) 先把分钟夹到 [1, 720]（smali L148 coerceIn(1, 720)）
//   3. enable 时把当前总开关状态整型化存入 KEY_PREV，默认值 1
//      —— 注意默认值是 1（开），不是 0
//   4. enable 后 until = now + min*60000，并立刻关掉总开关
//   5. 到期靠两层：active() 里的惰性判断 + enable 时 postDelayed(until+1000)
//   6. disable 时恢复 prev 状态、清两个键，并发 16/20 两个刷新通知
//   7. remainMs 对负数收敛到 0
//   8. summary 的分钟数向上取整，最小 1
//
//  iOS 差异：
//   - Android 用 SharedPreferences + Handler.postDelayed 保证到期跳回；
//     iOS 走 UserDefaults + Timer。App 被挂起时 Timer 不跑，
//     因此 active() 内部必须保留惰性判断（这里保留了）。
//   - Android 的 16/20 是通知 ID 广播；iOS 用 onRefresh 闭包，由上层决定
//     怎么刷新（Widget / Live Activity / 本地通知）。
//

import Foundation

/// 临时停车模式。
///
/// 单例语义与 Android 一致（`TempPark.INSTANCE`），但为了可测试性，
/// 构造是 public 的 —— 测试可以造独立实例指向独立 suite。
public final class TempPark {

    // MARK: - 常量

    /// 可选时长（分钟）。smali `fill-array-data` = 0x0F/0x1E/0x3C/0x78。
    public static let options: [Int] = [15, 30, 60, 120]

    /// 默认时长（分钟）。
    public static let defaultMinutes: Int = 15

    /// 分钟数下界。smali L148 的 coerceIn 下界。
    public static let minMinutes: Int = 1

    /// 分钟数上界。smali L148 的 coerceIn 上界（720 分钟 = 12 小时）。
    public static let maxMinutes: Int = 720

    /// 到期键。
    public static let keyUntil: String = "carkey.tempParkUntil"

    /// 进入前的总开关状态键。
    public static let keyPrev: String = "carkey.tempParkPrevKey"

    /// 进程内共享实例。
    public static let shared = TempPark()

    // MARK: - 依赖

    private let defaults: UserDefaults
    private let prefix: String

    /// 读取蓝牙钥匙总开关。默认恒为 true（未接上层时的安全默认）。
    public var readKeySwitch: () -> Bool = { true }

    /// 写入蓝牙钥匙总开关。
    public var writeKeySwitch: (Bool) -> Void = { _ in }

    /// 诊断日志出口。
    public var log: (String) -> Void = { Diag.log($0) }

    /// 状态变化通知（Android 的 16/20 通知 ID 刷新）。
    public var onRefresh: (() -> Void)?

    /// 到期回调（Android 的 Handler.postDelayed 分支）。
    public var onExpired: (() -> Void)?

    // MARK: - 状态

    private var expiryTimer: Timer?
    private var expiryDeadline: TimeInterval = 0

    // MARK: - 构造

    public init(suiteName: String? = nil, prefix: String = "carkey_temp.") {
        if let suiteName = suiteName, !suiteName.isEmpty {
            self.defaults = UserDefaults(suiteName: suiteName) ?? .standard
        } else {
            self.defaults = .standard
        }
        self.prefix = prefix
    }

    deinit {
        expiryTimer?.invalidate()
    }

    // MARK: - 原始存储

    /// smali `untilRaw()`：直接读毫秒时间戳，无逻辑。
    public func untilRaw() -> Int64 {
        let v = defaults.object(forKey: prefix + TempPark.keyUntil) as? NSNumber
        return v?.int64Value ?? 0
    }

    private func setUntilRaw(_ v: Int64) {
        defaults.set(NSNumber(value: v), forKey: prefix + TempPark.keyUntil)
    }

    private func removeUntil() {
        defaults.removeObject(forKey: prefix + TempPark.keyUntil)
    }

    /// smali `untilRaw()` 同区域读取：进入前的开关状态，默认 1。
    private func prevSwitchRaw() -> Int {
        let v = defaults.object(forKey: prefix + TempPark.keyPrev) as? NSNumber
        return v?.intValue ?? 1
    }

    private func setPrevSwitchRaw(_ v: Int) {
        defaults.set(NSNumber(value: v), forKey: prefix + TempPark.keyPrev)
    }

    private func removePrevSwitch() {
        defaults.removeObject(forKey: prefix + TempPark.keyPrev)
    }

    // MARK: - 查询

    /// 是否生效中。
    ///
    /// smali `active()`：`until <= 0` 直接 false；`now >= until` 则先
    /// `disable("已到点")` 再返回 false；否则 true。
    public var isActive: Bool {
        let until = untilRaw()
        if until <= 0 {
            return false
        }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        if now >= until {
            disable(reason: "已到点")
            return false
        }
        return true
    }

    /// 剩余毫秒，负数收敛到 0。smali `remainMs()`。
    public func remainMs() -> Int64 {
        let until = untilRaw()
        if until <= 0 {
            return 0
        }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        let remain = until - now
        return remain < 0 ? 0 : remain
    }

    /// 剩余分钟（向上取整，最小 1）。供展示层使用。
    public func remainMinutes() -> Int {
        let remain = remainMs()
        let mins = (remain + 59_999) / 60_000
        return mins < 1 ? 1 : Int(mins)
    }

    /// 展示文案。smali `summary()`。
    public func summary() -> String {
        if !isActive {
            return "未启用"
        }
        return "生效中 · 剩余 \(remainMinutes()) 分钟"
    }

    // MARK: - 开启

    /// 开启临时停车，`minutes` 会被夹到 [1, 720]。
    ///
    /// smali `enable(I)`：夹取 → 存 prev → 算 until → 立刻关总开关 →
    /// 发刷新 → postDelayed(until + 1000)。
    public func enable(minutes: Int = TempPark.defaultMinutes) {
        let clamped = min(max(minutes, TempPark.minMinutes), TempPark.maxMinutes)
        let now = Date().timeIntervalSince1970
        let until = Int64((now + Double(clamped) * 60.0) * 1000)

        // 先记下进入前的开关状态，供 disable 恢复。
        setPrevSwitchRaw(readKeySwitch() ? 1 : 0)
        setUntilRaw(until)

        // 立刻关闭总开关。
        writeKeySwitch(false)

        log("[临时停车] 开启 \(clamped) 分钟：已关闭蓝牙钥匙总开关（到期自动恢复）")
        onRefresh?()
        armExpiryTimer(untilMs: until)
    }

    // MARK: - 解除

    /// 解除临时停车并恢复进入前的开关状态。
    ///
    /// smali `disable(Ljava/lang/String;)`：`until <= 0` 直接返回。
    public func disable(reason: String) {
        let until = untilRaw()
        if until <= 0 {
            return
        }

        removeUntil()

        // 恢复进入前的开关状态。默认 1（开）。
        let prev = prevSwitchRaw()
        removePrevSwitch()

        writeKeySwitch(prev != 0)

        log("[临时停车] 解除：\(reason)（蓝牙钥匙总开关已恢复）")
        onRefresh?()

        cancelExpiryTimer()
    }

    /// 处理到期：把 active() 的惰性判断也走一遍，再触发回调。
    ///
    /// iOS 上 App 可能被挂起，Timer 不一定准点；上层在
    /// `applicationDidBecomeActive` 之类的时机调一次这个即可补齐。
    public func refreshOnResume() {
        if !isActive {
            // isActive 内部已处理到期（会调 disable）
            return
        }
        armExpiryTimer(untilMs: untilRaw())
    }

    // MARK: - 到期定时器

    private func armExpiryTimer(untilMs: Int64) {
        cancelExpiryTimer()

        let deadline = Double(untilMs) / 1000.0
        self.expiryDeadline = deadline

        // Android 是 postDelayed(until - now + 1000)。
        let now = Date().timeIntervalSince1970
        var delay = deadline - now + 1.0
        if delay < 0 {
            delay = 0
        }

        let timer = Timer(timeInterval: delay, repeats: false) { [weak self] _ in
            guard let self = self else { return }
            // 到期这一刻再走一次 active()，由它负责 disable。
            let stillActive = self.isActive
            if !stillActive {
                self.onExpired?()
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        expiryTimer = timer
    }

    private func cancelExpiryTimer() {
        expiryTimer?.invalidate()
        expiryTimer = nil
        expiryDeadline = 0
    }

    // MARK: - 诊断

    /// 完整状态快照，供设置页与日志使用。
    public func describe() -> String {
        let until = untilRaw()
        if until <= 0 {
            return "临时停车：未启用"
        }
        let now = Int64(Date().timeIntervalSince1970 * 1000)
        if now >= until {
            return "临时停车：已过期（等待惰性解除）"
        }
        return "临时停车：生效中，剩余 \(remainMinutes()) 分钟，"
            + "到期时间戳 \(until)，进入前开关 \(prevSwitchRaw() != 0 ? "开" : "关")"
    }
}
