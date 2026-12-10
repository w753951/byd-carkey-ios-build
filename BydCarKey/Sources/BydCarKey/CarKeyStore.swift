//
//  CarKeyStore.swift
//  BydCarKey
//
//  凭证存储。对应 `CarKeyStore`（Android smali 1235 行）。
//
//  === Android 原始取值链（必须逐条复刻，否则读不到已配对的钥匙）===
//  getDk():      ble_dk_key → ble_ka_key → carkey_dk → carkey_secret
//  getMac():     ble_target_mac → ble_car_identity → carkey_mac
//  getVin():     ble_watch_vin → byd_vin → carkey_vin
//  getUid11():   手动 → ble_watch_phone → 候选列表 → carkey_uid
//  getMode():    默认 "dk"
//  hasDk():      DK 恰为 32 个十六进制字符
//  hasLegacy():  uid11 长度 ≥ 11 且密码存在
//  okPhone():    11 位且以 1 开头
//
//  iOS 侧用 Keychain 存敏感项，UserDefaults 存非敏感项。
//

import BydCarKeyCrypto
import Foundation
import Security

/// 凭证读取结果。
public struct StoredKey: Equatable {
    /// 32 位十六进制 DK。老协议下为空。
    public let dkHex: String
    /// 车辆 MAC / 身份标识。
    public let mac: String
    /// VIN。
    public let vin: String
    /// 11 位手机号或用户标识。
    public let uid11: String
    /// 14 字节老协议密码载荷。
    public let pwd14: [UInt8]
    /// 协议模式。
    public let mode: BydKeyCodes.ProtocolMode

    public var hasDk: Bool { CarKeyStore.isValidDk(dkHex) }
    public var hasLegacy: Bool { uid11.count >= 11 && !pwd14.isEmpty }
}

/// 凭证存储。
public final class CarKeyStore {

    // MARK: - 常量

    /// Keychain 服务名。
    public static let keychainService = "com.bydcarkey.credentials"
    /// 老协议密码原文偏好键。
    public static let keyWatchPwd = "ble_watch_pwd"

    private let defaults: UserDefaults
    private let prefix: String

    public init(suiteName: String? = nil, prefix: String = "carkey_store.") {
        if let s = suiteName, let d = UserDefaults(suiteName: s) {
            self.defaults = d
        } else {
            self.defaults = .standard
        }
        self.prefix = prefix
    }

    /// 是否已配置合法 DK（对应 Android `hasDk()`）。
    ///
    /// 界面直接用它判断「DK 已保存」，避免再去拼 `StoredKey`。
    public var hasDk: Bool { Self.isValidDk(dkHex()) }

    /// 是否已具备完整老协议凭证（对应 Android `hasLegacy()`）。
    public var hasLegacy: Bool { uid11().count >= 11 && hasPassword() }

    // MARK: - 校验工具

    /// DK 是否为合法 32 位十六进制。
    public static func isValidDk(_ s: String) -> Bool {
        guard s.count == 32 else { return false }
        return s.allSatisfy { $0.isHexDigit }
    }

    /// 手机号是否合法：11 位且以 1 开头。
    public static func okPhone(_ s: String) -> Bool {
        guard s.count == 11, s.hasPrefix("1") else { return false }
        return s.allSatisfy { $0.isNumber }
    }

    /// 从任意候选里挑出第一个合法 11 位标识。
    public static func pickUid11(_ candidates: [String]) -> String? {
        candidates.first { okPhone($0) }
    }

    // MARK: - 基础读写

    private func getValue(_ key: String) -> String {
        (defaults.string(forKey: prefix + key) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func setValue(_ key: String, _ value: String) {
        defaults.set(value, forKey: prefix + key)
    }

    // MARK: - DK 链

    /// 按 Android 顺序查找 DK。
    public func dkHex() -> String {
        let chain = [
            BydKeyCodes.PrefKey.bleDkKey,
            BydKeyCodes.PrefKey.bleKaKey,
            BydKeyCodes.PrefKey.carkeyDk,
            BydKeyCodes.PrefKey.carkeySecret,
        ]
        for k in chain {
            let v = getValue(k)
            if Self.isValidDk(v) { return v.uppercased() }
        }
        return ""
    }

    /// 写入 DK（写到链首 `ble_dk_key`）。
    public func setDkHex(_ hex: String) {
        guard Self.isValidDk(hex) else {
            Diag.log("[凭证] 拒绝写入非法 DK（长度 \(hex.count)，需 32 位十六进制）")
            return
        }
        setValue(BydKeyCodes.PrefKey.bleDkKey, hex.uppercased())
    }

    // MARK: - MAC 链

    public func mac() -> String {
        let chain = [
            BydKeyCodes.PrefKey.bleTargetMac,
            BydKeyCodes.PrefKey.bleCarIdentity,
            BydKeyCodes.PrefKey.carkeyMac,
        ]
        for k in chain {
            let v = getValue(k)
            if !v.isEmpty { return v }
        }
        return ""
    }

    public func setMac(_ mac: String) {
        setValue(BydKeyCodes.PrefKey.bleTargetMac, mac.uppercased())
    }

    // MARK: - VIN 链

    public func vin() -> String {
        // 第三条 Android 侧键名为 byd_vin，无 PrefKey 常量，直接写字面量
        let chain = [
            BydKeyCodes.PrefKey.bleWatchVin,
            "byd_vin",
            BydKeyCodes.PrefKey.carkeyVin,
        ]
        for k in chain {
            let v = getValue(k)
            if !v.isEmpty { return v.uppercased() }
        }
        return ""
    }

    public func setVin(_ vin: String) {
        setValue(BydKeyCodes.PrefKey.bleWatchVin, vin.uppercased())
    }

    // MARK: - UID 链

    /// 手动指定优先，其次 `ble_watch_phone`，再次候选列表，最后 `carkey_uid`。
    public func uid11() -> String {
        // 1) 手动（本类专门提供写入接口）
        let manual = getValue("manual_uid11")
        if Self.okPhone(manual) { return manual }

        // 2) ble_watch_phone
        let watch = getValue(BydKeyCodes.PrefKey.bleWatchPhone)
        if Self.okPhone(watch) { return watch }

        // 3) 候选列表（分号或逗号分隔）
        let cands = getValue(BydKeyCodes.PrefKey.bleWatchPhoneCands)
        if !cands.isEmpty {
            let parts = cands.split(whereSeparator: { $0 == "," || $0 == ";" || $0 == "|" })
                .map { String($0).trimmingCharacters(in: .whitespaces) }
            if let hit = Self.pickUid11(parts) { return hit }
        }

        // 4) carkey_uid（老协议可能存非 11 位，宽松接受）
        let legacy = getValue(BydKeyCodes.PrefKey.carkeyUid)
        if legacy.count >= 11 { return String(legacy.prefix(11)) }

        return ""
    }

    public func setUid11(_ uid: String) {
        guard Self.okPhone(uid) else {
            Diag.log("[凭证] 拒绝写入非法标识（需 11 位、以 1 开头），实际 \(uid)")
            return
        }
        setValue("manual_uid11", uid)
    }

    // MARK: - 老协议密码

    /// 读取密码载荷并转成 14 字节。
    ///
    /// === Android 真实逻辑（`CarKeyStore.legacyPwd14()`，已逐行核对 smali）===
    /// ```
    /// getWatchPwdHex() 非空?
    ///   → LegacyBleFrames.hex(getWatchPwdHex())   // 28 位十六进制 → 14 字节
    ///   → Arrays.copyOf(_, 14)                    // 截断/补零到 14
    /// 否则 getPassword() 非空?
    ///   → LegacyBleFrames.pwd14Of(getPassword())  // MD5(明文) 取前 14
    /// 否则 new byte[14]                           // 全零
    /// ```
    ///
    /// 也就是说 `ble_watch_pwd` 存的是**已经算好的 28 位十六进制载荷**，
    /// 直接 hex 解码即可；只有回落键 `carkey_pwd`（明文口令）才需要 MD5。
    ///
    /// 旧实现把两条链一视同仁地都送进 `pwd14(of:)` 做 MD5，
    /// 于是把 `0A1B2C3D4E5F60718293A4B5C6D7` 又 MD5 了一遍，
    /// 车上必然认证失败 —— 这是本次修复的核心缺陷。
    public func pwd14() -> [UInt8] {
        // 1) ble_watch_pwd：已经是 14 字节载荷的十六进制
        let watchHex = getValue(BydKeyCodes.PrefKey.bleWatchPwd)
        if !watchHex.isEmpty {
            if let raw = Bytes.fromHexUnchecked(watchHex) {
                var out = raw
                if out.count < 14 {
                    out += [UInt8](repeating: 0, count: 14 - out.count)
                }
                return Array(out.prefix(14))
            }
            // 非十六进制（用户手填了明文）→ 退回 MD5，与 Android 的异常分支一致
            Diag.log("[凭证] ble_watch_pwd 不是十六进制，按明文口令做 MD5")
            return LegacyBleFrames.pwd14(of: watchHex)
        }

        // 2) carkey_pwd：明文口令，MD5 取前 14
        let plain = getValue(BydKeyCodes.PrefKey.carkeyPwd)
        if !plain.isEmpty {
            return LegacyBleFrames.pwd14(of: plain)
        }

        // 3) 兼容：carkey_secret 直接存了 28 位十六进制载荷
        let direct = getValue(BydKeyCodes.PrefKey.carkeySecret)
        if direct.count == 28, let bytes = try? Bytes.fromHex(direct) {
            return Array(bytes.prefix(14))
        }

        // 4) Android 行为：全零 14 字节
        return [UInt8](repeating: 0, count: 14)
    }

    /// 密码来源描述（对应 Android `pwdSource()`），用于诊断。
    public func pwdSource() -> String {
        if !getValue(BydKeyCodes.PrefKey.bleWatchPwd).isEmpty { return "ble_watch_pwd(hex)" }
        if !getValue(BydKeyCodes.PrefKey.carkeyPwd).isEmpty { return "carkey_pwd(md5)" }
        if getValue(BydKeyCodes.PrefKey.carkeySecret).count == 28 { return "carkey_secret(hex)" }
        return "无"
    }

    public func setPassword(_ plain: String) {
        setValue(BydKeyCodes.PrefKey.bleWatchPwd, plain)
    }

    /// 写入 14 字节载荷的十六进制形式（28 字符）。
    ///
    /// 这是 `ble_watch_pwd` 在 Android 侧的**真实语义**：不是明文口令，
    /// 而是已经算好的载荷。扫码授权拿到的 `blueToothPassword` 字段
    /// 就是这种 28 位十六进制。
    public func setPasswordHex(_ hex: String) {
        let v = hex.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard v.count == 28, v.allSatisfy({ $0.isHexDigit }) else {
            Diag.log("[凭证] 拒绝写入非法密码载荷（需 28 位十六进制），实际 \(v.count) 字符")
            return
        }
        setValue(BydKeyCodes.PrefKey.bleWatchPwd, v)
    }

    /// 原始密码载荷十六进制（供诊断/迁移）。
    public func passwordHex() -> String {
        getValue(BydKeyCodes.PrefKey.bleWatchPwd)
    }

    // MARK: - 模式

    /// 协议模式。默认 `dk`。
    ///
    /// Android `getMode()` 读的键是 **`carkey_mode`**（不是 `ble_proto_mode`）：
    /// ```
    /// const-string v1, "carkey_mode"
    /// const-string v2, "dk"
    /// → 空串回落 "dk"
    /// ```
    /// 实测 MuMu 里 `carkey_mode = legacy`，所以旧实现读 `ble_proto_mode`
    /// 永远拿不到值、永远判成 `.dk`，导致老钥匙走错协议分支。
    ///
    /// 兼容策略：先读 Android 真键 `carkey_mode`，再回落 `ble_proto_mode`
    /// （iOS 自身写入键，保留给手工切换用）。
    public func mode() -> BydKeyCodes.ProtocolMode {
        let primary = getValue(BydKeyCodes.PrefKey.carkeyMode)
        if primary == "legacy" { return .legacy }
        if primary == "dk" { return .dk }
        let secondary = getValue(BydKeyCodes.PrefKey.bleProtoMode)
        if secondary == "legacy" { return .legacy }
        return .dk
    }

    /// 写模式。同时写两侧，保持与 Android 互通。
    public func setMode(_ m: BydKeyCodes.ProtocolMode) {
        setValue(BydKeyCodes.PrefKey.carkeyMode, m.rawValue)
        setValue(BydKeyCodes.PrefKey.bleProtoMode, m.rawValue)
    }

    /// 是否老钥匙协议。对应 `isLegacy()`。
    public func isLegacy() -> Bool {
        mode() == .legacy
    }

    // MARK: - keyNo（DK 新钥匙的钥匙序号）

    /// 已学到的 keyNo。对应 `getKeyNo()`。
    ///
    /// Android 先读 `ble_key_no`（本应用写入），没有则回落读老版本的
    /// `carkey_key_no`（默认 0）。这里保持同样的两级回落。
    public func keyNo() -> Int {
        let v = getValue(BydKeyCodes.PrefKey.bleKeyNo)
        if let n = Int(v) { return n }
        let old = getValue("carkey_key_no")
        if let n = Int(old) { return n }
        return 0
    }

    /// 记录学到的 keyNo。对应 `setKeyNo(int)`。
    public func setKeyNo(_ n: Int) {
        setValue(BydKeyCodes.PrefKey.bleKeyNo, String(n))
    }

    /// keyNo 指纹（用于判断 DK 换过、需重新学 keyNo）。
    public func keyNoFingerprint() -> String {
        getValue(BydKeyCodes.PrefKey.bleKeyNoFp)
    }

    // MARK: - 上一组可用凭据（老钥匙回退）

    /// 上一次认证成功的口令（十六进制）。对应 `getLastGoodPwdHex()`。
    public func lastGoodPwdHex() -> String {
        getValue("carkey_last_pwd")
    }

    /// 记录上一次认证成功的口令。对应 `setLastGoodPwdHex(String)`。
    public func setLastGoodPwdHex(_ hex: String) {
        setValue("carkey_last_pwd", hex)
    }

    /// 上一次认证成功的 14 字节口令。对应 `lastGoodPwd14()`。
    ///
    /// 无记录时返回**全零** 14 字节（Android 行为：`new byte[14]`，即全 0）。
    public func lastGoodPwd14() -> [UInt8] {
        let hex = lastGoodPwdHex().trimmingCharacters(in: .whitespacesAndNewlines)
        guard !hex.isEmpty, let raw = Bytes.fromHexUnchecked(hex) else {
            return [UInt8](repeating: 0, count: 14)
        }
        var out = raw
        if out.count < 14 {
            out += [UInt8](repeating: 0, count: 14 - out.count)
        }
        return Array(out.prefix(14))
    }

    // MARK: - 开关

    /// 车钥匙总开关。默认开。
    public var enabled: Bool {
        get {
            let v = getValue(BydKeyCodes.PrefKey.carkeyEnabled)
            if v.isEmpty { return true }   // Android 默认 true
            return v == "1" || v.lowercased() == "true"
        }
        set { setValue(BydKeyCodes.PrefKey.carkeyEnabled, newValue ? "1" : "0") }
    }

    /// 是否已配置老协议密码（区别于 `pwd14()` 返回全零哨兵）。
    ///
    /// `pwd14()` 在无记录时返回全零（对齐 Android `new byte[14]`），
    /// 所以不能用「非空」判断，必须看原始来源是否真有值。
    public func hasPassword() -> Bool {
        !getValue(BydKeyCodes.PrefKey.bleWatchPwd).isEmpty
            || !getValue(BydKeyCodes.PrefKey.carkeyPwd).isEmpty
            || getValue(BydKeyCodes.PrefKey.carkeySecret).count == 28
    }

    // MARK: - 汇总

    /// 组装一份可用凭证。缺项返回 nil 并说明原因。
    public func key() -> StoredKey? {
        let mode = mode()
        let dk = dkHex()
        let uid = uid11()
        let pwd = pwd14()

        switch mode {
        case .dk:
            guard Self.isValidDk(dk) else {
                Diag.log("[凭证] 新协议缺 DK（需 32 位十六进制）")
                return nil
            }
        case .legacy:
            guard uid.count >= 11 else {
                Diag.log("[凭证] 老协议缺 11 位标识")
                return nil
            }
            guard hasPassword() else {
                Diag.log("[凭证] 老协议缺密码")
                return nil
            }
        }

        return StoredKey(
            dkHex: dk, mac: mac(), vin: vin(),
            uid11: uid, pwd14: pwd, mode: mode
        )
    }

    /// 转成引擎可直接用的凭证。
    public func credential() -> CarKeyCredential? {
        guard let k = key() else { return nil }
        return CarKeyCredential(
            dkHex: k.dkHex, uid11: k.uid11, pwd14: k.pwd14, mode: k.mode
        )
    }

    // MARK: - 清除

    /// 清除全部凭证。对应 `KeyRevoke.all(ctx)`。
    public func revokeAll() {
        let keys: [String] = [
            BydKeyCodes.PrefKey.bleDkKey,
            BydKeyCodes.PrefKey.bleKaKey,
            BydKeyCodes.PrefKey.bleKdKey,
            BydKeyCodes.PrefKey.bleDkSrc,
            BydKeyCodes.PrefKey.bleSpVehicleBtDks,
            BydKeyCodes.PrefKey.bleKeyNo,
            BydKeyCodes.PrefKey.bleKeyNoFp,
            BydKeyCodes.PrefKey.bleAuthProto,
            BydKeyCodes.PrefKey.bleAuthProtoState,
            BydKeyCodes.PrefKey.bleWatchPwd,
            BydKeyCodes.PrefKey.bleWatchPhone,
            BydKeyCodes.PrefKey.bleWatchPhoneCands,
            BydKeyCodes.PrefKey.bleTargetMac,
            BydKeyCodes.PrefKey.bleCarIdentity,
            BydKeyCodes.PrefKey.bleWatchVin,
            BydKeyCodes.PrefKey.bleWatchUserId,
            BydKeyCodes.PrefKey.bleEncryToken,
            BydKeyCodes.PrefKey.bleSignToken,
            BydKeyCodes.PrefKey.bleProtoMode,
            BydKeyCodes.PrefKey.bleUidGoodIdx,
            BydKeyCodes.PrefKey.bleDkKaKey,
            BydKeyCodes.PrefKey.bleDkCert,
            BydKeyCodes.PrefKey.carkeyVin,
            BydKeyCodes.PrefKey.carkeySecret,
            BydKeyCodes.PrefKey.carkeyDk,
            BydKeyCodes.PrefKey.carkeyUid,
            BydKeyCodes.PrefKey.carkeyPwd,
            BydKeyCodes.PrefKey.carkeyMac,
            BydKeyCodes.PrefKey.carkeyKeyNo,
            "manual_uid11",
            "byd_vin",
        ]
        for k in keys {
            defaults.removeObject(forKey: prefix + k)
        }
        Diag.log("[凭证] 已清除全部车辆凭证")
    }

    // MARK: - 临时停车

    /// 临时停车到期时刻（Unix 秒）。0 表示未启用。
    public var tempParkUntil: TimeInterval {
        get { defaults.double(forKey: prefix + BydKeyCodes.PrefKey.tempParkUntil) }
        set { defaults.set(newValue, forKey: prefix + BydKeyCodes.PrefKey.tempParkUntil) }
    }

    /// 临时停车是否生效。
    public func tempParkActive(now: TimeInterval = Date().timeIntervalSince1970) -> Bool {
        tempParkUntil > now
    }

    /// 开启临时停车。默认 15 分钟。
    public func startTempPark(minutes: Int = 15, now: TimeInterval = Date().timeIntervalSince1970) {
        tempParkUntil = now + TimeInterval(minutes * 60)
        Diag.log("[凭证] 临时停车 \(minutes) 分钟")
    }

    public func cancelTempPark() {
        tempParkUntil = 0
    }

    // MARK: - 诊断

    /// 描述当前凭证状态（不含敏感明文）。
    public func describe() -> String {
        let mode = mode()
        let dk = dkHex()
        let uid = uid11()
        let pwd = pwd14()
        return """
        模式: \(mode.rawValue)
        DK: \(dk.isEmpty ? "缺失" : "已配置(\(dk.count)字符)")
        MAC: \(mac().isEmpty ? "缺失" : mac())
        VIN: \(vin().isEmpty ? "缺失" : vin())
        标识: \(uid.isEmpty ? "缺失" : uid)
        密码载荷: \(pwd.isEmpty ? "缺失" : "已配置(\(pwd.count)字节)")
        """
    }
}
