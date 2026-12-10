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

    // MARK: - 云会话键
    //
    // 这些键名沿用 Android App 的 `ble_watch_session` / `ble_*` 命名，
    // 这样 CredentialImport 拆包后可以原样落库，出码请求也能原样取用。
    //
    // 为什么需要：`bodyWatchInfo()` 把 watchImei 当作设备身份发给服务端，
    // 缺了它服务端直接回 code 216「数据请求失败（271）」。
    // `bodyParams()` 又需要 identifier / identifierType / objective /
    // vehicleBrand / appChannel 和 encryToken —— 这些都在云会话里。
    //
    // 注意 `bleSignToken` / `bleEncryToken` 已在 `BydKeyCodes.PrefKey` 里定义，
    // 这里只补缺失的键，不重复定义。

    /// 手表端 IMEI（云会话 `watch_imei`）。
    public static let keyWatchImei = "ble_watch_imei"
    /// 账号标识（云会话 `identifier`，14: 手机号 / 0: 其它）。
    public static let keyIdentifier = "ble_identifier"
    /// 标识类型（云会话 `identifier_type`）。
    public static let keyIdentifierType = "ble_identifier_type"
    /// 车辆目标标识，通常是 VIN（云会话 `objective`）。
    public static let keyObjective = "ble_objective"
    /// 渠道号（云会话 `app_channel`）。
    public static let keyAppChannel = "ble_app_channel"
    /// 车型串（云会话 `auto_type`），例如「秦L DM-i」。
    ///
    /// 为什么必须存：手表控车通道的内层字段里有 `autoType`，而超级 App
    /// 那条路径**没有**这个字段 —— 它是 watch 通道独有的。缺了它云端会
    /// 认不出车型，控车直接失败。
    public static let keyAutoType = "ble_auto_type"
    /// tbox 版本（云会话 `tbox_version`），通常 "3"。
    public static let keyTboxVersion = "ble_tbox_version"
    /// 客户端内部版本号（云会话 `app_version`），通常 "580"。
    public static let keyAppVersion = "ble_app_version"
    /// 品牌号（云会话 `vehicle_brand`）。
    public static let keyVehicleBrand = "ble_vehicle_brand"
    /// 控车 PIN 的 MD5（云会话 `pass_word`），32 位大写十六进制。
    ///
    /// 注意：这不是蓝牙那边的 `ble_watch_pwd`（那是 14 字节老协议载荷）。
    /// 这个只用于云端 `commandPwd` 字段。
    public static let keyPassWord = "ble_pass_word"

    /// 云会话字段名 → 存储键。CredentialImport 用它做整体落库。
    public static let cloudSessionKeys: [String] = [
        keyWatchImei,
        BydKeyCodes.PrefKey.bleSignToken,
        BydKeyCodes.PrefKey.bleEncryToken,
        keyIdentifier, keyIdentifierType, keyObjective, keyAppChannel,
        keyAutoType, keyTboxVersion, keyAppVersion, keyVehicleBrand,
        keyPassWord,
    ]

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

    // MARK: - 云会话

    /// 读一个云会话字段。
    public func cloudValue(_ key: String) -> String { getValue(key) }

    /// 写一个云会话字段。
    public func setCloudValue(_ key: String, _ value: String) { setValue(key, value) }

    /// 是否会话齐全（至少要有 watchImei，否则出码必被拒）。
    public func hasCloudSession() -> Bool { !getValue(Self.keyWatchImei).isEmpty }

    /// 把云会话注入到云端配置里。
    ///
    /// `BydQrAuth()` 默认配置里 `watchImei` 是空的，直接发出去服务端只会回
    /// code 216。这里把库里存的真实身份补进去，出码请求才有意义。
    public func applyCloudSession(to config: inout BydCloudConfig) {
        let imei = getValue(Self.keyWatchImei)
        if !imei.isEmpty { config.watchImei = imei }

        let ch = getValue(Self.keyAppChannel)
        if let n = Int(ch), n > 0 { config.appChannel = n }
    }

    /// 把云会话整包落库。
    ///
    /// `fields` 的键名与 Android `ble_watch_session` 一致（`watch_imei`、
    /// `encry_token`、`auto_type` …）。返回实际写入的字段数，方便界面提示。
    @discardableResult
    public func applyCloudFields(_ fields: [String: String]) -> Int {
        // 云会话字段名 → 本类存储键
        let map: [String: String] = [
            "watch_imei": Self.keyWatchImei,
            "sign_token": BydKeyCodes.PrefKey.bleSignToken,
            "encry_token": BydKeyCodes.PrefKey.bleEncryToken,
            "identifier": Self.keyIdentifier,
            "identifier_type": Self.keyIdentifierType,
            "objective": Self.keyObjective,
            "app_channel": Self.keyAppChannel,
            "auto_type": Self.keyAutoType,
            "tbox_version": Self.keyTboxVersion,
            "app_version": Self.keyAppVersion,
            "vehicle_brand": Self.keyVehicleBrand,
            "pass_word": Self.keyPassWord,
        ]
        var n = 0
        for (src, dst) in map {
            guard let v = fields[src], !v.isEmpty else { continue }
            setValue(dst, v)
            n += 1
        }
        return n
    }

    /// 组装手表控车会话。
    ///
    /// 缺 `watchImei` / `encryToken` / `vin` 时返回 nil —— 那三项任一为空，
    /// 云端必定回 216 或解不开，发出去也没意义。
    public func watchSession() -> BydWatchSession? {
        let vin = self.vin()
        let s = BydWatchSession(
            watchImei: getValue(Self.keyWatchImei),
            encryToken: getValue(BydKeyCodes.PrefKey.bleEncryToken),
            signToken: getValue(BydKeyCodes.PrefKey.bleSignToken),
            vin: vin,
            autoType: getValue(Self.keyAutoType),
            tboxVersion: getValue(Self.keyTboxVersion).isEmpty
                ? "3" : getValue(Self.keyTboxVersion),
            version: getValue(Self.keyAppVersion).isEmpty
                ? "580" : getValue(Self.keyAppVersion),
            identifierType: getValue(Self.keyIdentifierType).isEmpty
                ? "0" : getValue(Self.keyIdentifierType),
            objective: getValue(Self.keyObjective).isEmpty
                ? vin : getValue(Self.keyObjective),
            identifier: getValue(Self.keyIdentifier),
            appChannel: getValue(Self.keyAppChannel).isEmpty
                ? "99" : getValue(Self.keyAppChannel),
            vehicleBrand: getValue(Self.keyVehicleBrand).isEmpty
                ? "1" : getValue(Self.keyVehicleBrand)
        )
        return s.usable ? s : nil
    }

    /// 控车 PIN（已 md5）。
    public func commandPwd() -> String { getValue(Self.keyPassWord) }

    /// 蓝牙密码原始值（28 位 hex 时就是载荷本身，否则是明文口令）。
    ///
    /// 导出凭证时要原样带走 —— 不能在这里做任何规范化，
    /// `setPasswordHex` 存的是大写 hex，`setPassword` 存的是原始大小写明文，
    /// 两者混在一处，导出后必须能原样导回去。
    public func passwordHex() -> String {
        getValue(BydKeyCodes.PrefKey.bleWatchPwd)
    }

    /// 车型串，界面展示与云端 `autoType` 共用。
    public func autoType() -> String { getValue(Self.keyAutoType) }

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

    /// 读取密码并转成 14 字节载荷。
    ///
    /// === 这里有个必须分清的语义差别（踩过坑，别再改回去）===
    ///
    /// `ble_watch_pwd` 在真实的 Android 侧存的是**已经算好的 14 字节载荷**
    /// 的十六进制串（28 个字符），不是明文口令。
    /// 例如 `AABBCCDDEEFF0011223344556677`（示例值，非真实数据）就是 14 字节本身。
    ///
    /// 而 `carkey_pwd` 才是**明文口令**，需要走 MD5。
    ///
    /// 之前的实现把两者一视同仁都丢给 `pwd14(of:)`，等于对已经哈希过的
    /// 载荷又 MD5 了一遍 —— 车上必然认证失败，且失败得毫无线索。
    /// 这就是「老协议扫码后仍解不开锁」的根因之一。
    ///
    /// 解码优先级：
    ///   1) `ble_watch_pwd` 若是 28 位十六进制 → 直接解码，不做 MD5
    ///   2) `carkey_pwd` 明文 → MD5 取前 14 字节
    ///   3) `carkey_secret` 若是 28 位十六进制 → 直接解码
    public func pwd14() -> [UInt8] {
        // 1) 已算好的载荷：28 位十六进制直接解码
        let watch = getValue(BydKeyCodes.PrefKey.bleWatchPwd)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if watch.count == 28, let bytes = try? Bytes.fromHex(watch), bytes.count == 14 {
            return bytes
        }

        // 2) 明文口令：MD5 派生
        let plain = getValue(BydKeyCodes.PrefKey.carkeyPwd)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if !plain.isEmpty {
            return LegacyBleFrames.pwd14(of: plain)
        }

        // 3) 兜底：`carkey_secret` 里可能存了 28 位载荷
        let secret = getValue(BydKeyCodes.PrefKey.carkeySecret)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if secret.count == 28, let bytes = try? Bytes.fromHex(secret), bytes.count == 14 {
            return bytes
        }

        // 4) `ble_watch_pwd` 不是 28 位十六进制，那它可能就是明文口令
        if !watch.isEmpty {
            return LegacyBleFrames.pwd14(of: watch)
        }

        return []
    }

    /// 是否已配置老协议密码（不要求载荷合法，只要求非空）。
    public func hasPassword() -> Bool {
        !pwd14().isEmpty
    }

    /// 老协议凭证是否齐备。
    ///
    /// 注意：`hasLegacy` 原本只存在于 `StoredKey` 上（实例属性），
    /// 而 `CredentialImport` 需要在 store 层直接判断「导入后到底成不成」，
    /// 拿 `key()` 判断又会把 DK 模式一并算进去。
    /// 所以这里补一个 store 层语义等价的方法：11 位标识 + 非空载荷。
    public func hasLegacy() -> Bool {
        uid11().count >= 11 && !pwd14().isEmpty
    }

    /// 密码来源，用于诊断「到底读到了哪个键」。
    /// 对照 Android 侧 `pwdSource()`，排查时一眼看出读串了没有。
    public func pwdSource() -> String {
        let watch = getValue(BydKeyCodes.PrefKey.bleWatchPwd)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if watch.count == 28, (try? Bytes.fromHex(watch))?.count == 14 {
            return "ble_watch_pwd(hex14)"
        }
        if !getValue(BydKeyCodes.PrefKey.carkeyPwd)
            .trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "carkey_pwd(plain-md5)"
        }
        let secret = getValue(BydKeyCodes.PrefKey.carkeySecret)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if secret.count == 28, (try? Bytes.fromHex(secret))?.count == 14 {
            return "carkey_secret(hex14)"
        }
        if !watch.isEmpty { return "ble_watch_pwd(plain-md5)" }
        return "none"
    }

    /// 写入明文口令（会走 MD5 派生）。
    public func setPassword(_ plain: String) {
        setValue(BydKeyCodes.PrefKey.bleWatchPwd, plain)
    }

    /// 写入**已算好的 28 位十六进制载荷**。
    ///
    /// 与 `setPassword` 的区别是关键：这个不做 MD5。
    /// 扫码导入走的是这条路径，因为二维码里带的就是最终载荷。
    /// 非 28 位十六进制一律拒绝，避免把明文误写进载荷槽位。
    @discardableResult
    public func setPasswordHex(_ hex: String) -> Bool {
        let clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard clean.count == 28,
              let bytes = try? Bytes.fromHex(clean),
              bytes.count == 14 else {
            Diag.log("[凭证] 拒绝写入非法密码载荷（长度 \(clean.count)，需 28 位十六进制）")
            return false
        }
        setValue(BydKeyCodes.PrefKey.bleWatchPwd, clean.uppercased())
        return true
    }

    // MARK: - 模式

    /// 协议模式。
    ///
    /// === 读键顺序必须是这个（踩过坑）===
    ///
    /// Android 侧真正写的是 `carkey_mode`（MuMu 里的实测值就是 `legacy`）。
    /// `ble_proto_mode` 是本移植工程自己引入的键，Android 从不写它。
    ///
    /// 之前这里只读 `ble_proto_mode`，结果一台明确是老协议的车
    /// 被判定成 DK 新协议 → 走 DK 分支 → 没有 DK → 一条指令都发不出去。
    /// 这和「扫码后不能解锁」是同一批症状。
    ///
    /// 所以：先读 `carkey_mode`，没有再回落到 `ble_proto_mode`，都没有则默认 dk。
    public func mode() -> BydKeyCodes.ProtocolMode {
        let carkey = getValue(BydKeyCodes.PrefKey.carkeyMode)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if carkey == "legacy" { return .legacy }
        if carkey == "dk" { return .dk }

        let proto = getValue(BydKeyCodes.PrefKey.bleProtoMode)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if proto == "legacy" { return .legacy }

        return .dk
    }

    /// 写协议模式。两个键都写，保证 Android 侧与本地读到的始终一致。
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
            guard !pwd.isEmpty else {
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
