//
//  CredentialImport.swift
//  BydCarKey
//
//  凭证导入。把 Android 端（MuMu 里 `com.miktone.dmqtt`）已经绑定好的
//  老协议凭证，一次性搬进 iOS 的 `CarKeyStore`。
//
//  === 为什么需要它 ===
//  用户这台车在 Android 上**已经绑定成功**，模式是 `legacy`：
//  ```
//  ble_target_mac   = AA:BB:CC:DD:EE:FF
//  ble_watch_pwd    = 0A1B2C3D4E5F60718293A4B5C6D7   (28 hex = 14 字节载荷)
//  ble_watch_user_id= 13800138000                    (11 位手机号)
//  ble_watch_vin    = LVTEST00000000001
//  carkey_mode      = legacy
//  ```
//  iOS 之前没有任何导入路径，只能靠手抄，且 `pwd14()` 还会把这段
//  十六进制再 MD5 一遍（已修）。有了本文件，用户粘一份 JSON 就能用。
//
//  === 与扫码的关系 ===
//  扫码（`WatchQrAuth`）走的是云端授权，拿车厂下发的钥匙材料；
//  导入走的是「已经把钥匙拿到手」的既有凭证。两条路最终都落到
//  同一个 `CarKeyStore`，互不冲突。
//

import BydCarKeyCrypto
import Foundation

// MARK: - 导入结果

/// 一次导入的结果摘要。
public struct ImportReport: Equatable {
    /// 是否成功写入了可用的老协议凭证。
    public var legacyReady = false
    /// 是否写入了 DK 凭证。
    public var dkReady = false
    /// 车辆蓝牙 MAC。
    public var mac = ""
    /// VIN。
    public var vin = ""
    /// 协议模式。
    public var mode: BydKeyCodes.ProtocolMode = .legacy
    /// 蓝牙密码来源描述（`ble_watch_pwd(hex)` 等）。
    public var pwdSource = ""
    /// 逐条动作记录，便于在 UI 上回显。
    public var steps: [String] = []

    public init() {}
}

// MARK: - 导入器

/// Android 凭证包的解析与应用。
///
/// 接受两种输入：
/// 1. 完整的 `credentials_extracted.json`（含 `legacy` / `cloud_session` / `dk`）；
/// 2. 扁平的 `ble_watch_session` JSON（只有 `cloud_session` 那部分字段）。
public enum CredentialImport {

    // MARK: 解析

    /// 从 JSON 文本解析，并写入 `store`。
    ///
    /// - Parameters:
    ///   - json: Android 导出的 JSON。
    ///   - store: 目标存储。
    /// - Returns: 导入摘要。即使部分字段缺失也会返回，`steps` 里说明缺了什么。
    @discardableResult
    public static func apply(json: String, to store: CarKeyStore) -> ImportReport {
        var rep = ImportReport()
        guard let data = json.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            rep.steps.append("JSON 解析失败")
            return rep
        }
        apply(root: root, to: store, rep: &rep)
        return rep
    }

    private static func apply(
        root: [String: Any],
        to store: CarKeyStore,
        rep: inout ImportReport
    ) {
        // 判断是「完整包」还是「扁平会话」
        let legacyDict = root["legacy"] as? [String: Any] ?? root
        let cloudDict = root["cloud_session"] as? [String: Any] ?? root
        let dkDict = root["dk"] as? [String: Any]

        // ---- 1. 老协议三件套 ----
        let mac = str(legacyDict, "ble_target_mac")
            .isEmpty ? str(legacyDict, "car_bt_mac") : str(legacyDict, "ble_target_mac")
        let pwdHex = str(legacyDict, "ble_watch_pwd")
        let uid = str(legacyDict, "ble_watch_user_id")
        let vin = str(legacyDict, "ble_watch_vin").isEmpty
            ? str(cloudDict, "objective")
            : str(legacyDict, "ble_watch_vin")

        if !mac.isEmpty {
            store.setMac(mac)
            rep.mac = mac
            rep.steps.append("MAC → \(mac)")
        } else {
            rep.steps.append("缺少 ble_target_mac")
        }

        if !vin.isEmpty {
            store.setVin(vin)
            rep.vin = vin
            rep.steps.append("VIN → \(vin)")
        }

        if !uid.isEmpty {
            store.setUid11(uid)
            rep.steps.append("用户标识 → \(uid)")
        } else {
            rep.steps.append("缺少 ble_watch_user_id（老协议必需 11 位手机号）")
        }

        if !pwdHex.isEmpty {
            let clean = pwdHex.trimmingCharacters(in: .whitespacesAndNewlines)
            if clean.count == 28, clean.allSatisfy({ $0.isHexDigit }) {
                // 十六进制载荷：大写便于比较，字节值不变
                store.setPasswordHex(clean.uppercased())
                rep.steps.append("蓝牙密码 → 28 位十六进制（直接存，不 MD5）")
            } else {
                // 非 28 hex：按 Android 兜底当明文密码。
                //
                // **绝不能 uppercased()。** 明文口令对大小写敏感，
                // 大写之后 MD5 出来是另一串字节，车上认证必然失败，
                // 而且失败得毫无线索（帧格式全对、CRC 全对、就是不认）。
                // 这个 bug 被 testPlainPasswordFallback 抓到过：
                //   MD5("mypassword") = 34819d7beeabb9260a5c854bc85b...
                //   MD5("MYPASSWORD") = e0fac2dd2c00ffe30f27a6d14568...  ← 大写后的错值
                store.setPassword(clean)
                rep.steps.append("蓝牙密码 → 非 28 hex，按明文走 MD5 兜底（保留原大小写）")
            }
        } else {
            rep.steps.append("缺少 ble_watch_pwd")
        }

        // ---- 2. DK（此车为 null，但保留通用性）----
        if let d = dkDict, let dk = isRealDk(str(d, "ble_dk_key")) {
            store.setDkHex(dk)
            let keyNo = str(d, "ble_key_no")
            if let n = Int(keyNo) { store.setKeyNo(n) }
            rep.dkReady = true
            rep.steps.append("DK → 已写入（32 位十六进制）")
        }

        // ---- 3. 协议模式 ----
        let modeStr = str(legacyDict, "carkey_mode").isEmpty
            ? str(root, "carkey_mode")
            : str(legacyDict, "carkey_mode")
        let mode: BydKeyCodes.ProtocolMode
        if !modeStr.isEmpty {
            mode = (modeStr.lowercased() == "legacy") ? .legacy : .dk
        } else if rep.dkReady && !store.hasPassword() {
            mode = .dk
        } else {
            mode = .legacy
        }
        store.setMode(mode)
        rep.mode = mode
        rep.steps.append("协议 → \(mode == .legacy ? "老协议(密码)" : "新协议(DK)")")

        // ---- 4. 云会话（手表控车通道必需）----
        //
        // 这一段是整个云端控车的命门：缺了任何一项，云端要么回 216，
        // 要么解不开请求体。之前 IPA 里「没有云端功能」的根因有两处，
        // 这是其中之一（另一处是控车入口根本没接上）。
        //
        // 字段名对齐 Android 的 `ble_watch_session`。
        let cloudFields = cloudFields(cloudDict)
        let wrote = store.applyCloudFields(cloudFields)
        if wrote > 0 {
            rep.steps.append("云会话 → 写入 \(wrote) 个字段")
        }
        if store.watchSession() == nil {
            let miss: [String] = [
                store.cloudValue(CarKeyStore.keyWatchImei).isEmpty ? "watchImei" : nil,
                store.cloudValue(BydKeyCodes.PrefKey.bleEncryToken).isEmpty ? "encryToken" : nil,
                store.vin().isEmpty ? "VIN" : nil,
            ].compactMap { $0 }
            rep.steps.append("云会话不完整，缺 \(miss.joined(separator: "/"))（云端控车不可用）")
        } else {
            rep.steps.append("云会话完整，云端控车可用")
        }
        if store.cloudValue(CarKeyStore.keyAutoType).isEmpty {
            // autoType 是手表通道独有的字段，缺了云端认不出车型。
            rep.steps.append("⚠ 缺 auto_type（车型串），云端控车可能被拒")
        }

        // ---- 5. 结论 ----
        rep.legacyReady = store.hasLegacy()
        rep.pwdSource = store.pwdSource()
        if rep.legacyReady {
            rep.steps.append("老协议凭证完整，可以启动自动化")
        } else if rep.dkReady {
            rep.steps.append("DK 已就绪")
        } else {
            rep.steps.append("凭证不完整，无法启动")
        }
    }

    // MARK: 工具

    private static func str(_ o: [String: Any], _ k: String) -> String {
        if let v = o[k] as? String { return v }
        if let v = o[k] as? Int { return String(v) }
        if let v = o[k] as? NSNumber { return v.stringValue }
        return ""
    }

    /// 过滤掉 Android 侧 `null` / 空 / 全零的 DK。
    private static func isRealDk(_ s: String) -> String? {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard t.count == 32, t.allSatisfy({ $0.isHexDigit }) else { return nil }
        if t == String(repeating: "0", count: 32) { return nil }
        return t
    }

    // MARK: 会话提取

    /// 从同一份 JSON 里抽出云会话字段，原样返回字典。
    ///
    /// 这里**故意不绑定具体类型**。
    /// 本基线（手机版）的云链路是 `BydCloud` + `BydQrAuth`：
    /// 令牌由 `BydCloud.setToken(_:)` 注入，扫码流程自己管 `deviceId`。
    /// 早先那版移植里有个 `WatchSession` 结构体来承载这些字段，
    /// 但在当前代码里已经不存在了 —— 再引用它只会编译失败。
    ///
    /// 所以这里只做「把 JSON 里的 cloud_session 摘出来」这一件事，
    /// 返回 `[String: Any]?`，调用方按需取字段。
    public static func cloudSession(from json: String) -> [String: Any]? {
        guard let data = json.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        if let cloud = root["cloud_session"] as? [String: Any] {
            return cloud
        }
        // 也兼容「整份 JSON 就是云会话」的扁平格式
        if root["watch_imei"] != nil || root["sign_token"] != nil {
            return root
        }
        return nil
    }

    /// 从云会话字典里取出常用的几个字段。
    ///
    /// 字段名与 Android `ble_watch_session` 一致，直接照抄。
    public static func cloudFields(_ m: [String: Any]) -> [String: String] {
        var out: [String: String] = [:]
        for (k, v) in m {
            if let s = v as? String { out[k] = s }
            else if let n = v as? NSNumber { out[k] = n.stringValue }
        }
        return out
    }

    // MARK: 反向导出

    /// 从存储里反向导出一份**完整**凭证 JSON（legacy + cloud_session）。
    ///
    /// 用途：把已导入的凭证在设备间搬运，或者把当前会话（含云端令牌）
    /// 备份出来 —— 云端令牌会过期，重新走扫码授权要扫码要等车主确认，
    /// 备份一份能直接用。
    ///
    /// 与 `templateJSON` 的区别是这里填的是**真实值**，所以调用方
    /// 必须自己保证这份 JSON 不外泄：它等价于车钥匙。
    public static func exportJSON(from store: CarKeyStore) -> String {
        let legacy: [String: Any] = [
            "ble_target_mac": store.mac(),
            "ble_watch_pwd": store.passwordHex(),
            "ble_watch_user_id": store.uid11(),
            "ble_watch_vin": store.vin(),
            "carkey_mode": store.mode() == .legacy ? "legacy" : "dk",
        ]
        let cloud: [String: Any] = [
            "watch_imei": store.cloudValue(CarKeyStore.keyWatchImei),
            "sign_token": store.cloudValue(BydKeyCodes.PrefKey.bleSignToken),
            "encry_token": store.cloudValue(BydKeyCodes.PrefKey.bleEncryToken),
            "identifier": store.cloudValue(CarKeyStore.keyIdentifier),
            "identifier_type": store.cloudValue(CarKeyStore.keyIdentifierType),
            "objective": store.cloudValue(CarKeyStore.keyObjective),
            "app_channel": store.cloudValue(CarKeyStore.keyAppChannel),
            "auto_type": store.cloudValue(CarKeyStore.keyAutoType),
            "tbox_version": store.cloudValue(CarKeyStore.keyTboxVersion),
            "app_version": store.cloudValue(CarKeyStore.keyAppVersion),
            "vehicle_brand": store.cloudValue(CarKeyStore.keyVehicleBrand),
            "pass_word": store.cloudValue(CarKeyStore.keyPassWord),
        ]
        var root: [String: Any] = ["legacy": legacy, "cloud_session": cloud]
        if let dk = Optional(store.dkHex()), !dk.isEmpty {
            root["dk"] = ["ble_dk_key": dk, "ble_key_no": store.keyNo()]
        }
        guard let d = try? JSONSerialization.data(
            withJSONObject: root, options: [.sortedKeys]
        ) else { return "{}" }
        return String(decoding: d, as: UTF8.self)
    }

    /// 导出摘要：哪些字段有值、哪些缺，界面直接展示。
    public static func exportSummary(from store: CarKeyStore) -> [String] {
        var out: [String] = []
        let cloudPairs: [(String, String)] = [
            ("watch_imei", store.cloudValue(CarKeyStore.keyWatchImei)),
            ("encry_token", store.cloudValue(BydKeyCodes.PrefKey.bleEncryToken)),
            ("sign_token", store.cloudValue(BydKeyCodes.PrefKey.bleSignToken)),
            ("auto_type", store.cloudValue(CarKeyStore.keyAutoType)),
            ("pass_word", store.cloudValue(CarKeyStore.keyPassWord)),
            ("objective", store.cloudValue(CarKeyStore.keyObjective)),
        ]
        for (k, v) in cloudPairs {
            out.append(v.isEmpty ? "✗ \(k) 空" : "✓ \(k) \(v.count) 字符")
        }
        return out
    }
    /// 生成一份带注释的最小模板，方便用户照格式填写。
    public static func templateJSON(vin: String = "", mac: String = "") -> String {
        let o: [String: Any] = [
            "legacy": [
                "ble_target_mac": mac,
                "ble_watch_pwd": "",
                "ble_watch_user_id": "",
                "ble_watch_vin": vin,
                "carkey_mode": "legacy",
            ],
            "cloud_session": [
                "watch_imei": "",
                "sign_token": "",
                "encry_token": "",
                "app_channel": "99",
                "identifier": "",
                "identifier_type": "0",
                "objective": vin,
                "vehicle_brand": "1",
                "app_version": "580",
                "soft_type": "0",
                "terminal_type": "1",
                "pass_word": "",
                "auto_type": "",
                "energy_type": "",
                "tbox_version": "",
                "plate": "",
                "model": "",
                "time_base": 0,
            ],
        ]
        guard let d = try? JSONSerialization.data(
            withJSONObject: o, options: [.prettyPrinted, .sortedKeys]
        ) else { return "{}" }
        return String(decoding: d, as: UTF8.self)
    }
}
