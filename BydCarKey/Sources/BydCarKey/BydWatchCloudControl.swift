//
//  BydWatchCloudControl.swift
//  BydCarKey
//
//  手表云端控车通道。
//
//  === 为什么是这个通道 ===
//
//  实测（logcat）：点「寻车」后打出来的是
//      WatchApiClient: [<- remoteControl] HTTP 200 {"response":"FKcBZuqNVP9..."}
//  也就是说 Android 的云端控车走的是**手表 API**：
//      https://dilinkwatchapp-cn.byd.auto/watch/control/rc/remoteControl
//  而**不是** dilinksuperappserver 的 /control/rc/remoteControl。
//
//  这条通道的加密/签名/发包，和 iOS 侧已经能跑通的二维码出码（BydQrAuth）
//  是**同一套**：WatchChan.b(body, "F", device, encryToken)。
//  之前 IPA 之所以「没有云端功能」，不是因为算法缺，而是这条业务入口
//  从来没被接上 —— 只有出码，没有控车。
//
//  === 链路（逐条 smali 核对）===
//
//  1) WatchCloud.command(type, params)
//       type   ← CMD_TYPE[action]，14 项，例如 lock → "LOCKDOOR"
//       params ← 空调等参数，无参数时用 ZERO_PARAMS
//
//  2) WatchCloud$command$2 → WatchApiClient.remoteControl(
//         vin, tboxVersion, requestSerial, autoType,
//         commandPwd, commandType, controlParamsMap, version, deviceType)
//     内层 10 个字段（顺序即 smali 里的插入顺序）：
//         vin, tboxVersion, requestSerial, autoType, commandPwd,
//         commandType, controlParamsMap, source="watch", version, deviceType
//
//  3) WatchApiClient.loginBody(map) → bodyParams(map, signToken ?: watchImei,
//     encryToken ?: "", switch1 = true, switch2 = false)
//       · WatchPy.value(inner)              → compact JSON
//       · WatchCipher.aes256CbcEncryptBase64Key(json, encryToken)
//             AES-256-CBC，key = b64d(encryToken) 补齐/截断到 32 字节，
//             IV = ZERO16，输出**大写 hex**
//       · 外层 LinkedHashMap：encryData / reqTimestamp / watchImei
//       · 签名 map = 内层副本 + watchImei + reqTimestamp
//             （switch1=true 时再追加 identifierType / objective /
//               identifier / appChannel / vehicleBrand，值走 WatchPy.s）
//       · sign = WatchCipher.buildWatchSign(signMap, signToken ?: watchImei)
//             key 升序，跳过 key=="sign"，拼 "k=v&"，末尾追加
//             "password=<signKey>"，然后 **HMAC-SHA256**
//             （key = signKey 的 UTF-8 字节，输出大写 hex）
//
//  4) POST body = {"request": WatchChan.b(outerJson, "F", device, encryToken)}
//     Header: Content-Type: application/json; charset=utf-8
//             X-Request-id: android-<uuid>
//             User-Agent: okhttp/4.9.1
//
//  5) 结果轮询：watch/control/rc/remoteControlResult
//     内层 7 个字段：vin, tboxVersion, requestSerial, commandType,
//                   version, source="watch", deviceType="0"
//
//  === iOS 15 ===
//  URLSession + async/await 原生可用；加解密走 WatchChan（白盒 VM）。
//

import Foundation
import CommonCrypto
import BydCarKeyCrypto

// MARK: - 动作 → commandType

/// `WatchCloud.CMD_TYPE` 的完整 14 项，逐条对照 `<clinit>`。
///
/// 注意：这**不是**数字功能号。老版本我按 `BydCar.CONTROL_EXTRA` 猜过
/// 1005/1006 那套功能号，那是超级 App 服务端的编号，和手表通道无关。
/// 手表通道只认这些字符串。
public enum BydWatchCommandType: String, CaseIterable {
    case LOCKDOOR
    case OPENDOOR
    case OPENAIR
    case CLOSEAIR
    case FLASHLIGHTNOWHISTLE
    case FINDCAR
    case CLOSEWINDOW
    case DOWNWINDOW
    case RUNENGINENODRIVE
    case OPENTRUNK
    case CLOSETRUNK
    case BOOKINGAIR

    /// `WatchCloud.CMD_TYPE` 的 action 名 → commandType。
    ///
    /// 注意 `ac_off` 与 `off` 都指向 `CLOSEAIR`（smali 里 `off` 直接复用了
    /// v4 寄存器，值是 CLOSEAIR），这不是笔误。
    public static func fromAction(_ action: String) -> BydWatchCommandType? {
        switch action {
        case "lock": return .LOCKDOOR
        case "unlock": return .OPENDOOR
        case "ac_on": return .OPENAIR
        case "ac_off": return .CLOSEAIR
        case "off": return .CLOSEAIR
        case "flash": return .FLASHLIGHTNOWHISTLE
        case "find": return .FINDCAR
        case "windows": return .CLOSEWINDOW
        case "air_vent": return .DOWNWINDOW
        case "start": return .RUNENGINENODRIVE
        case "trunk_open": return .OPENTRUNK
        case "trunk_close": return .CLOSETRUNK
        case "booking_air": return .BOOKINGAIR
        default: return nil
        }
    }

    /// 从 App 的 `BydKeyCodes.Action` 映射。
    public static func from(_ a: BydKeyCodes.Action) -> BydWatchCommandType? {
        switch a {
        case .lock: return .LOCKDOOR
        case .unlock: return .OPENDOOR
        case .acOn: return .OPENAIR
        case .acOff: return .CLOSEAIR
        case .stall: return .CLOSEAIR
        case .flashLight: return .FLASHLIGHTNOWHISTLE
        case .searchAuto: return .FINDCAR
        case .windowClose: return .CLOSEWINDOW
        case .startEngine: return .RUNENGINENODRIVE
        case .trunk, .openRearDoor: return .OPENTRUNK
        case .closeRearDoor: return .CLOSETRUNK
        }
    }

    /// 是否需要有车主 PIN（`commandPwd`）才能下发。
    ///
    /// Android 侧对 `verifyControlPassword` 回 240 的处理是「不阻断，
    /// 仍用真 PIN 的 md5 下发，由云端在 remoteControl 时判定」，
    /// 所以这里只区分「要不要带 PIN」，不做本地拦截。
    public var needsPin: Bool {
        switch self {
        case .LOCKDOOR, .OPENDOOR, .OPENTRUNK, .CLOSETRUNK,
             .RUNENGINENODRIVE, .CLOSEWINDOW:
            return true
        default:
            return false
        }
    }
}

// MARK: - 会话

/// 手表通道的会话材料。字段名对齐 `WatchApiClient` 的成员。
public struct BydWatchSession: Equatable {
    /// 手表设备标识（服务端按它认设备）。
    public var watchImei: String
    /// 请求体加密 key 的原文（Base64）。缺了直接 216。
    public var encryToken: String
    /// 签名盐。为空时退化成用 `watchImei` 当盐（smali 的 `?:` 语义）。
    public var signToken: String
    /// 车辆 VIN。
    public var vin: String
    /// 车型串，例如「秦L DM-i」。
    public var autoType: String
    /// tbox 版本，通常 "3"。
    public var tboxVersion: String
    /// 客户端内部版本号，通常 "580"。
    public var version: String
    /// 标识类型（"0" / "2"）。
    public var identifierType: String
    /// `objective`，通常就是 VIN。
    public var objective: String
    /// `identifier`。
    public var identifier: String
    /// 渠道号。
    public var appChannel: String
    /// 品牌号。
    public var vehicleBrand: String

    public init(watchImei: String, encryToken: String, signToken: String,
                vin: String, autoType: String = "",
                tboxVersion: String = "3", version: String = "580",
                identifierType: String = "0", objective: String = "",
                identifier: String = "", appChannel: String = "99",
                vehicleBrand: String = "1") {
        self.watchImei = watchImei
        self.encryToken = encryToken
        self.signToken = signToken
        self.vin = vin
        self.autoType = autoType
        self.tboxVersion = tboxVersion
        self.version = version
        self.identifierType = identifierType
        self.objective = objective.isEmpty ? vin : objective
        self.identifier = identifier
        self.appChannel = appChannel
        self.vehicleBrand = vehicleBrand
    }

    /// 签名盐：`signToken` 优先，空则用 `watchImei`。
    /// 对应 smali `loginBody` 里的 `signToken ?: watchImei`。
    public var effectiveSignKey: String {
        signToken.isEmpty ? watchImei : signToken
    }

    public var usable: Bool {
        !watchImei.isEmpty && !encryToken.isEmpty && !vin.isEmpty
    }
}

// MARK: - 错误

public enum BydWatchCtrlError: Error, CustomStringConvertible {
    case noSession(String)
    case crypto(String)
    case network(String)
    case http(Int)
    case server(code: String, message: String)
    case badResponse(String)

    public var description: String {
        switch self {
        case .noSession(let s): return "云端会话不完整：\(s)"
        case .crypto(let s): return "加解密失败：\(s)"
        case .network(let s): return "网络失败：\(s)"
        case .http(let c): return "HTTP \(c)"
        case .server(let c, let m): return "云端拒绝 code=\(c) \(m)"
        case .badResponse(let s): return "响应异常：\(s)"
        }
    }
}

// MARK: - 客户端

public final class BydWatchCloudControl {

    public static let host = "https://dilinkwatchapp-cn.byd.auto/"
    public static let pathControl = "watch/control/rc/remoteControl"
    public static let pathResult = "watch/control/rc/remoteControlResult"

    public var session: BydWatchSession
    /// `WatchChan.b(msg, prefix, device, time)` 的 **device** 参数。
    ///
    /// ★ 恒为 `nil`，这是刻意的。
    ///
    /// smali 里 `WatchApiClient` 的合成构造把第 5 个参数（device）默认成
    /// `const/4 v10, 0` ⇒ **null**：`WatchCloud` 造 client 时传的也是
    /// `const/4 v8, 0`。`wrapDevice` 里 `if-eqz v7` 直接跳过 `putAll`，
    /// 所以实际参与包装的只有 `WatchChan.DEVICE_DEFAULT` 那 6 个键。
    ///
    /// 往这里塞 `deviceType` / `osType` / `appVersion` 之类的"更像 iOS"的键，
    /// 会让 wrapDevice 多追加几个字段，`checkcode` 随之全变 ⇒ 服务端回 216。
    /// 保持 nil，让 Crypto 层用纯 DEVICE_DEFAULT。
    public var device: [String: String]?
    /// 与服务端的时间偏移（毫秒）。
    public var timeBaseMs: Int64

    private let urlSession: URLSession

    public init(session: BydWatchSession,
                device: [String: String]? = nil,
                timeBaseMs: Int64 = 0) {
        self.session = session
        self.device = device
        self.timeBaseMs = timeBaseMs
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 25
        self.urlSession = URLSession(configuration: cfg)
    }

    /// `WatchApiClient.device` 的等价默认值 —— **空**。
    ///
    /// 保留这个方法只为兼容旧调用点，语义是"不覆盖任何画像字段"。
    /// 真实字段由 `WatchChan.DEVICE_DEFAULT` 提供。
    public static func defaultDevice() -> [String: String] { [:] }

    // MARK: 组内层

    /// 构造 `remoteControl` 的内层 10 字段（顺序不重要，签名会排序）。
    func innerControl(commandType: String,
                      serial: String,
                      commandPwd: String,
                      params: String) -> [String: String] {
        [
            "vin": session.vin,
            "tboxVersion": session.tboxVersion,
            "requestSerial": serial,
            "autoType": session.autoType,
            "commandPwd": commandPwd,
            "commandType": commandType,
            "controlParamsMap": params,
            "source": "watch",
            "version": session.version,
            "deviceType": "0",
        ]
    }

    /// 构造 `remoteControlResult` 的内层 7 字段。
    func innerResult(commandType: String, serial: String) -> [String: String] {
        [
            "vin": session.vin,
            "tboxVersion": session.tboxVersion,
            "requestSerial": serial,
            "commandType": commandType,
            "version": session.version,
            "source": "watch",
            "deviceType": "0",
        ]
    }

    // MARK: 组外层（bodyParams 等价）

    /// `WatchApiClient.bodyParams(map, signKey, encryToken, true, false)`。
    ///
    /// 返回**待发送的 JSON 字符串**（outer 的 compact 形式）。
    public func bodyParams(inner: [String: String]) throws -> String {
        let signKey = session.effectiveSignKey
        let encKey = session.encryToken

        // 1) 内层 → compact JSON
        let plain = Self.compactJSON(inner)

        // 2) AES-256-CBC / 零 IV / 大写 hex
        let encryData = try Self.aes256CbcHex(plain: plain, keyB64: encKey)

        // 3) reqTimestamp = now + timeBase
        let ts = String(Int64(Date().timeIntervalSince1970 * 1000) + timeBaseMs)

        // 4) 外层：LinkedHashMap 顺序 = encryData, reqTimestamp, watchImei
        var outer: [(String, String)] = []
        outer.append(("encryData", encryData))
        outer.append(("reqTimestamp", ts))
        outer.append(("watchImei", session.watchImei))

        // 5) 签名 map = 内层副本 + watchImei + reqTimestamp
        //    + identifierType/objective/identifier/appChannel/vehicleBrand
        var signMap = inner
        signMap["watchImei"] = session.watchImei
        signMap["reqTimestamp"] = ts
        signMap["identifierType"] = session.identifierType
        signMap["objective"] = session.objective
        signMap["identifier"] = session.identifier
        signMap["appChannel"] = session.appChannel
        signMap["vehicleBrand"] = session.vehicleBrand

        // 6) sign
        let sign = Self.buildWatchSign(signMap, signKey: signKey)
        outer.append(("sign", sign))

        // 7) 追加身份字段（signMap 里除内层外的那些，非空才带）
        for k in ["identifier", "identifierType", "objective",
                  "vehicleBrand", "appChannel"] {
            if let v = signMap[k], !v.isEmpty {
                outer.append((k, v))
            }
        }

        return Self.jsonObjectLiteral(outer)
    }

    // MARK: 签名

    /// `WatchCipher.buildWatchSign(params, signKey)`。
    ///
    /// 步骤（逐条 smali）：
    /// 1. `keySet()` → `i2/k.Y` 排序（升序）
    /// 2. 跳过 `key == "sign"` 的项
    /// 3. 每项拼 `key` + `'='` + `value` + `'&'`
    /// 4. 末尾追加 `"password="` + signKey
    /// 5. 对整串做 **HMAC-SHA256**，key = signKey 的 UTF-8 字节
    /// 6. 输出**大写** hex
    public static func buildWatchSign(_ params: [String: String],
                                      signKey: String) -> String {
        var sb = ""
        for k in params.keys.sorted() {
            if k == "sign" { continue }
            sb += k + "=" + (params[k] ?? "") + "&"
        }
        sb += "password=" + signKey
        return hmacSha256Hex(text: sb, key: signKey)
    }

    // MARK: 加密

    /// `WatchCipher.aes256CbcEncryptBase64Key(plain, keyB64)`。
    ///
    /// `key32(b64)`：Base64 解码后**取前 32 字节，不足则右侧补 0**。
    /// IV = 16 个 0 字节。输出大写 hex（`bytesToHexUpper`）。
    public static func aes256CbcHex(plain: String, keyB64: String) throws -> String {
        guard let rawKey = Data(base64Encoded: keyB64) else {
            throw BydWatchCtrlError.crypto("encryToken 不是合法 base64")
        }
        var key = [UInt8](rawKey)
        if key.count >= 32 {
            key = Array(key[0..<32])
        } else {
            key += [UInt8](repeating: 0, count: 32 - key.count)
        }
        let iv = [UInt8](repeating: 0, count: 16)
        let data = Array(plain.utf8)
        guard let ct = aesCBCEncryptGeneric(data, key: key, iv: iv) else {
            throw BydWatchCtrlError.crypto("AES-256-CBC 加密失败")
        }
        return ct.map { String(format: "%02X", $0) }.joined()
    }

    // MARK: 发请求

    /// 发一个已组好的 body（内层字典），返回解包后的字典。
    public func post(path: String,
                     inner: [String: String]) async throws -> [String: Any] {
        let outer = try bodyParams(inner: inner)

        // WatchChan.b(body, "F", device, encryToken)
        // 服务端只认这条通道：in0 → 白盒 CBC → out0 → base64，前缀 "F"。
        let reqStr: String
        do {
            // smali: WatchChan.b(body, "F", device /*null*/, time /*null*/)
        // time 为 null ⇒ wrapDevice 内部用本机毫秒填 serviceTime
        reqStr = try WatchChan.encrypt(outer, prefix: "F",
                                       device: device,
                                       serviceTime: nil)
        } catch {
            throw BydWatchCtrlError.crypto("\(error)")
        }
        let body = Self.jsonObjectLiteral([("request", reqStr)])

        guard let url = URL(string: Self.host + path) else {
            throw BydWatchCtrlError.network("非法地址")
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.httpBody = Data(body.utf8)
        req.setValue("application/json; charset=utf-8",
                     forHTTPHeaderField: "Content-Type")
        req.setValue("android-" + UUID().uuidString,
                     forHTTPHeaderField: "X-Request-id")
        req.setValue("okhttp/4.9.1", forHTTPHeaderField: "User-Agent")
        // 注意：Android 的 `post` 只设这三个头，**没有** token 头。
        // 身份全在加密体里的 watchImei + 签名字段，多加头反而可能被网关拒。

        let data: Data
        let resp: URLResponse
        do {
            (data, resp) = try await urlSession.data(for: req)
        } catch {
            throw BydWatchCtrlError.network(error.localizedDescription)
        }
        guard let http = resp as? HTTPURLResponse else {
            throw BydWatchCtrlError.badResponse("非 HTTP")
        }
        guard (200..<300).contains(http.statusCode) else {
            throw BydWatchCtrlError.http(http.statusCode)
        }
        guard let text = String(data: data, encoding: .utf8), !text.isEmpty else {
            throw BydWatchCtrlError.badResponse("空响应")
        }

        // `unwrap(String)`：先 safeJson 拿最外层
        var outerObj: [String: Any] = [:]
        if let o = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] {
            outerObj = o
        } else {
            // safeJson 失败时 Android 造 `{code:"bad_json", message:...}`，
            // 随后被业务码检查拦下。这里等价处理。
            throw BydWatchCtrlError.badResponse(String(text.prefix(200)))
        }

        // 业务码检查在**解外包之前**：外层 code 非空且不是 "0" 直接失败。
        let outerCode = (outerObj["code"]).map { String(describing: $0) } ?? ""
        let codeBad = !outerCode.isEmpty && outerCode != "0"

        // firstStr(["respondData","response"])
        let cipher = (outerObj["respondData"] as? String)
            ?? (outerObj["response"] as? String)
            ?? ""

        if codeBad {
            throw BydWatchCtrlError.server(
                code: outerCode,
                message: (outerObj["message"] as? String) ?? "")
        }
        // 没给密文就没得解，原样返回
        if cipher.isEmpty { return outerObj }

        // WatchChan.c(cipher) —— 按首字符选密钥（S → 1 号，其余 → 0 号）
        let clear: String
        do {
            clear = try WatchChan.decrypt(cipher)
        } catch {
            throw BydWatchCtrlError.crypto("解外层失败：\(error)")
        }
        guard let parsed = try? JSONSerialization.jsonObject(
                with: Data(clear.utf8)) as? [String: Any] else {
            // Android 这里返回原 outerObj（解不开就放弃），不抛错
            return outerObj
        }

        // 解出来的对象里若还有 respondData/response，取出来（不再二次解密）
        if let inner = (parsed["respondData"] as? String)
                        ?? (parsed["response"] as? String) {
            if !inner.isEmpty {
                var out = parsed
                out["respondData"] = inner
                return out
            }
        }
        return parsed
    }

    // MARK: 业务入口

    /// 下发一条控车指令并轮询结果。
    ///
    /// - Parameters:
    ///   - command: `CMD_TYPE` 里的 commandType
    ///   - commandPwd: 已 md5 的车主 PIN；不需要 PIN 的动作传空串
    ///   - params: 空调等参数 JSON；默认用 `ZERO_PARAMS` 的等价物
    public func command(_ command: BydWatchCommandType,
                        commandPwd: String = "",
                        params: String? = nil,
                        poll: Bool = true) async throws -> [String: Any] {

        guard session.usable else {
            throw BydWatchCtrlError.noSession(
                "watchImei / encryToken / vin 不齐")
        }

        let serial = Self.freshSerial()
        let p = params ?? Self.zeroParams
        let inner = innerControl(commandType: command.rawValue,
                                 serial: serial,
                                 commandPwd: commandPwd,
                                 params: p)
        let accepted = try await post(path: Self.pathControl, inner: inner)
        if !poll { return accepted }

        // 轮询结果：先快后慢，最多 6 次
        let delays: [UInt64] = [1_000, 800, 800, 800, 800, 800]
        let resInner = innerResult(commandType: command.rawValue, serial: serial)
        var last = accepted
        for (i, ms) in delays.enumerated() {
            try await Task.sleep(nanoseconds: ms * 1_000_000)
            do {
                last = try await post(path: Self.pathResult, inner: resInner)
            } catch {
                if i == delays.count - 1 { throw error }
                continue
            }
            if let s = last["controlState"] as? String, !s.isEmpty { return last }
            if let n = last["controlState"] as? Int, n != 0 { return last }
        }
        return last
    }

    // MARK: 工具

    /// 把云端结果压成一行可读摘要（界面日志用）。
    ///
    /// 云端 `remoteControlResult` 的成功标志不是一个固定字段：
    /// 有的车型给 `controlState`，有的只给 `result` / `status`。
    /// 这里按优先级找第一个非空的值，找不到就把整个结果截断展示。
    public static func briefResult(_ r: [String: Any]) -> String {
        for k in ["controlState", "result", "status", "code", "message"] {
            if let v = r[k] {
                let s = String(describing: v)
                if !s.isEmpty && s != "0" { return "\(k)=\(s)" }
            }
        }
        if let raw = r["_raw"] as? String {
            return String(raw.prefix(120))
        }
        let keys = r.keys.sorted().joined(separator: ",")
        return keys.isEmpty ? "（空）" : "(\(keys))"
    }

    /// `WatchCloud.ZERO_PARAMS` —— 17 个空调参数全 0 的 JSON。
    public static let zeroParams: String = {
        let keys = ["acSwitch", "airControl", "airDefrost", "airFastTempDown",
                    "airFastTempUp", "airVentilate", "circleMode",
                    "copilotSettingTemp", "copilotVentilation", "defrost",
                    "mainSettingTemp", "mainVentilation", "remoteMode",
                    "timeSpan", "ventilate", "windLevel", "windMode"]
        return jsonObjectLiteral(keys.map { ($0, "0") })
    }()

    /// `WatchCloud.freshSerial()` —— 只要不重复即可。
    static func freshSerial() -> String {
        let ms = Int64(Date().timeIntervalSince1970 * 1000)
        let r = Int.random(in: 100_000...999_999)
        return String(ms) + String(r)
    }

    /// compact JSON —— key 顺序保持传入顺序（服务端不校验外层顺序，
    /// 但内层加密要求两端字节一致，所以用固定顺序而非字典遍历）。
    static func jsonObjectLiteral(_ pairs: [(String, String)]) -> String {
        var s = "{"
        for (i, p) in pairs.enumerated() {
            if i > 0 { s += "," }
            s += "\"" + escape(p.0) + "\":\"" + escape(p.1) + "\""
        }
        return s + "}"
    }

    /// 字典 → 升序 compact JSON（内层用）。
    static func compactJSON(_ m: [String: String]) -> String {
        jsonObjectLiteral(m.keys.sorted().map { ($0, m[$0] ?? "") })
    }

    static func escape(_ s: String) -> String {
        var out = ""
        out.reserveCapacity(s.count + 8)
        for u in s.unicodeScalars {
            switch u {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if u.value < 0x20 {
                    out += String(format: "\\u%04x", u.value)
                } else {
                    out.unicodeScalars.append(u)
                }
            }
        }
        return out
    }
}

// MARK: - 底层：HMAC-SHA256 / AES-CBC

/// HMAC-SHA256，输出大写 hex。对应 `WatchCipher.hmacSha256Hex`。
func hmacSha256Hex(text: String, key: String) -> String {
    let k = Array(key.utf8)
    let t = Array(text.utf8)
    var out = [UInt8](repeating: 0, count: 32)
    k.withUnsafeBufferPointer { kb in
        t.withUnsafeBufferPointer { tb in
            CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA256),
                   kb.baseAddress, k.count,
                   tb.baseAddress, t.count,
                   &out)
        }
    }
    return out.map { String(format: "%02X", $0) }.joined()
}

/// 通用 AES-CBC + PKCS7（密钥长度由 `key` 决定：16/24/32）。
/// `WatchCipher.aes256CbcEncryptBase64Key` 用的是 32 字节。
func aesCBCEncryptGeneric(_ plain: [UInt8], key: [UInt8], iv: [UInt8]) -> [UInt8]? {
    let outLen = plain.count + kCCBlockSizeAES128
    var out = [UInt8](repeating: 0, count: outLen)
    var moved = 0
    let st = key.withUnsafeBytes { kb in
        iv.withUnsafeBytes { ib in
            plain.withUnsafeBytes { pb in
                CCCrypt(CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionPKCS7Padding),
                        kb.baseAddress, key.count,
                        ib.baseAddress,
                        pb.baseAddress, plain.count,
                        &out, outLen, &moved)
            }
        }
    }
    guard st == kCCSuccess else { return nil }
    return Array(out[0..<moved])
}
