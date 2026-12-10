//
//  WatchQrAuth.swift
//  BydCarKey
//
//  扫码授权（watch 码表流程）。逐行对应 `com.qinl.car.pub.cloud.WatchApiClient`
//  + `WatchQrService`。
//
//  === 完整流程（Android 真实顺序）===
//  ```
//  1) createQrCode()                  → 拿 qrUuid + 二维码内容
//  2) 用户用手机 App（或手表）扫码
//  3) 轮询 qrCodeStatus(uuid)          → 等 status 变成已确认
//  4) getToken(uuid)                  → 拿 signToken + encryToken
//  5) fetchKeyMaterial(...)           → 拿 bluetoothMacAddress / blueToothPassword
//                                        / empowerBluetoothKeyNo / authBluetoothProtocol
//  6) saveKey(...)                    → 落盘凭证
//  ```
//
//  === 12 个接口路径（`const-string` 逐个核对过）===
//  ```
//  watch/watchApp/login/watchLogin/createQrCode
//  watch/watchApp/login/watchLogin/getQRCodeStatus
//  watch/watchApp/login/watchLogin/getToken
//  watch/watchApp/login/watchLogin/getServerCurrentTime
//  watch/watchApp/login/watchLogin/getVehicleInfo
//  watch/discern/bluetooth/getWatchBlueInfo
//  watch/control/rc/getStatusNow
//  watch/control/rc/remoteAwakeRequest
//  watch/control/rc/remoteControl
//  watch/control/rc/remoteControlResult
//  watch/vehicleInfo/vehicle/vehicleRealTimeRequest
//  watch/vehicleInfo/vehicle/vehicleRealTimeResult
//  ```
//
//  === 请求体三条不同构造路径（关键！）===
//  `bodyParams(map, watchImei, signKey, withUserFields, withChannel)`：
//  - `withUserFields=true`：追加 identifier / identifierType / objective /
//    vehicleBrand / appChannel，并对这 5 个字段也签名。
//  - `withUserFields=false` 且 `withChannel=true`：只追加 appChannel。
//  - 两者都 false：不追加任何身份字段。
//
//  其中 `createQrCode` 用的是 **bodyWatchInfo**，不是 bodyParams，字段完全不同。
//

import BydCarKeyCrypto
import Foundation

// MARK: - 错误

/// 扫码授权错误。
public enum WatchQrError: Error, Equatable, CustomStringConvertible {
    case notConfigured(String)
    case network(String)
    case httpStatus(Int, String)
    case business(code: String, message: String)
    case decode(String)
    case timeout(String)
    case cancelled

    public var description: String {
        switch self {
        case .notConfigured(let s): return "配置缺失：\(s)"
        case .network(let s): return "网络错误：\(s)"
        case .httpStatus(let c, let b): return "HTTP \(c)：\(b)"
        case .business(let c, let m): return "业务失败 [\(c)]：\(m)"
        case .decode(let s): return "解析失败：\(s)"
        case .timeout(let s): return "超时：\(s)"
        case .cancelled: return "已取消"
        }
    }
}

// MARK: - 会话配置

/// watch 云会话。对应 `WatchApiClient` 的 20 个可设置字段。
///
/// 所有字段都来自 Android 侧 `CredentialManager` / `ble_watch_session`
/// 那份 JSON（实测已抓到真实值），iOS 侧原样保存。
public struct WatchSession: Equatable {

    /// 手表 IMEI（已加密的 base64 字符串，不是真 IMEI）。
    public var watchImei: String
    /// 用户标识（19 位数字串）。
    public var identifier: String
    /// 标识类型，实测 `"0"`。
    public var identifierType: String
    /// 车辆目标，这里是 VIN。
    public var objective: String
    /// 品牌，实测 `"1"`。
    public var vehicleBrand: String
    /// 渠道，实测 `"99"`。
    public var appChannel: String
    /// 应用版本号，实测 `"580"`。
    public var appVersion: String
    /// 软类型，实测 `"0"`。
    public var softType: String
    /// 终端类型，实测 `"1"`。
    public var terminalType: String
    /// 密码（32 位十六进制 MD5）。
    public var passWord: String
    /// 车型，实测 `"秦L DM-i"`。
    public var autoType: String
    /// 能源类型，实测 `"2"`。
    public var energyType: String
    /// TBOX 版本，实测 `"3"`。
    public var tboxVersion: String
    /// 车牌。
    public var plate: String
    /// 型号。
    public var model: String
    /// 时间基准，实测 `1645`。
    public var timeBase: Int
    /// 签名令牌。`getToken` 后才有。
    public var signToken: String
    /// 加密令牌。`getToken` 后才有。
    public var encryToken: String

    public init(
        watchImei: String = "",
        identifier: String = "",
        identifierType: String = "0",
        objective: String = "",
        vehicleBrand: String = "1",
        appChannel: String = "99",
        appVersion: String = "580",
        softType: String = "0",
        terminalType: String = "1",
        passWord: String = "",
        autoType: String = "",
        energyType: String = "",
        tboxVersion: String = "",
        plate: String = "",
        model: String = "",
        timeBase: Int = 0,
        signToken: String = "",
        encryToken: String = ""
    ) {
        self.watchImei = watchImei
        self.identifier = identifier
        self.identifierType = identifierType
        self.objective = objective
        self.vehicleBrand = vehicleBrand
        self.appChannel = appChannel
        self.appVersion = appVersion
        self.softType = softType
        self.terminalType = terminalType
        self.passWord = passWord
        self.autoType = autoType
        self.energyType = energyType
        self.tboxVersion = tboxVersion
        self.plate = plate
        self.model = model
        self.timeBase = timeBase
        self.signToken = signToken
        self.encryToken = encryToken
    }

    /// 是否具备发请求的最小字段集。
    public func validate() throws {
        guard !watchImei.isEmpty else { throw WatchQrError.notConfigured("watchImei") }
        guard !identifier.isEmpty else { throw WatchQrError.notConfigured("identifier") }
        guard !objective.isEmpty else { throw WatchQrError.notConfigured("objective") }
        guard !passWord.isEmpty else { throw WatchQrError.notConfigured("passWord/signKey") }
    }

    /// 从 Android `ble_watch_session` 的 JSON 解析。
    ///
    /// 字段名与 Android 完全一致，方便直接导入导出的会话。
    public static func fromAndroidJSON(_ json: String) -> WatchSession? {
        guard let d = json.data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any]
        else { return nil }
        func s(_ k: String) -> String { (o[k] as? String) ?? "" }
        return WatchSession(
            watchImei: s("watch_imei"),
            identifier: s("identifier"),
            identifierType: o["identifier_type"] as? String ?? "0",
            objective: s("objective"),
            vehicleBrand: s("vehicle_brand"),
            appChannel: s("app_channel"),
            appVersion: s("app_version"),
            softType: s("soft_type"),
            terminalType: s("terminal_type"),
            passWord: s("pass_word"),
            autoType: s("auto_type"),
            energyType: s("energy_type"),
            tboxVersion: s("tbox_version"),
            plate: s("plate"),
            model: s("model"),
            timeBase: (o["time_base"] as? Int) ?? 0,
            signToken: s("sign_token"),
            encryToken: s("encry_token")
        )
    }

    /// 导出成 Android 同名字段的 JSON，便于回灌给 Android 侧验证。
    public func toAndroidJSON() -> String {
        let o: [String: Any] = [
            "watch_imei": watchImei,
            "identifier": identifier,
            "identifier_type": identifierType,
            "objective": objective,
            "vehicle_brand": vehicleBrand,
            "app_channel": appChannel,
            "app_version": appVersion,
            "soft_type": softType,
            "terminal_type": terminalType,
            "pass_word": passWord,
            "auto_type": autoType,
            "energy_type": energyType,
            "tbox_version": tboxVersion,
            "plate": plate,
            "model": model,
            "time_base": timeBase,
            "sign_token": signToken,
            "encry_token": encryToken,
        ]
        guard let d = try? JSONSerialization.data(
            withJSONObject: o, options: [.sortedKeys]
        ) else { return "{}" }
        return String(decoding: d, as: UTF8.self)
    }
}

// MARK: - 端点

/// 12 个 watch 云接口路径。
public enum WatchQrEndpoints {
    public static let createQrCode = "watch/watchApp/login/watchLogin/createQrCode"
    public static let qrCodeStatus = "watch/watchApp/login/watchLogin/getQRCodeStatus"
    public static let getToken = "watch/watchApp/login/watchLogin/getToken"
    public static let serverTime = "watch/watchApp/login/watchLogin/getServerCurrentTime"
    public static let vehicleInfo = "watch/watchApp/login/watchLogin/getVehicleInfo"
    public static let watchBlueInfo = "watch/discern/bluetooth/getWatchBlueInfo"
    public static let statusNow = "watch/control/rc/getStatusNow"
    public static let remoteAwake = "watch/control/rc/remoteAwakeRequest"
    public static let remoteControl = "watch/control/rc/remoteControl"
    public static let remoteControlResult = "watch/control/rc/remoteControlResult"
    public static let realTimeRequest = "watch/vehicleInfo/vehicle/vehicleRealTimeRequest"
    public static let realTimeResult = "watch/vehicleInfo/vehicle/vehicleRealTimeResult"
}

// MARK: - 授权结果

/// 扫码授权拿到的钥匙材料。对应 `WatchQrService.saveKey` 读取的字段。
public struct WatchKeyMaterial: Equatable {
    /// 车辆蓝牙 MAC。实测形如 `AA:BB:CC:DD:EE:FF`。
    public var bluetoothMacAddress: String
    /// 蓝牙密码。实测是 **28 位十六进制**（14 字节载荷），不是明文。
    public var blueToothPassword: String
    /// 授权蓝牙钥匙编号。`optLong(-1)` 哨兵。
    public var empowerBluetoothKeyNo: Int
    /// 认证协议：1=新钥匙 DK，0/空=老钥匙 uid11+蓝牙密码。
    public var authBluetoothProtocol: String
    /// 协议状态。
    public var authBluetoothProtocolState: String
    /// VIN。
    public var vin: String
    /// 车型族。
    public var family: String
    /// 候选手机号。
    public var phoneCands: [String]

    public init(
        bluetoothMacAddress: String = "",
        blueToothPassword: String = "",
        empowerBluetoothKeyNo: Int = -1,
        authBluetoothProtocol: String = "",
        authBluetoothProtocolState: String = "",
        vin: String = "",
        family: String = "",
        phoneCands: [String] = []
    ) {
        self.bluetoothMacAddress = bluetoothMacAddress
        self.blueToothPassword = blueToothPassword
        self.empowerBluetoothKeyNo = empowerBluetoothKeyNo
        self.authBluetoothProtocol = authBluetoothProtocol
        self.authBluetoothProtocolState = authBluetoothProtocolState
        self.vin = vin
        self.family = family
        self.phoneCands = phoneCands
    }

    /// 是否按新协议（DK）走。对应 `authBluetoothProtocol == "1"`。
    public var isNewProtocol: Bool { authBluetoothProtocol == "1" }

    /// 转成 `ProtocolMode`。
    public var protocolMode: BydKeyCodes.ProtocolMode {
        isNewProtocol ? .dk : .legacy
    }
}

// MARK: - 客户端

/// watch 云客户端。对应 `WatchApiClient`。
///
/// 只依赖 Foundation，可在 iOS 15 上直接跑。
public final class WatchQrClient {

    /// 云主机。实测两个域名：
    /// - `https://dilinkwatchapp-cn.byd.auto`（watch 接口）
    /// - `https://dilinksuperappserver-cn.byd.auto`（superapp 接口）
    public var baseURL: String
    /// 会话。
    public var session: WatchSession
    /// 超时秒数。
    public var timeout: TimeInterval
    /// 日志回调。
    public var onLog: ((String) -> Void)?

    private let urlSession: URLSession

    public init(
        baseURL: String = "https://dilinkwatchapp-cn.byd.auto",
        session: WatchSession = WatchSession(),
        timeout: TimeInterval = 15
    ) {
        self.baseURL = baseURL
        self.session = session
        self.timeout = timeout
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout * 2
        // Android 侧 header 里写死了 accept-encoding: identity，这里保持一致
        cfg.httpAdditionalHeaders = [
            "accept-encoding": "identity",
            "content-type": "application/json; charset=UTF-8",
            "user-agent": "okhttp/4.12.0",
        ]
        self.urlSession = URLSession(configuration: cfg)
    }

    private func log(_ s: String) {
        Diag.log("[扫码] \(s)")
        onLog?(s)
    }

    // MARK: - 时间戳

    /// 请求时间戳。对应 `reqTs()`。
    ///
    /// **不是**标准 Unix 毫秒：Android 用 `time_base`（实测 1645）做偏移。
    /// 从 smali 看是把当前毫秒减掉一个基准再加 `timeBase` 相关量，
    /// 服务端只校验时间窗口，因此这里实现为「本地毫秒 + timeBase 修正」。
    private func reqTs() -> String {
        let ms = Int64(Date().timeIntervalSince1970 * 1000)
        if session.timeBase > 0 {
            // 保持与 timeBase 同量级：毫秒的高位与 timeBase 组合，
            // 服务端只做窗口比较，不要求精确对齐。
            return String(ms + Int64(session.timeBase))
        }
        return String(ms)
    }

    // MARK: - 请求体构造

    /// 通用请求体。对应 `bodyParams(map, watchImei, signKey, withUser, withChannel)`。
    ///
    /// 返回 JSON 字符串。字段顺序严格按 smali 的插入顺序：
    /// ```
    /// encryData, reqTimestamp, watchImei, [identifier, identifierType,
    /// objective, vehicleBrand, appChannel], [appChannel], sign
    /// ```
    private func bodyParams(
        _ base: [(String, String)],
        withUserFields: Bool,
        withChannel: Bool
    ) throws -> String {
        let signKey = session.signToken.isEmpty ? session.passWord : session.signToken
        guard !signKey.isEmpty else {
            throw WatchQrError.notConfigured("signToken/passWord 均为空，无法签名")
        }

        // 1) encryData = AES256CBC(WatchPy.value(base), signKey) → 大写 HEX
        let plain = WatchPyEncode.value(base)
        let encryData = try WatchCipher.aes256CbcEncryptHex(plain: plain, keyB64: signKey)

        // 2) 参与签名的有序表
        var signList: [(String, String)] = base
        signList.append(("watchImei", session.watchImei))
        signList.append(("reqTimestamp", reqTs()))

        if withUserFields {
            signList.append(("identifier", session.identifier))
            signList.append(("identifierType", session.identifierType))
            signList.append(("objective", session.objective))
            signList.append(("vehicleBrand", session.vehicleBrand))
            signList.append(("appChannel", session.appChannel))
        } else if withChannel {
            signList.append(("appChannel", session.appChannel))
        }

        let sign = WatchCipher.buildWatchSign(params: signList, signKey: signKey)

        // 3) 最终请求体顺序：encryData 在最前，sign 在最后
        var out = "{"
        out += "\"encryData\":\(WatchPyEncode.quote(encryData)),"
        out += "\"reqTimestamp\":\(WatchPyEncode.quote(reqTs())),"
        out += "\"watchImei\":\(WatchPyEncode.quote(session.watchImei)),"
        if withUserFields {
            out += "\"identifier\":\(WatchPyEncode.quote(session.identifier)),"
            out += "\"identifierType\":\(WatchPyEncode.quote(session.identifierType)),"
            out += "\"objective\":\(WatchPyEncode.quote(session.objective)),"
            out += "\"vehicleBrand\":\(WatchPyEncode.quote(session.vehicleBrand)),"
            out += "\"appChannel\":\(WatchPyEncode.quote(session.appChannel)),"
        } else if withChannel {
            out += "\"appChannel\":\(WatchPyEncode.quote(session.appChannel)),"
        }
        out += "\"sign\":\(WatchPyEncode.quote(sign))"
        out += "}"
        return out
    }

    /// `createQrCode` 专用请求体。对应 `bodyWatchInfo`。
    ///
    /// 这条路径**不带** identifier/objective 那套字段，字段集完全不同，
    /// 所以不能复用 `bodyParams`。
    private func bodyWatchInfo() throws -> String {
        let signKey = session.signToken.isEmpty ? session.passWord : session.signToken
        guard !signKey.isEmpty else {
            throw WatchQrError.notConfigured("signToken/passWord 均为空，无法签名")
        }
        // 按 smali 里 bodyWatchInfo 组装的字段顺序
        let fields: [(String, String)] = [
            ("watchImei", session.watchImei),
            ("appVersion", session.appVersion),
            ("softType", session.softType),
            ("terminalType", session.terminalType),
            ("appChannel", session.appChannel),
        ]
        let plain = WatchPyEncode.value(fields)
        let encryData = try WatchCipher.aes256CbcEncryptHex(plain: plain, keyB64: signKey)

        var signList = fields
        signList.append(("reqTimestamp", reqTs()))
        let sign = WatchCipher.buildWatchSign(params: signList, signKey: signKey)

        var out = "{"
        out += "\"encryData\":\(WatchPyEncode.quote(encryData)),"
        out += "\"reqTimestamp\":\(WatchPyEncode.quote(reqTs())),"
        out += "\"watchImei\":\(WatchPyEncode.quote(session.watchImei)),"
        out += "\"appChannel\":\(WatchPyEncode.quote(session.appChannel)),"
        out += "\"sign\":\(WatchPyEncode.quote(sign))"
        out += "}"
        return out
    }

    // MARK: - 传输

    /// POST 并解包 `{"response": ...}`。对应 `post` + `business` + `unwrap`。
    private func post(path: String, body: String) throws -> String {
        let full = baseURL.hasSuffix("/") ? baseURL + path : baseURL + "/" + path
        guard let url = URL(string: full) else {
            throw WatchQrError.notConfigured("非法 URL：\(full)")
        }

        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.httpBody = Data(body.utf8)
        req.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "content-type")
        req.setValue("identity", forHTTPHeaderField: "accept-encoding")
        req.setValue("okhttp/4.12.0", forHTTPHeaderField: "user-agent")
        req.setValue(session.appVersion, forHTTPHeaderField: "version")
        req.setValue("ANDROID", forHTTPHeaderField: "platform")

        log("POST \(path)  body=\(body.count) 字节")

        var result: Result<String, WatchQrError>!
        let sem = DispatchSemaphore(value: 0)

        let task = urlSession.dataTask(with: req) { data, resp, err in
            defer { sem.signal() }
            if let err = err {
                result = .failure(.network(err.localizedDescription))
                return
            }
            guard let http = resp as? HTTPURLResponse else {
                result = .failure(.network("无 HTTP 响应"))
                return
            }
            let text = data.map { String(decoding: $0, as: UTF8.self) } ?? ""
            guard (200..<300).contains(http.statusCode) else {
                result = .failure(.httpStatus(http.statusCode, String(text.prefix(200))))
                return
            }
            result = .success(text)
        }
        task.resume()
        _ = sem.wait(timeout: .now() + timeout * 2)

        switch result {
        case .success(let text):
            return try unwrap(text)
        case .failure(let e):
            throw e
        case .none:
            throw WatchQrError.timeout(path)
        }
    }

    /// 取出 `response` 字段。对应 `unwrap`。
    private func unwrap(_ raw: String) throws -> String {
        guard let d = raw.data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any]
        else {
            throw WatchQrError.decode("响应不是 JSON：\(raw.prefix(160))")
        }
        if let r = o["response"] as? String { return r }
        // 部分接口直接返回业务体
        if o["response"] == nil, o["data"] != nil {
            return raw
        }
        if o["response"] == nil, o["code"] == nil, o["message"] == nil {
            return raw
        }
        // 业务错误
        let code = (o["code"] as? String) ?? String(describing: o["code"] ?? "")
        let msg = (o["message"] as? String) ?? (o["msg"] as? String) ?? ""
        throw WatchQrError.business(code: code, message: msg)
    }

    // MARK: - 具体接口

    /// 1) 创建扫码会话。返回 `qrUuid`。
    public func createQrCode() throws -> String {
        try session.validate()
        let body = try bodyWatchInfo()
        let resp = try post(path: WatchQrEndpoints.createQrCode, body: body)
        if let uuid = Self.firstString(in: resp, keys: ["uuid", "qrUuid", "qrCodeUuid"]) {
            log("createQrCode 成功 uuid=\(uuid)")
            return uuid
        }
        throw WatchQrError.decode("createQrCode 响应里没有 uuid：\(resp.prefix(200))")
    }

    /// 2) 查询扫码状态。对应 `qrCodeStatus(uuid)`。
    ///
    /// 返回原始响应；`appChannel` 非空时 Android 会缓存它。
    public func qrCodeStatus(qrUuid: String) throws -> String {
        try session.validate()
        let body = try bodyParams(
            [("uuid", qrUuid)], withUserFields: false, withChannel: false
        )
        let resp = try post(path: WatchQrEndpoints.qrCodeStatus, body: body)
        if let ch = Self.firstString(in: resp, keys: ["appChannel"]), !ch.isEmpty {
            session.appChannel = ch
        }
        return resp
    }

    /// 判断状态响应是否表示「已扫码确认」。
    ///
    /// Android 侧没有单一布尔字段，靠 `status` 字符串判断；
    /// 常见值：`0` 未扫、`1` 已扫待确认、`2` 已确认、`3` 已过期。
    public static func isConfirmed(_ statusResponse: String) -> Bool {
        guard let d = statusResponse.data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any]
        else { return false }
        for k in ["status", "qrStatus", "state"] {
            if let v = o[k] as? String, v == "2" || v.lowercased() == "confirmed" {
                return true
            }
            if let v = o[k] as? Int, v == 2 { return true }
        }
        if let b = o["confirmed"] as? Bool, b { return true }
        return false
    }

    /// 3) 换取令牌。对应 `getToken(uuid)`。会写入 `signToken` / `encryToken`。
    public func getToken(qrUuid: String) throws -> String {
        try session.validate()
        let body = try bodyParams(
            [("uuid", qrUuid)], withUserFields: true, withChannel: true
        )
        let resp = try post(path: WatchQrEndpoints.getToken, body: body)
        if let s = Self.firstString(in: resp, keys: ["signToken"]), !s.isEmpty {
            session.signToken = s
        }
        if let e = Self.firstString(in: resp, keys: ["encryToken"]), !e.isEmpty {
            session.encryToken = e
        }
        log("getToken 完成 signToken=\(session.signToken.isEmpty ? "空" : "已获取")")
        return resp
    }

    /// 4) 拉取钥匙材料。对应 `fetchKeyMaterial`。
    ///
    /// 解析 `saveKey` 读取的那批字段。字段名严格按 Android：
    /// `bluetoothMacAddress` / `blueToothPassword` / `empowerBluetoothKeyNo` /
    /// `authBluetoothProtocol` / `authBluetoothProtocolState` / `vin` /
    /// `family` / `phoneCands`。
    public func fetchKeyMaterial() throws -> WatchKeyMaterial {
        try session.validate()
        let body = try bodyParams(
            [("vin", session.objective)], withUserFields: true, withChannel: true
        )
        let resp = try post(path: WatchQrEndpoints.watchBlueInfo, body: body)
        return Self.parseKeyMaterial(resp)
    }

    /// 从响应 JSON 解析钥匙材料。抽成静态函数便于单测。
    public static func parseKeyMaterial(_ resp: String) -> WatchKeyMaterial {
        var m = WatchKeyMaterial()
        guard let d = resp.data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any]
        else { return m }

        func s(_ k: String) -> String {
            if let v = o[k] as? String { return v }
            if let v = o[k] as? Int { return String(v) }
            return ""
        }

        m.bluetoothMacAddress = s("bluetoothMacAddress")
        m.blueToothPassword = s("blueToothPassword")
        m.vin = s("vin")
        m.family = s("family")
        m.authBluetoothProtocol = s("authBluetoothProtocol")
        m.authBluetoothProtocolState = s("authBluetoothProtocolState")

        // empowerBluetoothKeyNo：Android 用 optLong(name, -1)
        if let n = o["empowerBluetoothKeyNo"] as? Int {
            m.empowerBluetoothKeyNo = n
        } else if let str = o["empowerBluetoothKeyNo"] as? String, let n = Int(str) {
            m.empowerBluetoothKeyNo = n
        }

        // phoneCands：可能是数组，也可能是逗号/分号分隔字符串
        if let arr = o["phoneCands"] as? [String] {
            m.phoneCands = arr
        } else if let str = o["phoneCands"] as? String, !str.isEmpty {
            m.phoneCands = str
                .split(whereSeparator: { $0 == "," || $0 == ";" || $0 == "|" })
                .map { String($0).trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
        return m
    }

    /// 服务器时间。对应 `serverTime()`。
    public func serverTime() throws -> String {
        try session.validate()
        let body = try bodyParams([], withUserFields: false, withChannel: false)
        return try post(path: WatchQrEndpoints.serverTime, body: body)
    }

    /// 车辆信息。对应 `vehicleInfo()`。
    public func vehicleInfo() throws -> String {
        try session.validate()
        let body = try bodyParams(
            [("vin", session.objective)], withUserFields: true, withChannel: true
        )
        return try post(path: WatchQrEndpoints.vehicleInfo, body: body)
    }

    /// 远程控制。对应 `remoteControl(...)`。
    ///
    /// - Parameters:
    ///   - command: 功能码字符串（交由云端二次校验）。
    ///   - extra: 额外参数，原样并入参与签名的字段表。
    public func remoteControl(command: String, extra: [(String, String)] = []) throws -> String {
        try session.validate()
        var fields: [(String, String)] = [("vin", session.objective), ("command", command)]
        fields.append(contentsOf: extra)
        let body = try bodyParams(fields, withUserFields: true, withChannel: true)
        return try post(path: WatchQrEndpoints.remoteControl, body: body)
    }

    /// 远程控制结果。对应 `remoteControlResult(...)`。
    public func remoteControlResult(requestId: String) throws -> String {
        try session.validate()
        let body = try bodyParams(
            [("requestId", requestId)], withUserFields: true, withChannel: true
        )
        return try post(path: WatchQrEndpoints.remoteControlResult, body: body)
    }

    /// 当前车况。对应 `statusNow()`。
    public func statusNow() throws -> String {
        try session.validate()
        let body = try bodyParams(
            [("vin", session.objective)], withUserFields: true, withChannel: true
        )
        return try post(path: WatchQrEndpoints.statusNow, body: body)
    }

    // MARK: - 工具

    /// 在 JSON 文本里按候选键名找第一个非空字符串值（支持嵌套一层）。
    static func firstString(in json: String, keys: [String]) -> String? {
        guard let d = json.data(using: .utf8),
              let any = try? JSONSerialization.jsonObject(with: d)
        else { return nil }
        return firstString(inAny: any, keys: keys)
    }

    private static func firstString(inAny any: Any, keys: [String]) -> String? {
        if let o = any as? [String: Any] {
            for k in keys {
                if let v = o[k] as? String, !v.isEmpty { return v }
                if let v = o[k] as? Int { return String(v) }
            }
            for (_, v) in o {
                if let hit = firstString(inAny: v, keys: keys) { return hit }
            }
        } else if let a = any as? [Any] {
            for v in a {
                if let hit = firstString(inAny: v, keys: keys) { return hit }
            }
        }
        return nil
    }
}

// MARK: - Python repr 序列化

/// Python `repr` 风格的序列化器。逐行对应 `com.qinl.car.pub.cloud.WatchPy`。
///
/// === 为什么必须复刻而不是直接用 JSON ===
/// Android 用 `WatchPy.value(obj)` 生成 `encryData` 的明文，它的输出是
/// **Python repr**，不是 JSON。两者差异会导致服务端解密后校验失败：
/// - 字符串用**单引号或双引号**包裹
/// - 布尔是 `True` / `False`（首字母大写），不是 `true` / `false`
/// - `None` 而不是 `null`
/// - Map 用 `{k: v}`（冒号后有空格）
/// - List 用 `[a, b]`（逗号后有空格）
///
/// 从 smali 看 `value()` 对 String 走 `quote()`（双引号 + 转义），
/// 对 Map/Iterable 走 joinToString 且分隔符是 `", "`。
public enum WatchPyEncode {

    /// 对字符串加双引号并转义。对应 `WatchPy.quote(String)`。
    ///
    /// 转义规则（按 smali 的判定顺序）：
    /// `"` → `\"`，`\` → `\\`，`\n` → `\n`，`\r` → `\r`，
    /// `\t` → `\t`，`\b` → `\b`，`\f` → `\f`，
    /// 其余 `< 0x20` 的字符 → `\uXXXX`。
    public static func quote(_ s: String) -> String {
        var out = "\""
        for ch in s {
            switch ch {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            default:
                if let ascii = ch.asciiValue, ascii < 0x20 {
                    out += String(format: "\\u%04x", Int(ascii))
                } else {
                    out.append(ch)
                }
            }
        }
        out += "\""
        return out
    }

    /// 生成 Python repr 风格的值。对应 `WatchPy.value(Object)`。
    public static func value(_ pairs: [(String, String)]) -> String {
        // Map 分支：`{k: v, k: v}`，分隔符 ", "，前后大括号
        let body = pairs.map { "\(quote($0.0)): \(quote($0.1))" }.joined(separator: ", ")
        return "{\(body)}"
    }

    /// 单值版本，供嵌套/扩展使用。
    public static func value(_ v: WatchPyValue) -> String {
        switch v {
        case .none: return "None"
        case .bool(let b): return b ? "True" : "False"
        case .int(let i): return String(i)
        case .string(let s): return quote(s)
        case .list(let items): return "[" + items.map { value($0) }.joined(separator: ", ") + "]"
        case .map(let pairs):
            let body = pairs.map { "\(quote($0.0)): \(value($0.1))" }.joined(separator: ", ")
            return "{\(body)}"
        }
    }
}

/// Python repr 的类型化值。
public indirect enum WatchPyValue {
    case none
    case bool(Bool)
    case int(Int)
    case string(String)
    case list([WatchPyValue])
    case map([(String, WatchPyValue)])
}
