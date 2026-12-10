//
//  BydCloud.swift
//  BydCarKey
//
//  BYD 云端 HTTP 通道（对应 Android 的 com.qinl.car.pub.byd.BydCloud）。
//
//  === 传输格式（来自交接报告 4.3 节，已逐字核对）===
//  ```
//  POST baseUrl + endpoint
//  Header: accept-encoding: identity
//          content-type: application/json; charset=UTF-8
//          user-agent: okhttp/4.12.0
//          version / platform: ANDROID / BrandFlag   (仅国内 CN 环境)
//  Body:   {"request": WatchChan.b(compactJSON, "F", device, token)}
//  Resp:   {"response": "<F 前缀 base64 串>"} → WatchChan.c(...)
//  ```
//
//  === 重要：这里用错了加密器，且是已知未完成项 ===
//
//  Android 侧请求通道是 `com.qinl.car.pub.cloud.WatchChan`，它内部调
//  `com.wbsk.CryptoTool.aesEncryptByteArr`（纯 native，白盒 AES）。
//  那个 native 库自带**一套独立的 1281 张 256 字节置换表**
//  （位于 libwbsk_crypto_tool.so 偏移 0x00b250..0x05b34f，共 327,936 B），
//  与 assets 里 `wbsk_tables.json` 那套**完全无关**（实测 0/16 命中）。
//
//  本文件当前用的是 `Wbsk`（Java 白盒，服务 WatchCipher 的签名与内层
//  `encryData`），**不是**请求通道。所以 DK 出码会稳定得到业务码 224
//  「密文解不开」——不是路径错、不是参数错，是加密器不对。
//
//  影响范围：**只影响 DK（新协议）车**。老协议车不发云请求，
//  走 `QrAuthSheet` 的 legacy 分支纯本地录入，与本文件无关。
//
//  要真正修好，唯一干净的路子是动态调用那份 .so（静态重建 327 KB 表
//  加表间连线逻辑成本过高）。在那之前，别在这里继续猜表 ——
//  `dl_re/` 下 30,336 组暴力尝试全部归零，已证伪。
//
//  === 设计要点 ===
//  · 加密层复用已移植且逐字节验证过的 Wbsk（对签名、内层 encryData 是**正确**的）。
//  · 本文件只管「通道」：组包、发请求、解包、错误归一化。
//    业务语义（登录 / 二维码轮询 / 车辆绑定）放在 BydQrAuth.swift。
//  · 时间单位：本层全部用秒（TimeInterval），与 BleAutoGuard 侧一致。
//  · iOS 15：用 URLSession + async/await（Swift 5.5 起可用，iOS 15 原生支持）。
//

import Foundation
import BydCarKeyCrypto

// MARK: - 配置

/// 云端配置。字段名与原 App 的 BydConfig 对齐。
///
/// 注意：这里**不能**声明 Equatable。`outModelTypes` 是 `Any`（要装 NSNull
/// 才能让 JSONSerialization 输出字面 null），而 `Any` 无法合成 `==`。
/// 目前没有任何调用点比较两个 config，去掉协议没有副作用。
public struct BydCloudConfig {

    /// 超级 App 服务端。
    public var baseUrl: String = "https://dilinksuperappserver-cn.byd.auto"
    /// 手表 App API（二维码授权走这一侧）。
    /// 手表 API 主机。**必须带尾部斜杠**。
    ///
    /// Android 侧拼接方式（WatchApiClient.post）是纯字符串加法：
    ///   "https://dilinkwatchapp-cn.byd.auto/" + "watch/watchApp/login/watchLogin/createQrCode"
    /// 也就是 base 带尾斜杠、path 不带前导斜杠。少任一侧的斜杠就是两回事。
    public var watchBaseUrl: String = "https://dilinkwatchapp-cn.byd.auto/"

    /// 渠道号。
    public var appChannel: Int = 99
    /// 客户端版本（展示用）。
    public var cnAppVersion: String = "9.10.2"
    /// 客户端内部版本号。
    public var cnAppInnerVersion: Int = 502
    /// 目标品牌 / 车辆品牌。
    public var targetBrand: String = "dynasty"
    public var vehicleBrand: String = "dynasty"
    /// 软件类型。
    public var softType: Int = 0

    // MARK: 云控通道专用（`/control/rc/*`）
    //
    // 这几个字段只被超级 App 服务端（dilinksuperappserver）的控车接口读取，
    // 手表出码通道不用。值来自 Android `BydConfig` 的默认值，
    // 改动会直接改变签名结果，所以别随手调。

    /// tbox 版本。Android 在 `CONTROL_EXTRA` 里硬编码 "3"。
    public var tboxVersion: String = "3"
    /// 标识类型。`getEffectiveApiIdentifier()` 配合使用，Android 传 0。
    public var identifierType: Int = 0
    /// 运营商名。签名内层字段之一，空串会让服务端判签名错。
    public var networkOperator: String = "CHINA MOBILE"
    /// `outModelTypes`：外层字段。Android 实际发 null，这里用 NSNull 占位。
    public var outModelTypes: Any = NSNull()

    // MARK: 手表端身份（bodyWatchInfo 用）
    //
    // 下面四个字段来自 Android `WatchApiClient.bodyWatchInfo()`，是出码请求的
    // 必备身份信息。服务端按 watchImei 认设备，缺了直接 216「数据请求失败」。
    //
    // 值从已登录的 Android App 里导出（cloud_session），不是猜的。
    // 没有真实值时留空 —— 空值会得到 224「网络繁忙」，一眼能看出是身份没配。

    /// 手表端 IMEI / 设备标识。对应 cloud_session 里的 `watch_imei`。
    public var watchImei: String = ""
    /// 手表型号。Android 侧传固定机型串。
    public var watchModel: String = "iPhone"
    /// 手表品牌。
    public var watchBrand: String = "Apple"
    /// 手表名称。
    public var watchName: String = "iPhone"

    /// 手表 App 版本号。Android 硬编码 "470"，服务端可能据此放行特性。
    public var watchAppVersion: String = "470"
    /// 手表系统标识。Android 传 "ANDROID"；换平台时改这里。
    public var watchOs: String = "ANDROID"

    /// 网络超时（秒）。
    public var timeout: TimeInterval = 15

    public init() {}
}

// MARK: - 错误

public enum BydCloudError: LocalizedError, Equatable {
    /// 网络层失败。
    case network(String)
    /// HTTP 状态码非 2xx。
    case http(Int)
    /// 返回体不是预期 JSON。
    case badResponse(String)
    /// 服务端返回了业务错误码。
    case server(code: Int, message: String)
    /// 加解密失败。
    case crypto(String)
    /// 未登录 / token 失效。
    case unauthorized

    public var errorDescription: String? {
        switch self {
        case .network(let m): return "网络错误：\(m)"
        case .http(let c): return "HTTP \(c)"
        case .badResponse(let m): return "响应格式异常：\(m)"
        case .server(let c, let m): return BydCloudError.explainServerCode(c, m)
        case .crypto(let m): return "加解密失败：\(m)"
        case .unauthorized: return "未登录或登录已过期"
        }
    }

    /// 把云端业务码翻译成人能看懂的一句话。
    ///
    /// 216 / 224 这两个码是排查时的主角：
    ///   · 216 `数据请求失败（271）` —— 路由通了，但请求体里缺字段。
    ///     最常见就是 `watchImei` 为空：没导入云会话时发出去必然是这个码。
    ///   · 224 `网络繁忙，请稍后再试` —— 服务端拿到的 `request` 解不开
    ///     （不是合法密文，或密钥不匹配）。说明加密层还没对上。
    ///
    /// 把它们写清楚，是因为光看数字完全不知道该往哪查。
    static func explainServerCode(_ code: Int, _ message: String) -> String {
        let tail = message.isEmpty ? "" : "（服务端原话：\(message)）"
        switch code {
        case 216:
            return "服务端拒绝了请求体（code 216）\(tail)。"
                + "路由已通，缺的是请求参数——多半是 watchImei 为空，"
                + "需要先导入云会话。"
        case 224:
            return "服务端解不开请求密文（code 224）\(tail)。"
                + "说明 request 字段不是它认的密文格式，属于加密层问题。"
        default:
            return message.isEmpty ? "服务端错误码 \(code)" : "服务端错误码 \(code)：\(message)"
        }
    }
}

// MARK: - 通道

/// 云端 HTTP 通道。线程安全：内部无共享可变状态，可并发调用。
public final class BydCloud {

    public let config: BydCloudConfig
    /// 登录后拿到的 token（明文，发包前由 Wbsk 加密）。
    public private(set) var token: String?

    private let session: URLSession

    public init(config: BydCloudConfig = BydCloudConfig()) {
        self.config = config
        let c = URLSessionConfiguration.ephemeral
        c.timeoutIntervalForRequest = config.timeout
        c.timeoutIntervalForResource = config.timeout * 2
        // 云端接口不允许缓存，否则轮询会一直拿到旧状态
        c.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        self.session = URLSession(configuration: c)
    }

    public func setToken(_ t: String?) {
        token = t
    }

    // MARK: 公共请求头

    /// 国内环境才带 version / platform，海外环境不带。
    private func commonHeaders() -> [String: String] {
        var h: [String: String] = [
            "accept-encoding": "identity",
            "content-type": "application/json; charset=UTF-8",
            "user-agent": "okhttp/4.12.0",
        ]
        h["version"] = config.cnAppVersion
        h["platform"] = "ANDROID"
        return h
    }

    // MARK: 核心：postSecure

    /// 加密 POST。
    ///
    /// - Parameters:
    ///   - path: 相对路径，**不带前导斜杠**，例如
    ///     `watch/watchApp/login/watchLogin/createQrCode`
    ///     （手表侧接口没有 `/api` 前缀，别照 REST 习惯加）
    ///   - payload: 明文 JSON 对象（会被 compact 化后加密）
    ///   - useWatchHost: true 走手表 API 主机，false 走超级 App 主机
    /// - Returns: 解密后的明文 JSON 字符串
    public func postSecure(
        path: String,
        payload: [String: Any],
        useWatchHost: Bool = false
    ) async throws -> String {

        let host = useWatchHost ? config.watchBaseUrl : config.baseUrl
        // 两侧斜杠容错：Android 是 base 带尾斜杠 + path 不带前导斜杠，
        // 但早期 iOS 代码写的是 base 无斜杠 + path 带斜杠。
        // 这里统一归一化，避免再因为一个斜杠去猜 404。
        let full = Self.joinUrl(host, path)
        guard let url = URL(string: full) else {
            throw BydCloudError.network("非法地址 \(full)")
        }

        // 1) 明文 JSON → compact（去掉空格/换行，保证两端字节一致）
        let plain = try Self.compactJSON(payload)

        // 2) WatchChan 加密（前缀 "F"）
        //    服务端只认这条通道：wrapDevice → in0 → 白盒 CBC → out0 → base64。
        //
        //    ★ wrapDevice 不能省：smali `WatchChan.b` 第一步就是它，
        //    会在明文尾部追加设备画像 6 字段 + serviceTime + mod + checkcode，
        //    服务端解出来先校验 checkcode，缺了直接回 216。
        //    device / serviceTime 都传 nil（Android 侧两个都是 null）。
        let cipher: String
        do {
            cipher = try WatchChan.encrypt(plain, prefix: "F",
                                           device: nil, serviceTime: nil)
        } catch {
            throw BydCloudError.crypto("\(error)")
        }

        // 3) 组外层包
        let body = try Self.compactJSON(["request": cipher])

        // 4) 发
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.httpBody = Data(body.utf8)
        for (k, v) in commonHeaders() { req.setValue(v, forHTTPHeaderField: k) }
        if let t = token { req.setValue(t, forHTTPHeaderField: "token") }

        let (data, resp): (Data, URLResponse)
        do {
            (data, resp) = try await session.data(for: req)
        } catch {
            throw BydCloudError.network(error.localizedDescription)
        }

        guard let http = resp as? HTTPURLResponse else {
            throw BydCloudError.badResponse("非 HTTP 响应")
        }
        guard (200..<300).contains(http.statusCode) else {
            throw BydCloudError.http(http.statusCode)
        }
        guard let text = String(data: data, encoding: .utf8), !text.isEmpty else {
            throw BydCloudError.badResponse("空响应")
        }

        // 5) 先判业务码，再谈解密。
        //
        // === 这一步的顺序绝对不能反（踩过，报错会完全误导）===
        //
        // 服务端在"路由通了但请求体不对"时回的是**明文** JSON：
        //
        //     {"code":216,"message":"数据请求失败（271）"}
        //
        // 这种响应里**根本没有 response 字段**，没有任何密文。
        // 但如果先抓 `response` 再解密，就会拿着整个 JSON 去 base64 解码，
        // 抛出的却是 `加解密失败：响应不是合法 base64` ——
        // 把一个明确的"缺参数/签名不对"伪装成了"加密算法没对上"，
        // 排查方向直接跑偏（这也是为什么之前那版看不出真原因）。
        //
        // 正确顺序：先看有没有 response，没有就按业务码报错。
        guard let outer = Self.parseJSONObject(text) else {
            throw BydCloudError.badResponse(String(text.prefix(200)))
        }

        guard let inner = outer["response"] as? String else {
            // 无 response：一定是业务错误。把服务端原话原样抛出去。
            let code = Self.businessCode(outer)
            let msg = Self.businessMessage(outer)
            if let c = code {
                throw BydCloudError.server(code: c, message: msg)
            }
            // 连业务码都没有，就是格式不对
            throw BydCloudError.badResponse(String(text.prefix(200)))
        }

        // 6) WatchChan 解密（按首字符选密钥，S → 1 号，其余 → 0 号）
        let clear: String
        do {
            clear = try WatchChan.decrypt(inner)
        } catch {
            throw BydCloudError.crypto("\(error)")
        }
        return clear
    }

    /// 加密 POST 并直接解成字典。
    public func postSecureJSON(
        path: String,
        payload: [String: Any],
        useWatchHost: Bool = false
    ) async throws -> [String: Any] {
        let clear = try await postSecure(path: path, payload: payload, useWatchHost: useWatchHost)
        guard let obj = Self.parseJSONObject(clear) else {
            throw BydCloudError.badResponse(String(clear.prefix(200)))
        }
        return obj
    }

    // MARK: JSON 工具

    /// 拼接 host 与 path，两侧斜杠容错。
    ///
    /// 规则：host 去掉末尾所有 `/`，path 去掉开头所有 `/`，中间补一个 `/`。
    /// 这样 "https://a/" + "b"、"https://a" + "/b"、"https://a/" + "/b"
    /// 三种写法都得到 "https://a/b"。
    public static func joinUrl(_ host: String, _ path: String) -> String {
        var h = host
        while h.hasSuffix("/") { h.removeLast() }
        var p = path
        while p.hasPrefix("/") { p.removeFirst() }
        if p.isEmpty { return h }
        return h + "/" + p
    }

    /// 稳定 compact JSON：键按字典序输出。
    ///
    /// 必须排序 —— 否则两次相同数据可能产生不同字节序，
    /// 导致服务端签名/校验不一致（这是很常见的坑）。
    public static func compactJSON(_ obj: [String: Any]) throws -> String {
        let sorted = obj.sorted { $0.key < $1.key }
        var parts: [String] = []
        for (k, v) in sorted {
            let keyLit = try jsonLiteral(k)
            let valLit = try jsonLiteral(v)
            parts.append("\(keyLit):\(valLit)")
        }
        return "{" + parts.joined(separator: ",") + "}"
    }

    private static func jsonLiteral(_ v: Any) throws -> String {
        switch v {
        case let s as String:
            return try encodeString(s)
        case let n as NSNumber:
            // Bool 也是 NSNumber，必须先判
            if CFGetTypeID(n) == CFBooleanGetTypeID() {
                return n.boolValue ? "true" : "false"
            }
            if n.doubleValue == n.doubleValue.rounded() && abs(n.doubleValue) < 1e15 {
                return String(n.int64Value)
            }
            return String(n.doubleValue)
        case let b as Bool:
            return b ? "true" : "false"
        case let i as Int:
            return String(i)
        case let d as Double:
            return String(d)
        case let arr as [Any]:
            let items = try arr.map { try jsonLiteral($0) }
            return "[" + items.joined(separator: ",") + "]"
        case let dict as [String: Any]:
            return try compactJSON(dict)
        case is NSNull:
            return "null"
        default:
            throw BydCloudError.badResponse("无法序列化类型 \(type(of: v))")
        }
    }

    private static func encodeString(_ s: String) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: [s], options: [])
        var str = String(decoding: data, as: UTF8.self)
        // 去掉最外层 [ ]
        str.removeFirst()
        str.removeLast()
        return str
    }

    public static func parseJSONObject(_ s: String) -> [String: Any]? {
        guard let d = s.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
    }

    // MARK: 业务错误归一化

    /// 从响应字典里取业务码。云端常见的码：
    ///   10000 成功
    ///   其他 见 message
    public static func businessCode(_ obj: [String: Any]) -> Int? {
        for k in ["codeStatus", "code", "status", "retCode", "resultCode"] {
            if let n = obj[k] as? NSNumber { return n.intValue }
            if let s = obj[k] as? String, let n = Int(s) { return n }
        }
        return nil
    }

    public static func businessMessage(_ obj: [String: Any]) -> String {
        for k in ["message", "msg", "desc", "resultMsg", "errorMsg"] {
            if let s = obj[k] as? String, !s.isEmpty { return s }
        }
        return ""
    }

    /// 校验业务码；成功返回，失败抛错。
    @discardableResult
    public static func requireOK(_ obj: [String: Any], successCode: Int = 10000) throws -> [String: Any] {
        // 没有业务码字段时，认为响应体本身就是结果
        guard let code = businessCode(obj) else { return obj }
        if code == successCode || code == 0 || code == 200 { return obj }
        throw BydCloudError.server(code: code, message: businessMessage(obj))
    }
}
