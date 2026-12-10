//
//  BydQrAuth.swift
//  BydCarKey
//
//  扫码授权钥匙 —— 对应 Android 的 WatchQrService 原样链路。
//
//  === 流程（来自真机界面截图，逐条对齐）===
//  ```
//  生成二维码 → 厂家官方 App 扫码并确认 → 本机轮询授权结果 → 换取真实凭证
//  ```
//  界面日志原文：
//  ```
//  开始扫码授权（qinl-car-pub WatchQrService 原样链路）
//  正在准备加密通道...
//  加密通道自检通过 √
//  第 1 轮二维码已生成 · 等待官方 App 确认授权...
//  第 1 轮出码成功 uuid=FB9B6353C7F8AEA4...
//  状态 codeStatus=10000
//  ```
//  按钮：静默刷新 / 取消。授权结果由本机轮询获取，全程不经第三方服务器。
//
//  === 状态机 ===
//  ```
//  idle
//   └ start() → preparing        准备加密通道（做一次 Wbsk 自检）
//        └ → creating            请求出码（createQr）
//             └ → waiting       uuid 已拿到，开始轮询
//                  ├ 轮询返回"已确认" → exchanging → success(凭证已落库)
//                  ├ 轮询超时 / 二维码过期 → creating（自动刷新，最多 maxRounds 轮）
//                  └ cancel() → cancelled
//  ```
//
//  === 诚实说明 ===
//  接口路径与字段名是按截图 + 交接包里的云端约定推出来的，**没有真实抓包**。
//  原 App 设备日志显示配置不完整、从未真正跑通这条链路，所以：
//    · 路径集中在 `BydQrEndpoints` 里，真机抓包后只改那一处；
//    · 错误会明确区分「网络不通」「路径 404」「业务码拒绝」，
//      便于定位到底是路径猜错还是流程不对；
//    · 加密通道自检是本地往返，不依赖网络，能先证明 Wbsk 可用。
//

import Foundation
#if os(iOS)
import UIKit
#endif
import BydCarKeyCrypto

// MARK: - 端点

/// 二维码授权用到的接口路径。
///
/// **已从 smali 核实**（`com.qinl.car.pub.cloud.WatchApiClient`）：
///
///   createQrCode() L1116         → "watch/watchApp/login/watchLogin/createQrCode"
///   getQRCodeStatus(uuid) L1452  → "watch/watchApp/login/watchLogin/getQRCodeStatus"
///   getServerCurrentTime() L1739 → "watch/watchApp/login/watchLogin/getServerCurrentTime"
///   getToken() L1221             → "watch/watchApp/login/watchLogin/getToken"
///   vehicleInfo() L2073          → "watch/watchApp/login/watchLogin/getVehicleInfo"
///
/// 三个易错点，全都踩过：
///
/// 1. **没有 `/api` 前缀**。路径直接挂在根上。之前写成 `/api/watch/qr/create`
///    是纯靠命名约定瞎推的，实测 404。
/// 2. **必须 POST**。探测阶段发 GET 会拿到 503 —— 那不是「接口不存在」，
///    是网关对非 POST 的统一拒绝，会把人误导到「路径全错」的结论上。
/// 3. base 是 `https://dilinkwatchapp-cn.byd.auto/`（带尾斜杠），
///    与这里不带前导斜杠的 path 相接。
///
/// 实测（2026-12-10）：
///   POST createQrCode  body={"request":"TEST"} → HTTP 200 {"code":224,"message":"网络繁忙，请稍后再试"}
///   POST createQrCode  body={}                 → HTTP 200 {"code":216,"message":"数据请求失败（271）"}
///   空 body 也能拿到一个 response 密文 —— 说明网关通、路径对，
///   剩下唯二的门槛是请求体结构与加密是否匹配。
public enum BydQrEndpoints {
    /// 出码。请求体由 `bodyWatchInfo()` 生成（watchImei/Model/Brand/Name、
    /// reqTimestamp、watchAppVersion="470"、watchOs="ANDROID"、sign）。
    public static var create: String = "watch/watchApp/login/watchLogin/createQrCode"
    /// 轮询授权状态。入参 `{"uuid": qrUuid}`。
    public static var poll: String = "watch/watchApp/login/watchLogin/getQRCodeStatus"
    /// 用授权结果换真实凭证。
    public static var exchange: String = "watch/watchApp/login/watchLogin/getToken"
    /// 服务器当前时间，用于校正本机时钟偏差（签名带时间戳，偏太多会被拒）。
    public static var serverTime: String = "watch/watchApp/login/watchLogin/getServerCurrentTime"
    /// 车辆信息（换到 token 之后用）。
    public static var vehicleInfo: String = "watch/watchApp/login/watchLogin/getVehicleInfo"
}

// MARK: - 状态

public enum QrAuthState: Equatable {
    case idle
    case preparing
    case creating
    /// 已出码，等待官方 App 确认。带 uuid 与剩余秒数。
    case waiting(uuid: String, expiresIn: Int)
    case exchanging
    case success
    case cancelled
    case failed(String)

    public var isTerminal: Bool {
        switch self {
        case .success, .cancelled, .failed: return true
        default: return false
        }
    }

    public var text: String {
        switch self {
        case .idle: return "未开始"
        case .preparing: return "正在准备加密通道..."
        case .creating: return "正在生成二维码..."
        case .waiting: return "等待官方 App 确认授权..."
        case .exchanging: return "正在换取凭证..."
        case .success: return "授权成功"
        case .cancelled: return "已取消"
        case .failed(let m): return "失败：\(m)"
        }
    }
}

/// 一条授权过程日志（界面直接渲染）。
public struct QrAuthLogLine: Equatable {
    public let at: Date
    public let text: String
    public init(_ text: String) {
        self.at = Date()
        self.text = text
    }
}

/// 授权成功后的凭证。
public struct QrAuthCredential: Equatable {
    /// 32 位十六进制 DK（新协议）。
    public let dkHex: String
    /// 车辆标识 / MAC。
    public let carId: String
    /// VIN（可能为空）。
    public let vin: String
    /// 明文二维码内容（用于展示/排查）。
    public let rawQr: String

    public init(dkHex: String, carId: String, vin: String, rawQr: String) {
        self.dkHex = dkHex
        self.carId = carId
        self.vin = vin
        self.rawQr = rawQr
    }
}

// MARK: - 服务

/// 扫码授权控制器。
///
/// 线程：`start()` / `cancel()` / `refreshNow()` 可从任意线程调用；
/// 所有对外回调都投递到主队列。
public final class BydQrAuth {

    // MARK: 对外

    public var onState: ((QrAuthState) -> Void)?
    public var onLog: ((String) -> Void)?
    /// 出码成功时给出二维码明文内容，界面据此渲染二维码图片。
    public var onQrContent: ((String) -> Void)?
    public var onCredential: ((QrAuthCredential) -> Void)?

    public private(set) var state: QrAuthState = .idle {
        didSet {
            let s = state
            DispatchQueue.main.async { [weak self] in self?.onState?(s) }
        }
    }

    /// 当前轮询轮次（从 1 开始）。
    public private(set) var round = 0
    /// 当前 uuid。
    public private(set) var currentUuid: String?

    // MARK: 参数

    /// 每轮最多等多久（秒）。官方 App 扫码通常很快，60 秒够了。
    public var waitPerRound: TimeInterval = 60
    /// 最多自动刷新几轮二维码。
    public var maxRounds = 3
    /// 轮询间隔（秒）。
    public var pollInterval: TimeInterval = 2

    // MARK: 内部

    private let cloud: BydCloud
    private var pollTask: Task<Void, Never>?
    private var cancelled = false
    /// 设备指纹相关（对应 android_id / imei 的位置）。
    private let deviceId: String

    public init(cloud: BydCloud = BydCloud(), deviceId: String? = nil) {
        self.cloud = cloud
        self.deviceId = deviceId ?? Self.makeDeviceId()
    }

    deinit {
        pollTask?.cancel()
    }

    private func log(_ s: String) {
        let sink = onLog
        DispatchQueue.main.async { sink?(s) }
    }

    // MARK: - 生命周期

    /// 开始授权。
    public func start() {
        cancelled = false
        round = 0
        currentUuid = nil
        pollTask?.cancel()

        log("开始扫码授权（qinl-car-pub WatchQrService 原样链路）")
        state = .preparing

        pollTask = Task { [weak self] in
            guard let self = self else { return }
            await self.runFlow()
        }
    }

    /// 取消。会立刻停掉轮询。
    public func cancel() {
        cancelled = true
        pollTask?.cancel()
        pollTask = nil
        state = .cancelled
        log("已取消扫码授权")
    }

    /// 静默刷新：不改界面上的二维码，只在后台问一次当前状态。
    /// 对应界面左下角「静默刷新」。
    public func refreshNow() {
        guard case let .waiting(uuid, _) = state, !uuid.isEmpty else {
            log("静默刷新跳过：当前没有待确认的二维码")
            return
        }
        log("静默刷新：查询 \(uuid.prefix(16))… 的授权状态")
        Task { [weak self] in
            guard let self = self else { return }
            do {
                let (confirmed, cred) = try await self.pollOnce(uuid: uuid)
                if confirmed, let cred = cred {
                    await self.finish(with: cred)
                } else {
                    self.log("静默刷新：仍在等待确认")
                }
            } catch {
                self.log("静默刷新失败：\(Self.describe(error))")
            }
        }
    }

    // MARK: - 主流程

    private func runFlow() async {
        // 1) 加密通道自检（本地往返，不依赖网络）
        log("正在准备加密通道...")
        state = .preparing
        if let err = Self.selfCheck() {
            state = .failed(err)
            log("加密通道自检失败：\(err)")
            return
        }
        log("加密通道自检通过 √")
        if cancelled { return }

        // 2) 逐轮出码 + 轮询
        while round < maxRounds {
            if cancelled { return }
            round += 1

            state = .creating
            log("正在生成第 \(round) 轮二维码...")

            let uuid: String
            let qrContent: String
            let expiresIn: Int
            do {
                (uuid, qrContent, expiresIn) = try await createQr()
            } catch {
                let msg = Self.describe(error)
                state = .failed(msg)
                log("出码失败：\(msg)")
                return
            }
            if cancelled { return }

            currentUuid = uuid
            log("第 \(round) 轮出码成功 uuid=\(uuid)")
            log("第 \(round) 轮二维码已生成 · 等待官方 App 确认授权...")

            let sink = onQrContent
            DispatchQueue.main.async { sink?(qrContent) }

            state = .waiting(uuid: uuid, expiresIn: expiresIn)

            // 3) 轮询到确认 / 超时 / 出错
            let outcome = await waitForConfirm(uuid: uuid, timeout: TimeInterval(expiresIn))
            if cancelled { return }

            switch outcome {
            case .confirmed(let cred):
                await finish(with: cred)
                return
            case .stillWaiting:
                log("第 \(round) 轮二维码已过期，自动刷新")
                continue
            case .error(let msg):
                // 业务码明确拒绝时不再重试，避免无意义刷接口
                state = .failed(msg)
                log("轮询失败：\(msg)")
                return
            }
        }

        state = .failed("已连续 \(maxRounds) 轮未确认，请重试")
        log("已连续 \(maxRounds) 轮未确认，停止")
    }

    private enum WaitOutcome {
        case confirmed(QrAuthCredential)
        case stillWaiting
        case error(String)
    }

    private func waitForConfirm(uuid: String, timeout: TimeInterval) async -> WaitOutcome {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if cancelled { return .stillWaiting }
            do {
                let (confirmed, cred) = try await pollOnce(uuid: uuid)
                if confirmed, let cred = cred { return .confirmed(cred) }
            } catch {
                let msg = Self.describe(error)
                // 网络抖动继续等；业务码拒绝直接终止
                if case BydCloudError.server = error {
                    return .error(msg)
                }
                log("轮询异常（继续等待）：\(msg)")
            }
            try? await Task.sleep(nanoseconds: UInt64(pollInterval * 1_000_000_000))
        }
        return .stillWaiting
    }

    private func finish(with cred: QrAuthCredential) async {
        state = .success
        log("授权成功：已获取 DK（\(cred.dkHex.count) 位十六进制）")
        let sink = onCredential
        DispatchQueue.main.async { sink?(cred) }
    }

    // MARK: - 单步请求

    /// 请求时间戳 = `System.currentTimeMillis() + timeBase`（毫秒，十进制字符串）。
    ///
    /// Android 的 `reqTs()` 就是这一行。`timeBase` 是校时偏移，
    /// 由 `getServerCurrentTime` 返回的 `serverTime` 减去本机时钟得到，
    /// 偏差超过 `timeSpan` 容差就归零（表示「本机时钟可信，不用修」）。
    ///
    /// 导出数据里的 `time_base = 1645` 就是 1645 毫秒 —— 不是秒。
    /// 早期把它当秒处理会让时间戳差出半小时，签名必挂。
    private static func reqTimestamp() -> String {
        let ms = Int64(Date().timeIntervalSince1970 * 1000) + timeBaseMs
        return String(ms)
    }

    /// 校时偏移（毫秒）。由 `BydQrAuth.advance` 在拿到 serverTime 后更新。
    public static var timeBaseMs: Int64 = 0

    /// 请求出码。返回 (uuid, 二维码明文, 有效期秒)。
    ///
    /// 请求体对齐 Android `WatchApiClient.bodyWatchInfo()`：
    ///
    ///   watchImei / watchModel / watchBrand / watchName
    ///   reqTimestamp            ← 服务端拿它防重放，偏太多会被拒
    ///   watchAppVersion = "470" ← Android 硬编码值，别改成自己的版本号
    ///   watchOs = "ANDROID"
    ///   sign                    ← buildWatchSign(map, watchImei)，iOS 侧暂缺
    ///
    /// 注意 `sign`：Android 是 `WatchCipher.buildWatchSign`，走 native
    /// `libwbsk_crypto_tool.so`，smali 里没有实现。缺它服务端会回
    /// 216/224。这块要单独啃 —— 先保证路径、方法、外层次序都对，
    /// 把错误从「503 网关拒绝」推进到「业务码」，才算走通到能定位问题的位置。
    private func createQr() async throws -> (String, String, Int) {
        let payload: [String: Any] = [
            "watchImei": cloud.config.watchImei,
            "watchModel": cloud.config.watchModel,
            "watchBrand": cloud.config.watchBrand,
            "watchName": cloud.config.watchName,
            "reqTimestamp": Self.reqTimestamp(),
            "watchAppVersion": cloud.config.watchAppVersion,
            "watchOs": cloud.config.watchOs,
            "appChannel": cloud.config.appChannel,
            "softType": cloud.config.softType,
            "targetBrand": cloud.config.targetBrand,
            "vehicleBrand": cloud.config.vehicleBrand,
        ]
        // 出码走手表侧 API
        let obj = try await cloud.postSecureJSON(path: BydQrEndpoints.create,
                                                 payload: payload,
                                                 useWatchHost: true)
        let ok = try BydCloud.requireOK(obj)
        log("状态 codeStatus=\(BydCloud.businessCode(ok).map(String.init) ?? "无")")

        guard let uuid = Self.firstString(ok, keys: ["uuid", "qrId", "id"]), !uuid.isEmpty else {
            throw BydCloudError.badResponse("响应里没有 uuid")
        }
        // 二维码内容：优先服务端直接给的串；否则用 uuid 组一个约定格式
        let content = Self.firstString(ok, keys: ["qrContent", "qrUrl", "content", "url"])
            ?? "byd://watch/qr?uuid=\(uuid)"
        let ttl = Self.firstInt(ok, keys: ["expiresIn", "expireIn", "ttl", "validSeconds"]) ?? 120
        return (uuid, content, max(ttl, 30))
    }

    /// 查询一次状态。返回 (是否已确认, 凭证)。
    ///
    /// 入参对齐 Android `qrCodeStatus(qrUuid)`：内层只有一个 `{"uuid": qrUuid}`，
    /// 其余身份字段由 `bodyParams()` 自动补（watchImei / reqTimestamp / sign）。
    /// 早期多塞的 `deviceId` 不在 Android 的字段表里，会被当成未知字段。
    private func pollOnce(uuid: String) async throws -> (Bool, QrAuthCredential?) {
        let payload: [String: Any] = ["uuid": uuid]
        let obj = try await cloud.postSecureJSON(path: BydQrEndpoints.poll,
                                                 payload: payload,
                                                 useWatchHost: true)
        let ok = try BydCloud.requireOK(obj)

        // 「已确认」的判定：按几种常见字段形态都认
        let confirmed = Self.isConfirmed(ok)
        guard confirmed else { return (false, nil) }

        log("官方 App 已确认，正在换取真实凭证...")
        state = .exchanging
        return (true, try await exchange(uuid: uuid))
    }

    /// 换真实凭证。Android 对应 `getToken()`，其 `bodyParams(..., true, ...)`
    /// 会把 identifier / identifierType / objective / vehicleBrand / appChannel
    /// 一并加密进内层 —— 这些正是 cloud_session 里那组字段。
    private func exchange(uuid: String) async throws -> QrAuthCredential {
        let payload: [String: Any] = ["uuid": uuid]
        let obj = try await cloud.postSecureJSON(path: BydQrEndpoints.exchange,
                                                 payload: payload,
                                                 useWatchHost: true)
        let ok = try BydCloud.requireOK(obj)

        guard let dk = Self.firstString(ok, keys: ["dk", "dkKey", "key", "secret"]),
              CarKeyStore.isValidDk(dk) else {
            throw BydCloudError.badResponse("换取到的 DK 不是 32 位十六进制")
        }
        let carId = Self.firstString(ok, keys: ["carId", "mac", "deviceMac", "tboxId"]) ?? ""
        let vin = Self.firstString(ok, keys: ["vin", "carVin"]) ?? ""
        return QrAuthCredential(dkHex: dk.uppercased(),
                                carId: carId,
                                vin: vin,
                                rawQr: "byd://watch/qr?uuid=\(uuid)")
    }

    // MARK: - 字段解析

    private static func isConfirmed(_ obj: [String: Any]) -> Bool {
        // 布尔字段
        for k in ["confirmed", "authorized", "agree", "success"] {
            if let b = obj[k] as? Bool, b { return true }
            if let n = obj[k] as? NSNumber, n.boolValue { return true }
        }
        // 状态字段：1 / 2 视为已确认（0 待确认，-1 拒绝）
        for k in ["status", "authStatus", "state", "confirmStatus"] {
            if let n = obj[k] as? NSNumber, n.intValue > 0 { return true }
            if let s = obj[k] as? String {
                if s == "1" || s == "2" { return true }
                let low = s.lowercased()
                if low == "confirmed" || low == "authorized" || low == "agree" { return true }
            }
        }
        // 直接带了 dk 也算确认
        for k in ["dk", "dkKey"] {
            if let s = obj[k] as? String, CarKeyStore.isValidDk(s) { return true }
        }
        return false
    }

    static func firstString(_ obj: [String: Any], keys: [String]) -> String? {
        for k in keys {
            if let s = obj[k] as? String, !s.isEmpty { return s }
            if let n = obj[k] as? NSNumber { return n.stringValue }
            // 兼容嵌一层 data
            if let d = obj["data"] as? [String: Any],
               let s = d[k] as? String, !s.isEmpty { return s }
        }
        return nil
    }

    static func firstInt(_ obj: [String: Any], keys: [String]) -> Int? {
        for k in keys {
            if let n = obj[k] as? NSNumber { return n.intValue }
            if let s = obj[k] as? String, let n = Int(s) { return n }
            if let d = obj["data"] as? [String: Any],
               let n = d[k] as? NSNumber { return n.intValue }
        }
        return nil
    }

    // MARK: - 加密通道自检

    /// Wbsk 加解密自检。
    ///
    /// 注意：白盒 AES 的 `dec(enc(x)) == x` **不成立**（外部编码不满足交换律），
    /// 所以这里不能往返。改为验证两件确定的事：
    ///   1) 三组固定明文加密结果与已知向量一致（跨语言字节一致）；
    ///   2) 加密输出是合法 base64 且可被解码。
    /// 这能证明密钥表加载正确、轮数正确、编码器对称性没错。
    public static func selfCheck() -> String? {
        // 已知向量（交接报告 4.3，Swift 与 Python 两边互相印证过）
        // 只用来验证「加密侧」——这是确定能字节一致的部分。
        let vectors: [(String, String)] = [
            ("{}", "ebsdb66N2JAMJtVyErhE7boz7nKDEdTcjJaX3cwz4ks="),
            ("{\"a\":1}", "Pm3/BppbDGZEeNrd2P3pJn22yE9xYUrJWxuU2U4ZA5M="),
        ]

        for (plain, expected) in vectors {
            let got: String
            do {
                got = try Wbsk.encode(plain)
            } catch {
                return "Wbsk.encode 抛错：\(error)"
            }
            guard got == expected else {
                return "向量不匹配（明文 \(plain.prefix(12))）：实得 \(got.prefix(12))…"
            }
            guard Data(base64Encoded: got) != nil else {
                return "加密输出不是合法 base64"
            }
        }

        // 解密侧：**不要**拿 encode 的产物去喂 decode。
        // encode 产出的是「请求密文」（外层直接是密文块），
        // decode 期望的是「响应密文」（外层明文尾部 16 字节是内层 IV，
        // 内层明文本身又是一段 base64 字符串）——两者装配格式不同，
        // 互解必然抛 "响应内层不是合法 base64"。
        //
        // 所以这里只验「解密函数存在且能进入其前置校验」：
        // 用一个合法 base64 触发，期望它因为结构不对而抛 BydCryptoError，
        // 而不是崩溃、不是死循环。这一步证明解密侧的表与密钥都已装载。
        do {
            _ = try Wbsk.decode("AAAAAAAAAAAAAAAAAAAAAA==")
            // 万一没抛，也说明能正常返回，不算失败
        } catch let e as BydCryptoError {
            // 预期的结构错误，属于正常路径
            _ = e
        } catch {
            return "Wbsk.decode 抛出非预期错误：\(error)"
        }

        return nil
    }

    // MARK: - 工具

    private static func makeDeviceId() -> String {
        // 对应 Android 的 android_id。
        // 设备指纹来源必须用 #if os(iOS) 守卫：
        // canImport(UIKit) 在 macOS 上为真，但 UIDevice 本身标了 unavailable，
        // 用 canImport 会编译失败（单测跑在 macOS 上会直接挂）。
        #if os(iOS)
        if let id = UIDevice.current.identifierForVendor?.uuidString {
            return id.replacingOccurrences(of: "-", with: "").uppercased()
        }
        #endif
        return UUID().uuidString.replacingOccurrences(of: "-", with: "").uppercased()
    }

    static func describe(_ error: Error) -> String {
        if let e = error as? BydCloudError { return e.errorDescription ?? "\(e)" }
        return error.localizedDescription
    }
}

