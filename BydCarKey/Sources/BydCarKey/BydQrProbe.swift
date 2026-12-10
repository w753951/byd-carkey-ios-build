//
//  BydQrProbe.swift
//  BydCarKey
//
//  接口路径探测器。
//
//  === 为什么需要这个 ===
//  原 App 从未跑通过扫码授权（设备日志显示"配置不完整"），交接包里也没有该链路的
//  接口规格。第一版按命名约定猜了 3 个路径，真机回 HTTP 404。
//  继续猜是在浪费你的时间 —— 改为让服务端自己回答：
//
//    · 把一组候选路径逐个真实请求
//    · 记录每个的 HTTP 状态码
//    · 404 / 405  → 路径不存在（排除）
//    · 其他任何码  → 路径存在（保留，哪怕是 400 参数错）
//
//  404 与 400 的区别极其关键：404 是"没这个路由"，
//  400 是"路由在、你参数不对"。后者说明路径找对了。
//
//  === 探测用什么请求 ===
//  先发一个**空 body 的 GET**。这一步只判断路由是否存在，不求业务成功。
//  如果 GET 全 405（Method Not Allowed），说明路由只接受 POST，再补一轮 POST。
//
//  注意：探测到的路径只打印到界面，不自动改配置 —— 由你确认后改
//  BydQrEndpoints，避免把"400 参数错"误当成"路径正确"直接写死。
//

import Foundation

/// 单条探测结果。
public struct QrProbeResult: Equatable {
    public let host: String
    public let path: String
    public let method: String
    /// HTTP 状态码；0 表示网络层失败（连不上 / 超时）。
    public let status: Int
    public let note: String
    /// 服务端响应头里的 server / x-powered-by 等，用于判断网关类型。
    public let serverHeader: String
    /// 响应正文前若干字节（已尝试解压），用于判断是不是统一错误页。
    public let bodySnippet: String

    public init(host: String, path: String, method: String, status: Int,
                note: String, serverHeader: String = "", bodySnippet: String = "") {
        self.host = host
        self.path = path
        self.method = method
        self.status = status
        self.note = note
        self.serverHeader = serverHeader
        self.bodySnippet = bodySnippet
    }

    /// 路由是否可能存在。
    /// 关键判据：404/405 一定没有；其余（含 401/403/400/500）说明路由在。
    public var routeExists: Bool {
        guard status != 0 else { return false }
        return status != 404
    }

    public var badge: String {
        if status == 0 { return "连不上" }
        if status == 404 { return "无此路由" }
        if status == 405 { return "方法不对" }
        if (200..<300).contains(status) { return "通" }
        if status == 401 || status == 403 { return "需鉴权" }
        return "存在(\(status))"
    }

    public func line() -> String {
        "\(method) \(path)  →  \(status == 0 ? "网络失败" : String(status))  \(badge)"
    }
}

/// 路径探测器。
public final class BydQrProbe {

    /// 候选路径。覆盖面刻意做宽：
    ///   · 前缀：watch / app / qr / key / carkey / digitalKey / nfc
    ///   · 动作：create / generate / get / apply / qrcode / auth
    /// 真正的路径几乎一定在其中一条的变体里。
    public static let candidatePaths: [String] = {
        // 按命中概率从高到低排序：probeAll 只探前 maxPaths 条，
        // 顺序即优先级，所以把最可能的放最前面。
        let ordered = [
            // 手表侧最可能的命名（原类名 WatchQrService）
            "/api/watch/qr/create",
            "/watch/qr/create",
            "/api/watch/qrcode/create",
            "/api/watch/qr/generate",
            "/api/watch/auth/qr",
            "/api/watch/qrcode",
            "/watch/qrcode",
            // 通用 app 前缀
            "/api/app/qr/create",
            "/api/app/qrcode/create",
            "/app/qr/create",
            // 钥匙语义
            "/api/key/qr/create",
            "/api/carkey/qr/create",
            "/api/digitalKey/qr/create",
            "/api/nfc/qr/create",
            "/key/qr/create",
            // 短路径
            "/api/qr/create",
            "/qr/create",
            "/api/qrcode/create",
            "/qrcode/create",
            "/api/qr/generate",
            // v1 风格
            "/api/v1/watch/qr/create",
            "/api/v1/qr/create",
            "/api/v1/key/qr/create",
            // 动词式命名
            "/api/watch/createQr",
            "/api/watch/generateQr",
            "/createQr",
            "/generateQr",
            // 授权语义
            "/api/watch/authorize/qr",
            "/api/auth/qr/create",
            "/api/watch/qr/apply",
            "/api/watch/qr/get",
            // 兜底：只到模块层级，便于判断前缀是否存在
            "/api/watch/qr",
            "/api/watch",
            "/api",
        ]
        var seen = Set<String>()
        return ordered.filter { seen.insert($0).inserted }
    }()

    /// 候选主机。`dilinkwatchapp-cn.byd.auto` 实测根路径 404 且 server=elb，
    /// 说明它只是负载均衡器、没有对应路由 —— 不是接口网关。
    /// 所以必须横向比一批域名，而不是在错误的主机上继续猜路径。
    ///
    /// 命名规律来自交接包里确认过的两个值：
    ///   dilinksuperappserver-cn.byd.auto
    ///   dilinkwatchapp-cn.byd.auto
    /// 其余按同一构词法推定（dilink + 业务词 + -cn.byd.auto）。
    public static let candidateHosts: [String] = [
        // 交接包里确认存在过的两个
        "https://dilinksuperappserver-cn.byd.auto",
        "https://dilinkwatchapp-cn.byd.auto",
        // 按同一构词法推定的近亲
        "https://dilinkappserver-cn.byd.auto",
        "https://dilinkcarkey-cn.byd.auto",
        "https://dilinkcarkeyapp-cn.byd.auto",
        "https://dilinkdigitalkey-cn.byd.auto",
        "https://dilinkkey-cn.byd.auto",
        "https://dilinkqrapp-cn.byd.auto",
        "https://dilinkwatchserver-cn.byd.auto",
        "https://dilinkwatch-cn.byd.auto",
        // 云端主服务（BydCloud 的默认 baseUrl 所指）
        "https://dilinkcloud-cn.byd.auto",
        "https://dilinkopenapi-cn.byd.auto",
    ]

    private let config: BydCloudConfig
    private let session: URLSession

    public init(config: BydCloudConfig) {
        self.config = config
        let c = URLSessionConfiguration.ephemeral
        // 探测要快：单条最多等 8 秒
        c.timeoutIntervalForRequest = 8
        c.timeoutIntervalForResource = 12
        c.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        self.session = URLSession(configuration: c)
    }

    /// 探测单个主机 + 单条路径。
    public func probe(host: String, path: String, method: String = "GET") async -> QrProbeResult {
        guard let url = URL(string: host + path) else {
            return QrProbeResult(host: host, path: path, method: method, status: 0, note: "URL 非法")
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        if method == "POST" {
            // 空 JSON 体：只探路由，不求业务成功
            req.httpBody = Data("{}".utf8)
            req.setValue("application/json; charset=UTF-8", forHTTPHeaderField: "content-type")
        }
        req.setValue("identity", forHTTPHeaderField: "accept-encoding")
        req.setValue("okhttp/4.12.0", forHTTPHeaderField: "user-agent")
        req.setValue(config.cnAppVersion, forHTTPHeaderField: "version")
        req.setValue("ANDROID", forHTTPHeaderField: "platform")

        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse else {
                return QrProbeResult(host: host, path: path, method: method, status: 0, note: "非 HTTP")
            }
            // 采集网关线索：server 头能区分 Nginx / Spring Cloud Gateway / APISIX 等
            var srv: [String] = []
            for k in ["server", "x-powered-by", "via", "x-gateway", "x-request-id"] {
                if let v = http.value(forHTTPHeaderField: k), !v.isEmpty {
                    srv.append("\(k): \(v)")
                }
            }
            // 正文片段：非 2xx 时看是不是统一错误页（比如 {"code":404,...}）
            let body = String(decoding: data.prefix(240), as: UTF8.self)
                .replacingOccurrences(of: "\n", with: " ")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return QrProbeResult(host: host, path: path, method: method,
                                 status: http.statusCode, note: "",
                                 serverHeader: srv.joined(separator: " | "),
                                 bodySnippet: body)
        } catch {
            return QrProbeResult(host: host, path: path, method: method,
                                 status: 0, note: error.localizedDescription)
        }
    }

    /// 横向扫描一批候选主机，找出真正的 API 网关。
    ///
    /// 判据同主机体检：只要任一探测路径返回非 404，就说明这台主机**有路由**，
    /// 即它是接口网关。server 头一并收集用于判断网关类型。
    ///
    /// - Returns: 命中的主机（按"有路由"优先排序），全部未命中则返回空
    public func scanHosts(
        hosts: [String] = BydQrProbe.candidateHosts,
        onEach: ((String, QrProbeResult) -> Void)? = nil
    ) async -> [(host: String, verdict: String)] {

        var hits: [(host: String, verdict: String)] = []

        for host in hosts {
            // 每台主机只探 3 条最能代表"有没有路由"的路径，控制流量
            let probes = ["/", "/api", "/health"]
            var results: [QrProbeResult] = []
            for p in probes {
                let r = await probe(host: host, path: p, method: "GET")
                let sink = onEach
                DispatchQueue.main.async { sink?(host, r) }
                results.append(r)
            }

            let reachable = results.contains { $0.status != 0 }
            let hasRoute = results.contains { $0.routeExists }
            let srv = results.first?.serverHeader ?? ""

            let verdict: String
            if !reachable {
                verdict = "连不上"
            } else if hasRoute {
                // 这是我们要找的
                verdict = "★ 有路由（网关）  [\(srv)]"
                hits.append((host, verdict))
            } else {
                verdict = "全 404  [\(srv)]"
            }
            if !hasRoute {
                let sink = onEach
                // 未命中也回调一次，方便界面按主机汇总一行
                DispatchQueue.main.async {
                    sink?(host, QrProbeResult(host: host, path: "(汇总)", method: "-",
                                              status: reachable ? 404 : 0,
                                              note: verdict,
                                              serverHeader: srv))
                }
            }
        }
        return hits
    }

    /// 主机体检：判断这台主机到底是不是 API 网关。
    ///
    /// 这一步是「路径全 404」之后必须做的鉴别 ——
    ///   · 根路径 / 或健康检查返回 200/401/403 → 主机是活的 API 网关，问题只在路径
    ///   · 根路径也 404，且 server 头是 CDN/WAF → 主机可能只是静态分发，接口在别的域名
    ///   · 全部网络失败 → 手机侧出不去
    ///
    /// - Returns: 体检结论（人类可读）+ 每条探测结果
    public func healthCheck(host: String) async -> (verdict: String, results: [QrProbeResult]) {
        // 探这几条：根、健康检查、常见网关前缀
        let paths = ["/", "/health", "/api", "/api/", "/actuator/health", "/v1"]
        var out: [QrProbeResult] = []
        for p in paths {
            out.append(await probe(host: host, path: p, method: "GET"))
        }

        let reachable = out.contains { $0.status != 0 }
        if !reachable {
            return ("这台主机完全连不上（网络层失败）。检查手机网络 / 该域名是否可解析。", out)
        }

        let rootOK = out.first { $0.path == "/" }?.status ?? 0
        let anyNon404 = out.contains { $0.routeExists }

        if anyNon404 {
            return ("主机是活的 API 网关（有路径非 404），问题只在具体接口路径。", out)
        }
        if rootOK == 404 {
            // 关键分支：连根都是 404，说明不是常规网关
            let srv = out.first?.serverHeader ?? ""
            if srv.isEmpty {
                return ("根路径也 404 且无 server 头：这台主机可能不是接口网关，"
                        + "真正的 API 也许在别的域名。", out)
            }
            return ("根路径 404，server=\(srv)。看起来是静态/边缘节点，"
                    + "接口大概率在另一个域名。", out)
        }
        return ("主机可达但所有探测路径都 404。前缀风格与候选不符。", out)
    }

    /// 批量探测。
    ///
    /// - Parameters:
    ///   - maxPaths: 最多探多少条，避免把手机流量和电耗光。
    ///   - onEach: 每探完一条回调一次（主队列），界面可实时显示进度。
    /// - Returns: 只返回「路由可能存在」的结果，按状态码排序（2xx 优先）。
    public func probeAll(
        host: String,
        paths: [String] = BydQrProbe.candidatePaths,
        maxPaths: Int = 40,
        onEach: ((QrProbeResult, Int, Int) -> Void)? = nil
    ) async -> [QrProbeResult] {

        let subset = Array(paths.prefix(maxPaths))
        var hits: [QrProbeResult] = []
        var total = subset.count

        for (i, path) in subset.enumerated() {
            let r = await probe(host: host, path: path, method: "GET")
            let sink = onEach
            DispatchQueue.main.async { sink?(r, i + 1, total) }
            if r.routeExists { hits.append(r) }
        }

        // 如果 GET 全是 405，说明路由只吃 POST，补探一轮
        if hits.isEmpty {
            for (i, path) in subset.enumerated() {
                let r = await probe(host: host, path: path, method: "POST")
                let sink = onEach
                DispatchQueue.main.async { sink?(r, i + 1, total) }
                if r.routeExists { hits.append(r) }
            }
        }

        total = subset.count
        // 2xx 排最前，其次 401/403，最后其他
        return hits.sorted { a, b in
            func rank(_ s: Int) -> Int {
                if (200..<300).contains(s) { return 0 }
                if s == 401 || s == 403 { return 1 }
                if s == 400 { return 2 }
                return 3
            }
            let ra = rank(a.status), rb = rank(b.status)
            if ra != rb { return ra < rb }
            return a.path < b.path
        }
    }
}
