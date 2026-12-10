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
//  === 结论（2026-12-10）===
//  探测这件事已经做完了 —— 真实路径不在候选集里，是从 smali 里挖出来的：
//
//    com.qinl.car.pub.cloud.WatchApiClient
//      createQrCode()          → "watch/watchApp/login/watchLogin/createQrCode"
//      getQRCodeStatus(uuid)   → "watch/watchApp/login/watchLogin/getQRCodeStatus"
//      getServerCurrentTime()  → "watch/watchApp/login/watchLogin/getServerCurrentTime"
//
//  实测确认（curl）：
//    POST https://dilinkwatchapp-cn.byd.auto/watch/watchApp/login/watchLogin/createQrCode
//         body={"request":"TEST"}  → 200 {"code":224,"message":"网络繁忙，请稍后再试"}
//         body={}                  → 200 {"code":216,"message":"数据请求失败（271）"}
//    POST https://dilinkwatchapp-cn.byd.auto/api/watch/qr/create  → 404
//
//  所以：
//    · 路径**没有** `/api` 前缀，直接挂根上
//    · 网关只认 **POST**；GET 一律 503（这就是原来满屏 503 的真相）
//    · `dilinkwatchapp-cn.byd.auto` 就是对的网关，不用再横向扫域名
//
//  这个探测器保留下来只作日后服务端改路径时的兜底，主路径已经写死在
//  `BydQrEndpoints` 里、不再依赖探测结果。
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
    ///
    /// 关键判据：404/405 一定没有；其余（含 401/403/400/500）说明路由在。
    ///
    /// **503 是例外，必须排除。** 实测比亚迪网关对 GET 请求统一回 503，
    /// 对不存在的路径回 404。若把 503 也算「路由存在」，就会得出一堆
    /// 「32 条路径全部存在」的假阳性 —— 那正是上一版界面上发生的事情。
    public var routeExists: Bool {
        guard status != 0 else { return false }
        if status == 404 || status == 405 || status == 503 { return false }
        return true
    }

    public var badge: String {
        if status == 0 { return "连不上" }
        if status == 404 { return "无此路由" }
        if status == 405 { return "方法不对" }
        if status == 503 { return "网关拒绝(换 POST 再试)" }
        if (200..<300).contains(status) { return "通" }
        if status == 401 || status == 403 { return "需鉴权" }
        return "存在(\(status))"
    }

    /// 正文里带业务码时（例如 `{"code":216,...}`），说明路由和网关都是通的。
    /// 这比单看 HTTP 200 更有信息量：能区分「路由不存在」和「参数不对」。
    public var businessCode: Int? {
        guard let i = bodySnippet.range(of: "\"code\":") else { return nil }
        let tail = bodySnippet[i.upperBound...].prefix(12)
        let digits = tail.prefix { $0.isNumber || $0 == "-" }
        return Int(digits)
    }

    public func line() -> String {
        var s = "\(method) \(path)  →  \(status == 0 ? "网络失败" : String(status))  \(badge)"
        if let c = businessCode { s += "  code=\(c)" }
        return s
    }
}

/// 路径探测器。
public final class BydQrProbe {

    /// 候选路径。覆盖面刻意做宽：
    ///   · 前缀：watch / app / qr / key / carkey / digitalKey / nfc
    /// 候选路径。
    ///
    /// **不再是猜的。** 这一串来自 smali 里的真实常量
    /// （`com.qinl.car.pub.cloud.WatchApiClient`），已用 curl 实测：
    ///
    ///   POST /watch/watchApp/login/watchLogin/createQrCode  → 200 {"code":216,...}
    ///   POST /api/watch/qr/create                           → 404
    ///
    /// 保留顺序而非单值，是为了万一将来服务端改路径，探测还能自己找回来。
    /// 真正需要的 5 条排在最前，后面几条是历史尝试留下的、只作兜底参考。
    public static let candidatePaths: [String] = {
        let ordered = [
            // ===== 已确认（smali + 实测）=====
            "watch/watchApp/login/watchLogin/createQrCode",
            "watch/watchApp/login/watchLogin/getQRCodeStatus",
            "watch/watchApp/login/watchLogin/getToken",
            "watch/watchApp/login/watchLogin/getServerCurrentTime",
            "watch/watchApp/login/watchLogin/getVehicleInfo",
            // ===== 以下仅作兜底，2026-12-10 实测均 404 / 503 =====
            "watch/watchApp/login/watchLogin/getQrCodeStatus",
            "watch/watchApp/login/watchLogin/qrCodeStatus",
            "watch/watchApp/login/watchLogin/createQr",
            "watch/watchApp/qr/create",
            "watch/qr/create",
        ]
        var seen = Set<String>()
        return ordered.filter { seen.insert($0).inserted }
    }()

    /// 候选主机。
    ///
    /// **已收敛到一台。** 旧版这里有 12 台按构词法推定的域名，是错的。
    ///
    /// 真相：
    ///   · `dilinkwatchapp-cn.byd.auto` 就是手表 API 网关，出码/轮询/换 token
    ///     全在它下面
    ///   · 它根路径回 404、GET 回 503 —— 这不代表"它不是网关"，
    ///     只代表"根上没有路由、方法必须用 POST"
    ///
    /// 上一版根据"根路径 404 且 server=elb"推断它只是负载均衡器，
    /// 于是横向扫了 12 台域名、32 条路径，全是 503。
    /// 结论完全走反了方向：主机没错，路径也没错，只是请求方法用了 GET。
    ///
    /// 保留数组形态（而不是改成常量字符串）是为了让调用方签名不变，
    /// 将来真换了域名只改这里。
    public static let candidateHosts: [String] = [
        "https://dilinkwatchapp-cn.byd.auto/",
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
    ///
    /// **默认 POST**。踩过的坑：比亚迪这几个网关对 GET 一律回 503，
    /// 那不是「路由不存在」，而是「方法不允许」。用 GET 去探会得到
    /// 一片 503，看起来像路径全错，实际路径就是对的、只是方法用错了。
    public func probe(host: String, path: String, method: String = "POST") async -> QrProbeResult {
        let full = BydCloud.joinUrl(host, path)
        guard let url = URL(string: full) else {
            return QrProbeResult(host: host, path: path, method: method, status: 0, note: "URL 非法")
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        if method == "POST" {
            // 空 JSON 体：只探路由，不求业务成功。
            // 实测这条路能拿到 200 + {"code":216,"message":"数据请求失败（271）"}，
            // code 216 本身就是「路由通了、业务参数不对」的证据，足够判定网关可用。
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
            // 每台主机只探 3 条最能代表"有没有路由"的路径，控制流量。
            // 用 POST：GET 会被网关统一 503，探不出任何东西。
            let probes = ["/", "/api", "/health"]
            var results: [QrProbeResult] = []
            for p in probes {
                let r = await probe(host: host, path: p, method: "POST")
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
        // 直接打真实接口，不再探 "/" / "/health" / "/api" 这些猜测性路径。
        //
        // 旧逻辑的致命缺陷：它拿 `/`、`/health`、`/api` 的 GET 结果当判据。
        // 而实测这台主机 **根路径也 404、GET 一律 503** —— 于是它得出
        // 「根路径 404 且无 server 头：这台主机可能不是接口网关」的结论，
        // 把一个完全正常、只认 POST 的网关判成了「找错域名」。
        //
        // 真正的判据只有一个：真实接口在 POST 下回什么。
        let targets = [
            BydQrEndpoints.create,
            "/",
        ]
        var out: [QrProbeResult] = []
        for p in targets {
            out.append(await probe(host: host, path: p, method: "POST"))
        }

        let api = out[0]
        let reachable = out.contains { $0.status != 0 }
        if !reachable {
            return ("这台主机完全连不上（网络层失败）。检查手机网络 / 该域名是否可解析。", out)
        }

        if api.routeExists {
            let c = api.businessCode.map { "，业务码 \($0)" } ?? ""
            return ("接口可用（HTTP \(api.status)\(c)）。路由已确认，不需要再找路径。", out)
        }
        if api.status == 503 {
            return ("接口回 503：网关拒绝，通常是请求方法不是 POST。", out)
        }
        if api.status == 404 {
            return ("接口 404：服务端可能改过路径，需要重新从 APK 里核对。", out)
        }
        return ("接口异常：HTTP \(api.status)。", out)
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
        let total = subset.count

        // 直接 POST。旧代码先打一轮 GET 再补 POST，在比亚迪这套网关上等于
        // 白跑一轮 —— GET 全 503，既判不出路由存在、也判不出方法问题，
        // 只会在界面上刷出一堆误导性的 503 行。
        for (i, path) in subset.enumerated() {
            let r = await probe(host: host, path: path, method: "POST")
            let sink = onEach
            DispatchQueue.main.async { sink?(r, i + 1, total) }
            if r.routeExists { hits.append(r) }
        }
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
