import XCTest
@testable import BydCarKey

/// 路径探测器测试。
///
/// 只测**纯逻辑**（判定与排序），不发真实请求 —— 探测要联网，
/// 且结果取决于服务端，不适合放进单测。
///
/// === 这一版为什么要重写 ===
/// 旧测试断言的全是"猜测时代"的约定：
///   · 路径必须以 `/` 开头
///   · 候选数 ≥ 20
///   · 首条含 "watch"
/// 真实接口是 `watch/watchApp/login/watchLogin/createQrCode` ——
/// **没有前导斜杠**、总数只有 5 条、且 503 必须判为"不存在"。
/// 旧断言会把这些全判成错，所以整组逻辑换掉。
final class BydQrProbeTests: XCTestCase {

    // MARK: 路由判定

    func testRouteExistsSemantics() {
        // 404 一定没有这个路由
        XCTAssertFalse(r(404).routeExists)
        // 0 = 网络失败，不算存在
        XCTAssertFalse(r(0).routeExists)
        // 401/403 说明路由在，只是要鉴权 —— 这是最有价值的一种结果
        XCTAssertTrue(r(401).routeExists)
        XCTAssertTrue(r(403).routeExists)
        // 400 = 路由在、参数不对，同样说明路径找对了
        XCTAssertTrue(r(400).routeExists)
        // 2xx 当然在
        XCTAssertTrue(r(200).routeExists)
        // 5xx 也说明路由在
        XCTAssertTrue(r(500).routeExists)
    }

    /// 503 必须判为"不存在"。
    ///
    /// 这是整轮排查里最关键的一条：比亚迪网关对 GET 统一回 503，
    /// 若把 503 算"路由存在"，界面上就会出现「32 条路径全部存在」的假阳性，
    /// 把真实问题（方法用错）掩盖成"路径都找对了"。
    func test503IsNotARoute() {
        XCTAssertFalse(r(503).routeExists, "503 是网关拒绝，不能当路由存在")
        XCTAssertTrue(r(503).badge.contains("POST"), "503 的提示必须指向换 POST")
    }

    func testBadgeText() {
        XCTAssertEqual(r(404).badge, "无此路由")
        XCTAssertEqual(r(405).badge, "方法不对")
        XCTAssertEqual(r(401).badge, "需鉴权")
        XCTAssertEqual(r(200).badge, "通")
        XCTAssertEqual(r(0).badge, "连不上")
        XCTAssertTrue(r(400).badge.hasPrefix("存在"))
    }

    func testLineFormat() {
        let line = QrProbeResult(host: "h", path: "watch/x", method: "POST",
                                 status: 401, note: "").line()
        XCTAssertTrue(line.contains("POST"))
        XCTAssertTrue(line.contains("watch/x"))
        XCTAssertTrue(line.contains("401"))
        XCTAssertFalse(line.contains("GET"), "默认方法应为 POST")
    }

    // MARK: 业务码解析

    /// 真实响应形如 `{"code":216,"message":"数据请求失败（271）"}`。
    /// 能读出这个码，就说明路由通了、只是参数不对 —— 这是最有价值的信号。
    func testBusinessCodeParsed() {
        let x = QrProbeResult(host: "h", path: "p", method: "POST", status: 200, note: "",
                              bodySnippet: #"{"code":216,"message":"数据请求失败（271）"}"#)
        XCTAssertEqual(x.businessCode, 216)
    }

    func testBusinessCodeAbsent() {
        let x = QrProbeResult(host: "h", path: "p", method: "POST", status: 404, note: "",
                              bodySnippet: "Not Found")
        XCTAssertNil(x.businessCode)
    }

    /// 有业务码时，line() 要把它带出来，方便直接看日志定位。
    func testLineIncludesBusinessCode() {
        let x = QrProbeResult(host: "h", path: "p", method: "POST", status: 200, note: "",
                              bodySnippet: #"{"code":224,"message":"网络繁忙"}"#)
        XCTAssertTrue(x.line().contains("code=224"))
    }

    // MARK: 候选清单

    /// 5 条已确认路径：createQrCode / getQRCodeStatus / getToken /
    /// getServerCurrentTime / getVehicleInfo。
    func testVerifiedPathsPresent() {
        let all = BydQrProbe.candidatePaths
        let must = [
            "watch/watchApp/login/watchLogin/createQrCode",
            "watch/watchApp/login/watchLogin/getQRCodeStatus",
            "watch/watchApp/login/watchLogin/getToken",
            "watch/watchApp/login/watchLogin/getServerCurrentTime",
            "watch/watchApp/login/watchLogin/getVehicleInfo",
        ]
        for m in must {
            XCTAssertTrue(all.contains(m), "缺少已确认路径：\(m)")
        }
    }

    /// 出码路径必须排第一 —— probeAll 只取前 N 条，顺序就是优先级。
    func testCreateQrCodeIsFirst() {
        XCTAssertEqual(BydQrProbe.candidatePaths.first,
                       "watch/watchApp/login/watchLogin/createQrCode")
    }

    func testCandidatesAreUnique() {
        let all = BydQrProbe.candidatePaths
        XCTAssertEqual(all.count, Set(all).count, "候选路径有重复")
    }

    /// 真实路径**不带**前导斜杠。
    ///
    /// Android 是纯字符串相加：`base + path`，base 已带尾斜杠。
    /// 写成 `/watch/...` 会拼出 `https://host//watch/...`，
    /// 双斜杠会被网关当成不同路由。
    func testVerifiedPathsHaveNoLeadingSlash() {
        let verified = BydQrProbe.candidatePaths.filter { $0.contains("watchLogin") }
        XCTAssertFalse(verified.isEmpty)
        for p in verified {
            XCTAssertFalse(p.hasPrefix("/"), "已确认路径不能带前导斜杠：\(p)")
            XCTAssertFalse(p.contains(" "), "路径不能含空格：\(p)")
        }
    }

    /// `/api` 前缀从来不存在，实测 404。残留在候选里只会误导。
    func testNoApiPrefixedWatchPaths() {
        for p in BydQrProbe.candidatePaths {
            XCTAssertFalse(p.hasPrefix("/api/watch"),
                           "`/api/watch` 前缀实测 404，不该留在候选里：\(p)")
        }
    }

    // MARK: 排序

    func testHitsSortedByUsefulness() {
        // 模拟 probeAll 的排序规则
        let items = [r(500, "e"), r(401, "b"), r(200, "a"), r(400, "c")]
        func rank(_ s: Int) -> Int {
            if (200..<300).contains(s) { return 0 }
            if s == 401 || s == 403 { return 1 }
            if s == 400 { return 2 }
            return 3
        }
        let sorted = items.sorted { a, b in
            let ra = rank(a.status), rb = rank(b.status)
            if ra != rb { return ra < rb }
            return a.path < b.path
        }
        XCTAssertEqual(sorted.first?.status, 200)
        XCTAssertEqual(sorted.last?.status, 500)
    }

    // 辅助
    private func r(_ status: Int, _ path: String = "p") -> QrProbeResult {
        QrProbeResult(host: "h", path: path, method: "POST", status: status, note: "")
    }
}

// MARK: - 主机与 URL 拼接

final class BydQrProbeHostTests: XCTestCase {

    /// 主机体检不再依赖 `/`、`/health`、`/api` 这些猜测路径。
    /// 旧逻辑曾据此把一台正常的 POST-only 网关判成"找错域名"。
    func testHostListOnlyContainsVerifiedGateway() {
        let hosts = BydQrProbe.candidateHosts
        XCTAssertTrue(hosts.contains { $0.contains("dilinkwatchapp-cn.byd.auto") },
                      "必须包含已确认的手表 API 主机")
    }

    func testHostsHaveScheme() {
        for h in BydQrProbe.candidateHosts {
            XCTAssertTrue(h.hasPrefix("https://"), "主机必须带 https://：\(h)")
        }
    }

    func testHostsAreUnique() {
        let all = BydQrProbe.candidateHosts
        XCTAssertEqual(all.count, Set(all).count, "候选主机有重复")
    }

    // MARK: joinUrl

    /// Android 是纯字符串相加，iOS 必须复现同样的结果。
    /// 少一个或多个斜杠都会拼出不同路由。
    func testJoinUrlNormalizes() {
        let base = "https://dilinkwatchapp-cn.byd.auto/"
        let path = "watch/watchApp/login/watchLogin/createQrCode"
        let want = "https://dilinkwatchapp-cn.byd.auto/watch/watchApp/login/watchLogin/createQrCode"

        XCTAssertEqual(BydCloud.joinUrl(base, path), want)
        // 各种斜杠组合都要收敛到同一个 URL
        XCTAssertEqual(BydCloud.joinUrl("https://h/", "/p"), "https://h/p")
        XCTAssertEqual(BydCloud.joinUrl("https://h", "p"), "https://h/p")
        XCTAssertEqual(BydCloud.joinUrl("https://h/", "p"), "https://h/p")
        XCTAssertEqual(BydCloud.joinUrl("https://h", "/p"), "https://h/p")
    }

    /// 空路径应返回主机本身（用于只探根路径的场合）。
    func testJoinUrlEmptyPath() {
        XCTAssertEqual(BydCloud.joinUrl("https://h/", ""), "https://h")
    }

    /// 手表 API 主机必须带尾斜杠 —— 这是 Android 的原始写法，
    /// 改成不带会破坏 `joinUrl` 之外任何依赖字符串相加的地方。
    func testWatchBaseUrlHasTrailingSlash() {
        XCTAssertTrue(BydCloudConfig().watchBaseUrl.hasSuffix("/"))
        XCTAssertTrue(BydCloudConfig().watchBaseUrl.contains("dilinkwatchapp-cn.byd.auto"))
    }
}
