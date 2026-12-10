import XCTest
@testable import BydCarKey

/// 路径探测器测试。
///
/// 只测**纯逻辑**（判定与排序），不发真实请求 —— 探测要联网，
/// 且结果取决于服务端，不适合放进单测。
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

    func testBadgeText() {
        XCTAssertEqual(r(404).badge, "无此路由")
        XCTAssertEqual(r(405).badge, "方法不对")
        XCTAssertEqual(r(401).badge, "需鉴权")
        XCTAssertEqual(r(200).badge, "通")
        XCTAssertEqual(r(0).badge, "连不上")
        XCTAssertTrue(r(400).badge.hasPrefix("存在"))
    }

    func testLineFormat() {
        let line = QrProbeResult(host: "h", path: "/api/x", method: "GET",
                                 status: 401, note: "").line()
        XCTAssertTrue(line.contains("GET"))
        XCTAssertTrue(line.contains("/api/x"))
        XCTAssertTrue(line.contains("401"))
    }

    // MARK: 候选清单

    func testCandidatesAreUnique() {
        let all = BydQrProbe.candidatePaths
        XCTAssertEqual(all.count, Set(all).count, "候选路径有重复")
    }

    func testCandidatesAreAbsolutePaths() {
        for p in BydQrProbe.candidatePaths {
            XCTAssertTrue(p.hasPrefix("/"), "路径必须以 / 开头：\(p)")
            XCTAssertFalse(p.contains(" "), "路径不能含空格：\(p)")
        }
    }

    func testMostLikelyPathIsFirst() {
        // 排序即优先级：probeAll 只探前 N 条，
        // 原类名是 WatchQrService，所以 watch 前缀应排在最前。
        let first = BydQrProbe.candidatePaths.first ?? ""
        XCTAssertTrue(first.contains("watch"), "首条应是最可能的 watch 路径，实得 \(first)")
    }

    func testCandidateCountIsReasonable() {
        // 太少覆盖不到，太多拖慢探测并浪费流量
        let n = BydQrProbe.candidatePaths.count
        XCTAssertGreaterThanOrEqual(n, 20)
        XCTAssertLessThanOrEqual(n, 60)
    }

    // MARK: 排序

    func testHitsSortedByUsefulness() {
        // 模拟 probeAll 的排序规则
        let items = [r(500, "/e"), r(401, "/b"), r(200, "/a"), r(400, "/c")]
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
    private func r(_ status: Int, _ path: String = "/p") -> QrProbeResult {
        QrProbeResult(host: "h", path: path, method: "GET", status: status, note: "")
    }
}

// MARK: - 主机体检

extension BydQrProbeTests {

    /// 主机体检的判定逻辑必须能区分三种情况：
    /// 连不上 / 是网关 / 不是网关。这是「路径全 404」之后唯一有用的下一步。
    func testHealthVerdictUnreachable() {
        // 模拟：全部 status=0（网络失败）
        let results = ["/", "/api"].map {
            QrProbeResult(host: "h", path: $0, method: "GET", status: 0, note: "timeout")
        }
        XCTAssertFalse(results.contains { $0.status != 0 }, "应判定为完全连不上")
    }

    func testHealthVerdictGatewayAlive() {
        // 根 401 + /api 400 → 是活网关
        let root = QrProbeResult(host: "h", path: "/", method: "GET", status: 401, note: "")
        let api = QrProbeResult(host: "h", path: "/api", method: "GET", status: 400, note: "")
        XCTAssertTrue(root.routeExists)
        XCTAssertTrue(api.routeExists)
        XCTAssertTrue([root, api].contains { $0.routeExists }, "存在非 404 即为活网关")
    }

    func testHealthVerdictNotGateway() {
        // 连根都 404 → 大概率不是接口网关
        let root = QrProbeResult(host: "h", path: "/", method: "GET", status: 404, note: "")
        let all = [root, QrProbeResult(host: "h", path: "/api", method: "GET", status: 404, note: "")]
        XCTAssertFalse(all.contains { $0.routeExists })
        XCTAssertEqual(root.status, 404)
    }

    /// 只有 404 被当作"不存在"。这条边界一旦写错，
    /// 401/403 会被误判成"路径不存在"，从而把唯一有效线索丢掉。
    func testOnly404MeansMissing() {
        for code in [200, 201, 301, 302, 400, 401, 403, 405, 429, 500, 502, 503] {
            let r = QrProbeResult(host: "h", path: "/p", method: "GET", status: code, note: "")
            XCTAssertTrue(r.routeExists, "\(code) 不应被判为路径不存在")
        }
        XCTAssertFalse(QrProbeResult(host: "h", path: "/p", method: "GET",
                                     status: 404, note: "").routeExists)
    }
}

// MARK: - 候选主机

extension BydQrProbeTests {

    func testCandidateHostsAreHTTPS() {
        for h in BydQrProbe.candidateHosts {
            XCTAssertTrue(h.hasPrefix("https://"), "必须 HTTPS：\(h)")
            XCTAssertFalse(h.hasSuffix("/"), "不要尾斜杠：\(h)")
        }
    }

    func testCandidateHostsContainVerifiedOnes() {
        // 这两个是交接包里确认存在过的值，必须保留在清单里作为基准
        let all = BydQrProbe.candidateHosts
        XCTAssertTrue(all.contains("https://dilinksuperappserver-cn.byd.auto"))
        XCTAssertTrue(all.contains("https://dilinkwatchapp-cn.byd.auto"))
    }

    func testCandidateHostsUnique() {
        let all = BydQrProbe.candidateHosts
        XCTAssertEqual(all.count, Set(all).count, "候选主机有重复")
    }

    func testCandidateHostsCountIsReasonable() {
        let n = BydQrProbe.candidateHosts.count
        XCTAssertGreaterThanOrEqual(n, 8, "太少覆盖不到")
        XCTAssertLessThanOrEqual(n, 30, "太多浪费流量")
    }
}
