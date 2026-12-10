import XCTest
@testable import BydCarKey
@testable import BydCarKeyCrypto

/// 云链层测试。
///
/// 只测**纯函数**部分：JSON 组包、业务码解析、加密自检、字段提取。
/// 不发任何真实网络请求 —— 接口路径尚未抓包验证，联网测试没有意义。
final class BydCloudTests: XCTestCase {

    // MARK: - compact JSON

    func testCompactJSONSortsKeys() throws {
        // 键必须排序，否则同样数据可能产生不同字节序，
        // 导致服务端校验/签名不一致。
        let s = try BydCloud.compactJSON(["b": 2, "a": 1, "c": 3])
        XCTAssertEqual(s, #"{"a":1,"b":2,"c":3}"#)
    }

    func testCompactJSONNoSpaces() throws {
        let s = try BydCloud.compactJSON(["k": "v"])
        XCTAssertEqual(s, #"{"k":"v"}"#)
        XCTAssertFalse(s.contains(" "))
    }

    func testCompactJSONEscapesQuotes() throws {
        let s = try BydCloud.compactJSON(["k": #"a"b"#])
        XCTAssertEqual(s, #"{"k":"a\"b"}"#)
        // 必须是合法 JSON，能被解析回来
        let back = BydCloud.parseJSONObject(s)
        XCTAssertEqual(back?["k"] as? String, #"a"b"#)
    }

    func testCompactJSONEscapesNewline() throws {
        let s = try BydCloud.compactJSON(["k": "a\nb"])
        XCTAssertFalse(s.contains("\n"), "JSON 里不能有裸换行")
        let back = BydCloud.parseJSONObject(s)
        XCTAssertEqual(back?["k"] as? String, "a\nb")
    }

    func testCompactJSONUnicodeIsPreserved() throws {
        let s = try BydCloud.compactJSON(["品牌": "比亚迪"])
        let back = BydCloud.parseJSONObject(s)
        XCTAssertEqual(back?["品牌"] as? String, "比亚迪")
    }

    func testCompactJSONBooleansAndNumbers() throws {
        let s = try BydCloud.compactJSON(["t": true, "f": false, "i": 42, "d": 1.5])
        XCTAssertTrue(s.contains(#""t":true"#))
        XCTAssertTrue(s.contains(#""f":false"#))
        XCTAssertTrue(s.contains(#""i":42"#))
        XCTAssertTrue(s.contains(#""d":1.5"#))
    }

    func testCompactJSONNested() throws {
        let s = try BydCloud.compactJSON(["outer": ["inner": 1]])
        XCTAssertEqual(s, #"{"outer":{"inner":1}}"#)
    }

    func testCompactJSONArray() throws {
        let s = try BydCloud.compactJSON(["arr": [1, 2, 3]])
        XCTAssertEqual(s, #"{"arr":[1,2,3]}"#)
    }

    // MARK: - 业务码

    func testBusinessCodeVariants() {
        XCTAssertEqual(BydCloud.businessCode(["codeStatus": 10000]), 10000)
        XCTAssertEqual(BydCloud.businessCode(["code": 200]), 200)
        XCTAssertEqual(BydCloud.businessCode(["status": 1]), 1)
        // 字符串形态也要认
        XCTAssertEqual(BydCloud.businessCode(["code": "10000"]), 10000)
        XCTAssertNil(BydCloud.businessCode(["nothing": 1]))
    }

    func testBusinessMessageVariants() {
        XCTAssertEqual(BydCloud.businessMessage(["message": "ok"]), "ok")
        XCTAssertEqual(BydCloud.businessMessage(["msg": "err"]), "err")
        XCTAssertEqual(BydCloud.businessMessage(["none": 1]), "")
    }

    func testRequireOKPassesOnSuccessCodes() throws {
        XCTAssertNoThrow(try BydCloud.requireOK(["codeStatus": 10000]))
        XCTAssertNoThrow(try BydCloud.requireOK(["codeStatus": 0]))
        XCTAssertNoThrow(try BydCloud.requireOK(["codeStatus": 200]))
        // 没有码字段时认为响应体本身就是结果
        XCTAssertNoThrow(try BydCloud.requireOK(["data": 1]))
    }

    func testRequireOKThrowsOnFailure() {
        XCTAssertThrowsError(try BydCloud.requireOK(["codeStatus": 40001, "message": "无权限"])) { err in
            guard case BydCloudError.server(let code, let msg) = err else {
                return XCTFail("应是 server 错误，实得 \(err)")
            }
            XCTAssertEqual(code, 40001)
            XCTAssertEqual(msg, "无权限")
        }
    }

    // MARK: - 错误文案

    func testErrorDescriptions() {
        XCTAssertTrue(BydCloudError.http(404).errorDescription!.contains("404"))
        XCTAssertTrue(BydCloudError.unauthorized.errorDescription!.contains("登录"))
        XCTAssertTrue(BydCloudError.server(code: 1, message: "x").errorDescription!.contains("1"))
    }

    // MARK: - 加密自检

    func testSelfCheckPasses() {
        // 这是整个云链能工作的前提：密钥表加载、轮数、编码器都要对。
        // 它同时验证了「已知向量字节一致」这件事。
        let err = BydQrAuth.selfCheck()
        XCTAssertNil(err, "加密自检失败：\(err ?? "")")
    }

    // MARK: - 字段提取

    func testFirstStringVariants() {
        XCTAssertEqual(BydQrAuth.firstString(["uuid": "abc"], keys: ["uuid"]), "abc")
        // 数字也转成字符串
        XCTAssertEqual(BydQrAuth.firstString(["uuid": 123], keys: ["uuid"]), "123")
        // 嵌一层 data
        XCTAssertEqual(BydQrAuth.firstString(["data": ["uuid": "x"]], keys: ["uuid"]), "x")
        XCTAssertNil(BydQrAuth.firstString(["other": "y"], keys: ["uuid"]))
    }

    func testFirstIntVariants() {
        XCTAssertEqual(BydQrAuth.firstInt(["ttl": 120], keys: ["ttl"]), 120)
        XCTAssertEqual(BydQrAuth.firstInt(["ttl": "60"], keys: ["ttl"]), 60)
        XCTAssertNil(BydQrAuth.firstInt([:], keys: ["ttl"]))
    }

    // MARK: - 状态机

    func testInitialStateIsIdle() {
        let auth = BydQrAuth()
        XCTAssertEqual(auth.state, .idle)
        XCTAssertEqual(auth.round, 0)
        XCTAssertNil(auth.currentUuid)
    }

    func testStateText() {
        XCTAssertEqual(QrAuthState.preparing.text, "正在准备加密通道...")
        XCTAssertTrue(QrAuthState.waiting(uuid: "u", expiresIn: 60).text.contains("等待"))
        XCTAssertTrue(QrAuthState.failed("x").text.contains("x"))
        XCTAssertTrue(QrAuthState.success.isTerminal)
        XCTAssertTrue(QrAuthState.cancelled.isTerminal)
        XCTAssertFalse(QrAuthState.creating.isTerminal)
    }

    // MARK: - 端点可配置

    func testEndpointsAreOverridable() {
        // 路径是推定的，真机抓包后要能一处改全改。
        let old = BydQrEndpoints.create
        BydQrEndpoints.create = "/custom/create"
        XCTAssertEqual(BydQrEndpoints.create, "/custom/create")
        BydQrEndpoints.create = old
    }
}
