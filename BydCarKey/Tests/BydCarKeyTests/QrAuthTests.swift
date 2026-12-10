//
//  QrAuthTests.swift
//  BydCarKeyTests
//
//  扫码授权层单测：`WatchCipher` + `WatchPyEncode` + `WatchSession` + `WatchKeyMaterial`。
//
//  === 为什么这些测试重要 ===
//  这条链路有多个「名字骗人」的坑，必须用断言钉死，否则以后重构必然回归：
//  1. `aes256CbcEncryptBase64Key` 名字带 Base64，**输出其实是大写 HEX**；
//  2. `key32` 对超长 key 是**截断**、对过短 key 是**右补零**，不是哈希；
//  3. `buildWatchSign` 不做字典序排序，且末尾追加 `password=signKey`；
//  4. `blueToothPassword` 是 **28 位十六进制原文**，不能再次 MD5。
//

import XCTest
@testable import BydCarKey
@testable import BydCarKeyCrypto

final class QrAuthTests: XCTestCase {

    // MARK: - key32

    /// 32 字节的 base64 → 原样返回。
    func testKey32Exact32() {
        let raw = [UInt8](repeating: 0xAB, count: 32)
        let b64 = Base64Codec.encode(raw)
        XCTAssertEqual(WatchCipher.key32(b64), raw)
    }

    /// 超过 32 字节 → 截断到前 32 字节（不是哈希）。
    func testKey32Truncates() {
        var raw = [UInt8](repeating: 0x11, count: 48)
        raw[32] = 0xFF
        let b64 = Base64Codec.encode(raw)
        let k = WatchCipher.key32(b64)
        XCTAssertEqual(k.count, 32)
        XCTAssertEqual(k, [UInt8](repeating: 0x11, count: 32))
    }

    /// 不足 32 字节 → 右侧补零。
    func testKey32PadsRight() {
        let raw: [UInt8] = [1, 2, 3, 4]
        let b64 = Base64Codec.encode(raw)
        let k = WatchCipher.key32(b64)
        XCTAssertEqual(k.count, 32)
        XCTAssertEqual(Array(k.prefix(4)), raw)
        XCTAssertEqual(Array(k.suffix(28)), [UInt8](repeating: 0, count: 28))
    }

    // MARK: - AES-256-CBC

    /// 加密结果是**大写 HEX**，长度是 32 字符的整数倍（16 字节块）。
    func testEncryptOutputsUppercaseHex() throws {
        let key = Base64Codec.encode([UInt8](repeating: 0x2A, count: 32))
        let ct = try WatchCipher.aes256CbcEncryptHex(plain: "hello", keyB64: key)
        XCTAssertEqual(ct, ct.uppercased(), "必须是全大写")
        XCTAssertTrue(ct.allSatisfy { $0.isHexDigit }, "必须是纯十六进制")
        XCTAssertEqual(ct.count % 32, 0, "密文长度应为 16 字节的整数倍")
    }

    /// 加密→解密可逆。
    func testCbcRoundTrip() throws {
        let key = Base64Codec.encode((0..<32).map { UInt8($0) })
        for plain in ["", "a", "hello world", "中文测试", String(repeating: "x", count: 200)] {
            let ct = try WatchCipher.aes256CbcEncryptHex(plain: plain, keyB64: key)
            let back = try WatchCipher.aes256CbcDecryptString(ct, keyB64: key)
            XCTAssertEqual(back, plain, "明文 `\(plain)` 往返失败")
        }
    }

    /// 相同明文 + 固定零 IV → 相同密文（CBC 无随机 IV）。
    func testCbcDeterministic() throws {
        let key = Base64Codec.encode([UInt8](repeating: 7, count: 32))
        let a = try WatchCipher.aes256CbcEncryptHex(plain: "same", keyB64: key)
        let b = try WatchCipher.aes256CbcEncryptHex(plain: "same", keyB64: key)
        XCTAssertEqual(a, b)
    }

    /// 不同 key 产生不同密文。
    func testDifferentKeysDiffer() throws {
        let k1 = Base64Codec.encode([UInt8](repeating: 1, count: 32))
        let k2 = Base64Codec.encode([UInt8](repeating: 2, count: 32))
        let a = try WatchCipher.aes256CbcEncryptHex(plain: "x", keyB64: k1)
        let b = try WatchCipher.aes256CbcEncryptHex(plain: "x", keyB64: k2)
        XCTAssertNotEqual(a, b)
    }

    /// 解密非法输入要抛错而不是崩。
    func testDecryptRejectsBadInput() {
        let key = Base64Codec.encode([UInt8](repeating: 3, count: 32))
        XCTAssertThrowsError(
            try WatchCipher.aes256CbcDecryptString("ABCD", keyB64: key)
        )
    }

    // MARK: - HMAC

    /// HMAC-SHA256 输出 64 位大写 HEX。
    func testHmacSha256Shape() {
        let h = WatchCipher.hmacSha256Hex(text: "abc", key: "k")
        XCTAssertEqual(h.count, 64)
        XCTAssertEqual(h, h.uppercased())
    }

    /// key 或 text 变了，结果必须变。
    func testHmacSensitive() {
        let a = WatchCipher.hmacSha256Hex(text: "abc", key: "k1")
        let b = WatchCipher.hmacSha256Hex(text: "abc", key: "k2")
        let c = WatchCipher.hmacSha256Hex(text: "abd", key: "k1")
        XCTAssertNotEqual(a, b)
        XCTAssertNotEqual(a, c)
    }

    // MARK: - MD5

    /// 已知 MD5 向量：`abc` → 900150983CD24FB0D6963F7D28E17F72。
    func testMd5KnownVector() {
        XCTAssertEqual(WatchCipher.md5Hex("abc"), "900150983CD24FB0D6963F7D28E17F72")
    }

    /// 空串 MD5 → D41D8CD98F00B204E9800998ECF8427E。
    func testMd5Empty() {
        XCTAssertEqual(WatchCipher.md5Hex(""), "D41D8CD98F00B204E9800998ECF8427E")
    }

    // MARK: - buildWatchSign

    /// 签名材料拼装：`k=v&…&password=signKey`，且**不排序**。
    ///
    /// 这里用「换序会得到不同签名」来反证不排序。
    func testSignOrderMatters() {
        let p1: [(String, String)] = [("a", "1"), ("b", "2")]
        let p2: [(String, String)] = [("b", "2"), ("a", "1")]
        let s1 = WatchCipher.buildWatchSign(params: p1, signKey: "key")
        let s2 = WatchCipher.buildWatchSign(params: p2, signKey: "key")
        XCTAssertNotEqual(s1, s2, "签名必须保持插入顺序，不能做字典序排序")
    }

    /// `sign` 键自身必须被跳过。
    func testSignSkipsSelf() {
        let base: [(String, String)] = [("a", "1")]
        let withSign = base + [("sign", "SHOULD_BE_IGNORED")]
        let s1 = WatchCipher.buildWatchSign(params: base, signKey: "k")
        let s2 = WatchCipher.buildWatchSign(params: withSign, signKey: "k")
        XCTAssertEqual(s1, s2, "sign 字段不应参与签名")
    }

    /// 手工核对的期望值：拼装串 = "a=1&" + "password=k"。
    func testSignMatchesManualComputation() {
        let params: [(String, String)] = [("a", "1")]
        let expectMaterial = "a=1&password=k"
        let expect = WatchCipher.hmacSha256Hex(text: expectMaterial, key: "k")
        let got = WatchCipher.buildWatchSign(params: params, signKey: "k")
        XCTAssertEqual(got, expect, "签名材料应为 `a=1&password=k`")
    }

    // MARK: - WatchPyEncode

    /// 双引号与反斜杠要转义。
    func testQuoteEscapes() {
        XCTAssertEqual(WatchPyEncode.quote("a\"b"), "\"a\\\"b\"")
        XCTAssertEqual(WatchPyEncode.quote("a\\b"), "\"a\\\\b\"")
        XCTAssertEqual(WatchPyEncode.quote("a\nb"), "\"a\\nb\"")
        XCTAssertEqual(WatchPyEncode.quote("a\tb"), "\"a\\tb\"")
    }

    /// 普通字符串原样包引号。
    func testQuotePlain() {
        XCTAssertEqual(WatchPyEncode.quote("abc"), "\"abc\"")
        XCTAssertEqual(WatchPyEncode.quote(""), "\"\"")
    }

    /// Map 序列化：`{"k": "v", "k2": "v2"}`，冒号与逗号后都有空格。
    func testValueMapFormat() {
        let s = WatchPyEncode.value([("k", "v"), ("k2", "v2")])
        XCTAssertEqual(s, "{\"k\": \"v\", \"k2\": \"v2\"}")
    }

    /// 空表 → `{}`。
    func testValueEmptyMap() {
        XCTAssertEqual(WatchPyEncode.value([]), "{}")
    }

    /// 布尔必须是 Python 风格 `True` / `False`，不是 JSON 的 `true`。
    func testValuePythonBool() {
        XCTAssertEqual(WatchPyEncode.value(WatchPyValue.bool(true)), "True")
        XCTAssertEqual(WatchPyEncode.value(WatchPyValue.bool(false)), "False")
    }

    /// None 而不是 null。
    func testValuePythonNone() {
        XCTAssertEqual(WatchPyEncode.value(WatchPyValue.none), "None")
    }

    /// List 用 `[a, b]`，逗号后有空格。
    func testValueListFormat() {
        let v = WatchPyValue.list([.string("a"), .int(2)])
        XCTAssertEqual(WatchPyEncode.value(v), "[\"a\", 2]")
    }

    // MARK: - WatchSession

    /// Android 导出的会话 JSON 能正确解析。
    func testSessionFromAndroidJSON() {
        let json = """
        {"watch_imei":"abc=","identifier":"166","identifier_type":"0",
         "objective":"LVTEST00000000001","vehicle_brand":"1","app_channel":"99",
         "app_version":"580","soft_type":"0","terminal_type":"1",
         "pass_word":"0123456789ABCDEF0123456789ABCDEF","auto_type":"秦L DM-i",
         "energy_type":"2","tbox_version":"3","plate":"测A00000","model":"秦L DM-i",
         "time_base":1645,"sign_token":"s","encry_token":"e"}
        """
        guard let s = WatchSession.fromAndroidJSON(json) else {
            return XCTFail("解析失败")
        }
        XCTAssertEqual(s.watchImei, "abc=")
        XCTAssertEqual(s.objective, "LVTEST00000000001")
        XCTAssertEqual(s.appChannel, "99")
        XCTAssertEqual(s.timeBase, 1645)
        XCTAssertEqual(s.signToken, "s")
        XCTAssertEqual(s.autoType, "秦L DM-i")
    }

    /// 缺 watcImei / identifier / objective / passWord 时校验必须失败。
    func testSessionValidateRejectsIncomplete() {
        let empty = WatchSession()
        XCTAssertThrowsError(try empty.validate())

        var partial = WatchSession()
        partial.watchImei = "x"
        XCTAssertThrowsError(try partial.validate())

        partial.identifier = "1"
        partial.objective = "vin"
        XCTAssertThrowsError(try partial.validate(), "还缺 passWord")

        partial.passWord = "k"
        XCTAssertNoThrow(try partial.validate())
    }

    /// 导出再导入应保持一致。
    func testSessionJSONRoundTrip() {
        var s = WatchSession()
        s.watchImei = "w"
        s.identifier = "i"
        s.objective = "o"
        s.passWord = "p"
        s.timeBase = 99
        let back = WatchSession.fromAndroidJSON(s.toAndroidJSON())
        XCTAssertNotNil(back)
        XCTAssertEqual(back?.watchImei, "w")
        XCTAssertEqual(back?.identifier, "i")
        XCTAssertEqual(back?.objective, "o")
        XCTAssertEqual(back?.passWord, "p")
        XCTAssertEqual(back?.timeBase, 99)
    }

    /// 非法 JSON 返回 nil，不崩。
    func testSessionRejectsGarbage() {
        XCTAssertNil(WatchSession.fromAndroidJSON("not json"))
        XCTAssertNil(WatchSession.fromAndroidJSON("[]"))
    }

    // MARK: - WatchKeyMaterial

    /// 完整响应解析。
    func testParseKeyMaterialFull() {
        let resp = """
        {"bluetoothMacAddress":"AA:BB:CC:DD:EE:FF",
         "blueToothPassword":"0A1B2C3D4E5F60718293A4B5C6D7",
         "empowerBluetoothKeyNo":12345,
         "authBluetoothProtocol":"0",
         "authBluetoothProtocolState":"1",
         "vin":"LVTEST00000000001","family":"秦L",
         "phoneCands":["13800138000","13800000000"]}
        """
        let m = WatchQrClient.parseKeyMaterial(resp)
        XCTAssertEqual(m.bluetoothMacAddress, "AA:BB:CC:DD:EE:FF")
        XCTAssertEqual(m.blueToothPassword, "0A1B2C3D4E5F60718293A4B5C6D7")
        XCTAssertEqual(m.empowerBluetoothKeyNo, 12345)
        XCTAssertEqual(m.vin, "LVTEST00000000001")
        XCTAssertEqual(m.phoneCands.count, 2)
        XCTAssertFalse(m.isNewProtocol, "authBluetoothProtocol=0 → 老协议")
        XCTAssertEqual(m.protocolMode, .legacy)
    }

    /// `authBluetoothProtocol=1` → 新协议。
    func testParseKeyMaterialNewProtocol() {
        let m = WatchQrClient.parseKeyMaterial(#"{"authBluetoothProtocol":"1"}"#)
        XCTAssertTrue(m.isNewProtocol)
        XCTAssertEqual(m.protocolMode, .dk)
    }

    /// 缺 `empowerBluetoothKeyNo` → 保持 -1 哨兵。
    func testParseKeyMaterialKeyNoDefault() {
        let m = WatchQrClient.parseKeyMaterial(#"{"vin":"x"}"#)
        XCTAssertEqual(m.empowerBluetoothKeyNo, -1)
    }

    /// `phoneCands` 以逗号分隔字符串给出时也要能拆。
    func testParseKeyMaterialPhoneString() {
        let m = WatchQrClient.parseKeyMaterial(
            #"{"phoneCands":"13800138000,13800000000,,"}"#
        )
        XCTAssertEqual(m.phoneCands, ["13800138000", "13800000000"])
    }

    /// 垃圾输入返回空结构，不崩。
    func testParseKeyMaterialGarbage() {
        let m = WatchQrClient.parseKeyMaterial("boom")
        XCTAssertEqual(m, WatchKeyMaterial())
    }

    // MARK: - 状态判定

    /// `status=2` 表示已确认。
    func testIsConfirmedStatus2() {
        XCTAssertTrue(WatchQrClient.isConfirmed(#"{"status":"2"}"#))
        XCTAssertTrue(WatchQrClient.isConfirmed(#"{"status":2}"#))
    }

    /// `status=0/1/3` 都不是已确认。
    func testIsConfirmedOther() {
        XCTAssertFalse(WatchQrClient.isConfirmed(#"{"status":"0"}"#))
        XCTAssertFalse(WatchQrClient.isConfirmed(#"{"status":"1"}"#))
        XCTAssertFalse(WatchQrClient.isConfirmed(#"{"status":"3"}"#))
        XCTAssertFalse(WatchQrClient.isConfirmed("garbage"))
    }

    /// 显式 `confirmed=true` 也认。
    func testIsConfirmedBool() {
        XCTAssertTrue(WatchQrClient.isConfirmed(#"{"confirmed":true}"#))
        XCTAssertFalse(WatchQrClient.isConfirmed(#"{"confirmed":false}"#))
    }

    // MARK: - 端点常量

    /// 12 条路径逐条核对（防止手滑改错）。
    func testEndpointPaths() {
        XCTAssertEqual(
            WatchQrEndpoints.createQrCode,
            "watch/watchApp/login/watchLogin/createQrCode"
        )
        XCTAssertEqual(
            WatchQrEndpoints.qrCodeStatus,
            "watch/watchApp/login/watchLogin/getQRCodeStatus"
        )
        XCTAssertEqual(
            WatchQrEndpoints.getToken,
            "watch/watchApp/login/watchLogin/getToken"
        )
        XCTAssertEqual(
            WatchQrEndpoints.serverTime,
            "watch/watchApp/login/watchLogin/getServerCurrentTime"
        )
        XCTAssertEqual(
            WatchQrEndpoints.vehicleInfo,
            "watch/watchApp/login/watchLogin/getVehicleInfo"
        )
        XCTAssertEqual(
            WatchQrEndpoints.watchBlueInfo,
            "watch/discern/bluetooth/getWatchBlueInfo"
        )
        XCTAssertEqual(WatchQrEndpoints.statusNow, "watch/control/rc/getStatusNow")
        XCTAssertEqual(WatchQrEndpoints.remoteAwake, "watch/control/rc/remoteAwakeRequest")
        XCTAssertEqual(WatchQrEndpoints.remoteControl, "watch/control/rc/remoteControl")
        XCTAssertEqual(
            WatchQrEndpoints.remoteControlResult,
            "watch/control/rc/remoteControlResult"
        )
        XCTAssertEqual(
            WatchQrEndpoints.realTimeRequest,
            "watch/vehicleInfo/vehicle/vehicleRealTimeRequest"
        )
        XCTAssertEqual(
            WatchQrEndpoints.realTimeResult,
            "watch/vehicleInfo/vehicle/vehicleRealTimeResult"
        )
    }
}
