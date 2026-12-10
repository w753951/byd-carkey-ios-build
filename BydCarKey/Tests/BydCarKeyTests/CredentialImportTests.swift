//
//  CredentialImportTests.swift
//  BydCarKeyTests
//
//  Android 凭证导入的单测。
//
//  === 关键回归点 ===
//  用户的真实凭证是 `ble_watch_pwd = 0A1B2C3D4E5F60718293A4B5C6D7`
//  （28 位十六进制 = 14 字节载荷）。Android 侧**直接 hex 解码**这段，
//  绝不再 MD5。早期 iOS 版本对每个候选都做 MD5，导致口令帧完全错误、
//  车端拒绝握手。这组测试把这个行为钉死。
//

import XCTest
@testable import BydCarKey
@testable import BydCarKeyCrypto

final class CredentialImportTests: XCTestCase {

    /// 用户的真实凭证（脱敏保留结构，值取自 MuMu 运行时）。
    private let realJSON = """
    {
      "legacy": {
        "ble_target_mac": "AA:BB:CC:DD:EE:FF",
        "ble_watch_pwd": "0A1B2C3D4E5F60718293A4B5C6D7",
        "ble_watch_user_id": "13800138000",
        "ble_watch_vin": "LVTEST00000000001",
        "carkey_mode": "legacy"
      },
      "cloud_session": {
        "watch_imei": "dGVzdC13YXRjaC1pbWVpLXBsYWNlaG9sZGVyLXZhbHVlLTMyYnk=",
        "sign_token": "dGVzdC1zaWduLXRva2VuLXBsYWNlaG9sZGVyLXZhbHVlLTMyYnk=",
        "encry_token": "dGVzdC1lbmNyeS10b2tlbi1wbGFjZWhvbGRlci12YWx1ZS0zMmJ5",
        "app_channel": "99",
        "identifier": "1000000000000000001",
        "identifier_type": "0",
        "objective": "LVTEST00000000001",
        "vehicle_brand": "1",
        "app_version": "580",
        "soft_type": "0",
        "terminal_type": "1",
        "pass_word": "0123456789ABCDEF0123456789ABCDEF",
        "auto_type": "秦L DM-i",
        "energy_type": "2",
        "tbox_version": "3",
        "plate": "测A00000",
        "model": "秦L DM-i",
        "time_base": 1645
      },
      "dk": {
        "ble_dk_key": null,
        "ble_dk_src": "",
        "ble_key_no": null
      }
    }
    """

    // MARK: - 完整包导入

    /// 导入完整包后老协议三件套必须齐备。
    func testImportRealBundle() {
        let store = CarKeyStore(suiteName: "test.import.real")
        store.revokeAll()
        defer { store.revokeAll() }

        let rep = CredentialImport.apply(json: realJSON, to: store)

        XCTAssertEqual(store.mac(), "AA:BB:CC:DD:EE:FF")
        XCTAssertEqual(store.vin(), "LVTEST00000000001")
        XCTAssertEqual(store.uid11(), "13800138000")
        XCTAssertEqual(store.mode(), .legacy)
        XCTAssertTrue(rep.legacyReady, "老协议凭证应完整")
        XCTAssertFalse(rep.dkReady, "此车 DK 为 null，不应判定就绪")
    }

    /// **核心回归断言**：28 位十六进制必须直接解码成 14 字节，
    /// 不能被 MD5。
    func testPwd14IsDirectHexDecodeNotMd5() {
        let store = CarKeyStore(suiteName: "test.import.pwd")
        store.revokeAll()
        defer { store.revokeAll() }

        CredentialImport.apply(json: realJSON, to: store)

        let pwd = store.pwd14()
        XCTAssertEqual(pwd.count, 14, "必须是 14 字节")

        // 直接 hex 解码的期望值
        let expect: [UInt8] = [
            0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F, 0x60,
            0x71, 0x82, 0x93, 0xA4, 0xB5, 0xC6, 0xD7,
        ]
        XCTAssertEqual(pwd, expect, "应为 28 hex 的直接解码结果")

        // 反证：绝不能等于原文的 MD5 前 14 字节
        let md5Bytes = Array(LegacyBleFrames.md5(Array("0A1B2C3D4E5F60718293A4B5C6D7".utf8)).prefix(14))
        XCTAssertNotEqual(pwd, md5Bytes, "不能对 ble_watch_pwd 再做 MD5")
    }

    /// 密码来源要如实报告为 hex。
    func testPwdSourceReported() {
        let store = CarKeyStore(suiteName: "test.import.src")
        store.revokeAll()
        defer { store.revokeAll() }
        CredentialImport.apply(json: realJSON, to: store)
        XCTAssertEqual(store.pwdSource(), "ble_watch_pwd(hex14)")
    }

    /// `hasLegacy` 应为真，`key()` 能产出可用凭证。
    func testKeyProduced() {
        let store = CarKeyStore(suiteName: "test.import.key")
        store.revokeAll()
        defer { store.revokeAll() }
        CredentialImport.apply(json: realJSON, to: store)

        XCTAssertTrue(store.hasLegacy())
        XCTAssertNotNil(store.key())
        XCTAssertNotNil(store.credential())
    }

    // MARK: - 云会话提取

    /// 同一份 JSON 里能抽出云会话字段。
    func testCloudSessionExtracted() {
        let c = CredentialImport.cloudSession(from: realJSON)
        XCTAssertNotNil(c)
        let f = CredentialImport.cloudFields(c ?? [:])
        XCTAssertEqual(f["watch_imei"], "dGVzdC13YXRjaC1pbWVpLXBsYWNlaG9sZGVyLXZhbHVlLTMyYnk=")
        XCTAssertEqual(f["objective"], "LVTEST00000000001")
        XCTAssertEqual(f["app_channel"], "99")
        XCTAssertEqual(f["pass_word"], "0123456789ABCDEF0123456789ABCDEF")
        // time_base 是数字，cloudFields 会转成字符串
        XCTAssertEqual(f["time_base"], "1645")
    }

    // MARK: - 扁平输入

    /// 只给扁平的会话（没有 legacy 包裹）也要能解析。
    func testFlatSessionInput() {
        let flat = """
        {"watch_imei":"w","identifier":"1","objective":"VIN1",
         "pass_word":"P","app_channel":"99","time_base":7}
        """
        let c = CredentialImport.cloudSession(from: flat)
        XCTAssertNotNil(c)
        let f = CredentialImport.cloudFields(c ?? [:])
        XCTAssertEqual(f["watch_imei"], "w")
        XCTAssertEqual(f["objective"], "VIN1")
        XCTAssertEqual(f["time_base"], "7")
    }

    /// 既没有 cloud_session 也没有云字段 → 返回 nil，不臆造。
    func testNoCloudSession() {
        let json = """
        {"legacy":{"ble_target_mac":"AA:BB:CC:DD:EE:FF","carkey_mode":"legacy"}}
        """
        XCTAssertNil(CredentialImport.cloudSession(from: json))
    }

    // MARK: - 缺字段

    /// 缺 UID → 老协议不就绪，但不崩。
    func testMissingUid() {
        let json = """
        {"legacy":{"ble_target_mac":"AA:BB:CC:DD:EE:FF",
         "ble_watch_pwd":"0A1B2C3D4E5F60718293A4B5C6D7",
         "ble_watch_vin":"V","carkey_mode":"legacy"}}
        """
        let store = CarKeyStore(suiteName: "test.import.nouid")
        store.revokeAll()
        defer { store.revokeAll() }

        let rep = CredentialImport.apply(json: json, to: store)
        XCTAssertFalse(rep.legacyReady, "缺 11 位标识不应就绪")
        XCTAssertEqual(store.mac(), "AA:BB:CC:DD:EE:FF", "其他字段仍应写入")
    }

    /// 缺密码 → 不就绪。
    func testMissingPassword() {
        let json = """
        {"legacy":{"ble_target_mac":"AA:BB:CC:DD:EE:FF",
         "ble_watch_user_id":"13800138000",
         "ble_watch_vin":"V","carkey_mode":"legacy"}}
        """
        let store = CarKeyStore(suiteName: "test.import.nopwd")
        store.revokeAll()
        defer { store.revokeAll() }

        let rep = CredentialImport.apply(json: json, to: store)
        XCTAssertFalse(rep.legacyReady)
        XCTAssertFalse(store.hasPassword())
    }

    /// 垃圾输入返回空报告，不崩。
    func testGarbageInput() {
        let store = CarKeyStore(suiteName: "test.import.bad")
        store.revokeAll()
        defer { store.revokeAll() }
        let rep = CredentialImport.apply(json: "not json", to: store)
        XCTAssertFalse(rep.legacyReady)
        XCTAssertFalse(rep.steps.isEmpty, "应给出失败说明")
    }

    // MARK: - 非 28 hex 的兜底

    /// 非 28 hex 的密码按明文处理：写入后 `pwd14()` 走 MD5 兜底。
    ///
    /// 注意 `setPassword` 写的是 `ble_watch_pwd` 键本身，内容是明文，
    /// 所以 `pwdSource()` 报 `ble_watch_pwd(plain-md5)`；
    /// 差异体现在 `pwd14()` 走非十六进制分支做 MD5。
    func testPlainPasswordFallback() {
        let json = """
        {"legacy":{"ble_target_mac":"AA:BB:CC:DD:EE:FF",
         "ble_watch_pwd":"mypassword",
         "ble_watch_user_id":"13800138000",
         "ble_watch_vin":"V","carkey_mode":"legacy"}}
        """
        let store = CarKeyStore(suiteName: "test.import.plain")
        store.revokeAll()
        defer { store.revokeAll() }

        CredentialImport.apply(json: json, to: store)
        XCTAssertEqual(store.pwdSource(), "ble_watch_pwd(plain-md5)")
        XCTAssertEqual(store.pwd14().count, 14)
        // 必须等于 MD5 兜底结果，而不是全零
        XCTAssertEqual(store.pwd14(), LegacyBleFrames.pwd14(of: "mypassword"))
    }

    /// 明文口令**必须保留原大小写**。
    ///
    /// 回归测试。曾经这里对密码串统一做了 `.uppercased()`，于是
    ///   MD5("mypassword") = 34819d7b...  （正确）
    ///   MD5("MYPASSWORD") = e0fac2dd...  （大写后的错值）
    /// 帧格式、CRC 全都对，车上就是不认 —— 最难查的那类失败。
    func testPlainPasswordKeepsCase() {
        let json = """
        {"legacy":{"ble_target_mac":"AA:BB:CC:DD:EE:FF",
         "ble_watch_pwd":"MyPassWord",
         "ble_watch_user_id":"13800138000",
         "ble_watch_vin":"V","carkey_mode":"legacy"}}
        """
        let suite = "test.import.case"
        UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
        defer { UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite) }
        let store = CarKeyStore(suiteName: suite)

        CredentialImport.apply(json: json, to: store)

        // 存的必须是原样，不能变成 "MYPASSWORD"
        XCTAssertEqual(store.cloudValue(BydKeyCodes.PrefKey.bleWatchPwd), "MyPassWord")
        // MD5 也必须按原样算
        XCTAssertEqual(store.pwd14(), LegacyBleFrames.pwd14(of: "MyPassWord"))
        XCTAssertNotEqual(store.pwd14(), LegacyBleFrames.pwd14(of: "MYPASSWORD"))
    }

    /// 28 位十六进制载荷则应当被规范成大写（只影响显示，字节不变）。
    func testHexPasswordUppercased() {
        let json = """
        {"legacy":{"ble_target_mac":"AA:BB:CC:DD:EE:FF",
         "ble_watch_pwd":"aabbccddeeff0011223344556677",
         "ble_watch_user_id":"13800138000",
         "ble_watch_vin":"V","carkey_mode":"legacy"}}
        """
        let suite = "test.import.hexcase"
        UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
        defer { UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite) }
        let store = CarKeyStore(suiteName: suite)

        CredentialImport.apply(json: json, to: store)

        XCTAssertEqual(store.cloudValue(BydKeyCodes.PrefKey.bleWatchPwd),
                       "AABBCCDDEEFF0011223344556677")
        XCTAssertEqual(store.pwdSource(), "ble_watch_pwd(hex14)")
        // 直接解码，不做 MD5
        XCTAssertEqual(store.pwd14(),
                       [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
                        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77])
    }

    /// 真正的明文口令回落键 `carkey_pwd` 才报 `carkey_pwd(plain-md5)`。
    ///
    /// `setValue` 是私有的，所以直接写 UserDefaults（前缀 `carkey_store.`）。
    func testCarkeyPwdSource() {
        let suite = "test.import.carkeypwd"
        UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
        defer { UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite) }

        let store = CarKeyStore(suiteName: suite)
        let d = UserDefaults(suiteName: suite)!
        d.set("plainpass", forKey: "carkey_store." + BydKeyCodes.PrefKey.carkeyPwd)
        d.synchronize()

        XCTAssertEqual(store.pwdSource(), "carkey_pwd(plain-md5)")
        XCTAssertEqual(store.pwd14(), LegacyBleFrames.pwd14(of: "plainpass"))
    }

    // MARK: - DK 兜底

    /// 有效 DK 会被写入，并置 DK 就绪。
    func testValidDkImported() {
        let dk = String(repeating: "AB", count: 16)  // 32 hex
        let json = """
        {"legacy":{"ble_target_mac":"AA:BB:CC:DD:EE:FF",
         "ble_watch_user_id":"13800138000","ble_watch_vin":"V",
         "carkey_mode":"dk"},
         "dk":{"ble_dk_key":"\(dk)","ble_key_no":"12345"}}
        """
        let store = CarKeyStore(suiteName: "test.import.dk")
        store.revokeAll()
        defer { store.revokeAll() }

        let rep = CredentialImport.apply(json: json, to: store)
        XCTAssertTrue(rep.dkReady)
        XCTAssertEqual(store.dkHex(), dk)
        XCTAssertEqual(store.keyNo(), 12345)
        XCTAssertEqual(store.mode(), .dk)
    }

    /// 全零 DK 视为无效，不得写入。
    func testZeroDkRejected() {
        let json = """
        {"dk":{"ble_dk_key":"00000000000000000000000000000000"}}
        """
        let store = CarKeyStore(suiteName: "test.import.zerodk")
        store.revokeAll()
        defer { store.revokeAll() }

        let rep = CredentialImport.apply(json: json, to: store)
        XCTAssertFalse(rep.dkReady)
        XCTAssertTrue(store.dkHex().isEmpty, "全零 DK 不应写入")
    }

    // MARK: - 模板

    /// 模板必须是合法 JSON 且含两个顶层键。
    func testTemplateIsValid() {
        let t = CredentialImport.templateJSON(vin: "VIN1", mac: "AA:BB:CC:DD:EE:FF")
        guard let d = t.data(using: .utf8),
              let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any]
        else {
            return XCTFail("模板不是合法 JSON")
        }
        XCTAssertNotNil(o["legacy"])
        XCTAssertNotNil(o["cloud_session"])
        let legacy = o["legacy"] as? [String: Any]
        XCTAssertEqual(legacy?["ble_watch_vin"] as? String, "VIN1")
        XCTAssertEqual(legacy?["ble_target_mac"] as? String, "AA:BB:CC:DD:EE:FF")
    }

    /// 模板可直接喂回 apply 而不崩（虽然不完整）。
    func testTemplateRoundTrip() {
        let store = CarKeyStore(suiteName: "test.import.tpl")
        store.revokeAll()
        defer { store.revokeAll() }
        let t = CredentialImport.templateJSON()
        let rep = CredentialImport.apply(json: t, to: store)
        XCTAssertFalse(rep.legacyReady, "空模板不应就绪")
    }
}
