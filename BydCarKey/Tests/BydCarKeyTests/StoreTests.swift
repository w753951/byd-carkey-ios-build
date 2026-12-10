import XCTest
@testable import BydCarKeyCrypto
@testable import BydCarKey

/// 持久化与配置测试。
///
/// 覆盖最容易出错的两处：
///   1. `keyNo` 的两级回落（`ble_key_no` → `carkey_key_no` → 0）
///   2. `lastGoodPwd14` 的「全零 = 无记录」哨兵语义
final class StoreTests: XCTestCase {

    private var suite: String!

    override func setUp() {
        super.setUp()
        suite = "BydCarKeyStoreTest." + UUID().uuidString
    }

    override func tearDown() {
        UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
        super.tearDown()
    }

    private func makeStore() -> CarKeyStore {
        CarKeyStore(suiteName: suite, prefix: "t.")
    }

    // MARK: - DK 校验

    func testIsValidDk() throws {
        XCTAssertTrue(CarKeyStore.isValidDk(String(repeating: "A", count: 32)))
        XCTAssertTrue(CarKeyStore.isValidDk(String(repeating: "0", count: 32)))
        // 长度不对
        XCTAssertFalse(CarKeyStore.isValidDk(String(repeating: "A", count: 31)))
        XCTAssertFalse(CarKeyStore.isValidDk(String(repeating: "A", count: 33)))
        // 非十六进制
        XCTAssertFalse(CarKeyStore.isValidDk(String(repeating: "Z", count: 32)))
        XCTAssertFalse(CarKeyStore.isValidDk(""))
    }

    // MARK: - DK 存取

    func testDkRoundTrip() throws {
        let s = makeStore()
        let hex = String(repeating: "0123456789ABCDEF", count: 2)
        XCTAssertEqual(s.dkHex(), "", "初始应为空")
        s.setDkHex(hex)
        XCTAssertEqual(s.dkHex(), hex)
    }

    /// 读取时会统一转大写，写入小写也要能读回大写形式。
    func testDkNormalizesToUpper() throws {
        let s = makeStore()
        s.setDkHex(String(repeating: "ab", count: 16))
        XCTAssertEqual(s.dkHex(), String(repeating: "AB", count: 16))
    }

    func testDkRejectsInvalid() throws {
        let s = makeStore()
        s.setDkHex("不是十六进制")
        XCTAssertEqual(s.dkHex(), "", "非法 DK 不得落盘")
    }

    // MARK: - keyNo 两级回落

    func testKeyNoDefaultsToZero() throws {
        let s = makeStore()
        XCTAssertEqual(s.keyNo(), 0)
    }

    func testKeyNoRoundTrip() throws {
        let s = makeStore()
        s.setKeyNo(7)
        XCTAssertEqual(s.keyNo(), 7)
    }

    /// `setKeyNo` 本身不做夹取，夹取发生在 `keyNoCandidates` 里。
    /// 这里锁定当前行为：写入负数会原样读出，以便上层统一夹取。
    func testKeyNoStoresRawValue() throws {
        let s = makeStore()
        s.setKeyNo(-5)
        XCTAssertEqual(s.keyNo(), -5, "store 原样存取，夹取由 keyNoCandidates 负责")
    }

    /// 非数字内容不得崩，应回落。
    func testKeyNoGarbageFallsBack() throws {
        let s = makeStore()
        let d = UserDefaults(suiteName: suite)!
        d.set("abc", forKey: "t.ble_key_no")
        d.synchronize()
        XCTAssertEqual(s.keyNo(), 0, "解析失败必须回落到 0")
    }

    /// 老版本只写 `carkey_key_no`，新版本读 `ble_key_no` 时应能回落。
    func testKeyNoFallbackToLegacyPref() throws {
        let s = makeStore()
        // 直接往老键里写
        let d = UserDefaults(suiteName: suite)!
        d.set("9", forKey: "t.carkey_key_no")
        d.synchronize()
        XCTAssertEqual(s.keyNo(), 9, "ble_key_no 缺失时应回落读 carkey_key_no")
    }

    func testKeyNoFingerprintEmptyByDefault() throws {
        let s = makeStore()
        XCTAssertEqual(s.keyNoFingerprint(), "")
    }

    // MARK: - lastGoodPwd 哨兵

    func testLastGoodPwdEmptyReturnsZeros() throws {
        let s = makeStore()
        let p = s.lastGoodPwd14()
        XCTAssertEqual(p.count, 14)
        // 无记录必须是全零哨兵，调用方靠这个判断「有没有可用回退」
        XCTAssertTrue(p.allSatisfy { $0 == 0 }, "无记录时应为全零 14 字节")
    }

    func testLastGoodPwdRoundTrip() throws {
        let s = makeStore()
        let raw: [UInt8] = Array(0..<14).map { UInt8($0) }
        s.setLastGoodPwdHex(Bytes.toHex(raw))
        XCTAssertEqual(s.lastGoodPwd14(), raw)
    }

    func testLastGoodPwdPadShort() throws {
        let s = makeStore()
        s.setLastGoodPwdHex("0102")
        let p = s.lastGoodPwd14()
        XCTAssertEqual(p.count, 14, "短口令必须补零到 14 字节")
        XCTAssertEqual(Array(p[0..<2]), [0x01, 0x02])
    }

    func testLastGoodPwdTruncateLong() throws {
        let s = makeStore()
        let long = [UInt8](repeating: 0xAA, count: 32)
        s.setLastGoodPwdHex(Bytes.toHex(long))
        XCTAssertEqual(s.lastGoodPwd14().count, 14, "超长口令必须截断到 14 字节")
    }

    // MARK: - 模式

    func testModeDefaultIsDk() throws {
        let s = makeStore()
        XCTAssertEqual(s.mode(), .dk)
        XCTAssertFalse(s.isLegacy())
    }

    func testModeRoundTrip() throws {
        let s = makeStore()
        s.setMode(.legacy)
        XCTAssertTrue(s.isLegacy())
        XCTAssertEqual(s.mode(), .legacy)
        s.setMode(.dk)
        XCTAssertFalse(s.isLegacy())
    }

    // MARK: - 凭据装配

    func testCredentialNilWhenNoDk() throws {
        let s = makeStore()
        XCTAssertNil(s.credential(), "没有 DK 时不应产出 DK 凭据")
    }

    func testCredentialPresentWithDk() throws {
        let s = makeStore()
        s.setDkHex(String(repeating: "AB", count: 16))
        s.setMode(.dk)
        let c = try XCTUnwrap(s.credential())
        XCTAssertFalse(c.isLegacy)
        XCTAssertFalse(c.dkHex.isEmpty)
    }

    func testKeyNilWhenIncomplete() throws {
        let s = makeStore()
        XCTAssertNil(s.key())
    }

    // MARK: - 开关

    func testEnabledDefaultTrue() throws {
        let s = makeStore()
        XCTAssertTrue(s.enabled, "默认应启用")
    }

    // MARK: - 临时停用

    func testTempParkInactiveByDefault() throws {
        let s = makeStore()
        XCTAssertFalse(s.tempParkActive(now: 1000))
    }

    func testTempParkWindow() throws {
        let s = makeStore()
        s.startTempPark(minutes: 15, now: 1000)
        XCTAssertTrue(s.tempParkActive(now: 1000))
        XCTAssertTrue(s.tempParkActive(now: 1000 + 60))
        // 15 分钟后失效
        XCTAssertFalse(s.tempParkActive(now: 1000 + 15 * 60 + 1))
    }

    func testTempParkCancel() throws {
        let s = makeStore()
        s.startTempPark(minutes: 15, now: 1000)
        s.cancelTempPark()
        XCTAssertFalse(s.tempParkActive(now: 1000))
    }

    // MARK: - 清空

    func testRevokeAllClearsCredentials() throws {
        let s = makeStore()
        s.setDkHex(String(repeating: "CD", count: 16))
        s.setKeyNo(5)
        s.revokeAll()
        XCTAssertEqual(s.dkHex(), "")
        XCTAssertEqual(s.keyNo(), 0, "撤销后必须清掉已学 keyNo")
    }

    func testDescribeNotEmpty() throws {
        let s = makeStore()
        XCTAssertFalse(s.describe().isEmpty)
    }

    // MARK: - 手机号/标识

    func testOkPhone() throws {
        XCTAssertTrue(CarKeyStore.okPhone("13800138000"))
        XCTAssertFalse(CarKeyStore.okPhone("1380013800"), "10 位不算合法")
        XCTAssertFalse(CarKeyStore.okPhone("138001380000"), "12 位不算合法")
        XCTAssertFalse(CarKeyStore.okPhone("1380013800a"), "含字母不算合法")
    }
}
