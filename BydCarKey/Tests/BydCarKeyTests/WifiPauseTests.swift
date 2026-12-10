//
//  WifiPauseTests.swift
//  BydCarKeyTests
//
//  `WifiPauseGuard` 与 `BleTuneConfig.cleanSsid` / `wifiPauseList` 的行为锁定。
//
//  测试策略：iOS 上读 SSID 依赖定位授权，无法在单元测试里真实触发，
//  因此 `WifiPauseGuard` 把 `readSsid`/`readRssi`/`readNetId`/`config`/
//  `readPref`/`writePref`/`nowMs` 全做成可注入闭包，这里全部接管，
//  只看纯判定逻辑，不碰系统能力。
//

import XCTest
@testable import BydCarKey

final class WifiPauseTests: XCTestCase {

    /// 测试替身：把所有系统依赖换成可控闭包。
    ///
    /// 注意 `WifiPauseGuard` 是单例且内部有缓存，每个用例必须
    /// `invalidate()` 清干净，否则上一个用例的链路缓存会漏到下一个。
    private final class Rig {
        let g = WifiPauseGuard.shared
        var cfg: BleTuneConfig
        var prefs: [String: String] = [:]
        var ssid = ""
        var rssi = -50
        var net: WifiPauseGuard.NetId?
        var authorized = true
        var now: Int64 = 1_700_000_000_000
        var logs: [String] = []

        init() {
            // 每个用例一个全新 suite，天然隔离，无需清理历史值。
            // `BleTuneConfig.init` 首次见到该 suite 时会自动 seedDefaults。
            cfg = BleTuneConfig(suiteName: "wifipause." + UUID().uuidString)
            g.config = { [unowned self] in self.cfg }
            g.readSsid = { [unowned self] in self.ssid }
            g.readRssi = { [unowned self] in self.rssi }
            g.readNetId = { [unowned self] in self.net }
            g.readPref = { [unowned self] in self.prefs[$0] ?? "" }
            g.writePref = { [unowned self] k, v in self.prefs[k] = v }
            g.nowMs = { [unowned self] in self.now }
            g.isAuthorized = { [unowned self] in self.authorized }
            g.log = { [unowned self] in self.logs.append($0) }
            g.unregister()
            g.invalidate()
        }

        /// 打开总开关并写入 SSID 列表。
        ///
        /// `ble.wifiPauseList` 是 `.choice` 类型，`set()` 不做归一化，
        /// 所以这里直接写裸串即可。
        func enable(_ list: [String]) {
            cfg.set("ble.wifiPause", "1")
            cfg.set("ble.wifiPauseList", list.joined(separator: "\n"))
        }
    }

    // MARK: - cleanSsid

    func testCleanSsidStripsChineseTag() {
        XCTAssertEqual(BleTuneConfig.cleanSsid("家里WiFi（已保存）"), "家里WiFi")
        XCTAssertEqual(BleTuneConfig.cleanSsid("家里WiFi(当前连接)"), "家里WiFi")
        XCTAssertEqual(BleTuneConfig.cleanSsid("公司WiFi（已选）"), "公司WiFi")
        XCTAssertEqual(BleTuneConfig.cleanSsid("邻居WiFi（周边）"), "邻居WiFi")
    }

    func testCleanSsidTrimsWhitespace() {
        XCTAssertEqual(BleTuneConfig.cleanSsid("  家里WiFi  "), "家里WiFi")
        // 去标注后可能再露出尾部空白，必须二次 trim
        XCTAssertEqual(BleTuneConfig.cleanSsid("家里WiFi （已保存） "), "家里WiFi")
    }

    func testCleanSsidLeavesMidStringTagsAlone() {
        // 只匹配末尾标注，中间出现的括号不动
        XCTAssertEqual(BleTuneConfig.cleanSsid("我家（已保存）WiFi"), "我家（已保存）WiFi")
    }

    func testCleanSsidLeavesUnknownTagAlone() {
        // 不在四个候选来源里的标注不剥
        XCTAssertEqual(BleTuneConfig.cleanSsid("家里WiFi（隐藏）"), "家里WiFi（隐藏）")
    }

    func testCleanSsidEmptyInputs() {
        XCTAssertEqual(BleTuneConfig.cleanSsid(""), "")
        XCTAssertEqual(BleTuneConfig.cleanSsid("   "), "")
        XCTAssertEqual(BleTuneConfig.cleanSsid("（已选）"), "")
    }

    // MARK: - wifiPauseList

    func testWifiPauseListEmptyWhenSwitchOff() {
        let r = Rig()
        r.cfg.set("ble.wifiPause", "0")
        r.cfg.set("ble.wifiPauseList", "家里WiFi\n公司WiFi")
        XCTAssertEqual(r.cfg.wifiPauseList, [], "总开关关闭时必须返回空列表")
    }

    func testWifiPauseListSplitsOnNewline() {
        let r = Rig()
        r.enable(["家里WiFi", "公司WiFi"])
        XCTAssertEqual(r.cfg.wifiPauseList, ["家里WiFi", "公司WiFi"])
    }

    func testWifiPauseListCleansEachEntry() {
        let r = Rig()
        r.enable(["家里WiFi（已保存）", " 公司WiFi （已选） "])
        XCTAssertEqual(r.cfg.wifiPauseList, ["家里WiFi", "公司WiFi"])
    }

    func testWifiPauseListDropsEmptyEntries() {
        let r = Rig()
        r.enable(["家里WiFi", "", "   ", "公司WiFi"])
        XCTAssertEqual(r.cfg.wifiPauseList, ["家里WiFi", "公司WiFi"])
    }

    // MARK: - ssidMatch

    func testSsidMatchExact() {
        XCTAssertTrue(WifiPauseGuard.ssidMatch("家里WiFi", "家里WiFi"))
    }

    func testSsidMatchTrimsBeforeCompare() {
        XCTAssertTrue(WifiPauseGuard.ssidMatch("  家里WiFi ", " 家里WiFi  "))
    }

    func testSsidMatchIgnoresBandSuffix() {
        // 用户勾了主名，手机可能连的是 5G 那个 —— 必须视为同一网络
        XCTAssertTrue(WifiPauseGuard.ssidMatch("家里WiFi", "家里WiFi_5G"))
        XCTAssertTrue(WifiPauseGuard.ssidMatch("家里WiFi", "家里WiFi-5GHz"))
        XCTAssertTrue(WifiPauseGuard.ssidMatch("家里WiFi", "家里WiFi 2.4G"))
        XCTAssertTrue(WifiPauseGuard.ssidMatch("家里WiFi", "家里WiFi_2G"))
        XCTAssertTrue(WifiPauseGuard.ssidMatch("家里WiFi", "家里WiFi_6G"))
    }

    func testSsidMatchFullWidthSuffix() {
        // 全角字符也要能识别（部分路由器固件会输出）
        XCTAssertTrue(WifiPauseGuard.ssidMatch("家里WiFi", "家里WiFi＿5G"))
        XCTAssertTrue(WifiPauseGuard.ssidMatch("家里WiFi", "家里WiFi．5G"))
    }

    func testSsidMatchRejectsDifferentNetworks() {
        XCTAssertFalse(WifiPauseGuard.ssidMatch("家里WiFi", "公司WiFi"))
        XCTAssertFalse(WifiPauseGuard.ssidMatch("家里WiFi", "家里WiFi2"))
    }

    func testSsidMatchRejectsEmpty() {
        XCTAssertFalse(WifiPauseGuard.ssidMatch("", ""))
        XCTAssertFalse(WifiPauseGuard.ssidMatch("家里WiFi", ""))
        XCTAssertFalse(WifiPauseGuard.ssidMatch("", "家里WiFi"))
        XCTAssertFalse(WifiPauseGuard.ssidMatch("   ", "   "))
    }

    // MARK: - bandSuffix

    func testBandSuffixStrips() {
        XCTAssertEqual(WifiPauseGuard.bandSuffix("家里WiFi_5G"), "家里WiFi")
        XCTAssertEqual(WifiPauseGuard.bandSuffix("家里WiFi-5GHz"), "家里WiFi")
        XCTAssertEqual(WifiPauseGuard.bandSuffix("家里WiFi 2.4G"), "家里WiFi")
    }

    func testBandSuffixLeavesPlainName() {
        XCTAssertEqual(WifiPauseGuard.bandSuffix("家里WiFi"), "家里WiFi")
    }

    // MARK: - paused

    func testPausedFalseWhenSwitchOff() {
        let r = Rig()
        r.cfg.set("ble.wifiPause", "0")
        r.cfg.set("ble.wifiPauseList", "家里WiFi")
        r.ssid = "家里WiFi"
        XCTAssertFalse(r.g.paused())
    }

    func testPausedFalseWhenListEmpty() {
        let r = Rig()
        r.cfg.set("ble.wifiPause", "1")
        r.cfg.set("ble.wifiPauseList", "")
        r.ssid = "家里WiFi"
        XCTAssertFalse(r.g.paused())
    }

    func testPausedTrueOnExactMatch() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = "家里WiFi"
        XCTAssertTrue(r.g.paused())
    }

    func testPausedTrueOnBandVariant() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = "家里WiFi_5G"
        XCTAssertTrue(r.g.paused())
    }

    func testPausedFalseWhenNotInList() {
        let r = Rig()
        r.enable(["公司WiFi"])
        r.ssid = "家里WiFi"
        XCTAssertFalse(r.g.paused())
    }

    func testPausedTrueViaNetIdBinding() {
        // SSID 读不到，但网络 ID 命中绑定表 —— 必须暂停。
        // 这是 iOS 后台场景的主要判定路径。
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = ""
        let nid = WifiPauseGuard.NetId(v4: "192.168.1.10", gw: "", iface: "en0")
        r.net = nid
        r.prefs[WifiPauseGuard.keyNetMap] = "\(nid.encode())\t家里WiFi"
        XCTAssertTrue(r.g.paused(), "网络 ID 命中绑定表应判定暂停")
    }

    func testPausedFalseWhenNetIdMismatch() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = ""
        r.net = WifiPauseGuard.NetId(v4: "10.0.0.5", iface: "en0")
        r.prefs[WifiPauseGuard.keyNetMap] =
            "\(WifiPauseGuard.NetId(v4: "192.168.1.10", iface: "en0").encode())\t家里WiFi"
        XCTAssertFalse(r.g.paused())
    }

    func testPausedFallsBackToEffectiveSsid() {
        // 当前 SSID 读不到，但 netSsid 表里记着这个网络的旧名字
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = ""
        let nid = WifiPauseGuard.NetId(v4: "192.168.1.10", iface: "en0")
        r.net = nid
        // 先通过 bindNet 建立 netSsid 记忆（paused 内部会调 bindNet）
        r.prefs[WifiPauseGuard.keyNetMap] = "\(nid.encode())\t家里WiFi"
        _ = r.g.paused()
        // 清掉预置的偏好，逼它走 netSsid 兜底
        r.prefs[WifiPauseGuard.keyNetMap] = ""
        r.g.invalidate()
        r.net = nid
        XCTAssertEqual(r.g.effectiveSsid(), "家里WiFi", "应从 netSsid 表反查出名字")
    }

    func testPausedFalseWithNoLinkAtAll() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = ""
        r.net = nil
        XCTAssertFalse(r.g.paused())
    }

    // MARK: - idMatches

    func testIdMatchesV4() {
        let a = WifiPauseGuard.NetId(v4: "192.168.1.10", iface: "en0")
        let b = WifiPauseGuard.NetId(v4: "192.168.1.10", iface: "en0")
        XCTAssertTrue(WifiPauseGuard.idMatches(a.encode(), b))
    }

    func testIdMatchesGateway() {
        let a = WifiPauseGuard.NetId(v4: "", gw: "192.168.1.1", iface: "en0")
        let b = WifiPauseGuard.NetId(v4: "", gw: "192.168.1.1", iface: "en0")
        XCTAssertTrue(WifiPauseGuard.idMatches(a.encode(), b))
    }

    func testIdMatchesRejectsDifferent() {
        let a = WifiPauseGuard.NetId(v4: "192.168.1.10", iface: "en0")
        let b = WifiPauseGuard.NetId(v4: "10.0.0.5", iface: "en0")
        XCTAssertFalse(WifiPauseGuard.idMatches(a.encode(), b))
    }

    func testIdMatchesRejectsMalformedKey() {
        let b = WifiPauseGuard.NetId(v4: "192.168.1.10", iface: "en0")
        XCTAssertFalse(WifiPauseGuard.idMatches("不是合法键", b))
        XCTAssertFalse(WifiPauseGuard.idMatches("", b))
    }

    // MARK: - NetId 编解码

    func testNetIdRoundTrip() {
        let n = WifiPauseGuard.NetId(v4: "192.168.1.10", v6: "fe80:0:0:0",
                                    gw: "192.168.1.1", iface: "en0")
        let s = n.encode()
        XCTAssertEqual(WifiPauseGuard.NetId.decode(s), n)
    }

    func testNetIdDecodeRejectsShort() {
        XCTAssertNil(WifiPauseGuard.NetId.decode("a|b|c"))
        XCTAssertNil(WifiPauseGuard.NetId.decode(""))
    }

    func testNetIdHasIdentity() {
        XCTAssertTrue(WifiPauseGuard.NetId(v4: "1.2.3.4").hasIdentity)
        XCTAssertTrue(WifiPauseGuard.NetId(gw: "1.2.3.1").hasIdentity)
        XCTAssertFalse(WifiPauseGuard.NetId(iface: "en0").hasIdentity)
    }

    // MARK: - prefix64

    func testPrefix64() {
        XCTAssertEqual(WifiPauseGuard.prefix64("2001:db8:1234:5678:9abc:def0:1234:5678"),
                       "2001:db8:1234:5678")
    }

    func testPrefix64StripsScope() {
        // 先去 %en0 作用域，再只保留前 4 组 —— 两者叠加，
        // 所以结果是 "fe80:1:2:3"，不是去掉作用域后的完整地址。
        XCTAssertEqual(WifiPauseGuard.prefix64("fe80:1:2:3:4:5:6:7%en0"), "fe80:1:2:3")
        // 去掉作用域后不足 4 组则原样返回（作用域已剥掉）
        XCTAssertEqual(WifiPauseGuard.prefix64("fe80::1%en0"), "fe80::1")
    }

    func testPrefix64ShortInputPassesThrough() {
        XCTAssertEqual(WifiPauseGuard.prefix64("fe80::1"), "fe80::1")
    }

    // MARK: - 绑定表

    func testBindNetWritesPref() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = "家里WiFi"
        r.net = WifiPauseGuard.NetId(v4: "192.168.1.10", iface: "en0")
        r.g.bindNet("家里WiFi")
        let stored = r.prefs[WifiPauseGuard.keyNetMap] ?? ""
        XCTAssertTrue(stored.contains("192.168.1.10"), "绑定表应写入网络 ID")
        XCTAssertTrue(stored.contains("家里WiFi"))
    }

    func testBindNetCapsTableSize() {
        let r = Rig()
        r.enable(["家里WiFi"])
        // 反复换网络，绑定表必须被裁剪到 maxNetBindings
        for i in 0..<(WifiPauseGuard.maxNetBindings + 5) {
            r.net = WifiPauseGuard.NetId(v4: "192.168.\(i).10", iface: "en0")
            r.g.bindNet("网络\(i)")
        }
        let lines = (r.prefs[WifiPauseGuard.keyNetMap] ?? "")
            .split(separator: "\n")
        XCTAssertLessThanOrEqual(lines.count, WifiPauseGuard.maxNetBindings,
                                 "绑定表必须裁剪到 \(WifiPauseGuard.maxNetBindings) 条")
    }

    func testBindNetNoopsWithoutNetId() {
        let r = Rig()
        r.net = nil
        r.g.bindNet("家里WiFi")
        XCTAssertEqual(r.prefs[WifiPauseGuard.keyNetMap] ?? "", "")
    }

    // MARK: - 已知 SSID

    func testRememberSsidDedups() {
        let r = Rig()
        r.g.rememberSsid("家里WiFi")
        r.g.rememberSsid("家里WiFi")
        XCTAssertEqual(r.g.knownSsids(), ["家里WiFi"])
    }

    func testRememberSsidCleans() {
        let r = Rig()
        r.g.rememberSsid("家里WiFi（已保存）")
        XCTAssertEqual(r.g.knownSsids(), ["家里WiFi"])
    }

    func testRememberSsidCaps() {
        let r = Rig()
        for i in 0..<(WifiPauseGuard.maxKnownSsids + 4) {
            r.g.rememberSsid("网络\(i)")
        }
        XCTAssertLessThanOrEqual(r.g.knownSsids().count, WifiPauseGuard.maxKnownSsids)
    }

    func testRememberSsidIgnoresEmpty() {
        let r = Rig()
        r.g.rememberSsid("")
        r.g.rememberSsid("   ")
        XCTAssertEqual(r.g.knownSsids(), [])
    }

    func testRememberSelected() {
        let r = Rig()
        r.g.rememberSelected(["家里WiFi（已选）", "公司WiFi"])
        XCTAssertEqual(r.g.knownSsids().sorted(), ["公司WiFi", "家里WiFi"])
    }

    // MARK: - 旧列表迁移

    func testMigrateCommaSeparatedList() {
        let r = Rig()
        r.cfg.set("ble.wifiPause", "1")
        r.prefs["ble.wifiPauseList"] = "家里WiFi,公司WiFi"
        r.g.migrateStoredListIfNeeded()
        XCTAssertEqual(r.prefs["ble.wifiPauseList"], "家里WiFi\n公司WiFi")
    }

    func testMigrateLeavesNewFormatAlone() {
        let r = Rig()
        r.prefs["ble.wifiPauseList"] = "家里WiFi\n公司WiFi"
        r.g.migrateStoredListIfNeeded()
        XCTAssertEqual(r.prefs["ble.wifiPauseList"], "家里WiFi\n公司WiFi")
    }

    func testMigrateNoopsWhenEmpty() {
        let r = Rig()
        r.g.migrateStoredListIfNeeded()
        XCTAssertNil(r.prefs["ble.wifiPauseList"])
    }

    // MARK: - 授权与提示

    func testNeedBackgroundLocationWhenUnauthorized() {
        let r = Rig()
        r.authorized = false
        r.prefs[WifiPauseGuard.keyBgPromptAt] = ""
        XCTAssertTrue(r.g.needBackgroundLocation())
    }

    func testNeedBackgroundLocationFalseWhenAuthorized() {
        let r = Rig()
        r.authorized = true
        XCTAssertFalse(r.g.needBackgroundLocation())
    }

    func testPromptCooldownSuppresses() {
        let r = Rig()
        r.authorized = false
        r.g.markBackgroundLocationPrompted()
        XCTAssertTrue(r.g.inPromptCooldown())
        XCTAssertFalse(r.g.needBackgroundLocation(), "冷却期内不应重复提示")
    }

    func testPromptCooldownExpires() {
        let r = Rig()
        r.authorized = false
        r.g.markBackgroundLocationPrompted()
        r.now += WifiPauseGuard.bgPromptWindowMs + 1
        XCTAssertFalse(r.g.inPromptCooldown())
        XCTAssertTrue(r.g.needBackgroundLocation(), "冷却期过后应能再提示")
    }

    // MARK: - 链路缓存

    func testLinkCacheServesRepeatedReads() {
        let r = Rig()
        r.ssid = "家里WiFi"
        var reads = 0
        let base = r.g.readSsid
        r.g.readSsid = { reads += 1; return base() }
        _ = r.g.link()
        _ = r.g.link()
        XCTAssertEqual(reads, 1, "cacheMs 内的重复读取应命中缓存")
    }

    func testLinkCacheExpires() {
        let r = Rig()
        r.ssid = "家里WiFi"
        var reads = 0
        let base = r.g.readSsid
        r.g.readSsid = { reads += 1; return base() }
        _ = r.g.link()
        r.now += WifiPauseGuard.cacheMs + 1
        _ = r.g.link()
        XCTAssertEqual(reads, 2, "超过 cacheMs 必须重新读取")
    }

    func testLinkNilWhenSsidEmpty() {
        let r = Rig()
        r.ssid = ""
        XCTAssertNil(r.g.link())
        XCTAssertEqual(r.g.currentSsid(), "")
    }

    // MARK: - sync

    func testSyncRegistersWhenEnabledWithList() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = "家里WiFi"
        r.g.sync()
        XCTAssertTrue(r.g.registered)
    }

    func testSyncUnregistersWhenSwitchOff() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.g.sync()
        XCTAssertTrue(r.g.registered)
        r.cfg.set("ble.wifiPause", "0")
        r.g.sync()
        XCTAssertFalse(r.g.registered, "关掉总开关必须注销")
    }

    func testSyncUnregistersWhenListEmpty() {
        let r = Rig()
        r.cfg.set("ble.wifiPause", "1")
        r.cfg.set("ble.wifiPauseList", "")
        r.g.sync()
        XCTAssertFalse(r.g.registered)
    }

    // MARK: - 诊断

    func testDiagnosticContainsCoreKeys() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = "家里WiFi"
        r.net = WifiPauseGuard.NetId(v4: "192.168.1.10", iface: "en0")
        let d = r.g.diagnostic()
        XCTAssertEqual(d["on"] as? Bool, true)
        XCTAssertEqual(d["ssid"] as? String, "家里WiFi")
        XCTAssertEqual(d["paused"] as? Bool, true)
        XCTAssertEqual(d["authorized"] as? Bool, true)
    }

    func testDiagnoseTextMentionsPaused() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = "家里WiFi"
        let t = r.g.diagnoseText()
        XCTAssertTrue(t.contains("暂停扫描"), "诊断文本应说明当前判定结果")
    }

    // MARK: - 候选列表

    func testCandidatesDedupAndOrder() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = "家里WiFi"
        r.prefs[WifiPauseGuard.keyKnownSsids] = "家里WiFi\n公司WiFi"
        let c = r.g.candidates()
        let names = c.list.map { $0.ssid }
        XCTAssertEqual(names, ["家里WiFi", "公司WiFi"], "同 SSID 只保留首个来源")
        XCTAssertEqual(c.list.first?.source, "当前连接", "当前连接优先级最高")
        XCTAssertEqual(c.list.last?.source, "已保存")
    }

    func testCandidatesFlagsUnknownCurrent() {
        let r = Rig()
        r.enable(["公司WiFi"])
        r.ssid = "家里WiFi"
        let c = r.g.candidates()
        XCTAssertTrue(c.currentUnknown, "当前 WiFi 不在列表内应标记为 unknown")
    }

    func testCandidatesNotUnknownWhenMatched() {
        let r = Rig()
        r.enable(["家里WiFi"])
        r.ssid = "家里WiFi_5G"
        let c = r.g.candidates()
        XCTAssertFalse(c.currentUnknown, "频段变体应算命中")
    }

    // MARK: - 常量

    func testConstantsMatchAndroid() {
        XCTAssertEqual(WifiPauseGuard.bgPromptWindowMs, 604_800_000)
        XCTAssertEqual(WifiPauseGuard.cacheMs, 10_000)
        XCTAssertEqual(WifiPauseGuard.netIdCacheMs, 3_000)
        XCTAssertEqual(WifiPauseGuard.maxKnownSsids, 16)
        XCTAssertEqual(WifiPauseGuard.maxNetBindings, 8)
        XCTAssertEqual(WifiPauseGuard.keyBgPromptAt, "ble.wifiPauseBgPromptAt")
        XCTAssertEqual(WifiPauseGuard.keyKnownSsids, "ble.wifiPauseKnown")
        XCTAssertEqual(WifiPauseGuard.keyNetMap, "ble.wifiPauseNet")
    }
}
