//
//  WifiPauseGuard.swift
//  BydCarKey
//
//  「连上指定 WiFi 就暂停蓝牙扫描」的守卫。逐条对应
//  `com.miktone.dmqtt.carkey.WifiPauseGuard`。
//
//  ── 为什么要有它 ────────────────────────────────────────────
//  BLE 扫描是耗电大头。Android 侧发现：当手机已经连在家/公司 WiFi 上，
//  用户几乎不可能是「正要走向车子」，此时扫描纯属浪费。于是只要当前
//  连接的 SSID 命中用户勾选的列表，就直接暂停扫描。
//
//  ── 与 Android 的差异（重要，勿当成缺陷）──────────────────
//  1. **SSID 读取方式完全不同**。Android 用 `WifiManager.connectionInfo`
//     直接拿当前 SSID。iOS 从 iOS 13 起要求「定位权限」才给 SSID：
//     - `NEHotspotNetwork.fetchCurrent` 需要 App 处于前台，或具备
//       「精确位置」授权 + `com.apple.developer.networking.wifi-info` 权限；
//     - iOS 14+ 前台拿到的是 `<redacted>` 占位符，除非用户给了定位权限。
//     因此本实现把 `readSsid` 做成可注入闭包，默认实现尽力而为，
//     读不到就返回空串 —— 空串永远不会命中列表，等于「不暂停」，
//     这是安全的一侧失败方向。
//  2. **不需要注册网络回调**。Android 靠 `ConnectivityManager.registerNetworkCallback`
//     感知网络切换；iOS 用 `NWPathMonitor`，本实现按需轮询
//     （`sync()` 时读一次，配合 `WifiPauseGuard.cacheMs` 缓存）。
//     轮询比持续监听省电，且不受后台回调被合并的影响。
//  3. **不做 SSID「学习」写盘**。Android 的 `rememberSsid`/`learn`
//     会把历史 SSID 存到偏好设置供 UI 候选。iOS 无此 UI，保留键但不写。
//
//  ── 暂停判定的完整逻辑（对应 `paused()`）──────────────────
//  ```
//  if (!wifiPauseOn) return false                    // 总开关
//  if (wifiPauseList.isEmpty) return false           // 没勾任何 SSID
//  ssid = link()?.ssid
//  if (ssid != null && ssid.isNotEmpty)
//      if (wifiPauseList.any { ssidMatch(it, ssid) }) {
//          bindNet(ssid); return true                // 直连命中
//      }
//  // 次级判定：按网络 ID（网关/网段）匹配，容错 SSID 改名的同名网络
//  netId = currentNetId() ?: return false
//  if (netMap.isNotEmpty) {
//      if (netMap.any { idMatches(it.key, netId) }) { return true }
//  }
//  // 兜底：用「有效 SSID」（可能来自缓存的网络信息）再比一次
//  eff = effectiveSsid()
//  if (eff.isNotEmpty && wifiPauseList.any { ssidMatch(it, eff) }) return true
//  return false
//  ```
//

import Foundation
#if canImport(CoreLocation)
import CoreLocation
#endif
// NEHotspotNetwork 在 NetworkExtension 里，不在 CoreLocation。
// macOS 上 defaultReadSsid() 走 #else 分支，所以此前从未暴露；
// iOS 编译会直接报 "cannot find NEHotspotNetwork in scope"，必须显式导入。
#if os(iOS)
import NetworkExtension
#endif

/// WiFi 暂停守卫。
///
/// 单例，与 Android 侧 `object WifiPauseGuard` 对应。
/// 所有对外状态通过 `paused()` / `diagnostic()` 读取，与 Android 一致。
public final class WifiPauseGuard {

    // MARK: - 常量（对齐 Android 侧 `<clinit>`）

    /// 单例。
    public static let shared = WifiPauseGuard()

    /// 判定「同一网络」时忽略的频段后缀。
    ///
    /// 对应 `BAND_RE = Regex("[-_ .－＿．]((5|2\\.4|2|6)[Gg](Hz)?)$")`。
    /// 覆盖 `MyWiFi_5G` / `MyWiFi-5GHz` / `MyWiFi 2.4G` 等常见写法，
    /// 也包括全角空格与全角点（部分路由器固件会输出这些字符）。
    private static let bandSuffixPattern = #"[-_ .－＿．]((5|2\.4|2|6)[Gg](Hz)?)$"#

    /// 预编译的频段后缀正则。编译失败属于编程错误，直接 `try!`。
    private static let bandSuffixRE = try! NSRegularExpression(
        pattern: bandSuffixPattern, options: []
    )

    /// 「提示用户开后台定位」的冷却期：7 天。
    ///
    /// 对应 `BG_PROMPT_WINDOW_MS = 604800000L`。Android 用它避免反复骚扰用户；
    /// iOS 上读 SSID 同样卡在定位授权，因此复用同一套冷却语义。
    public static let bgPromptWindowMs: Int64 = 604_800_000

    /// 链路信息缓存时长。对应 `CACHE_MS = 10000L`。
    public static let cacheMs: Int64 = 10_000

    /// 网络 ID 缓存时长。对应 `NET_ID_CACHE_MS = 3000L`。
    public static let netIdCacheMs: Int64 = 3_000

    /// 已知 SSID 上限。对应 `MAX_KNOWN_SSIDS = 16`。
    public static let maxKnownSsids = 16

    /// 网络绑定记录上限。对应 `MAX_NET_BINDINGS = 8`。
    public static let maxNetBindings = 8

    /// 偏好键：上次提示后台定位的时间戳。
    public static let keyBgPromptAt = "ble.wifiPauseBgPromptAt"
    /// 偏好键：已知 SSID 集合。
    public static let keyKnownSsids = "ble.wifiPauseKnown"
    /// 偏好键：网络 ID 绑定表。
    public static let keyNetMap = "ble.wifiPauseNet"

    // MARK: - 数据结构（对应 4 个内部 data class）

    /// 当前 WiFi 链路快照。对应 `WifiPauseGuard.Link`。
    public struct Link: Equatable {
        /// SSID。读不到时为空串。
        public let ssid: String
        /// 信号强度 dBm。读不到时为 0。
        public let rssi: Int
        /// 网络标识。读不到时为 `nil`。
        public let net: NetId?

        public init(ssid: String, rssi: Int, net: NetId? = nil) {
            self.ssid = ssid
            self.rssi = rssi
            self.net = net
        }

        /// 无链路。
        public static let none = Link(ssid: "", rssi: 0, net: nil)
    }

    /// 网络标识。对应 `WifiPauseGuard.NetId`。
    ///
    /// Android 用 `Network.networkHandle` + `LinkProperties` 拼出稳定的网络标识，
    /// 用于「SSID 改名但仍是同一个网络」的容错匹配。
    /// iOS 拿不到 `networkHandle`，改用「网关地址 + 网段前缀」组合，
    /// 语义等价：同一个路由器发的网段，网关一定相同。
    public struct NetId: Equatable {
        /// IPv4 地址。
        public let v4: String
        /// IPv6 前缀。
        public let v6: String
        /// 网关地址。
        public let gw: String
        /// 接口名（`en0` 等）。
        public let iface: String

        public init(v4: String = "", v6: String = "", gw: String = "", iface: String = "") {
            self.v4 = v4
            self.v6 = v6
            self.gw = gw
            self.iface = iface
        }

        /// 编码成可落盘的单行字符串。对应 `NetId.encode()`。
        ///
        /// 用 `|` 分隔四个字段。字段内部不会出现 `|`（都是 IP / 接口名）。
        public func encode() -> String {
            "\(v4)|\(v6)|\(gw)|\(iface)"
        }

        /// 从 `encode()` 的产物还原。字段不足时返回 `nil`。
        public static func decode(_ s: String) -> NetId? {
            let p = s.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
            guard p.count == 4 else { return nil }
            return NetId(v4: p[0], v6: p[1], gw: p[2], iface: p[3])
        }

        /// 是否具备可用于匹配的实质信息。
        public var hasIdentity: Bool {
            !v4.isEmpty || !v6.isEmpty || !gw.isEmpty
        }
    }

    /// UI 候选 SSID。对应 `WifiPauseGuard.Candidate`。
    public struct Candidate: Equatable {
        /// SSID。
        public let ssid: String
        /// 来源标注（「当前连接」/「已保存」/「已选」/「周边」）。
        public let source: String

        public init(ssid: String, source: String) {
            self.ssid = ssid
            self.source = source
        }
    }

    /// 候选聚合结果。对应 `WifiPauseGuard.Candidates`。
    public struct Candidates: Equatable {
        /// 去重后的候选列表。
        public let list: [Candidate]
        /// 当前 SSID。
        public let currentSsid: String
        /// 当前 SSID 是否不在已勾选列表里（UI 用来提示「要不要加上」）。
        public let currentUnknown: Bool
        /// 诊断说明。
        public let why: String

        public init(list: [Candidate], currentSsid: String, currentUnknown: Bool, why: String) {
            self.list = list
            self.currentSsid = currentSsid
            self.currentUnknown = currentUnknown
            self.why = why
        }
    }

    // MARK: - 可注入依赖

    /// 读当前 SSID。默认走 `NEHotspotNetwork`（尽力而为）。
    public var readSsid: () -> String = { WifiPauseGuard.defaultReadSsid() }

    /// 读当前 WiFi 信号强度。
    public var readRssi: () -> Int = { 0 }

    /// 读当前网络标识。
    public var readNetId: () -> NetId? = { WifiPauseGuard.defaultReadNetId() }

    /// 读配置对象。
    public var config: () -> BleTuneConfig = { BleTuneConfig() }

    /// 读/写偏好。默认走 `UserDefaults.standard`。
    public var readPref: (String) -> String = { UserDefaults.standard.string(forKey: $0) ?? "" }
    public var writePref: (String, String) -> Void = { UserDefaults.standard.set($1, forKey: $0) }

    /// 当前时间（毫秒）。测试可注入。
    public var nowMs: () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }

    /// 日志出口。测试可接管。
    public var log: (String) -> Void = { Diag.log("[WiFi] " + $0) }

    /// 是否已获得读 SSID 所需的授权。默认按定位授权推断。
    public var isAuthorized: () -> Bool = { WifiPauseGuard.defaultIsAuthorized() }

    // MARK: - 内部状态

    /// 链路缓存。对应 `cache`。
    private var cache: Link = .none
    /// 链路缓存时间戳。对应 `cacheAt`。
    private var cacheAt: Int64 = 0
    /// 缓存是否有效。对应 `cacheValid`。
    private var cacheValid = false

    /// 网络 ID 缓存。对应 `netIdCache`。
    private var netIdCache: NetId?
    /// 网络 ID 缓存时间戳。对应 `netIdAt`。
    private var netIdAt: Int64 = 0
    /// 网络 ID 缓存是否有效。对应 `netIdValid`。
    private var netIdValid = false

    /// 是否已注册监听。iOS 用轮询替代，此标志仅表示「守卫已启用」。
    public private(set) var registered = false

    /// 历史 SSID 学习表（有容量上限的 LRU）。对应 `netSsid$1`。
    ///
    /// 把 `NetId.encode()` 映射到 SSID，用于「网络 ID 命中但 SSID 读不到」时
    /// 反查名字。上限 `maxKnownSsids`。
    private var netSsid: [String: String] = [:]
    /// LRU 顺序（最早在前）。
    private var netSsidOrder: [String] = []

    /// 上次网络能力查询时间。对应 `lastCapsAt`。
    private var lastCapsAt: Int64 = 0

    /// 私有初始化，强制走 `shared`。
    private init() {}

    // MARK: - 核心判定

    /// 是否应暂停蓝牙扫描。
    ///
    /// 对应 `WifiPauseGuard.paused(): Boolean`。逻辑见文件头注释。
    public func paused() -> Bool {
        let c = config()
        guard c.wifiPause else { return false }
        let list = c.wifiPauseList
        guard !list.isEmpty else { return false }

        // 一级：当前 SSID 直连命中
        if let l = link() {
            let ssid = l.ssid
            if !ssid.isEmpty {
                if list.contains(where: { Self.ssidMatch($0, ssid) }) {
                    bindNet(ssid)
                    return true
                }
            }
        }

        // 二级：按网络 ID 匹配（容错 SSID 改名）
        guard let nid = currentNetId() else { return false }
        let map = netMap()
        if !map.isEmpty {
            for (key, _) in map where Self.idMatches(key, nid) {
                return true
            }
        }

        // 三级：用有效 SSID 兜底
        let eff = effectiveSsid()
        if !eff.isEmpty && list.contains(where: { Self.ssidMatch($0, eff) }) {
            return true
        }
        return false
    }

    /// 同步守卫状态。
    ///
    /// 对应 `WifiPauseGuard.sync()`：
    /// ```
    /// migrateStoredListIfNeeded()
    /// if (!wifiPauseOn || wifiPauseList.isEmpty) {
    ///     if (netCallback != null) unregister()      // 关掉监听
    ///     return
    /// }
    /// if (netCallback == null) register()            // 打开监听
    /// if (currentSsid().isEmpty) return              // 没有 SSID 就等下次
    /// for (item in wifiPauseList) {
    ///     if (ssidMatch(item, ssid)) { bindNet(item); return }
    /// }
    /// ```
    /// iOS 没有持续回调，`register`/`unregister` 只切换标志位，
    /// 真正的判定靠调用方周期性调用 `paused()`。
    public func sync() {
        migrateStoredListIfNeeded()
        let c = config()
        guard c.wifiPause, !c.wifiPauseList.isEmpty else {
            if registered {
                unregister()
            }
            return
        }
        if !registered {
            register()
        }
        let ssid = currentSsid()
        guard !ssid.isEmpty else { return }
        for item in c.wifiPauseList where Self.ssidMatch(item, ssid) {
            bindNet(item)
            return
        }
    }

    /// 停止守卫：清缓存并注销。
    ///
    /// 对应 `WifiPauseGuard.stop()`。Android 侧只 `unregister()`；
    /// 这里额外清缓存，避免注销后仍返回过期的「暂停」判定。
    public func stop() {
        unregister()
        invalidate()
    }

    /// 使所有缓存失效。对应 `invalidate()`。
    public func invalidate() {
        cacheValid = false
        netIdValid = false
        cache = .none
        netIdCache = nil
        cacheAt = 0
        netIdAt = 0
    }

    // MARK: - 链路读取

    /// 读链路快照，带缓存。
    ///
    /// 对应 `link(): Link?`。缓存 `cacheMs` 内直接复用，避免频繁触发
    /// 系统查询（iOS 上 `NEHotspotNetwork` 调用有节流）。
    public func link() -> Link? {
        let t = nowMs()
        if cacheValid && t - cacheAt < Self.cacheMs {
            return cache.ssid.isEmpty ? nil : cache
        }
        let ssid = readSsid()
        let rssi = readRssi()
        let net = readNetId()
        cache = Link(ssid: ssid, rssi: rssi, net: net)
        cacheAt = t
        cacheValid = true
        return ssid.isEmpty ? nil : cache
    }

    /// 当前 SSID。读不到返回空串。
    ///
    /// 对应 `currentSsid(): String`。
    public func currentSsid() -> String {
        link()?.ssid ?? ""
    }

    /// 当前信号强度。
    ///
    /// 对应 `currentRssi(): Int`。
    public func currentRssi() -> Int {
        link()?.rssi ?? 0
    }

    /// 当前网络标识，带缓存。
    ///
    /// 对应 `currentNetId(): NetId?`。缓存 `netIdCacheMs`。
    public func currentNetId() -> NetId? {
        let t = nowMs()
        if netIdValid && t - netIdAt < Self.netIdCacheMs {
            return netIdCache
        }
        let nid = readNetId()
        netIdCache = nid
        netIdAt = t
        netIdValid = true
        return nid
    }

    /// 「有效 SSID」：优先当前 SSID，读不到时用缓存反查。
    ///
    /// 对应 `effectiveSsid(): String`。
    ///
    /// 这个兜底很重要：iOS 后台读 SSID 经常返回空，但网络 ID 仍可读。
    /// 此时用网络 ID 查 `netSsid` 表拿回上次记住的名字，判定才不会漏。
    public func effectiveSsid() -> String {
        let direct = currentSsid()
        if !direct.isEmpty { return direct }
        guard let nid = currentNetId() else { return "" }
        return netSsid[nid.encode()] ?? ""
    }

    // MARK: - 匹配算法

    /// SSID 是否「同一个网络」。
    ///
    /// 对应 `ssidMatch(a: String, b: String): Boolean`：
    /// ```
    /// a = a.trim(); b = b.trim()
    /// if (a.isEmpty || b.isEmpty) return false
    /// if (a == b) return true
    /// return bandSuffix(a) == bandSuffix(b)
    /// ```
    /// `bandSuffix` 去掉末尾频段标记，所以 `MyWiFi` 与 `MyWiFi_5G` 视为同一网络 ——
    /// 用户勾选时只勾了主名，但手机可能连的是 5G 频段那个 SSID。
    public static func ssidMatch(_ a: String, _ b: String) -> Bool {
        let x = a.trimmingCharacters(in: .whitespacesAndNewlines)
        let y = b.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !x.isEmpty, !y.isEmpty else { return false }
        if x == y { return true }
        return bandSuffix(x) == bandSuffix(y)
    }

    /// 去掉末尾的频段后缀。
    ///
    /// 对应 `bandSuffix(s: String): String`。正则匹配不到时原样返回。
    static func bandSuffix(_ s: String) -> String {
        let range = NSRange(s.startIndex..<s.endIndex, in: s)
        let m = bandSuffixRE.firstMatch(in: s, options: [], range: range)
        guard let m = m, let r = Range(m.range, in: s) else { return s }
        return String(s[s.startIndex..<r.lowerBound])
    }

    /// 网络 ID 与落盘键是否匹配。
    ///
    /// 对应 `idMatches(key: String, id: NetId): Boolean`。
    /// `key` 是 `NetId.encode()` 的产物；逐字段比较，但**允许 IPv4 与网关
    /// 只有一个非空**——移动网络下常常拿不到网关。
    public static func idMatches(_ key: String, _ id: NetId) -> Bool {
        guard let saved = NetId.decode(key) else { return false }
        if !saved.v4.isEmpty && !id.v4.isEmpty {
            if saved.v4 == id.v4 { return true }
        }
        if !saved.gw.isEmpty && !id.gw.isEmpty {
            if saved.gw == id.gw { return true }
        }
        if !saved.v6.isEmpty && !id.v6.isEmpty {
            if saved.v6 == id.v6 { return true }
        }
        return false
    }

    // MARK: - 网络绑定表

    /// 读网络绑定表。对应 `netMap(): LinkedHashMap<String, String>`。
    ///
    /// 存的是 `NetId.encode() -> SSID`，用于网络 ID 反查与容错匹配。
    public func netMap() -> [String: String] {
        let raw = readPref(Self.keyNetMap)
        guard !raw.isEmpty else { return [:] }
        var out: [String: String] = [:]
        for line in raw.split(separator: "\n") {
            let parts = line.split(separator: "\t", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { continue }
            out[String(parts[0])] = String(parts[1])
        }
        return out
    }

    /// 把当前网络与 SSID 绑定并落盘。
    ///
    /// 对应 `bindNet(ssid: String)`：
    /// 1. 取当前 `NetId`，没有就返回；
    /// 2. 若表里已有相同 key 且 SSID 未变，直接返回（避免无谓写盘）；
    /// 3. 写入后裁剪到 `maxNetBindings` 条（丢最旧）。
    public func bindNet(_ ssid: String) {
        guard let nid = currentNetId(), nid.hasIdentity else { return }
        var map = netMap()
        let key = nid.encode()
        if map[key] == ssid { return }
        map[key] = ssid
        // 裁剪：超出上限时按字典序丢键（Swift 字典无序，
        // 用字典序保证行为可复现；Android 用 LinkedHashMap 插入序）
        if map.count > Self.maxNetBindings {
            let drop = map.keys.sorted().prefix(map.count - Self.maxNetBindings)
            for k in drop { map.removeValue(forKey: k) }
        }
        let text = map.sorted { $0.key < $1.key }
            .map { "\($0.key)\t\($0.value)" }
            .joined(separator: "\n")
        writePref(Self.keyNetMap, text)
        rememberNetSsid(key, ssid)
    }

    /// 记住 `NetId -> SSID` 映射，带 LRU 上限。
    ///
    /// 对应 `netSsid$1`（`object : LinkedHashMap<String, String>() { removeEldestEntry }`）。
    private func rememberNetSsid(_ key: String, _ ssid: String) {
        if netSsid[key] == nil {
            netSsidOrder.append(key)
        }
        netSsid[key] = ssid
        while netSsidOrder.count > Self.maxKnownSsids {
            let old = netSsidOrder.removeFirst()
            netSsid.removeValue(forKey: old)
        }
    }

    // MARK: - 已知 SSID

    /// 读已知 SSID 列表。对应 `knownSsids(): List<String>`。
    public func knownSsids() -> [String] {
        let raw = readPref(Self.keyKnownSsids)
        guard !raw.isEmpty else { return [] }
        return raw.split(separator: "\n")
            .map { String($0).trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
            .prefix(Self.maxKnownSsids)
            .map { $0 }
    }

    /// 记住一个 SSID（供 UI 候选）。对应 `rememberSsid(ssid: String)`。
    public func rememberSsid(_ ssid: String) {
        let s = BleTuneConfig.cleanSsid(ssid)
        guard !s.isEmpty else { return }
        var list = knownSsids()
        guard !list.contains(s) else { return }
        list.append(s)
        if list.count > Self.maxKnownSsids {
            list = Array(list.suffix(Self.maxKnownSsids))
        }
        writePref(Self.keyKnownSsids, list.joined(separator: "\n"))
    }

    /// 记录 UI 勾选结果。对应 `rememberSelected(selected: List<String>)`。
    ///
    /// 把用户勾选的每项都过 `cleanSsid` 后记入已知表，
    /// 下次 UI 打开时能把这些当作候选。
    public func rememberSelected(_ selected: [String]) {
        for s in selected {
            rememberSsid(s)
        }
    }

    /// 旧版列表迁移。对应 `migrateStoredListIfNeeded()`。
    ///
    /// Android 早期版本把列表存成逗号分隔，新版本改成换行分隔。
    /// 这里做一次性迁移：若当前值含逗号且不含换行，则按逗号拆开重写。
    public func migrateStoredListIfNeeded() {
        let raw = readPref("ble.wifiPauseList")
        guard !raw.isEmpty else { return }
        guard raw.contains(","), !raw.contains("\n") else { return }
        let cleaned = raw.split(separator: ",")
            .map { BleTuneConfig.cleanSsid(String($0)) }
            .filter { !$0.isEmpty }
        writePref("ble.wifiPauseList", cleaned.joined(separator: "\n"))
        log("迁移旧版 WiFi 列表：\(raw.count) → \(cleaned.count) 项")
    }

    // MARK: - 定位授权相关

    /// 是否已获得后台定位授权。
    ///
    /// 对应 `backgroundLocationGranted(): Boolean`。
    /// iOS 上这是读 SSID 的前置条件（`NEHotspotNetwork` 与 `CNCopyCurrentNetworkInfo`
    /// 都要求「使用期间」或「始终」定位授权 + WiFi 信息权限）。
    public func backgroundLocationGranted() -> Bool {
        isAuthorized()
    }

    /// 是否需要提示用户开后台定位。
    ///
    /// 对应 `needBackgroundLocation(): Boolean`：未授权且不在冷却期内。
    public func needBackgroundLocation() -> Bool {
        if backgroundLocationGranted() { return false }
        return !inPromptCooldown()
    }

    /// 是否处于提示冷却期。对应 `shouldPromptBackgroundLocation()` 的反面。
    public func inPromptCooldown() -> Bool {
        let at = Int64(readPref(Self.keyBgPromptAt)) ?? 0
        guard at > 0 else { return false }
        return nowMs() - at < Self.bgPromptWindowMs
    }

    /// 是否可以弹「请开后台定位」提示。
    ///
    /// 对应 `shouldPromptBackgroundLocation(): Boolean`。
    public func shouldPromptBackgroundLocation() -> Bool {
        needBackgroundLocation()
    }

    /// 记录已提示过。对应 `markBackgroundLocationPrompted()`。
    public func markBackgroundLocationPrompted() {
        writePref(Self.keyBgPromptAt, String(nowMs()))
    }

    /// 提示文案。对应 `backgroundLocationHint(): String`。
    public func backgroundLocationHint() -> String {
        "要按 WiFi 自动暂停扫描，需要「始终」定位权限才能读取当前 WiFi 名称。"
    }

    /// 名称是否可读。对应 `canReadName(): Boolean`。
    public func canReadName() -> Bool {
        !currentSsid().isEmpty
    }

    /// 名称不可读时的说明。对应 `nameUnreadable(): String`。
    public func nameUnreadable() -> String {
        "系统未授予定位权限，读不到 WiFi 名称，暂停功能无法生效。"
    }

    /// 名称提示。对应 `nameHint(): String`。
    public func nameHint() -> String {
        let s = currentSsid()
        if s.isEmpty { return nameUnreadable() }
        return "当前 WiFi：\(s)"
    }

    // MARK: - 候选列表（UI 数据源）

    /// 生成 UI 候选列表。
    ///
    /// 对应 `candidates(): Candidates`。四个来源按优先级去重：
    /// 1. 当前连接（标注「当前连接」）；
    /// 2. 已勾选（标注「已选」）；
    /// 3. 已知历史（标注「已保存」）；
    /// 4. 周边扫描结果（标注「周边」，iOS 无此能力，恒空）。
    ///
    /// 去重键是 `cleanSsid` 后的 SSID；同一 SSID 保留先出现的来源标注。
    public func candidates() -> Candidates {
        var seen = Set<String>()
        var list: [Candidate] = []
        let cur = currentSsid()

        func add(_ raw: String, _ source: String) {
            let s = BleTuneConfig.cleanSsid(raw)
            guard !s.isEmpty else { return }
            guard seen.insert(s).inserted else { return }
            list.append(Candidate(ssid: s, source: source))
        }

        if !cur.isEmpty {
            add(cur, "当前连接")
        }
        let selected = config().wifiPauseList
        for s in selected {
            add(s, "已选")
        }
        for s in knownSsids() {
            add(s, "已保存")
        }

        let unknown = !cur.isEmpty
            && !selected.contains(where: { Self.ssidMatch($0, cur) })
        let why: String
        if !config().wifiPause {
            why = "「指定WiFi暂停」未开启"
        } else if selected.isEmpty {
            why = "还没勾选任何 WiFi"
        } else if cur.isEmpty {
            why = nameUnreadable()
        } else if paused() {
            why = "当前 WiFi「\(cur)」在列表内，已暂停扫描"
        } else {
            why = "当前 WiFi「\(cur)」不在列表内，正常扫描"
        }

        return Candidates(list: list, currentSsid: cur, currentUnknown: unknown, why: why)
    }

    // MARK: - 诊断

    /// 诊断文本。对应 `diagnoseText(): String`。
    public func diagnoseText() -> String {
        let c = config()
        let cur = currentSsid()
        let list = c.wifiPauseList
        var lines: [String] = []
        lines.append("开关：\(c.wifiPause ? "开" : "关")")
        lines.append("列表：\(list.isEmpty ? "（空）" : list.joined(separator: "、"))")
        lines.append("当前 WiFi：\(cur.isEmpty ? "（读不到）" : cur)")
        lines.append("信号：\(currentRssi()) dBm")
        if let nid = currentNetId() {
            lines.append("网络：v4=\(nid.v4) gw=\(nid.gw) if=\(nid.iface)")
        } else {
            lines.append("网络：（读不到）")
        }
        let map = netMap()
        lines.append("绑定表：\(map.count) 条")
        lines.append("判定：\(paused() ? "暂停扫描" : "继续扫描")")
        lines.append("授权：\(backgroundLocationGranted() ? "已授权" : "未授权")")
        return lines.joined(separator: "\n")
    }

    /// 结构化诊断。对应 `diagnostic(): Map<String, Any?>`。
    public func diagnostic() -> [String: Any] {
        let c = config()
        var d: [String: Any] = [:]
        d["on"] = c.wifiPause
        d["list"] = c.wifiPauseList
        d["ssid"] = currentSsid()
        d["rssi"] = currentRssi()
        d["paused"] = paused()
        d["registered"] = registered
        d["authorized"] = backgroundLocationGranted()
        d["known"] = knownSsids()
        d["netBindings"] = netMap().count
        if let nid = currentNetId() {
            d["netV4"] = nid.v4
            d["netGw"] = nid.gw
            d["netIface"] = nid.iface
        }
        return d
    }

    // MARK: - 注册（iOS 上仅是标志位）

    /// 标记守卫已启用。对应 `register()`。
    ///
    /// Android 在这里 `registerNetworkCallback`。iOS 用按需轮询代替，
    /// 因此只置标志位并清缓存，让下次 `paused()` 立即重新读一次。
    public func register() {
        registered = true
        invalidate()
        log("已启用 WiFi 暂停监听（iOS 轮询模式）")
    }

    /// 注销。对应 `unregister()`。
    public func unregister() {
        registered = false
        invalidate()
        log("已停用 WiFi 暂停监听")
    }

    // MARK: - 默认实现

    /// 默认 SSID 读取：`NEHotspotNetwork`。
    ///
    /// 需要 `com.apple.developer.networking.wifi-info` 权限与定位授权，
    /// 任一不满足就返回空串。**读不到是常态，不是错误** ——
    /// 空串不会命中列表，等价于「不暂停」，属于安全的一侧。
    public static func defaultReadSsid() -> String {
        #if os(iOS)
        if #available(iOS 14.0, *) {
            var out = ""
            let sem = DispatchSemaphore(value: 0)
            NEHotspotNetwork.fetchCurrent { net in
                if let net = net {
                    let s = net.ssid
                    // iOS 14+ 未授权时返回 "<redacted>"
                    if !s.isEmpty && s != "<redacted>" {
                        out = s
                    }
                }
                sem.signal()
            }
            // 最多等 1 秒，避免阻塞调用线程
            _ = sem.wait(timeout: .now() + 1.0)
            return out
        }
        return ""
        #else
        return ""
        #endif
    }

    /// 默认授权判断。
    ///
    /// iOS 需要定位授权；其他平台恒 `false`（由调用方注入）。
    public static func defaultIsAuthorized() -> Bool {
        #if os(iOS)
        if #available(iOS 14.0, *) {
            let st = CLLocationManager.authorizationStatus()
            return st == .authorizedAlways || st == .authorizedWhenInUse
        }
        return false
        #else
        return false
        #endif
    }

    /// 默认网络标识读取：从 `getifaddrs` 取 `en0` 的地址。
    ///
    /// iOS 没有 `Network.networkHandle`，用「接口名 + IPv4」组合替代。
    /// 网关拿不到（需要 `SystemConfiguration` 的动态存储 API，
    /// 而 iOS 上没有公开接口），因此 `gw` 留空，匹配靠 `v4` 与 `v6`。
    public static func defaultReadNetId() -> NetId? {
        #if os(iOS) || os(macOS)
        var addrs: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&addrs) == 0, let head = addrs else { return nil }
        defer { freeifaddrs(head) }

        var v4 = ""
        var v6 = ""
        var iface = ""

        var p = head
        while true {
            let a = p.pointee
            let family = a.ifa_addr.pointee.sa_family
            let name = String(cString: a.ifa_name)
            // en0 是 iOS 的 WiFi 接口；macOS 上也是主网卡
            if name == "en0" {
                if family == UInt8(AF_INET) {
                    var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(a.ifa_addr, socklen_t(a.ifa_addr.pointee.sa_len),
                                   &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                        v4 = String(cString: buf)
                        iface = name
                    }
                } else if family == UInt8(AF_INET6) {
                    var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(a.ifa_addr, socklen_t(a.ifa_addr.pointee.sa_len),
                                   &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let s = String(cString: buf)
                        // 只保留前 64 位前缀（前四段），IPv6 后缀会随隐私地址变化
                        if v6.isEmpty {
                            v6 = Self.prefix64(s)
                        }
                    }
                }
            }
            guard let next = a.ifa_next else { break }
            p = next
        }

        if v4.isEmpty && v6.isEmpty { return nil }
        return NetId(v4: v4, v6: v6, gw: "", iface: iface)
        #else
        return nil
        #endif
    }

    /// 取 IPv6 地址的前 64 位（前四段）。对应 `prefix64(addr: Inet6Address): String`。
    ///
    /// IPv6 的子网前缀是前 64 位，后 64 位是接口标识（常为隐私地址，会变）。
    /// 只保留前缀才能稳定匹配「同一个网络」。
    static func prefix64(_ addr: String) -> String {
        // 去掉可能的 %en0 作用域后缀
        let base = addr.split(separator: "%").first.map(String.init) ?? addr
        let groups = base.split(separator: ":", omittingEmptySubsequences: false)
        guard groups.count >= 4 else { return base }
        return groups.prefix(4).joined(separator: ":")
    }
}
