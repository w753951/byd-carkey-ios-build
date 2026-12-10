//
//  QrAuthSheet.swift
//  BydCarKeyApp
//
//  扫码授权面板 —— 逐项对齐 Android 侧截图：
//
//  ┌ 「扫码授权钥匙」标题
//  ├ 说明：请用「厂家官方 App」扫描下方二维码，并在手机上点「确认授权」。
//  │        授权结果由本机轮询获取，全程不经第三方服务器。
//  ├ 二维码（白底卡片）
//  ├ 状态行：第 N 轮二维码已生成 · 等待官方 App 确认授权...
//  ├ 日志框（浅色卡片，等宽小字）
//  └ 底部：静默刷新（左） / 取消（右）
//
//  === 与上一版的关键差别 ===
//  上一版点了没反应，是因为它只往日志写一行字。这一版是**真的跑流程**：
//  BydQrAuth 会做加密自检 → 请求出码 → 拿到 uuid → 每 2 秒轮询 →
//  确认后换 DK → 落库到 CarKeyStore。失败会明确告诉你失败在哪一步。
//
//  === 为什么可能失败 ===
//  接口路径是推定的（没抓过包）。所以错误信息会区分：
//    HTTP 404        → 路径猜错了，改 BydQrEndpoints
//    网络错误         → 出不去或被墙
//    业务码拒绝       → 路径对但参数/鉴权不对
//  面板里会把这些原样显示，方便你反馈给我。
//

import SwiftUI
import BydCarKey

struct QrAuthSheet: View {

    @ObservedObject var model: SessionModel
    @Environment(\.presentationMode) private var presentationMode

    /// 授权控制器。进面板时创建，退出时取消。
    @State private var auth: BydQrAuth?

    @State private var stateText = "未开始"
    @State private var qrContent = ""
    @State private var logs: [String] = []
    @State private var round = 0
    @State private var finished = false
    @State private var failure: String?

    // MARK: 路径探测
    @State private var probing = false
    @State private var probeProgress = ""
    @State private var probeHits: [String] = []
    @State private var probeDone = false
    @State private var probeVerdict = ""
    @State private var hostLines: [String] = []
    @State private var scannedHosts: [String] = []
    @State private var foundGateway: String?

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {

                    Text("请用「厂家官方 App」扫描下方二维码，并在手机上点「确认授权」。"
                         + "授权结果由本机轮询获取，全程不经第三方服务器。")
                        .font(.callout)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    // 二维码
                    HStack {
                        Spacer()
                        if qrContent.isEmpty {
                            placeholder
                        } else {
                            QrImageView(content: qrContent, side: 250)
                                .environment(\.colorScheme, .light)
                        }
                        Spacer()
                    }
                    .padding(.vertical, 4)

                    // 状态行
                    Text(statusLine)
                        .font(.footnote)
                        .foregroundColor(statusColor)
                        .frame(maxWidth: .infinity, alignment: .leading)

                    // 日志框
                    logBox

                    if let f = failure {
                        diffBox(f)
                        probeSection
                    }
                }
                .padding(18)
            }

            Divider()

            // 底部按钮
            HStack {
                Button("静默刷新") {
                    auth?.refreshNow()
                    appendLog("（手动）静默刷新")
                }
                .disabled(auth == nil || finished)
                .foregroundColor(finished ? .secondary : .accentColor)

                Spacer()

                Button(finished ? "关闭" : "取消") {
                    if finished {
                        presentationMode.wrappedValue.dismiss()
                    } else {
                        auth?.cancel()
                        presentationMode.wrappedValue.dismiss()
                    }
                }
                .foregroundColor(.accentColor)
            }
            .font(.callout)
            .padding(.horizontal, 18)
            .padding(.vertical, 12)
        }
        .navigationTitle("扫码授权钥匙")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear(perform: bootstrap)
        .onDisappear {
            if !finished { auth?.cancel() }
        }
    }

    // MARK: 视觉件

    private var placeholder: some View {
        VStack(spacing: 8) {
            Image(systemName: "qrcode")
                .font(.system(size: 44))
                .foregroundColor(.secondary)
            // 以前这里写死「接口路径待确定」，但那句话只在路径确实是猜的时候成立。
            // 现在路径已经从 smali 核实（watch/watchApp/login/watchLogin/createQrCode），
            // 再挂这句话只会误导 —— 失败时该显示的是真正的失败原因。
            Text(failure == nil ? stateText : "出码未完成")
                .font(.caption).foregroundColor(.secondary)
        }
        .frame(width: 250, height: 250)
        .background(RoundedRectangle(cornerRadius: 14).fill(Color(.secondarySystemGroupedBackground)))
    }

    private var statusLine: String {
        if let f = failure { return "失败：\(f)" }
        if finished { return "授权成功，凭证已保存" }
        if qrContent.isEmpty { return stateText }
        return "第 \(round) 轮二维码已生成 · 等待官方 App 确认授权..."
    }

    private var statusColor: Color {
        if failure != nil { return .red }
        if finished { return .green }
        if round > 0 && !qrContent.isEmpty { return .orange }
        return .secondary
    }

    private var logBox: some View {
        VStack(alignment: .leading, spacing: 3) {
            if logs.isEmpty {
                Text("（暂无日志）").font(.caption2).foregroundColor(.secondary)
            } else {
                ForEach(Array(logs.enumerated()), id: \.offset) { _, line in
                    Text(line)
                        .font(.caption2.monospaced())
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 10)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    /// 失败时的定位建议。
    private func diffBox(_ f: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("怎么判断问题在哪").font(.caption.bold())
            if f.contains("404") {
                Text("接口路径不对。改 BydCarKey/Sources/BydCarKey/BydQrAuth.swift "
                     + "里的 BydQrEndpoints 三个路径。")
            } else if f.lowercased().contains("网络") {
                Text("网络没出去。确认手机能访问 dilinkwatchapp-cn.byd.auto。")
            } else if f.contains("服务端错误码") {
                Text("路径能通但被拒。可能是参数名或鉴权头不对，"
                     + "把这条错误原文发给我。")
            } else if f.contains("DK") {
                Text("换到凭证了但格式不对，说明 exchange 的响应字段名要调。")
            } else {
                Text("把上面这段日志原文发给我，我按报错定位。")
            }
        }
        .font(.caption)
        .foregroundColor(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 10).fill(Color.red.opacity(0.08)))
        .fixedSize(horizontal: false, vertical: true)
    }

    // MARK: 流程

    private func bootstrap() {
        guard auth == nil else { return }

        // 出码请求必须带真实设备身份，否则服务端一律回 code 216。
        // `BydQrAuth()` 空配置的 watchImei 是空的 —— 这里从库里把云会话补上。
        var cfg = BydCloudConfig()
        let store = CarKeyStore()
        store.applyCloudSession(to: &cfg)
        if cfg.watchImei.isEmpty {
            appendLog("⚠ 未导入云会话（缺 watchImei），出码大概率被拒（code 216）")
            appendLog("  老协议车不需要出码，直接用「扫码导入」走蓝牙钥匙即可")
        }

        let a = BydQrAuth(cloud: BydCloud(config: cfg))
        a.onLog = { line in
            DispatchQueue.main.async { appendLog(line) }
        }
        a.onState = { s in
            DispatchQueue.main.async {
                stateText = s.text
                round = a.round
                if case .success = s { finished = true }
                if case let .failed(m) = s {
                    failure = m
                    finished = true
                    // 404 / 路由类失败自动探测一次，省得用户再点一下。
                    // 其他失败（网络不通、鉴权）探测也没意义，跳过。
                    if m.contains("404") && !probeDone && !probing {
                        appendLog("检测到 404，自动开始探测接口路径")
                        runProbe()
                    }
                }
            }
        }
        a.onQrContent = { content in
            DispatchQueue.main.async { qrContent = content }
        }
        a.onCredential = { cred in
            DispatchQueue.main.async {
                model.saveQrCredential(dkHex: cred.dkHex, mac: cred.carId, vin: cred.vin)
                appendLog("凭证已写入本机（DK \(cred.dkHex.count) 位）")
            }
        }

        auth = a
        a.start()
    }

    // MARK: 路径探测

    /// 只在这一段出现：告诉用户"让别人告诉答案"比继续猜快得多。
    private var probeSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button {
                runProbe()
            } label: {
                Text(probing ? "探测中… \(probeProgress)" : "诊断：主机体检 + 路径探测")
                    .font(.callout.bold())
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                    .background(RoundedRectangle(cornerRadius: 9)
                        .fill(probing ? Color(.tertiarySystemFill) : Color.accentColor))
                    .foregroundColor(probing ? .secondary : .white)
            }
            .buttonStyle(TapFeedback())
            .disabled(probing)

            if !scannedHosts.isEmpty {
                Text("① 主机扫描（找真正的网关）")
                    .font(.caption2.bold()).foregroundColor(.secondary)
                ForEach(Array(scannedHosts.enumerated()), id: \.offset) { _, line in
                    Text(line)
                        .font(.caption2.monospaced())
                        .foregroundColor(line.contains("★") ? .green : .secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if probeDone {
                if !probeVerdict.isEmpty {
                    Text("② \(probeVerdict)")
                        .font(.caption2).foregroundColor(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !hostLines.isEmpty {
                    ForEach(Array(hostLines.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption2.monospaced())
                            .foregroundColor(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                if probeHits.isEmpty {
                    Text("没有找到可用网关，也没有命中路径。把上面全部内容发我。")
                        .font(.caption2).foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("③ 命中路径（非 404），据此定稿：")
                        .font(.caption2).foregroundColor(.secondary)
                    ForEach(Array(probeHits.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.caption2.monospaced())
                            .foregroundColor(.green)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 10)
            .fill(Color(.secondarySystemGroupedBackground)))
    }

    /// https://dilinkxxx-cn.byd.auto → dilinkxxx（界面里省地方）
    static func shortHost(_ h: String) -> String {
        var t = h
        if let r = t.range(of: "://") { t = String(t[r.upperBound...]) }
        if let i = t.firstIndex(of: ".") { t = String(t[t.startIndex..<i]) }
        return t
    }

    /// 接口连通性自检。
    ///
    /// **不再是"探测"了。** 路径和主机都已从 smali 核实，这里只做一件事：
    /// 打一发已知请求，确认网关活着、方法用对了。
    ///
    /// 旧逻辑会横扫 12 台候选主机 × 32 条候选路径，而且用 GET ——
    /// 结果全是 503，界面上显示「32 条路径全存在」，纯假阳性。
    /// 真相是：这台网关只认 POST，GET 一律 503：
    ///   404 = 没这条路由
    ///   503 = 方法不对（用 GET 了）
    ///   200 + {"code":216} = 路由通了，参数不对 ← 这才是我们要看到的
    private func runProbe() {
        guard !probing else { return }
        probing = true
        probeDone = false
        probeHits = []
        probeProgress = "0/1"

        var cfg = BydCloudConfig()
        CarKeyStore().applyCloudSession(to: &cfg)
        let probe = BydQrProbe(config: cfg)
        appendLog("接口自检：POST \(BydCloud.joinUrl(cfg.watchBaseUrl, BydQrEndpoints.create))")

        Task {
            let host = cfg.watchBaseUrl
            let (verdict, hostResults) = await probe.healthCheck(host: host)
            await MainActor.run {
                probeVerdict = verdict
                hostLines = hostResults.map {
                    $0.line() + ($0.serverHeader.isEmpty ? "" : "  [\($0.serverHeader)]")
                }
                appendLog("目标主机 \(host)：\(verdict)")
                foundGateway = host
                // 不再横扫域名，这里只记录唯一那台已确认的网关
                scannedHosts = ["\(Self.shortHost(host))  →  已确认（唯一入口）"]
            }

            // 只验真正要用的那条路径。maxPaths=1 让它只探 createQrCode。
            let hits = await probe.probeAll(
                host: host,
                maxPaths: 1
            ) { r, done, total in
                DispatchQueue.main.async {
                    probeProgress = "\(done)/\(total)"
                    if r.routeExists {
                        let line = r.line()
                        if !probeHits.contains(line) { probeHits.append(line) }
                    }
                }
            }
            await MainActor.run {
                probing = false
                probeDone = true
                if hits.isEmpty {
                    appendLog("路径不通：\(BydQrEndpoints.create)")
                    appendLog("  若为 503，说明方法不对；若为 404，说明服务端改路径了")
                } else {
                    appendLog("路径通：\(BydQrEndpoints.create)")
                    for h in hits { appendLog("  " + h.line()) }
                    if let c = hits.first?.businessCode {
                        // 216 = 参数/签名不对，但路由和网关都是好的
                        appendLog("  业务码 \(c) —— 路由正常，问题在请求体或签名")
                    }
                }
            }
        }
    }

    private func appendLog(_ line: String) {
        logs.append(line)
        if logs.count > 60 { logs.removeFirst(logs.count - 60) }
        // 同时写进主日志，便于事后回看
        model.appendLog("[扫码] " + line)
    }
}

// MARK: - 按压反馈

private struct TapFeedback: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.97 : 1)
            .opacity(configuration.isPressed ? 0.85 : 1)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}
