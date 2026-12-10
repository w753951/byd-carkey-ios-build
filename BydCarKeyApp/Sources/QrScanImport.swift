//
//  QrScanImport.swift
//  BydCarKeyApp
//
//  摄像头扫二维码 → 导入凭证。
//
//  === 为什么需要这个文件 ===
//  App 原来的「扫码」页（`QrAuthView`）是**生成**二维码给手表端扫，
//  走的是厂家云端授权，而且需要先有一份完整的云会话（watchImei /
//  signToken / passWord），否则 `validate()` 直接抛 notConfigured。
//  用户看到「扫码功能不能用」，实际是那个页根本不读摄像头。
//
//  对老协议的车（`carkey_mode = legacy`）来说，云端那条链是多余的：
//  开锁只需要三样东西 —— 车机蓝牙 MAC、11 位用户标识、28 位十六进制
//  蓝牙密码载荷。这三样已经在 MuMu 里绑定好了，导出来就是一段 JSON。
//
//  本文件让手机**直接扫**那段 JSON 的二维码，省掉手抄 28 位十六进制
//  这种必然会抄错的步骤。
//
//  === iOS 15 兼容性 ===
//  用到的全是 iOS 7+ 的 AVFoundation API：
//    AVCaptureSession / AVCaptureDeviceInput / AVCaptureMetadataOutput
//    AVCaptureVideoPreviewLayer / AVCaptureDevice.authorizationStatus
//  没有任何 iOS 16+ 的 API（不用 DataScannerViewController，
//  那个要 iOS 16）。
//

import AVFoundation
import SwiftUI
import BydCarKey

// MARK: - 扫码模型

/// 相机与扫码会话的持有者。
///
/// `AVCaptureSession.startRunning()` 是同步阻塞调用，绝不能在主线程执行，
/// 否则界面会卡住几百毫秒；所有 session 操作都丢到专用串行队列上。
final class ScanModel: NSObject, ObservableObject {

    @Published private(set) var status = "正在启动摄像头…"
    @Published private(set) var running = false
    /// 最近一次扫到的内容，便于界面回显。
    @Published private(set) var lastCode = ""

    /// 扫到二维码时的回调。在主线程调用。
    var onCode: ((String) -> Void)?

    let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "com.bydcarkey.scan.session")
    private var configured = false
    /// 已回调过一次就置真，避免同一张码连续触发十几次导入。
    private var delivered = false

    // MARK: 启动

    func start() {
        delivered = false
        lastCode = ""

        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configure()
        case .notDetermined:
            // requestAccess 的回调在任意线程，统一回主线程再改 @Published
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    guard let self = self else { return }
                    if granted {
                        self.configure()
                    } else {
                        self.fail("相机权限被拒绝。请到 设置 > 隐私 > 相机 里允许「迪联车钥匙」。")
                    }
                }
            }
        case .denied, .restricted:
            fail("相机权限被拒绝。请到 设置 > 隐私 > 相机 里允许「迪联车钥匙」。")
        @unknown default:
            fail("相机不可用（未知授权状态）")
        }
    }

    // MARK: 停止

    func stop() {
        queue.async { [weak self] in
            guard let self = self else { return }
            if self.session.isRunning {
                self.session.stopRunning()
            }
            DispatchQueue.main.async { self.running = false }
        }
    }

    /// 允许再次扫码（导入失败后重试用）。
    func rearm() {
        delivered = false
    }

    /// 外部写一行提示到状态条。
    ///
    /// `status` 对外是 `private(set)`，因为它绝大部分时候由 session 回调写；
    /// 但扫码页发现「扫到的不是凭证 JSON」时也要提示，所以留这个入口，
    /// 而不是把 `status` 做成可随意写的 `@Published var`。
    func note(_ text: String) {
        status = text
    }

    // MARK: 私有

    private func fail(_ text: String) {
        DispatchQueue.main.async {
            self.status = text
            self.running = false
        }
    }

    private func configure() {
        queue.async { [weak self] in
            guard let self = self else { return }

            if !self.configured {
                guard let device = AVCaptureDevice.default(for: .video) else {
                    self.fail("这台设备没有可用的摄像头")
                    return
                }
                guard let input = try? AVCaptureDeviceInput(device: device) else {
                    self.fail("无法打开摄像头（可能被别的 App 占用）")
                    return
                }
                guard self.session.canAddInput(input) else {
                    self.fail("无法把摄像头接到扫码会话")
                    return
                }
                self.session.beginConfiguration()
                self.session.addInput(input)

                let output = AVCaptureMetadataOutput()
                guard self.session.canAddOutput(output) else {
                    self.session.commitConfiguration()
                    self.fail("无法添加二维码识别输出")
                    return
                }
                self.session.addOutput(output)
                output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
                // 必须在 addOutput 之后设置，否则 .qr 还不在 availableMetadataObjectTypes 里
                if output.availableMetadataObjectTypes.contains(.qr) {
                    output.metadataObjectTypes = [.qr]
                } else {
                    self.session.commitConfiguration()
                    self.fail("本机摄像头不支持二维码识别")
                    return
                }
                self.session.commitConfiguration()
                self.configured = true
            }

            if !self.session.isRunning {
                self.session.startRunning()
            }
            DispatchQueue.main.async {
                self.running = true
                self.status = "把二维码放进取景框"
            }
        }
    }
}

// MARK: - 元数据回调

extension ScanModel: AVCaptureMetadataOutputObjectsDelegate {

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !delivered else { return }
        for obj in metadataObjects {
            guard let code = obj as? AVMetadataMachineReadableCodeObject,
                  let text = code.stringValue,
                  !text.isEmpty
            else { continue }
            delivered = true
            lastCode = text
            status = "已扫到二维码（\(text.count) 字符）"
            onCode?(text)
            return
        }
    }
}

// MARK: - 预览层

/// 承载 `AVCaptureVideoPreviewLayer` 的 UIView。
///
/// 必须自己写 `layoutSubviews` 同步 `layer.frame`，否则预览层尺寸永远是
/// 初始的 zero，界面上只有一片黑。
private final class PreviewView: UIView {

    override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }

    var previewLayer: AVCaptureVideoPreviewLayer? { layer as? AVCaptureVideoPreviewLayer }

    override func layoutSubviews() {
        super.layoutSubviews()
        previewLayer?.frame = bounds
    }
}

/// SwiftUI 包装。
private struct CameraPreview: UIViewRepresentable {

    let session: AVCaptureSession

    func makeUIView(context: Context) -> PreviewView {
        let v = PreviewView()
        v.backgroundColor = .black
        v.previewLayer?.session = session
        v.previewLayer?.videoGravity = .resizeAspectFill
        return v
    }

    func updateUIView(_ uiView: PreviewView, context: Context) {
        // session 是引用类型，赋值一次即可；这里兜底防止被系统置空
        if uiView.previewLayer?.session !== session {
            uiView.previewLayer?.session = session
        }
    }
}

// MARK: - 扫码页

/// 摄像头扫码导入页。
///
/// 扫到的文本直接交给 `CredentialImport.apply`，成功就自动关闭。
struct ScanImportView: View {

    @ObservedObject var model: SessionModel
    @StateObject private var scan = ScanModel()

    @Environment(\.presentationMode) private var presentationMode

    /// 导入结果，用于在页面上回显。
    @State private var report: ImportReport?
    /// 扫码内容预览（截断显示，避免 28 位十六进制撑破布局）。
    @State private var preview = ""
    @State private var boxColor = Color.white.opacity(0.85)

    var body: some View {
        ZStack {
            CameraPreview(session: scan.session)
                .ignoresSafeArea()

            // 取景框
            GeometryReader { geo in
                let side = min(geo.size.width, geo.size.height) * 0.68
                RoundedRectangle(cornerRadius: 14)
                    .stroke(boxColor, lineWidth: 3)
                    .frame(width: side, height: side)
                    .position(x: geo.size.width / 2, y: geo.size.height / 2)
            }
            .ignoresSafeArea()

            VStack {
                Text(scan.status)
                    .font(.footnote)
                    .foregroundColor(.white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(Color.black.opacity(0.6))
                    .cornerRadius(8)
                    .padding(.top, 12)

                if !preview.isEmpty {
                    Text(preview)
                        .font(.caption2.monospaced())
                        .foregroundColor(.white)
                        .lineLimit(3)
                        .padding(8)
                        .background(Color.black.opacity(0.65))
                        .cornerRadius(8)
                        .padding(.horizontal, 16)
                }

                Spacer()

                if let r = report {
                    resultCard(r)
                }

                HStack(spacing: 12) {
                    Button("关闭") {
                        scan.stop()
                        presentationMode.wrappedValue.dismiss()
                    }
                    .padding(.horizontal, 18)
                    .padding(.vertical, 10)
                    .background(Color.black.opacity(0.6))
                    .foregroundColor(.white)
                    .cornerRadius(10)

                    if report != nil {
                        Button("再扫一次") {
                            report = nil
                            preview = ""
                            boxColor = Color.white.opacity(0.85)
                            scan.rearm()
                        }
                        .padding(.horizontal, 18)
                        .padding(.vertical, 10)
                        .background(Color.black.opacity(0.6))
                        .foregroundColor(.white)
                        .cornerRadius(10)
                    }
                }
                .padding(.bottom, 24)
            }
        }
        .onAppear {
            scan.onCode = handle
            scan.start()
        }
        .onDisappear {
            scan.stop()
        }
    }

    // MARK: 结果卡片

    private func resultCard(_ r: ImportReport) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(r.legacyReady ? "导入成功，可以启动自动化" : "导入不完整")
                .font(.footnote)
                .foregroundColor(r.legacyReady ? .green : .orange)
            ForEach(Array(r.steps.enumerated()), id: \.offset) { _, s in
                Text("· \(s)")
                    .font(.caption2.monospaced())
                    .foregroundColor(.white.opacity(0.9))
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.black.opacity(0.7))
        .cornerRadius(10)
        .padding(.horizontal, 16)
        .padding(.bottom, 8)
    }

    // MARK: 扫到内容

    private func handle(_ text: String) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        preview = trimmed.count > 120
            ? String(trimmed.prefix(120)) + "…"
            : trimmed

        // 只处理看起来像 JSON 的内容，避免扫到别的码就乱导入
        guard trimmed.hasPrefix("{") || trimmed.hasPrefix("[") else {
            scan.note("这不是凭证 JSON（应以 { 开头），请扫对应的二维码")
            scan.rearm()
            return
        }

        let r = CredentialImport.apply(json: trimmed, to: model.store)
        report = r
        model.appendLog("扫码导入凭证：\(r.legacyReady ? "成功" : "不完整")")
        boxColor = r.legacyReady ? .green : .orange
        scan.stop()
    }
}
