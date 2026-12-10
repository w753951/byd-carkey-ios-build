//
//  QrImageView.swift
//  BydCarKeyApp
//
//  二维码渲染。用 CoreImage 的 CIQRCodeGenerator，不引第三方库，
//  iOS 15 原生可用。
//
//  CoreImage 输出的是 1 像素/模块的小图，直接拉伸会严重糊边。
//  这里用 CGContext 做**最近邻**放大（interpolation 设为 .none），
//  保证每个模块边缘锐利 —— 扫码识别率的关键。
//

import SwiftUI
import UIKit
import CoreImage.CIFilterBuiltins

struct QrImageView: View {

    let content: String
    var side: CGFloat = 260

    var body: some View {
        Group {
            if let img = Self.render(content, scale: 10) {
                Image(uiImage: img)
                    .interpolation(.none)          // 关键：不插值，保持方块锐利
                    .resizable()
                    .scaledToFit()
            } else {
                Text("二维码生成失败")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
        .frame(width: side, height: side)
        .padding(14)
        // 一定要白底：深色模式下透明底会导致部分扫码器识别失败
        .background(RoundedRectangle(cornerRadius: 14).fill(Color.white))
    }

    /// 生成二维码 UIImage。
    /// - Parameter scale: 每模块像素数。越大越清晰，但也越吃内存。
    static func render(_ text: String, scale: CGFloat) -> UIImage? {
        guard !text.isEmpty else { return nil }

        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        // M 级纠错，容量与容错平衡
        filter.correctionLevel = "M"

        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: scale, y: scale))

        let ctx = CIContext(options: nil)
        guard let cg = ctx.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}
