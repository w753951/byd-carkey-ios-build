//
//  CredentialExportSheet.swift
//  BydCarKeyApp
//
//  「导出凭证」面板。
//
//  为什么需要它：云端令牌（`sign_token` / `encry_token`）会过期，重新走
//  扫码授权要重新扫码、等车主在车机屏上点确认。把当前会话备份出来，
//  换设备或重装时直接导入就行，不用再碰一次车。
//
//  ★ 导出内容等价于车钥匙。这里不隐藏、不脱敏 —— 隐藏了就没法当备份用；
//  改为在界面上明说风险，并只给「复制」不给「分享」，避免用户顺手发到群里。
//

import SwiftUI
import BydCarKey

struct CredentialExportSheet: View {

    let store: CarKeyStore

    @Environment(\.presentationMode) private var presentationMode
    @State private var json: String = ""
    @State private var copied = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                warningCard

                summaryCard

                VStack(alignment: .leading, spacing: 8) {
                    Text("凭证 JSON").font(.callout.bold())
                    Text("整段复制，粘贴保存。下次在「扫码授权钥匙」页的输入框里贴回去即可。")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)

                    Text(json)
                        .font(.system(size: 10, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(10)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 8)
                            .fill(Color(.tertiarySystemFill)))
                }

                Button {
                    UIPasteboard.general.string = json
                    copied = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.6) {
                        copied = false
                    }
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: copied ? "checkmark" : "doc.on.doc")
                        Text(copied ? "已复制" : "复制全部")
                    }
                    .font(.body.bold())
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(RoundedRectangle(cornerRadius: 10)
                        .fill(Color.accentColor.opacity(0.14)))
                }
                .buttonStyle(.plain)

                Spacer(minLength: 8)
            }
            .padding(16)
        }
        .background(Color(.systemGroupedBackground))
        .navigationTitle("导出凭证")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button("完成") { presentationMode.wrappedValue.dismiss() }
            }
        }
        .onAppear { json = CredentialImport.exportJSON(from: store) }
    }

    /// 风险提示。不写"请注意安全"这种空话，直接说清楚它是什么。
    private var warningCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: "key.fill").font(.caption)
                Text("这段 JSON 就是车钥匙").font(.caption.bold())
            }
            .foregroundColor(.orange)

            Text("拿到它的人可以解锁并启动这辆车，不需要再扫码。"
                 + "只存自己的手机或密码管理器里，别发群里、别贴到聊天记录。")
                .font(.caption2)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10)
            .fill(Color.orange.opacity(0.10)))
    }

    /// 逐项列出哪些字段有值 —— 如果云端会话是空的，这里一眼就能看出来，
    /// 不用去猜为什么「厂家云端未接通」。
    private var summaryCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("字段状态").font(.callout.bold())
            ForEach(CredentialImport.exportSummary(from: store), id: \.self) { line in
                Text(line)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(line.hasPrefix("✓") ? .green : .orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10)
            .fill(Color(.secondarySystemGroupedBackground)))
    }
}
