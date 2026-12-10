//
//  BydCarKeyApp.swift
//  BydCarKeyApp
//
//  iOS App 入口。
//
//  这个 target 只做三件事：
//  1) 声明蓝牙/定位/运动权限用途（Info.plist 里，见 project.yml）；
//  2) 创建并持有唯一的 CarKeySession；
//  3) 把会话事件转发给 SwiftUI 层。
//
//  协议实现全部在 BydCarKey / BydCarKeyCrypto 两个库 target 里，
//  App 层不掺业务逻辑，方便后续单独测试。
//

import SwiftUI
import BydCarKey

@main
struct BydCarKeyApp: App {

    /// 全局会话模型。整个 App 只有这一个实例。
    @StateObject private var model = SessionModel()

    /// 场景相位变化要通知会话：
    /// iOS 进后台后 CoreBluetooth 会被系统挂起，必须让守卫降档。
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
                .onAppear { model.bootstrap() }
        }
        .onChange(of: scenePhase) { phase in
            switch phase {
            case .active:
                model.session.didBecomeActive()
            case .background:
                model.session.didEnterBackground()
            default:
                break
            }
        }
    }
}
