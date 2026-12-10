// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "BydCarKey",
    platforms: [
        .iOS(.v15), .macOS(.v12)
    ],
    products: [
        .library(name: "BydCarKey", targets: ["BydCarKey"]),
        .library(name: "BydCarKeyCrypto", targets: ["BydCarKeyCrypto"]),
    ],
    targets: [
        // 纯密码学与字节工具：零依赖，可单独用于单测/命令行。
        // 资源是白盒 VM 的静态数据（代码镜像 / 指令流 / 置换表 / 密钥），
        // 不随设备变化，直接打进 bundle。
        .target(
            name: "BydCarKeyCrypto",
            resources: [
                .copy("Resources/wb_prog.bin"),
                .copy("Resources/wb_index.bin"),
                .copy("Resources/wb_flat.bin"),
                .copy("Resources/wb_meta.bin"),
                .copy("Resources/wb_tab.bin"),
                .copy("Resources/wb_key.bin"),
                .copy("Resources/wb_ops.txt"),
            ]
        ),
        // 协议层：帧编解码、状态解码、RSSI 引擎、CoreBluetooth 驱动。
        .target(name: "BydCarKey", dependencies: ["BydCarKeyCrypto"]),
        .testTarget(name: "BydCarKeyTests", dependencies: ["BydCarKey", "BydCarKeyCrypto"]),
    ]
)
