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
        .target(name: "BydCarKeyCrypto"),
        // 协议层：帧编解码、状态解码、RSSI 引擎、CoreBluetooth 驱动。
        .target(name: "BydCarKey", dependencies: ["BydCarKeyCrypto"]),
        .testTarget(name: "BydCarKeyTests", dependencies: ["BydCarKey", "BydCarKeyCrypto"]),
    ]
)
