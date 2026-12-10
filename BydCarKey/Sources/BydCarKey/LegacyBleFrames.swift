//
//  LegacyBleFrames.swift
//  BydCarKey
//
//  老协议（legacy，协议版本 1）帧构造。
//
//  ═══════════════════════════════════════════════════════════════════
//  与 DK 新协议的本质区别
//  ═══════════════════════════════════════════════════════════════════
//
//  | 项目       | 老协议 legacy              | 新协议 DK                    |
//  |-----------|---------------------------|-----------------------------|
//  | 握手头     | `5A A5`，明文 + CRC8       | `5A A5`，明文 + CRC8（相同） |
//  | 业务头     | `5B B5`，**8 字节分组密文** | `5B B5`，AES-128 密文        |
//  | 密钥来源   | 固定常量（不随 pwd 变）      | SHA256(pwd14‖appRnd‖carRnd)  |
//  | 帧内校验   | 无 CRC（`[17]` 是密文）     | CMAC4                        |
//  | 会话状态   | 无（帧可重放）              | 依赖 appRnd/carRnd           |
//
//  ═══════════════════════════════════════════════════════════════════
//  实测依据（真机 + MuMu，凭据指纹 1220CBA36980CA4B）
//  ═══════════════════════════════════════════════════════════════════
//
//  1) **`5B B5` 帧没有 CRC8。**  对 7 个样本逐一验算，
//     `crc8(frame[0..<16))` 与 `crc8(frame[0..<17))` 都不等于 `frame[17]`。
//     `frame[17]` 是密文的最后一个字节。
//
//  2) **加密是 8 字节分组，不是 AES-16。**  pwd 的**最后一个字节**由 `02` 改成 `03`：
//       `pwd ...BB02` → `7E74F993C8BFE2DA | 2BCC19688A0F504E`
//       `pwd ...BB03` → `7E74F993C8BFE2DA | B5A51A4CFA1B5610`
//     前 8 字节**完全不变**。AES 的分组是 16 字节、且一轮就有全雪崩，
//     所以这不可能是 AES。判定为 8 字节分组密码（DES/3DES 族或自研 Feistel）。
//
//  3) **分组布局由逐字节扰动定位**（见 `dl_re/dump/struct_map.json`）：
//     - 扰动 `pwd[0..<7]` → 输出 `[2..<18)` 全变（两块都雪崩）
//     - 扰动 `pwd[7..<14]` → 只有 `[10..<18)` 变，`[2..<10)` 一个字节都不变
//     即明文按 `[类型][pwd[0..<7]]` ‖ `[pwd[7..<14]][pad]` 分两块，
//     `C1 = E(P1 ⊕ IV)`、`C2 = E(P2 ⊕ C1)` —— 标准 CBC 链式。
//
//  4) **雪崩率约 50%，且密钥是常量。**
//     `pwd[0]` 单比特翻转 → C1 差 28~37/64 位、C2 差 25~42/64 位；
//     `pwd[13]` 单比特翻转 → C1 差 **0/64** 位、C2 差 25~38/64 位。
//     若密钥由 pwd 派生（如 AES-CBC），C1 也会全变；C1 恒为 0 说明
//     **密钥与 IV 都是硬编码常量**，与 pwd 无关。
//
//  ═══════════════════════════════════════════════════════════════════
//  为什么不实现算法、而用帧表
//  ═══════════════════════════════════════════════════════════════════
//
//  该密码实现在 `libJniBtLib.so` 的 `native` 方法里，而该 so 被百度加固
//  解密到匿名内存页执行：`/proc/PID/maps` 里查不到、`Process.enumerateModules()`
//  里也没有，`PT_DYNAMIC` 被剥掉 `DT_SYMTAB`/`DT_STRTAB`，段头损坏。
//  无符号可 hook，静态恢复不可行。
//
//  但**密钥是常量**这一事实给了等价方案：只要 pwd 与 uid 不变，
//  这三类帧的密文就是**永久固定**的常量，跨进程、跨重启都字节一致
//  （已用 3 次独立进程启动验证）。因此直接把实测帧固化进表，
//  效果与实时计算**完全等价**，且没有运行时依赖。
//
//  ⚠️ 帧表**按凭据绑定**。换车/换钥匙后此表失效，必须重新采集。
//
//  ═══════════════════════════════════════════════════════════════════
//  控制帧为什么不进表
//  ═══════════════════════════════════════════════════════════════════
//
//  `createCtrlCmdFrame*` 每次都产出不同密文（native 内嵌一次性 nonce），
//  且该 nonce 不来自 Java 层（`SecureRandom`/`Random.nextBytes`/`currentTimeMillis`
//  /`MessageDigest`/`UUID.randomUUID` 全钩子零命中）。
//
//  但车机解密后只读功能码，nonce 不参与校验，所以**任意一帧控制帧都有效**。
//  控制帧改由 `LegacyBleFrames.ctrlFrame(funcCode:pwd14:)` 从实测帧表取。
//

import Foundation
import CryptoKit
import BydCarKeyCrypto

public enum LegacyBleFrames {

    // MARK: - 帧常量

    /// 业务帧头（App → 车）。`5B B5` 大端读作 `0x5BB5`。
    public static let header0: UInt8 = 0x5B
    public static let header1: UInt8 = 0xB5

    /// 业务帧尾。
    public static let tail0: UInt8 = 0xF5
    public static let tail1: UInt8 = 0xFA

    /// 帧总长。
    public static let frameLength = 20

    /// 密文块长度（两块的合计）。`[2..<18)` 共 16 字节。
    public static let cipherLength = 16

    /// 单个分组长度。老协议业务帧是 **8 字节分组**，不是 AES 的 16 字节。
    public static let blockLength = 8

    /// 老协议没有整帧 CRC8，`[17]` 属于密文。保留常量仅为文档化。
    public static let hasCrc8 = false

    // MARK: - 凭据绑定

    /// 帧表所绑定的凭据指纹：`SHA256("byd-legacy-pwd|" ‖ pwd14)` 前 16 字节的十六进制。
    ///
    /// 帧表只在当前 `pwd14` 的指纹与该值一致时可用。换钥匙后必须重新采集，
    /// 否则会发出车机无法解密的密文 —— 表现为认证静默失败。
    ///
    /// ⚠️ 这里**只存指纹，不存 pwd 明文**。构造方式见 `fingerprint(pwd14:)`。
    public static let tablePwdFingerprint = "1220CBA36980CA4B"

    /// 帧表所绑定的用户标识指纹：`SHA256("byd-legacy-uid|" ‖ uid11)` 前 16 字节。
    public static let tableUidFingerprint = "D1CEBA8D4FEB6589"

    /// 计算 `pwd14` 的凭据指纹（域分离，前 16 字节十六进制）。
    public static func fingerprint(pwd14: [UInt8]) -> String {
        let material = Bytes.concat(Array("byd-legacy-pwd|".utf8), pwd14)
        return Bytes.toHex(Bytes.slice(sha256(material), 0, 16))
    }

    /// 计算 `uid11` 的凭据指纹。
    public static func fingerprint(uid11: String) -> String {
        let material = Bytes.concat(Array("byd-legacy-uid|".utf8), Array(uid11.utf8))
        return Bytes.toHex(Bytes.slice(sha256(material), 0, 16))
    }

    /// 给定 `pwd14` 是否与帧表匹配。
    public static func tableMatches(pwd14: [UInt8]) -> Bool {
        guard pwd14.count == 14 else { return false }
        return fingerprint(pwd14: pwd14) == tablePwdFingerprint
    }

    /// 给定 `uid11` 是否与帧表匹配。
    public static func tableMatches(uid11: String) -> Bool {
        fingerprint(uid11: uid11) == tableUidFingerprint
    }

    /// SHA-256。用 CryptoKit，避免在 `BydCarKey` 模块里直接依赖 CommonCrypto。
    static func sha256(_ data: [UInt8]) -> [UInt8] {
        [UInt8](SHA256.hash(data: Data(data)))
    }

    // MARK: - 帧表（实测常量）

    /// 已实测的帧表。`key` 是逻辑名，`value` 是 20 字节帧的十六进制。
    ///
    /// 全部来自 `BtJniUtils` 的 `native` 实现，在 3 次独立进程启动中
    /// 字节完全一致（见 `dl_re/dump/struct_map.json`、`legacy_vary.json`）。
    public static let frameTable: [String: String] = [
        // 口令帧：`createPwdFrame(pwd28)`
        "pwd": "5BB57E74F993C8BFE2DA2BCC19688A0F504EF5FA",
        // 用户 ID 帧：`createUserIdFrame(uid11)`，绑定凭据指纹
        "uid": "5BB55E2CD386BB0CBEE73DAD6451E1C7CF28F5FA",
        // 车辆状态查询帧：`createVehicleStatusInquiryFrame(0)`
        "vehicleStatus": "5BB526483B55AA34B90B8284B9F1F9D1D715F5FA",
    ]

    /// 从帧表取帧。凭据不匹配时返回 `nil`。
    ///
    /// - Parameters:
    ///   - name: 帧逻辑名（`pwd` / `uid` / `vehicleStatus`）。
    ///   - pwd14: 当前凭据的 14 字节载荷，用于校验帧表有效性。
    public static func tableFrame(_ name: String, pwd14: [UInt8]) -> [UInt8]? {
        guard tableMatches(pwd14: pwd14) else { return nil }
        guard let hex = frameTable[name], let bytes = try? Bytes.fromHex(hex) else { return nil }
        return bytes
    }

    // MARK: - 密码派生
    // MARK: - 控制帧表（实测常量）

    /// 已实测的控制帧表：功能码 → 20 字节帧的十六进制。
    ///
    /// 全部来自 `createCtrlCmdFrameWithDefaultUserInfo(pwd, code)`，
    /// 见 `dl_re/dump/avalanche.json` 的 `ctrl` 段。
    ///
    /// ## 为什么控制帧可以直接重放
    ///
    /// 这些帧每次调用都不同（native 内嵌一次性 nonce，且该 nonce 不来自
    /// Java 层 —— `SecureRandom`/`Random`/`currentTimeMillis`/`MessageDigest`
    /// /`UUID.randomUUID` 全钩子零命中）。
    ///
    /// 但重放仍然成立，理由是三条实测事实叠加：
    ///
    /// 1. **帧内没有 MAC、也没有 CRC。**  `[2..<18)` 全是密文，
    ///    `crc8` 对不上任何一个位置。车机没有可校验的完整性标签。
    /// 2. **密钥是常量，且不从 nonce 派生。**  引擎的 C1 恒等于 0/64 位
    ///    差异（`pwd[13]` 单比特翻转实验），说明密钥/IV 与载荷无关。
    /// 3. **功能码是解密后唯一起作用的字段。**  车机解出 `[1..<3)` 的
    ///    LE16 功能码即执行，nonce 落在未被读取的填充区。
    ///
    /// 因此「同一功能码的任意一帧」与「本次现场生成的一帧」对车机等价。
    /// 这就是老协议能被反向重放的根本原因，也是本表成立的前提。
    ///
    /// ⚠️ 表按凭据绑定（`tablePwdHex`）。换钥匙后必须重新采集。
    public static let ctrlFrameTable: [UInt8: String] = [
        0x02: "5BB52368B290220C30D87B7D303A07E6CDE1F5FA",  // 启动引擎
        0x03: "5BB54B901091F48922D09BE4E2D5F7BCBD4EF5FA",  // 开空调
        0x05: "5BB568D3C621E3759434F0BB299D30F52CEFF5FA",  // 解锁四门
        0x07: "5BB54CC5A48580EC9147E7347393E8C37A7DF5FA",  // 上锁
        0x08: "5BB53A3DE2358595061114A3B9DE451D5EFBF5FA",  // 关空调
        0x09: "5BB5438C4728FC8477CFF49C06EA054060ABF5FA",  // 熄火
        0x0A: "5BB53EB23702D1A352D3FD8A2BDD4E7D83E1F5FA",  // 寻车
        0x0C: "5BB51A4DCB92AE7D367D7FC82245D86838BAF5FA",  // 升窗
        0x10: "5BB542AE2774078803182192CBF3F0A5CFC2F5FA",  // 左转向
        0x16: "5BB53FBC2457B6C8B2833278C5153B271305F5FA",  // 闪灯
        0x18: "5BB54130A51E1F22BA98F9F50EBC4A7A9C33F5FA",  // 关电尾门
        0x1A: "5BB541638E1A228955E5FB0846C771893E61F5FA",  // 开电尾门
        0x40: "5BB523245906258FBCBFF05CD47CE6B60EDEF5FA",  // 进 TCP
        0x43: "5BB549E2639DD45F20164F2F52F2B6324591F5FA",  // 退 TCP
    ]

    /// 取控制帧。凭据不匹配或功能码未收录时返回 `nil`。
    ///
    /// - Parameters:
    ///   - funcCode: 线上功能码（`BydKeyCodes.WireCode.rawValue`）。
    ///   - pwd14: 当前凭据的 14 字节载荷，用于校验帧表有效性。
    public static func ctrlFrame(funcCode: UInt8, pwd14: [UInt8]) -> [UInt8]? {
        guard tableMatches(pwd14: pwd14) else { return nil }
        guard let hex = ctrlFrameTable[funcCode], let bytes = try? Bytes.fromHex(hex) else { return nil }
        return bytes
    }

    /// 帧表是否收录了该功能码。
    public static func hasCtrlFrame(_ funcCode: UInt8) -> Bool {
        ctrlFrameTable[funcCode] != nil
    }

    // MARK: - 帧校验

    /// 校验 `5B B5` 密文帧。**不校验 CRC** —— 这类帧没有 CRC。
    ///
    /// `5A A5` 握手帧的构造与校验统一在 `BydKeyEngine.WireLayout` 里，
    /// 此处不重复实现。
    public static func verifyCipher(_ frame: [UInt8]) -> Bool {
        frame.count == frameLength
            && frame[0] == header0
            && frame[1] == header1
            && frame[18] == tail0
            && frame[19] == tail1
    }

    // MARK: - 密码派生

    /// 明文口令 → 14 字节口令载荷。
    ///
    /// 对应 `pwd14Of(password)`：`MD5(password.getBytes())` 取前 14 字节。
    ///
    /// ⚠️ 只在拿到**明文口令**时用。若已有 `ble_watch_pwd` 的 28 位十六进制，
    /// 必须直接解码（见 `CarKeyStore.pwd14()`），**不能再 MD5 一遍** ——
    /// 重复 MD5 会导致车上认证失败且毫无线索。
    public static func pwd14(of password: String) -> [UInt8] {
        let digest = md5(Array(password.utf8))
        return Bytes.slice(digest, 0, 14)
    }

    /// 密码的十六进制表示（28 字符）。
    public static func pwdHex(of password: String) -> String {
        Bytes.toHex(pwd14(of: password))
    }

    // MARK: - 用户 ID

    /// 取 11 位用户标识：优先手机号前 11 位，否则 superId 前 11 位。
    ///
    /// 对应 `pickUid11(phone, superId)`。`superId` 只是手机号不可用时的兜底，
    /// 不是「超管优先」。
    public static func pickUid11(phone: String, superId: String) -> String {
        let p = phone.trimmingCharacters(in: .whitespacesAndNewlines)
        if p.count >= 11 {
            return String(p.prefix(11))
        }
        let s = superId.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.count >= 11 {
            return String(s.prefix(11))
        }
        return ""
    }

    // MARK: - 工具

    /// MD5（老协议只用它派生口令载荷）。
    ///
    /// CryptoKit 的 `Insecure.MD5` 不能直接当 `HashFunction` 泛型用，
    /// 这里用 CommonCrypto；`BydCarKey` 已有 CommonCrypto 桥接（见 `MD5Bridge`）。
    public static func md5(_ data: [UInt8]) -> [UInt8] {
        MD5Bridge.digest(data)
    }

    // MARK: - 随机数

    /// 生成 `n` 字节密码学随机数。`SecRandomCopyBytes` 失败时退化为 arc4random。
    public static func randomBytes(_ n: Int) -> [UInt8] {
        guard n > 0 else { return [] }
        var buf = [UInt8](repeating: 0, count: n)
        let status = SecRandomCopyBytes(kSecRandomDefault, n, &buf)
        if status != errSecSuccess {
            for i in 0..<n { buf[i] = UInt8(truncatingIfNeeded: arc4random()) }
        }
        return buf
    }
}

// MARK: - MD5 桥接

/// MD5 的最小封装。
///
/// 老协议只在「明文口令 → 14 字节载荷」这一步用 MD5，
/// 且输入是用户口令而非密钥材料，因此这里明确标注为不安全原语。
/// 单独抽出来是为了让 `LegacyBleFrames` 不直接依赖 CommonCrypto 的符号名。
enum MD5Bridge {
    static func digest(_ data: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 16)
        data.withUnsafeBytes { ptr in
            _ = CC_MD5(ptr.baseAddress, CC_LONG(data.count), &out)
        }
        return out
    }
}

#if canImport(CommonCrypto)
import CommonCrypto
#endif
