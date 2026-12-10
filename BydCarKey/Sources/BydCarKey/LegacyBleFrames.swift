//
//  LegacyBleFrames.swift
//  BydCarKey
//
//  老协议（legacy）帧。逐行对应 `LegacyBleFrames`。
//
//  与 DK 新协议的本质区别：**载荷完全明文**，不做 AES、不做 CMAC，
//  仅靠 CRC32 + CRC8 保完整性，安全性依赖 14 字节密码的私密性。
//
//  所有帧都是 20 字节，布局：
//  ```
//  [0]=0x5B [1]=0xB5 [2]=类型 [3..<17]=载荷 [17]=CRC8([0..<16]) [18]=0xF5 [19]=0xFA
//  ```
//

import Foundation
import BydCarKeyCrypto

public enum LegacyBleFrames {

    // MARK: - 帧类型

    /// 载荷首字节的帧类型标识。
    public enum FrameType: UInt8 {
        /// 控制帧：`0xE5`。
        case ctrl = 0xE5
        /// 密码帧：`0xE2`。
        case password = 0xE2
        /// 用户 ID 帧：`0xE1`。
        case userId = 0xE1
    }

    // MARK: - 密码

    /// 明文口令 → 14 字节密码帧载荷。
    ///
    /// 对应 `pwd14Of(password)`：`MD5(password.getBytes())` 取前 14 字节。
    ///
    /// 注意这里用 MD5 且只取 14 字节，是**严重弱化**的设计：MD5 已可碰撞，
    /// 且截断到 112 位、明文口令强度未知。移植时保留行为，但服务端换钥应优先。
    public static func pwd14(of password: String) -> [UInt8] {
        let digest = md5(Array(password.utf8))
        return Bytes.slice(digest, 0, 14)
    }

    /// 密码的十六进制表示（28 字符）。
    public static func pwdHex(of password: String) -> String {
        Bytes.toHex(pwd14(of: password))
    }

    /// 密码帧。`[0]=0x5B [1]=0xB5 [2]=0xE2 [3..<17]=pwd14`，再补 CRC 与帧尾。
    ///
    /// 对应 `pwdFrame(pwd14)`。
    public static func pwdFrame(pwd14: [UInt8]) -> [UInt8] {
        var f = [UInt8](repeating: 0, count: 20)
        f[0] = 0x5B
        f[1] = 0xB5
        f[2] = FrameType.password.rawValue

        let n = min(14, pwd14.count)
        for i in 0..<n { f[3 + i] = pwd14[i] }

        f[17] = CRCChecks.crc8(f, 0, 16)
        f[18] = 0xF5
        f[19] = 0xFA
        return f
    }

    /// 便捷重载：直接从明文口令构建密码帧。
    public static func pwdFrame(password: String) -> [UInt8] {
        pwdFrame(pwd14: pwd14(of: password))
    }

    // MARK: - 用户 ID

    /// 用户 ID 帧。`[2]=0xE1`，`[3..<14]` 放 11 位手机号，`[14..<17]` 填 0xFF。
    ///
    /// 对应 `userIdFrame(uid11)`。
    public static func userIdFrame(uid11: String) -> [UInt8] {
        let src = Array(uid11.utf8)
        var f = [UInt8](repeating: 0, count: 20)
        f[0] = 0x5B
        f[1] = 0xB5
        f[2] = FrameType.userId.rawValue

        let n = min(11, src.count)
        for i in 0..<n { f[3 + i] = src[i] }

        // [14..<17] 填 0xFF
        for i in 14..<17 { f[i] = 0xFF }

        f[17] = CRCChecks.crc8(f, 0, 16)
        f[18] = 0xF5
        f[19] = 0xFA
        return f
    }

    // MARK: - 控制帧

    /// 老协议控制帧，带 CRC32。
    ///
    /// 对应 `ctrlFrameCrc(funcCode, arg5, uid11, pwd14)`：
    /// ```
    /// f[0]=0x5B f[1]=0xB5 f[2]=0xE5
    /// f[3]=funcCode & 0xFF
    /// f[4]=(arg5>>8)&0xFF  f[5]=arg5&0xFF
    /// f[6] = if (funcCode == 0x04) 0x00 else 0xFF
    /// f[7..<13] = 0xFF
    /// // CRC32 over (uid11 padded to 11) || (pwd14 padded to 14) = 25 字节
    /// crc = CRC32(uid11_11 || pwd14_14)
    /// f[13..<17] = crc 大端 4 字节
    /// f[17] = CRC8(f[0..<16])
    /// f[18]=0xF5 f[19]=0xFA
    /// ```
    ///
    /// 注意 `f[13..<17]` 与 `f[17]` 同时承担 CRC32 尾段与 CRC8，
    /// 二者位置相邻但互不覆盖，是原实现的真实布局。
    ///
    /// - Parameters:
    ///   - funcCode: 功能码（`BydKeyCodes.WireCode`）。
    ///   - arg5: 16 位参数。
    ///   - uid11: 11 位用户标识。
    ///   - pwd14: 14 字节密码载荷。
    public static func ctrlFrameCrc(
        funcCode: UInt8,
        arg5: UInt16,
        uid11: String,
        pwd14: [UInt8]
    ) -> [UInt8] {
        var f = [UInt8](repeating: 0, count: 20)
        f[0] = 0x5B
        f[1] = 0xB5
        f[2] = FrameType.ctrl.rawValue
        f[3] = funcCode
        f[4] = UInt8((arg5 >> 8) & 0xFF)
        f[5] = UInt8(arg5 & 0xFF)
        // 功能码 0x04（关空调）时该位为 0x00，其余 0xFF
        f[6] = (funcCode == 0x04) ? 0x00 : 0xFF
        for i in 7..<13 { f[i] = 0xFF }

        // CRC32 材料：uid11 补 0 到 11 字节 + pwd14 补 0 到 14 字节
        let uidBytes = Bytes.copyOf(Array(uid11.utf8), 11)
        let pwdBytes = Bytes.copyOf(pwd14, 14)
        let material = Bytes.concat(uidBytes, pwdBytes)
        let crc = CRCChecks.crc32(material)

        f[13] = UInt8((crc >> 24) & 0xFF)
        f[14] = UInt8((crc >> 16) & 0xFF)
        f[15] = UInt8((crc >> 8) & 0xFF)
        f[16] = UInt8(crc & 0xFF)

        f[17] = CRCChecks.crc8(f, 0, 16)
        f[18] = 0xF5
        f[19] = 0xFA
        return f
    }

    // MARK: - 工具

    /// 取 11 位用户标识：优先手机号前 11 位，否则 superId 前 11 位。
    ///
    /// 对应 `pickUid11(phone, superId)`。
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

    /// MD5（老协议必需）。CommonCrypto 提供。
    public static func md5(_ data: [UInt8]) -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        data.withUnsafeBytes { ptr in
            _ = CC_MD5(ptr.baseAddress, CC_LONG(data.count), &digest)
        }
        return digest
    }

    /// 校验一个 20 字节老协议帧。
    public static func verify(_ frame: [UInt8]) -> Bool {
        guard frame.count == 20 else { return false }
        guard frame[0] == 0x5B, frame[1] == 0xB5 else { return false }
        guard frame[18] == 0xF5, frame[19] == 0xFA else { return false }
        return CRCChecks.crc8(frame, 0, 16) == frame[17]
    }
}

#if canImport(CommonCrypto)
import CommonCrypto
#endif
