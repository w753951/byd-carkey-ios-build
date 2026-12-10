//
//  BydFrame.swift
//  BydCarKey
//
//  新协议（DK）20 字节帧的构建与解析。
//  逐行对应 `BydBleCrypto.build5bb5 / buildAuthFrame / buildCtrlFrame / buildDataFrame`。
//
//  帧布局（发送方向，App → 车）：
//  ```
//  偏移  0     1     2 .. 17            18    19
//       0x5B  0xB5  AES-ECB(K, X)       0xF5  0xFA
//                 └─ 其中 X = (data12||MAC4) XOR (carRnd8||appRnd8)
//                    MAC4 = CMAC(Kc, data12)[0..4]
//  ```
//  接收方向由 `BleFrameAssembler` 处理：车端下发帧把 CRC8 放在 [17]，
//  有效载荷是 [2..18) 共 16 字节，即 AES 密文块。
//

import Foundation
import BydCarKeyCrypto

public enum BydFrame {

    // MARK: - 常量

    /// 上行帧头（App → 车），`build5bb5` 写入 `out[0]=0x5B, out[1]=0xB5`。
    public static let magic0: UInt8 = 0x5B
    public static let magic1: UInt8 = 0xB5
    /// 上行帧尾。
    public static let tail0: UInt8 = 0xF5
    public static let tail1: UInt8 = 0xFA

    /// 下行帧头（车 → App），`BleFrameAssembler` 按**大端** u16 读 `[0..<2]` 后接受的值。
    ///
    /// 推导（以 Android `BleFrameAssembler.extractOne` 的真实常量为准）：
    /// ```
    /// const v3, 42330     // 0xA55A
    /// if-eq v1, v3, +008h
    /// const v3, 46427     // 0xB55B
    /// if-eq v1, v3, +003h
    /// ```
    /// 读取式是 `(buf[off] & 0xFF) << 8 | (buf[off+1] & 0xFF)`，即**大端**。
    /// 因此两个合法值对应的线上字节分别是：
    /// - `0xA55A` → `A5 5A`
    /// - `0xB55B` → `B5 5B`
    ///
    /// 而上行构建写的是 `5B B5`，大端读作 `0x5BB5`(23477)，**不在**下行接受集合内。
    /// 也就是说上下行帧头不仅值不同，字节序也相反 —— 绝不能把上行帧
    /// 直接喂给下行装配器。
    public static let downlinkMagicAccepted: [UInt16] = [0xA55A, 0xB55B]

    /// 下行帧头的线上字节形式，便于日志与断言。
    public static let downlinkMagicBytes: [[UInt8]] = [[0xA5, 0x5A], [0xB5, 0x5B]]

    /// 帧尾按大端 u16 读出的值，即 `[18]=0xF5 [19]=0xFA` → `0xF5FA`(62970)。
    /// 组装器校验的就是这个值，与上行构建的字节序一致，可作为字节序推导的锚点。
    public static let tailBE: UInt16 = 0xF5FA

    /// 帧固定长度。
    public static let frameLength = 20
    /// 有效载荷（AES 密文块）长度。
    public static let cipherLength = 16
    /// `data12` 明文长度。
    public static let dataLength = 12
    /// CMAC 截断长度。
    public static let macLength = 4

    // MARK: - 内部构建

    /// 构建 20 字节帧，对应 `build5bb5(dkHex, carRandom8, appRandom8, data12)`。
    ///
    /// 步骤：
    /// 1. `b[0..<12] = data12`
    /// 2. `b[12..<16] = CMAC(Kc, data12)[0..<4]`
    /// 3. `r = carRandom8 || appRandom8`
    /// 4. `enc = AES-ECB(Ka, b XOR r)`
    /// 5. 输出 `0x5B 0xB5 || enc || 0xF5 0xFA`
    public static func build5bb5(
        keys: KeyDerivation.SessionKeys,
        carRandom: [UInt8],
        appRandom: [UInt8],
        data12: [UInt8]
    ) throws -> [UInt8] {
        guard data12.count == dataLength else {
            throw BydCryptoError.invalidInput("data12 必须为 12 字节，实际 \(data12.count)")
        }
        guard carRandom.count == 8, appRandom.count == 8 else {
            throw BydCryptoError.invalidInput("随机数须各 8 字节")
        }

        let mac4 = try AESCMAC.cmac(key: keys.cmacKey, message: data12, truncated: macLength)

        // b = data12 || mac4 （16 字节）
        let b = Bytes.concat(data12, mac4)
        let r = Bytes.concat(carRandom, appRandom)
        let x = Bytes.xor(b, r)
        let enc = try AESECB.encryptBlock(key: keys.aesKey, block: x)

        var out = [UInt8]()
        out.reserveCapacity(frameLength)
        out.append(magic0)
        out.append(magic1)
        out.append(contentsOf: enc)
        out.append(tail0)
        out.append(tail1)
        return out
    }

    // MARK: - 业务帧

    /// 认证帧。`data12 = [0xD8, 0xFF * 11]`。
    ///
    /// 对应 `buildAuthFrame`：首字节 0xD8 标识认证请求，其余填充 0xFF。
    public static func authFrame(
        keys: KeyDerivation.SessionKeys,
        carRandom: [UInt8],
        appRandom: [UInt8]
    ) throws -> [UInt8] {
        var data12 = [UInt8](repeating: 0xFF, count: dataLength)
        data12[0] = 0xD8
        return try build5bb5(keys: keys, carRandom: carRandom, appRandom: appRandom, data12: data12)
    }

    /// 控制帧。`data12 = [0xE5, funcCode, argHi, argLo, data8...]`。
    ///
    /// 对应 `buildCtrlFrame`：
    /// ```
    /// data12[0] = 0xE5
    /// data12[1] = funcCode
    /// data12[2] = (arg5 >> 8)
    /// data12[3] = (arg5 & 0xFF)     // 大端 u16
    /// data12[4..<12] = data8 或填充 0xFF
    /// ```
    /// - Parameters:
    ///   - funcCode: 功能码（见 `BydKeyCodes.FunctionCode`）。
    ///   - arg5: 16 位参数，常为车辆通道号/速度档。
    ///   - data8: 8 字节附加数据，不足补 0xFF。
    public static func ctrlFrame(
        keys: KeyDerivation.SessionKeys,
        carRandom: [UInt8],
        appRandom: [UInt8],
        funcCode: UInt8,
        arg5: UInt16,
        data8: [UInt8]? = nil
    ) throws -> [UInt8] {
        var data12 = [UInt8](repeating: 0xFF, count: dataLength)
        data12[0] = 0xE5
        data12[1] = funcCode
        data12[2] = UInt8((arg5 >> 8) & 0xFF)
        data12[3] = UInt8(arg5 & 0xFF)

        if let d8 = data8, d8.count >= 8 {
            for i in 0..<8 { data12[4 + i] = d8[i] }
        }
        // 不足 8 字节时保持 0xFF 填充，与 Android 一致。

        return try build5bb5(keys: keys, carRandom: carRandom, appRandom: appRandom, data12: data12)
    }

    /// 数据帧：直接提交 12 字节明文。
    ///
    /// 对应 `buildDataFrame`，要求长度恰为 12。
    public static func dataFrame(
        keys: KeyDerivation.SessionKeys,
        carRandom: [UInt8],
        appRandom: [UInt8],
        data12: [UInt8]
    ) throws -> [UInt8] {
        guard data12.count == dataLength else {
            throw BydCryptoError.invalidInput("data12 必须为 12 字节，实际 \(data12.count)")
        }
        return try build5bb5(keys: keys, carRandom: carRandom, appRandom: appRandom, data12: data12)
    }

    // MARK: - 解析
    //
    // 加解密是一对**逆运算**，必须严格对称：
    //   加密：x = (data12 || mac4) XOR (carRnd || appRnd);  enc = AES-ECB(Ka, x)
    //   解密：x = AES-ECB⁻¹(Ka, enc);  (data12 || mac4) = x XOR (carRnd || appRnd)
    //
    // 早期实现只做了 AES⁻¹ 就直接返回，漏掉最后那步 XOR 还原，
    // 结果解出的明文整体被随机数掩码污染 —— 首字节 0xD8 会变成
    // `0xD8 ^ carRnd[0]`。因此下面所有对外的解密入口都**强制**要求传入
    // 两个随机数，只有 `decryptRaw` 保留纯 AES 语义供底层调试。

    /// 纯 AES-ECB 解密，**不做**随机数还原。
    ///
    /// 只用于底层诊断；业务解析请用 `decryptPayload` 等带随机数的入口。
    public static func decryptRaw(keys: KeyDerivation.SessionKeys, cipher: [UInt8]) throws -> [UInt8] {
        guard cipher.count == cipherLength else {
            throw BydCryptoError.invalidBlockLength(expected: cipherLength, actual: cipher.count)
        }
        return try AESECB.decryptBlock(key: keys.aesKey, block: cipher)
    }

    /// 解密车端 16 字节密文块，并还原随机数掩码。
    ///
    /// 返回 16 字节明文，布局 `data12 || mac4`，与加密侧 `b` 完全一致。
    public static func decryptPayload(
        keys: KeyDerivation.SessionKeys,
        cipher: [UInt8],
        carRandom: [UInt8],
        appRandom: [UInt8]
    ) throws -> [UInt8] {
        guard carRandom.count == 8, appRandom.count == 8 else {
            throw BydCryptoError.invalidInput("随机数须各 8 字节")
        }
        let x = try decryptRaw(keys: keys, cipher: cipher)
        let r = Bytes.concat(carRandom, appRandom)
        return Bytes.xor(x, r)
    }

    /// 解出业务明文前 12 字节，不做 MAC 复核。
    public static func decryptData12(
        keys: KeyDerivation.SessionKeys,
        cipher: [UInt8],
        carRandom: [UInt8],
        appRandom: [UInt8]
    ) throws -> [UInt8] {
        let plain = try decryptPayload(
            keys: keys, cipher: cipher, carRandom: carRandom, appRandom: appRandom
        )
        return Bytes.slice(plain, 0, dataLength)
    }

    /// 严格解析：解密还原后复核 MAC4。
    public static func decryptAndVerify(
        keys: KeyDerivation.SessionKeys,
        cipher: [UInt8],
        carRandom: [UInt8],
        appRandom: [UInt8]
    ) throws -> (data12: [UInt8], macValid: Bool) {
        let plain = try decryptPayload(
            keys: keys, cipher: cipher, carRandom: carRandom, appRandom: appRandom
        )
        let data12 = Bytes.slice(plain, 0, dataLength)
        let macInFrame = Bytes.slice(plain, dataLength, cipherLength)
        let macCalc = try AESCMAC.cmac(key: keys.cmacKey, message: data12, truncated: macLength)
        return (data12, Bytes.constantTimeEquals(macInFrame, macCalc))
    }

    // MARK: - 校验

    /// 校验一个完整的 20 字节帧自洽性（不含解密）。
    ///
    /// 新协议发送帧的 [17] 位置属于 AES 密文，并不承载 CRC8；
    /// 这个检查只验证头尾魔数，真正的完整性来自 CMAC。
    public static func hasValidHeaderAndTail(_ frame: [UInt8]) -> Bool {
        guard frame.count == frameLength else { return false }
        return frame[0] == magic0
            && frame[1] == magic1
            && frame[18] == tail0
            && frame[19] == tail1
    }
}
