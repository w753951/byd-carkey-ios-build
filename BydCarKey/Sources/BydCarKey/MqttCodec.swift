//
//  MqttCodec.swift
//  BydCarKey
//
//  MQTT 3.1.1 报文编解码（零依赖，纯 Swift）。
//
//  为什么自己写而不用 CocoaMQTT：
//    - 目标机是 iOS 15 + XinaA15 + TrollStore，能少一个外部依赖就少一层
//      链接期与 Bitcode/架构兼容风险；
//    - 原 App 只用到 CONNECT / CONNACK / PUBLISH / PUBACK / SUBSCRIBE /
//      SUBACK / PINGREQ / PINGRESP / DISCONNECT / UNSUBSCRIBE 这十种报文，
//      实现面很小（规格见 docs/mqtt-spec.md 第 3 节）；
//    - SwiftPM 依赖在 GitHub Actions 上要拉网，本地无网环境会直接失败。
//
//  规格对照（OASIS MQTT 3.1.1）：
//    固定头   1 字节类型+标志，1~4 字节剩余长度（7 位小端 varint）
//    CONNECT  协议名 "MQTT" + 级别 4 + 连接标志 + keepalive + payload
//    PUBLISH  bit3=DUP bit2/1=QoS bit0=RETAIN，之后是 topic
//    SUBSCRIBE 固定头 0x82，payload = packetId + 若干 (topic, qos)
//

import Foundation

/// MQTT 报文类型（高 4 位）。
public enum MqttPacketType: UInt8 {
    case connect = 1
    case connack = 2
    case publish = 3
    case puback = 4
    case pubrec = 5
    case pubrel = 6
    case pubcomp = 7
    case subscribe = 8
    case suback = 9
    case unsubscribe = 10
    case unsuback = 11
    case pingreq = 12
    case pingresp = 13
    case disconnect = 14
}

/// 解析出来的入站报文。
public enum MqttPacket: Equatable {
    case connack(sessionPresent: Bool, returnCode: UInt8)
    case publish(topic: String, payload: [UInt8], qos: UInt8, retain: Bool, dup: Bool, packetId: UInt16)
    case puback(packetId: UInt16)
    case suback(packetId: UInt16, granted: [UInt8])
    case unsuback(packetId: UInt16)
    case pingresp
    case other(type: UInt8, body: [UInt8])

    /// CONNACK 返回码是否表示连接成功。
    public var isConnackAccepted: Bool {
        if case let .connack(_, code) = self { return code == 0 }
        return false
    }
}

/// CONNACK 返回码的人类可读描述（排查用）。
public func mqttConnackDescription(_ code: UInt8) -> String {
    switch code {
    case 0: return "连接已接受"
    case 1: return "拒绝：不支持的协议版本"
    case 2: return "拒绝：客户端标识符被拒绝"
    case 3: return "拒绝：服务端不可用"
    case 4: return "拒绝：用户名或密码错误"
    case 5: return "拒绝：未授权"
    default: return "拒绝：未知返回码 \(code)"
    }
}

// MARK: - 编解码器

public enum MqttCodec {

    /// 剩余长度编码（7 位一组，最高位是续位）。
    public static func encodeRemainingLength(_ length: Int) -> [UInt8] {
        var value = length
        var out: [UInt8] = []
        repeat {
            var digit = UInt8(value % 128)
            value /= 128
            if value > 0 { digit |= 0x80 }
            out.append(digit)
        } while value > 0
        return out
    }

    /// 从字节流里读剩余长度。返回 (值, 消耗的字节数)。
    /// 协议规定最长 4 字节、最大 268435455。第 5 字节一律判非法：
    /// 否则 0x80 0x80 0x80 0x80 0x01 会被解成 268435456，越过协议上限。
    public static func decodeRemainingLength(_ bytes: [UInt8], from index: Int) -> (Int, Int)? {
        var multiplier = 1
        var value = 0
        var i = index
        var consumed = 0
        while i < bytes.count {
            let digit = bytes[i]
            value += Int(digit & 0x7F) * multiplier
            consumed += 1
            i += 1
            if digit & 0x80 == 0 {
                return (value, consumed)
            }
            if consumed >= 4 { return nil } // 已用满 4 字节仍带续位 → 非法
            multiplier *= 128
        }
        return nil
    }

    /// UTF-8 字符串写入：2 字节长度前缀 + 内容。
    public static func appendString(_ s: String, to out: inout [UInt8]) {
        let utf8 = Array(s.utf8)
        out.append(UInt8((utf8.count >> 8) & 0xFF))
        out.append(UInt8(utf8.count & 0xFF))
        out.append(contentsOf: utf8)
    }

    /// 大端 u16。
    public static func appendU16(_ v: UInt16, to out: inout [UInt8]) {
        out.append(UInt8((v >> 8) & 0xFF))
        out.append(UInt8(v & 0xFF))
    }

    /// 组装固定头 + 可变部分。
    public static func frame(type: UInt8, flags: UInt8, body: [UInt8]) -> [UInt8] {
        var out: [UInt8] = [((type & 0x0F) << 4) | (flags & 0x0F)]
        out.append(contentsOf: encodeRemainingLength(body.count))
        out.append(contentsOf: body)
        return out
    }

    // MARK: CONNECT

    /// 构造 CONNECT。协议级别固定 4（= MQTT 3.1.1）。
    public static func connect(
        clientId: String,
        username: String?,
        password: String?,
        keepAlive: UInt16,
        cleanSession: Bool,
        will: (topic: String, payload: [UInt8], qos: UInt8, retain: Bool)?
    ) -> [UInt8] {
        var body: [UInt8] = []
        appendString("MQTT", to: &body)
        body.append(4) // 协议级别：4 = 3.1.1

        var flags: UInt8 = 0
        if cleanSession { flags |= 0x02 }
        if let w = will {
            flags |= 0x04 // will flag
            flags |= UInt8((w.qos & 0x03) << 3)
            if w.retain { flags |= 0x20 }
        }
        if let u = username, !u.isEmpty { flags |= 0x80; if password != nil { flags |= 0x40 } }
        body.append(flags)
        appendU16(keepAlive, to: &body)

        appendString(clientId, to: &body)
        if let w = will {
            appendString(w.topic, to: &body)
            body.append(UInt8((w.payload.count >> 8) & 0xFF))
            body.append(UInt8(w.payload.count & 0xFF))
            body.append(contentsOf: w.payload)
        }
        if let u = username, !u.isEmpty {
            appendString(u, to: &body)
            if let p = password { appendString(p, to: &body) }
        }
        return frame(type: MqttPacketType.connect.rawValue, flags: 0, body: body)
    }

    // MARK: PUBLISH

    /// 构造 PUBLISH。QoS 0 不带 packetId。
    public static func publish(topic: String, payload: [UInt8], qos: UInt8,
                               retain: Bool, dup: Bool = false,
                               packetId: UInt16 = 0) -> [UInt8] {
        var body: [UInt8] = []
        appendString(topic, to: &body)
        if qos > 0 { appendU16(packetId, to: &body) }
        body.append(contentsOf: payload)
        var flags: UInt8 = 0
        if retain { flags |= 0x01 }
        flags |= UInt8((qos & 0x03) << 1)
        if dup { flags |= 0x08 }
        return frame(type: MqttPacketType.publish.rawValue, flags: flags, body: body)
    }

    // MARK: SUBSCRIBE / UNSUBSCRIBE

    public static func subscribe(topic: String, qos: UInt8, packetId: UInt16) -> [UInt8] {
        var body: [UInt8] = []
        appendU16(packetId, to: &body)
        appendString(topic, to: &body)
        body.append(qos & 0x03)
        // SUBSCRIBE 固定头低 4 位必须是 0010
        return frame(type: MqttPacketType.subscribe.rawValue, flags: 0x02, body: body)
    }

    public static func unsubscribe(topic: String, packetId: UInt16) -> [UInt8] {
        var body: [UInt8] = []
        appendU16(packetId, to: &body)
        appendString(topic, to: &body)
        return frame(type: MqttPacketType.unsubscribe.rawValue, flags: 0x02, body: body)
    }

    public static func puback(packetId: UInt16) -> [UInt8] {
        var body: [UInt8] = []
        appendU16(packetId, to: &body)
        return frame(type: MqttPacketType.puback.rawValue, flags: 0, body: body)
    }

    public static func pingreq() -> [UInt8] {
        frame(type: MqttPacketType.pingreq.rawValue, flags: 0, body: [])
    }

    public static func disconnect() -> [UInt8] {
        frame(type: MqttPacketType.disconnect.rawValue, flags: 0, body: [])
    }

    // MARK: 解码

    /// 从缓冲区头部解出一条完整报文。
    /// 返回 (报文, 消耗字节数)；数据不足返回 nil（调用方继续收）。
    public static func decode(_ buf: [UInt8]) -> (MqttPacket, Int)? {
        guard buf.count >= 2 else { return nil }
        let type = (buf[0] >> 4) & 0x0F
        let flags = buf[0] & 0x0F
        guard let (remaining, lenBytes) = decodeRemainingLength(buf, from: 1) else { return nil }
        let headerLen = 1 + lenBytes
        guard buf.count >= headerLen + remaining else { return nil }
        let body = Array(buf[headerLen..<(headerLen + remaining)])
        let total = headerLen + remaining

        switch type {
        case MqttPacketType.connack.rawValue:
            guard body.count >= 2 else { return (.other(type: type, body: body), total) }
            return (.connack(sessionPresent: body[0] & 0x01 == 1,
                             returnCode: body[1]), total)

        case MqttPacketType.publish.rawValue:
            let qos = (flags >> 1) & 0x03
            let retain = flags & 0x01 == 1
            let dup = flags & 0x08 != 0
            guard body.count >= 2 else { return (.other(type: type, body: body), total) }
            let topicLen = Int(body[0]) << 8 | Int(body[1])
            guard body.count >= 2 + topicLen else { return nil }
            let topic = String(decoding: body[2..<(2 + topicLen)], as: UTF8.self)
            var cursor = 2 + topicLen
            var packetId: UInt16 = 0
            if qos > 0 {
                guard body.count >= cursor + 2 else { return nil }
                packetId = UInt16(body[cursor]) << 8 | UInt16(body[cursor + 1])
                cursor += 2
            }
            let payload = cursor < body.count ? Array(body[cursor...]) : []
            return (.publish(topic: topic, payload: payload, qos: qos,
                             retain: retain, dup: dup, packetId: packetId), total)

        case MqttPacketType.puback.rawValue:
            guard body.count >= 2 else { return (.other(type: type, body: body), total) }
            return (.puback(packetId: UInt16(body[0]) << 8 | UInt16(body[1])), total)

        case MqttPacketType.suback.rawValue:
            guard body.count >= 2 else { return (.other(type: type, body: body), total) }
            let pid = UInt16(body[0]) << 8 | UInt16(body[1])
            return (.suback(packetId: pid, granted: Array(body.dropFirst(2))), total)

        case MqttPacketType.unsuback.rawValue:
            guard body.count >= 2 else { return (.other(type: type, body: body), total) }
            return (.unsuback(packetId: UInt16(body[0]) << 8 | UInt16(body[1])), total)

        case MqttPacketType.pingresp.rawValue:
            return (.pingresp, total)

        default:
            return (.other(type: type, body: body), total)
        }
    }
}
