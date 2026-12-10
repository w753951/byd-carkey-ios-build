import XCTest
@testable import BydCarKey

/// MQTT 3.1.1 编解码与配置逻辑测试。
///
/// 全部为纯函数/纯数据结构，不建立任何网络连接，可在 iOS 与 macOS 上跑。
/// 对照规格：BydCarKey/docs/mqtt-spec.md
final class MqttTests: XCTestCase {

    // MARK: - 剩余长度

    func testRemainingLengthRoundTip() {
        // 协议规定的四个边界值
        let cases: [(Int, [UInt8])] = [
            (0, [0x00]),
            (127, [0x7F]),
            (128, [0x80, 0x01]),
            (16383, [0xFF, 0x7F]),
            (16384, [0x80, 0x80, 0x01]),
            (2097151, [0xFF, 0xFF, 0x7F]),
            (2097152, [0x80, 0x80, 0x80, 0x01]),
            (268435455, [0xFF, 0xFF, 0xFF, 0x7F]),
        ]
        for (value, bytes) in cases {
            XCTAssertEqual(MqttCodec.encodeRemainingLength(value), bytes,
                           "编码错误 value=\(value)")
            let decoded = MqttCodec.decodeRemainingLength(bytes, from: 0)
            XCTAssertEqual(decoded?.0, value, "解码错误 value=\(value)")
            XCTAssertEqual(decoded?.1, bytes.count)
        }
    }

    func testRemainingLengthRejectsOverlong() {
        // 5 字节续位远超协议上限，必须判非法
        let bad: [UInt8] = [0x80, 0x80, 0x80, 0x80, 0x01]
        XCTAssertNil(MqttCodec.decodeRemainingLength(bad, from: 0))
    }

    func testRemainingLengthIncomplete() {
        // 只有续位没有终止位 → 数据不足
        XCTAssertNil(MqttCodec.decodeRemainingLength([0x80], from: 0))
    }

    // MARK: - CONNECT

    func testConnectHeaderAndProtocolLevel() {
        let pkt = MqttCodec.connect(clientId: "DiP=abc123",
                                    username: "u", password: "p",
                                    keepAlive: 60, cleanSession: true, will: nil)
        // 固定头：类型 1 << 4 = 0x10，标志位 0
        XCTAssertEqual(pkt[0], 0x10)
        // 剩余长度
        let (len, lenBytes) = MqttCodec.decodeRemainingLength(pkt, from: 1)!
        XCTAssertEqual(pkt.count, 1 + lenBytes + len)

        // 协议名 "MQTT"
        let body = Array(pkt[(1 + lenBytes)...])
        XCTAssertEqual(Array(body[0..<2]), [0x00, 0x04])
        XCTAssertEqual(String(decoding: body[2..<6], as: UTF8.self), "MQTT")
        // 协议级别必须是 4（3.1.1）
        XCTAssertEqual(body[6], 4)
    }

    func testConnectFlagsCleanSessionUsernamePassword() {
        let pkt = MqttCodec.connect(clientId: "c", username: "user",
                                    password: "pass", keepAlive: 60,
                                    cleanSession: true, will: nil)
        let (len, lenBytes) = MqttCodec.decodeRemainingLength(pkt, from: 1)!
        let body = Array(pkt[(1 + lenBytes)..<(1 + lenBytes + len)])
        let flags = body[7]
        XCTAssertEqual(flags & 0x02, 0x02, "cleanSession 位")
        XCTAssertEqual(flags & 0x80, 0x80, "username 位")
        XCTAssertEqual(flags & 0x40, 0x40, "password 位")
        XCTAssertEqual(flags & 0x04, 0x00, "无遗嘱时 will 位必须为 0")
    }

    func testConnectKeepAliveBigEndian() {
        let pkt = MqttCodec.connect(clientId: "c", username: nil, password: nil,
                                    keepAlive: 60, cleanSession: true, will: nil)
        let (len, lenBytes) = MqttCodec.decodeRemainingLength(pkt, from: 1)!
        let body = Array(pkt[(1 + lenBytes)..<(1 + lenBytes + len)])
        XCTAssertEqual(body[8], 0x00)
        XCTAssertEqual(body[9], 0x3C) // 60
    }

    func testConnectWithWillSetsFlagsAndTopic() {
        let pkt = MqttCodec.connect(clientId: "c", username: nil, password: nil,
                                    keepAlive: 60, cleanSession: true,
                                    will: (MqttSpec.proxyTopic, Array("0".utf8), 1, true))
        let (len, lenBytes) = MqttCodec.decodeRemainingLength(pkt, from: 1)!
        let body = Array(pkt[(1 + lenBytes)..<(1 + lenBytes + len)])
        let flags = body[7]
        XCTAssertEqual(flags & 0x04, 0x04, "will flag")
        XCTAssertEqual((flags >> 3) & 0x03, 1, "will QoS 1")
        XCTAssertEqual(flags & 0x20, 0x20, "will retain")

        // payload 里应当能找到遗嘱 topic
        XCTAssertTrue(String(decoding: body, as: UTF8.self).contains(MqttSpec.proxyTopic))
    }

    // MARK: - PUBLISH

    func testPublishQos0HasNoPacketId() {
        let pkt = MqttCodec.publish(topic: "a/b", payload: Array("hi".utf8),
                                    qos: 0, retain: false)
        XCTAssertEqual(pkt[0] >> 4, MqttPacketType.publish.rawValue)
        let decoded = MqttCodec.decode(pkt)
        XCTAssertNotNil(decoded)
        guard case let .publish(topic, payload, qos, retain, dup, pid)? = decoded?.0 else {
            return XCTFail("解出来不是 publish")
        }
        XCTAssertEqual(topic, "a/b")
        XCTAssertEqual(String(decoding: payload, as: UTF8.self), "hi")
        XCTAssertEqual(qos, 0)
        XCTAssertFalse(retain)
        XCTAssertFalse(dup)
        XCTAssertEqual(pid, 0, "QoS0 没有 packetId")
    }

    func testPublishQos1CarriesPacketId() {
        let pkt = MqttCodec.publish(topic: "t", payload: [0x01, 0x02],
                                    qos: 1, retain: true, packetId: 0x1234)
        guard case let .publish(topic, payload, qos, retain, _, pid)? = MqttCodec.decode(pkt)?.0 else {
            return XCTFail("解出来不是 publish")
        }
        XCTAssertEqual(topic, "t")
        XCTAssertEqual(payload, [0x01, 0x02])
        XCTAssertEqual(qos, 1)
        XCTAssertTrue(retain)
        XCTAssertEqual(pid, 0x1234)
    }

    func testPublishRoundTripBinaryPayload() {
        // 二进制 payload 必须原样保留，不能被 UTF-8 破坏
        let raw: [UInt8] = [0x00, 0xFF, 0x80, 0x7F, 0x0A]
        let pkt = MqttCodec.publish(topic: "bin", payload: raw, qos: 0, retain: false)
        guard case let .publish(_, payload, _, _, _, _)? = MqttCodec.decode(pkt)?.0 else {
            return XCTFail("解出来不是 publish")
        }
        XCTAssertEqual(payload, raw)
    }

    // MARK: - SUBSCRIBE / PING / DISCONNECT

    func testSubscribeFixedHeaderFlags() {
        let pkt = MqttCodec.subscribe(topic: MqttSpec.chatTopic, qos: 1, packetId: 7)
        XCTAssertEqual(pkt[0], 0x82, "SUBSCRIBE 低 4 位必须是 0010")
        guard let decoded = MqttCodec.decode(pkt) else { return XCTFail("解不出") }
        // SUBSCRIBE 没有专属分支，应落在 other 且类型号正确
        guard case let .other(type, _) = decoded.0 else {
            return XCTFail("应收敛为 other")
        }
        XCTAssertEqual(type, MqttPacketType.subscribe.rawValue)
    }

    func testUnsubscribeFixedHeaderFlags() {
        let pkt = MqttCodec.unsubscribe(topic: "/x", packetId: 9)
        XCTAssertEqual(pkt[0], 0xA2)
    }

    func testPingreqAndDisconnect() {
        XCTAssertEqual(MqttCodec.pingreq(), [0xC0, 0x00])
        XCTAssertEqual(MqttCodec.disconnect(), [0xE0, 0x00])
    }

    func testDecodePingresp() {
        guard case .pingresp? = MqttCodec.decode([0xD0, 0x00])?.0 else {
            return XCTFail("应解出 pingresp")
        }
    }

    // MARK: - CONNACK

    func testConnackAccepted() {
        let pkt: [UInt8] = [0x20, 0x02, 0x00, 0x00]
        guard case let .connack(sessionPresent, code)? = MqttCodec.decode(pkt)?.0 else {
            return XCTFail("应解出 connack")
        }
        XCTAssertFalse(sessionPresent)
        XCTAssertEqual(code, 0)
        XCTAssertTrue(MqttPacket.connack(sessionPresent: false, returnCode: 0).isConnackAccepted)
    }

    func testConnackRejectedCodes() {
        for code: UInt8 in 1...5 {
            let pkt: [UInt8] = [0x20, 0x02, 0x01, code]
            guard case let .connack(sp, c)? = MqttCodec.decode(pkt)?.0 else {
                return XCTFail("应解出 connack")
            }
            XCTAssertTrue(sp)
            XCTAssertEqual(c, code)
            XCTAssertFalse(MqttPacket.connack(sessionPresent: true, returnCode: code).isConnackAccepted)
            // 每个返回码都要有可读描述，且不能落到 default 分支的空话
            XCTAssertFalse(mqttConnackDescription(code).isEmpty)
        }
        XCTAssertEqual(mqttConnackDescription(4), "拒绝：用户名或密码错误")
    }

    // MARK: - 流式解码

    func testDecodePartialReturnsNil() {
        let full = MqttCodec.publish(topic: "abc", payload: Array("xyz".utf8), qos: 0, retain: false)
        // 逐字节喂入，未收全时必须返回 nil 而不是崩溃或错解
        for cut in 1..<full.count {
            XCTAssertNil(MqttCodec.decode(Array(full[0..<cut])),
                         "只给了 \(cut)/\(full.count) 字节却解出了报文")
        }
        XCTAssertNotNil(MqttCodec.decode(full))
    }

    func testDecodeTwoConcatenatedPackets() {
        let a = MqttCodec.publish(topic: "a", payload: [0x41], qos: 0, retain: false)
        let b = MqttCodec.publish(topic: "b", payload: [0x42], qos: 0, retain: false)
        let merged = a + b
        let first = MqttCodec.decode(merged)
        XCTAssertEqual(first?.1, a.count)
        let rest = Array(merged[(first?.1 ?? 0)...])
        let second = MqttCodec.decode(rest)
        XCTAssertNotNil(second)
        guard case let .publish(topic, _, _, _, _, _)? = second?.0 else {
            return XCTFail("第二条不是 publish")
        }
        XCTAssertEqual(topic, "b")
    }

    // MARK: - topic 归并

    func testTopicPlanSameTopicGetsCSuffix() {
        var c = MqttConfig()
        c.sendTopic = "same"
        c.topic = "same"
        let plan = MqttTopicPlan(config: c)
        XCTAssertEqual(plan.mutatedSendTopic, "sameC")
        XCTAssertEqual(plan.publish, "sameC")
        XCTAssertEqual(plan.subscribe, "same")
    }

    func testTopicPlanFallbacks() {
        var c = MqttConfig()
        c.sendTopic = "p"; c.topic = "s"
        var p = MqttTopicPlan(config: c)
        XCTAssertEqual(p.publish, "p")
        XCTAssertEqual(p.subscribe, "s")

        c.sendTopic = ""; c.topic = "onlySub"
        p = MqttTopicPlan(config: c)
        XCTAssertEqual(p.publish, "onlySub", "上行空则回落订阅")
        XCTAssertEqual(p.subscribe, "onlySub")

        c.sendTopic = "onlyPub"; c.topic = ""
        p = MqttTopicPlan(config: c)
        XCTAssertEqual(p.publish, "onlyPub")
        XCTAssertEqual(p.subscribe, "onlyPub", "下行空则回落上行")
    }

    func testTopicPlanTrimsWhitespace() {
        var c = MqttConfig()
        c.sendTopic = "  a  "
        c.topic = "a"
        let plan = MqttTopicPlan(config: c)
        // trim 后相同 → 加 C
        XCTAssertEqual(plan.publish, "aC")
    }

    // MARK: - 配置校验

    func testFirstMissingFieldOrder() {
        var c = MqttConfig()
        XCTAssertEqual(c.firstMissingField, "服务器地址")
        c.host = "h"
        c.port = ""
        XCTAssertEqual(c.firstMissingField, "端口")
        c.port = "1883"
        XCTAssertEqual(c.firstMissingField, "用户名")
        c.username = "u"
        XCTAssertEqual(c.firstMissingField, "密码")
        c.password = "p"
        XCTAssertEqual(c.firstMissingField, "主题", "没有 topic 时也建不了链")
        c.sendTopic = "t"
        XCTAssertNil(c.firstMissingField, "全部齐备应通过")
    }

    func testPortNumberFallback() {
        var c = MqttConfig()
        XCTAssertEqual(c.portNumber, 1883)
        c.port = "8883"
        XCTAssertEqual(c.portNumber, 8883)
        c.port = "abc"
        XCTAssertEqual(c.portNumber, 1883, "非法端口回落默认值")
    }

    // MARK: - clientId

    func testClientIdUsesTimestampSentinel() {
        var c = MqttConfig()
        c.name = "watch"
        // 2024-01-01T00:00:00Z = 1704067200 s → 1704067200000 ms，落在合法区间
        let date = Date(timeIntervalSince1970: 1_704_067_200)
        let cid = c.clientId(now: date, random: { 0 })
        XCTAssertEqual(cid, "DiP=watch1704067200000")
        XCTAssertTrue(cid.hasPrefix("DiP="))
    }

    func testClientIdEmptyNameBecomesDiP() {
        var c = MqttConfig()
        c.name = "   "
        let date = Date(timeIntervalSince1970: 1_704_067_200)
        XCTAssertEqual(c.clientId(now: date, random: { 0 }), "DiP=DiP1704067200000")
    }

    func testClientIdAbnormalTimeUsesFourDigitRandom() {
        var c = MqttConfig()
        c.name = "x"
        // 1970 年早于 2020 下界 → 走随机分支
        let cid = c.clientId(now: Date(timeIntervalSince1970: 0), random: { 42 })
        XCTAssertEqual(cid, "DiP=x0042")
        XCTAssertEqual(cid.count, "DiP=x".count + 4)
    }

    // MARK: - 状态文案

    func testStateText() {
        XCTAssertEqual(MqttState.idle.text, "未启动")
        XCTAssertEqual(MqttState.connected.text, "已连接")
        XCTAssertEqual(MqttState.waitingRetry(attempt: 3).text, "等待重连（第 3 次）")
        XCTAssertTrue(MqttState.failed("x").text.hasPrefix("失败："))
    }

    // MARK: - 关闭开关

    func testDisabledConfigSkipsConnect() {
        var c = MqttConfig()
        c.enabled = false
        let client = MqttClient(config: c)
        var logs: [String] = []
        client.onLog = { logs.append($0) }
        client.connect()
        // 回调在主队列异步投递
        let exp = expectation(description: "log")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { exp.fulfill() }
        wait(for: [exp], timeout: 1)
        XCTAssertTrue(logs.contains { $0.contains("开关已关闭") },
                      "关闭开关时应明确记录跳过原因")
    }

    func testIncompleteConfigSkipsConnect() {
        let c = MqttConfig() // host 为空
        let client = MqttClient(config: c)
        var logs: [String] = []
        client.onLog = { logs.append($0) }
        client.connect()
        let exp = expectation(description: "log")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { exp.fulfill() }
        wait(for: [exp], timeout: 1)
        XCTAssertTrue(logs.contains { $0.contains("配置不完整") })
    }
}
