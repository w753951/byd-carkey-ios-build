# MQTT 侧规格（完整提取）

来源：`classes.dex` 中混淆包 `y1.*`，主类 `Ly1/r;`（`DmMqtt` 实现，1560 行 smali）。
对应 Android 类：`com.qinl.car.pub` 未混淆名 `DmMqtt`，日志 tag 固定为 `"DmMqtt"`。

---

## 1. 配置项（全部来自 SharedPreferences，键名逐字）

读取入口：`y1/r;->b(...)`，通过 `App.Companion.f()` 拿 `u1.f`（偏好封装）。

| 键 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `MQTTSwitch` | boolean | `true` | 总开关，关闭直接 return |
| `mqttIp` | String | `""` | broker 主机（trim 后取值） |
| `mqttPort` | String | `"1883"` | broker 端口，字符串存储 |
| `mqttUser` | String | `""` | 用户名 |
| `mqttPwd` | String | `""` | 密码 |
| `sendTopic` | String | `""` | 上行 topic（发布） |
| `mqttTopic` | String | `""` | 下行 topic（订阅） |
| `mqttName` | String | `""` | 客户端 ID 前缀，空则用 `DiP` |
| `centerMode` | boolean | `false` | 中转模式（手机端当 broker 中转） |
| `mqttMode` | boolean | `false` | `true` → `ssl://`，`false` → `tcp://` |
| `mqttSsl` | String | `""` | CA 证书文件路径（PEM） |

### 校验顺序（任一为空则整段放弃建链）

`mqttIp` 长度 → `mqttPort` 长度 → `mqttUser` 长度 → `mqttPwd` 长度 → `tpl` 长度（`sendTopic`/`mqttTopic` 合并结果）。

### topic 归并逻辑

```
s = sendTopic.trim()
t = mqttTopic.trim()
if (s 非空 && s == t) {              // 两者相同 → 给上行 topic 加 "C" 后缀
    s = s + "C"
    prefs.put("sendTopic", s)
}
pub = (s 非空) ? s : t               // 发布 topic
sub = (t 非空) ? t : s               // 订阅 topic
```

---

## 2. 客户端 ID 构造

```
name = mqttName.trim()  → 空则 "DiP"
cid  = "DiP" + "=" + name            // 前缀固定 "DiP="
if (cid 不含 "=")    cid = "DiP=" + cid      // 兜底
else                 cid = substringAfterFirst("=")  后接 = 之后部分
   // 实质：cid 必须含 "="，取 "=" 之后的部分作为主体

suffix:
  if (cid 含 "P") {
      主段 = cid.substringAfterLast("P")
      if (主段 为空)       跳过（不补后缀）
      else if (主段 == android_id)  跳过
      else  { 主段置空集合判断… }
  }

时间哨兵：
  now = System.currentTimeMillis()
  if (1577836800000 < now < 4102444800000)  suffix = String.valueOf(now)
  else { suffix = format("%04d", Random().nextInt(10000)); log("系统时间异常") }

最终 clientId = cid + suffix
```

- `1577836800000` = 2020-01-01 00:00:00 UTC
- `4102444800000` = 2100-01-01 00:00:00 UTC
- `mqttName` 变更后会写回偏好：`prefs.put(cid, "mqttName")`

---

## 3. 连接参数（Paho MqttConnectOptions）

| 参数 | 值 | 来源行 |
|---|---|---|
| `setAutomaticReconnect` | `true` | 1013 |
| `setKeepAliveInterval` | `60` 秒 | 1015 |
| `setConnectionTimeout` | `20` 秒 | 1017 |
| `setMqttVersion` | `3`（**MQTT 3.1.1**） | 1025 |
| `setCleanSession` | `true` | 1027 |
| `setUserName` | `mqttUser` | 1018 |
| `setPassword` | `mqttPwd.toCharArray()` | 1023 |
| `MqttClient.setTimeToWait` | `2000` ms | 1009 |
| `MqttClientPersistence` | `MemoryPersistence` | 1005-1007 |

### URI 拼装

```
scheme = mqttMode ? "ssl://" : "tcp://"
uri    = scheme + mqttIp + ":" + mqttPort
```

### SSL 分支（`mqttMode == true`）

1. `mqttSsl` 为空 → 跳过证书安装（用系统信任库）。
2. 文件不存在 → 日志 `SSL 证书文件不存在：<path>`，跳过。
3. `CertificateFactory.getInstance("X.509")` → `generateCertificate(FileInputStream)`
4. `KeyStore.getDefaultType()` → `load(null,null)` → `setCertificateEntry("ca", cert)`
5. `TrustManagerFactory.getDefaultAlgorithm()` → `init(keyStore)`
6. `SSLContext.getInstance("TLS")` → `init(null, trustManagers, null)` → `setSocketFactory`

### 遗嘱消息（Will）

中转模式（`centerMode == true`）：
- topic `/msgProxy`，payload `"0"`，QoS 1，retained `true`

非中转模式：
- topic = 订阅 topic（`sub`），payload `"0"`，QoS 1，retained `true`

---

## 4. 订阅关系

| topic | 用途 | 触发 |
|---|---|---|
| `/carChet` | 全服聊天 + 在线名单查询 | App 回前台订阅；退后台退订 |
| `/msgProxy` | 中转服务消息代理 | 中转模式 |

日志：`"App 回到前台 → 订阅 /carChet 并查询在线名单"`、`"App 退到后台 → 退订 /carChet（停止接收全服聊天/在线查询）"`

---

## 5. 连接生命周期

```
connect():
  if !MQTTSwitch            → log("连接跳过：MQTT 开关已关闭"); return
  读配置 → 校验 → topic 归并
  uri = scheme+ip+":"+port
  if (client != null && cfg == lastCfg) {
       if client.isConnected() return
      try client.reconnect()  → 成功 return
      catch → log("配置未变：旧客户端未连接，交给自动重连（不重建）")
      return          // 不重建客户端，靠 automaticReconnect
  }
  if (client != null) { closeClient(client); lastCfg = null }
  client = new MqttClient(uri, clientId, MemoryPersistence())
  client.setTimeToWait(2000)
  opts = 上述参数
  client.setCallback(cb)
  client.connect(opts)      → log("建链返回成功：")
  catch → log("建链失败：")
```

关键设计：**配置未变且旧客户端存在时不重建，交给 Paho 的 automaticReconnect**。只有配置变更才重建。

---

## 6. 中转消息格式（`/msgProxy`）

从 `WatchChan` 侧确认设备信封：

```json
{"a":1}
wrapDevice({"a":1}) →
{"a":1,"ostype":"and","imei":"BANGCLExxxxx","mac":"00:00:00:00:00:00",
 "model":"WATCH","sdk":"35","serviceTime":"1758800000000",
 "mod":"Xiaomi","checkcode":"<md5>"}
```

- `checkcode` = MD5（32 位小写）
- `serviceTime` = 毫秒时间戳字符串
- `ostype`：`"and"` / iOS 侧对应值
- `model` 固定 `"WATCH"`，`sdk` 为系统 SDK 号

另有 `{"appVersion":"470","softType":"0"}` 用于版本上报。

---

## 7. 云端 HTTP（非 MQTT 但同属云端通道）

| 用途 | 地址 |
|---|---|
| 超级 App 服务端 | `https://dilinksuperappserver-cn.byd.auto` |
| 手表 App API | `https://dilinkwatchapp-cn.byd.auto/` |

`BydConfig` 默认字段：
```
appChannel=99  cnAppVersion=9.10.2  cnAppInnerVersion=502
targetBrand=dynasty  vehicleBrand=dynasty  softType=0
baseUrl=https://dilinksuperappserver-cn.byd.auto
```

`BydCloud` 需要 `username` / `password` / `controlPin` / `device`，`sessionTtlSeconds` 控制会话。

---

## 8. 凭据相关（`CredentialManager`，61 KB smali）

MQTT 不是主控通道，**车钥匙 BLE 才是**。MQTT 只承担：
1. 全服聊天 `/carChet`
2. 中转消息代理 `/msgProxy`（当手机端充当 broker 中转时）
3. 云端命令回落（`BleAutoJudge` 的 `cloudStepOnce` / `cloudDecideRound`）

因此 iOS 移植时 MQTT 是**可选模块**：不接 MQTT 不影响蓝牙钥匙、雷达判定、自动锁车。

---

## 9. iOS 移植要点

| Android | iOS |
|---|---|
| Paho `MqttClient` | `CocoaMQTT`（Swift，MQTT 3.1.1/5.0）或手写 MQTT 3.1.1 帧 |
| `MemoryPersistence` | 无需，`cleanSession=true` 本就不持久化 |
| `setAutomaticReconnect(true)` | `CocoaMQTT.autoReconnect = true` |
| `setWill(topic,payload,1,true)` | `CocoaMQTT.willMessage` |
| `SSLContext` + `KeyStore` 装 CA | `CocoaMQTT` 的 `allowUntrustCACertificate` + `URLSession` 层 `SecTrustSetAnchorCertificates` |
| `android_id` 作为 clientId 成分 | `identifierForVendor` |
| 后台保活 | iOS 无长驻后台，需 `BGProcessingTask` + 重连策略 |
| `System.currentTimeMillis()` | `Date().timeIntervalSince1970 * 1000` |

`CocoaMQTT` 是外部依赖；若要求零依赖，需自实现 MQTT 3.1.1 的 CONNECT/PUBLISH/SUBSCRIBE/PINGREQ 四类报文。
