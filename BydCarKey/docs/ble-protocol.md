# 比亚迪数字钥匙 BLE 协议 —— iOS 移植规格

> 来源：`D:\迪联管家-v1.26.1210-1209-1135_sign.apk`
> 逆向方式：Baidu 加固壳动态脱壳（`/proc/<pid>/mem` 提取 `[anon:dalvik-DEX data]`）→ smali 逐条核对
> 本文所有字节常量均已与 smali 原文比对，标注 `已验证` / `未验证`

---

## 0. 一句话结论

车钥匙 BLE 协议**不在 JNI 里**。`libJniBtLib.so` 有 308 个
`Java_com_byd_aeri_projectCore_bluetooth_btkey_codec_BtJniUtils_*` 符号，看起来是协议实现，
但车钥匙这条链路实际由 **`BydBleCrypto` 用纯 Kotlin + `javax.crypto` 重新实现**。
这意味着整条协议栈可以直接用 CryptoKit / CommonCrypto 在 iOS 上重放，**不需要移植任何原生库**。

JNI 那条路（`libwbsk_crypto_tool.so` + `assets/byd/wbsk_tables.json` 白盒 AES）
服务的是**云端 MQTT 载荷**，与 BLE 无关，iOS 首版可以完全不碰。

---

## 1. 硬件与 GATT 层

### 1.1 服务与特征

| 用途 | UUID | 备注 |
|---|---|---|
| 主服务 | `42594420-4155-544F-E0A9-E50E24DCCA9E` | 头 4 字节 `42 59 44 20` = ASCII `"BYD "` |
| 写特征 | `42594420-4155-544F-42590002-…` | App → 车 |
| 通知特征 | `42594420-4155-544F-42590003-…` | 车 → App |
| 设备名 | `2A00` | 用来筛目标 |
| CCCD | `2902` | 订阅通知 |

**iOS 实现要点**：`didDiscoverServices` 里优先精确匹配主服务；
匹配不到时**回落到任何以 `4259` 开头的服务**（Android 的 `pickService` 就是这么宽松）。
特征要在**所有**服务里找，不能只看主服务（Android `pickChar` 遍历全部）。

### 1.2 连接参数

Android 侧**没有**调用 `requestMtu` / `requestConnectionPriority` / 设置连接间隔。
整棵树零命中。所以：

- iOS **不要**做 MTU 协商、不要分片，**一帧一次写**（20 字节）。
- Android 用 `WRITE_TYPE_NO_RESPONSE(1)`，iOS 对应 `.withoutResponse`。
- 若特征不支持无响应写，退化为 `.withResponse`。

### 1.3 一帧 20 字节

```
偏移  0    1    2 ─────────────── 17   18   19
    5B   B5   |   16 字节载荷      |  F5   FA
```

- 帧头 `5B B5`（上行）。下行方向也接受 `A5 5A`。
- 载荷 16 字节。
- 帧尾 `F5 FA`。
- `[17]` 在**新协议**里是 AES 密文的一部分，**不是** CRC8。
  只有**老协议**明文帧才在 `[17]` 放 CRC8（覆盖 `[0..16)`，poly 0x07，init 0x00）。

> **这是最容易踩的坑**：发送方向的 `[17]` 是密文，接收方向的 `[17]` 可能是 CRC8。
> 千万不要让同一段校验逻辑同时服务收发两个方向。

---

## 2. 两套协议并存

同一个 APK 里有两套协议族，用同一个 20 字节信封。

| | 新协议（DK） | 老协议（legacy） |
|---|---|---|
| 判据 | 有 32 位十六进制 DK | 有 11 位标识 + 14 字节口令 |
| 载荷 | AES-128-ECB 密文 | 明码 |
| 认证 | 随机数交换 → 派生会话密钥 → 认证帧 | 口令帧 → 用户 ID 帧 |
| 状态订阅 | 有（`0xD2` 帧） | **无** |
| 序号 | 16 位递增 | 无 |

判据在 `CarKeyStore.isLegacy()` = `mode() == "legacy"`。

**iOS 实现要点**：老协议**不发**状态订阅帧。
`CarKeyEngine.smali:2324` 在进入状态订阅分支前就 `isLegacy()` 短路返回了。
如果照抄新协议路径给老钥匙也发 `0xD2` 帧，车机不会认。

---

## 3. 新协议（DK）

### 3.1 会话密钥派生 `已验证`

```
h    = SHA-256( DK || carRandom8 || appRandom8 )
cmacKey = h[0..<16]
aesKey  = h[16..<32]
```

- `DK` = 16 字节长期密钥（32 位十六进制）。
- `carRandom8` = 车端下发的 8 字节随机数。
- `appRandom8` = App 生成的 8 字节随机数（`SecRandomCopyBytes`）。
- **注意顺序**：CMAC 密钥在前，AES 密钥在后。写反了认证必然失败但不会报错，
  只会表现为「车没反应」，极难排查。

### 3.2 帧构造

```
plain16 = data12 || CMAC4(aesKey 或 cmacKey, data12)     // 16 字节
cipher16 = AES-128-ECB-Encrypt(aesKey, plain16)
frame   = 5B B5 || cipher16 || F5 FA
```

掩码：`plain16 = (data12 || mac4) XOR (carRandom8 || appRandom8)`
—— 随机数既参与密钥派生，也参与逐字节掩码。

### 3.3 各帧的 `data12`

| 帧类型 | `data12[0]` | 其余字段 | 状态 |
|---|---|---|---|
| 认证 | `0xD8` | 全 `0xFF` | **已验证**（`BydBleCrypto.smali:307` `const/16 v3, -40`） |
| 控制 | `0xE5` | `[1]=功能码`，`[2..4]=序号 BE16` | **已验证**（`BydBleCrypto.smali:330` `const/16 v2, -27`） |
| 状态订阅 | `0xD2` | `[1]=0x01`，`[2]=variant`，`[3]=type`，`[4]=0x00`，`[5..12]=FF` | **已验证**（`BydKeyEngine.smali:2385` `const/16 v7, -46`） |
| 唤醒 | `0xE0` | — | **未验证**，仅 JNI 内部 |
| 版本协商 | `0xE4` | — | **未验证** |
| App 随机数 | `0xE6` | `[3..<11)=appRandom8` | **未验证** |
| KA | `0xE7` | — | **未验证** |

> 唤醒 / 版本 / AppRnd / KA 四个帧的构造只存在于 `libJniBtLib.so`，
> 静态反汇编解不出来（`.text` 加密，无 symtab，`DT_RELA`=0）。
> 这四帧的 opcode 与字段偏移必须**用真车抓包标定**。
> 代码里集中在 `BydKeyEngine.WireLayout`，改一处即可。

### 3.4 状态订阅时序 `已验证`

订阅时刻表 `STATE_SUB_AT = [800, 12000, 45000, 150000, 300000]` ms（5 轮）。

每轮发：
1. 立即 `type=0x23(35)` 和 `type=0x32(50)`；
2. `+600ms` 补发 `type=0x36(54)`；
3. 仅前两轮（`round <= 1`）在 `+2000ms` 补发 `type=0x28(40)`（门位图）。

`variant` 在 4 / 5 之间交替（`stateSubRound % 2 == 1 ? 4 : 5`）。

每帧发送前都要复检：`authSession` 未变 **且** `phase == LIVE`，否则丢弃。

### 3.5 控制功能码

`WireCode`（`data12[1]`）：

| 动作 | 码 | 动作 | 码 |
|---|---|---|---|
| 解锁 | `0x05` | 锁车 | `0x07` |
| 启动引擎 | `0x02` | 空调开 | `0x03` |
| 空调关 | `0x04` | 关窗 | `0x06` |
| 寻车 | `0x0A` | 后备箱 | `0x0C` |
| 熄火 | `0x10` | 闪灯 | `0x16` |
| 关后门 | `0x18` | 开后门 | `0x1A` |

序号 `ctrlCounter` 从 1 起，**读后自增，永不重置**（`closeGatt` 也不重置）。
16 位回绕。

---

## 4. 老协议（legacy，明码）

三帧型，`[2]` 区分：

| 帧 | `[2]` | 载荷 |
|---|---|---|
| 口令 | `0xE2` | `[3..<17)` = 14 字节口令 |
| 用户 ID | `0xE1` | `[3..<14)` = 11 位手机号，`[14..<17)` = `FF FF FF` |
| 控制 | `0xE5` | 见下 |

控制帧 `已验证`（`LegacyBleFrames.ctrlFrameCrc`）：

- `[2] = 0xE5`
- `[6] = (功能码 == 3) ? 0 : 0xFF`
- `[13..<17)` = CRC32(`uid11[0..11) || pwd14[0..14)`) 的**大端**字节
- `[17]` = CRC8(覆盖 `[0..16)`)
- `[18..20) = F5 FA`

> **CRC32 是反射实现**：poly `0xEDB88320`，init/final `0xFFFFFFFF`。
> 不是 `0x04C11DB7`。smali 里能看到 `shr-long` + `and 1` + `xor 3988292384`。

14 字节口令 = `MD5(明文密码)` 取 14 字节。
11 位标识优先用超级 ID，没有则用手机号。

---

## 5. 认证时序

### 5.1 DK 路径

```
CCCD 写入完成
  └─ 120ms ──> 唤醒帧
       └─ 200ms ──> App 随机数帧（含 appRandom8）
            └─ 180ms ──> 认证帧
                 └─ 等待认证结果
```

**Android 不等待 `onDescriptorWrite` 回调**，写完 CCCD 就无条件按 120ms 定时器往下走。
iOS 照抄这个行为（`BydBleLink` 里 `authStartTimer`）。

`appRandom8` 必须在**发帧之前**从帧里读出来（`frame[3..<11)`），
因为同一帧既承载随机数又要用它派生密钥。

### 5.2 老协议路径

```
唤醒① ─200ms─> 唤醒② ─400ms─> 版本协商
   └─200ms─> KA ─180ms─> 用户ID帧 ─180ms─> 口令帧
```

- 版本协商要求 `ver == 1`。
- KA 要求 `g2 != 0 && g2 != -1 && verify == 0`。
- 口令帧 `pass == 1` 算成功；失败则用**上一组成功凭据**重试一次（间隔 180ms）。

### 5.3 keyNo 学习

DK 认证时车端会回 `keyState`：

- `1` → 继续。
- `0` → 重试一次（间隔 2s）。
- 其它 → 换下一个 keyNo 候选。

候选序列 = `[已存 keyNo（夹到 0..255）, 0, 1, 2, 3]` 去重后取前 5 个。
`已验证`（`BydKeyEngine.smali:1142` `keyNoCandidates`）。

学到正确的 keyNo 后落盘到 `ble_key_no`（老版本存 `carkey_key_no`）。

---

## 6. 下行状态帧

下行状态帧是**明码**，`payload = frame[2..<18)`，`payload[0] ∈ {0x23, 0x28, 0x32, 0x36}`。

| `payload[0]` | 十进制 | 内容 |
|---|---|---|
| `0x23` | 35 | 电源/挡位/新能源/油车自启/门位/小开关/刹车 |
| `0x28` | 40 | 门位图 |
| `0x32` | 50 | 综合状态 |
| `0x36` | 54 | 扩展状态 |

**iOS 实现要点**：`CarStates.ByteOffsets` 里 `0x23` 帧的字段偏移是**推断值**。
Android 通过 JNI 静态字段读取，静态分析拿不到确定的偏移。
实车抓包后需要逐字段标定。`0x28` 的解析有 `F28Parsed` 结构，相对确定。

**不要**把发送方向的 CRC8 校验套到接收方向：DK 帧 `[17]` 是密文。
接收方向靠**帧头帧尾魔数 + 长度**定位，业务正确性靠 `payload[0]` 白名单。

---

## 7. 保活与重连

Android **没有心跳帧**。保活靠三件事：

1. 状态订阅 5 轮（覆盖到 300s）。
2. 连接态 RSSI 轮询。
3. 链路优先级短暂提升（5s）。

**iOS 现实**：一旦连上，系统不再投递广播包，`readRSSI()` 也已废弃。
替代方案：

- 轮询 `readRSSI()`，失败就靠 `didDisconnect` 当活性信号。
- 后台要有 `bluetooth-central` 后台模式，否则挂起后链路会掉。
- 无长连接 MQTT 能力（后台 socket 会被回收），云端链路做成「按需短连」。

重连策略：最多 3 次，首次 1.2s，之后 3s。

---

## 8. 与 Android 的刻意差异

| 项 | Android | iOS 实现 | 原因 |
|---|---|---|---|
| 发送节奏 | 固定 200/260/180ms `postDelayed` | 同样定时器，但由授权租约守护 | 后台定时器会被合并/延迟 |
| RSSI 来源 | 持续扫描的广播 | 连接后 `readRSSI()` 轮询 | 系统不再投递广播 |
| 设备标识 | MAC 地址 | `CBPeripheral.identifier` | iOS 不给 MAC |
| 扫描占空比 | 可精细控制 | `ScanDuty` 开关窗近似 | 无系统级控制 |
| MTU | 不协商 | 不协商 | 行为一致 |
| 并发 | 单主线程 Handler | `RunLoop.main` + `Timer` | 保持串行语义 |
| 钥匙序号 | `int` | `UInt16` 显式截断 | 对端只取低 16 位 |

---

## 9. 必须抓包标定的清单

以下项静态分析无法确定，**必须实车抓包**：

1. 唤醒 / 版本 / AppRnd / KA 四帧的真实 opcode 与字段偏移。
2. 所有 `getBtResponseCode*` 的返回值（在 `libJniBtLib.so` 里）。
3. `0x23` 状态帧各字段的字节偏移与位定义。
4. 认证结果字段的确切位置（`authResultIndex`）。
5. 下行方向是否存在 `A5 5A` 帧头，以及何时使用。

代码里这些位置都集中放置、带注释：

- `BydKeyEngine.WireLayout` —— 帧布局常量
- `BydKeyEngine.AuthCodes` —— 响应码门控（全 `nil` = 只验结构不验值）
- `CarStates.ByteOffsets` —— 状态帧字段偏移

---

## 10. 验证手段

本地没有 Swift 工具链，因此正确性靠四层静态检查：

| 脚本 | 检查内容 |
|---|---|
| `swiftcheck.py` | 括号平衡、顶层重复类型 |
| `swiftrefs.py` | 跨文件成员引用是否都存在 |
| `swiftargs.py` | 调用点参数个数是否匹配声明 |
| `swiftlabels.py` | 调用点参数标签是否匹配声明 |

四者都只做**静态**判定，运行时行为仍需真机 + 真车验证。
`SelfTest.swift` 里的密码学向量（CRC / AES / CMAC）有标准答案，可在 macOS 上直接跑。
