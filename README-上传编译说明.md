# 借 GitHub macOS runner 编译 BydCarKey

本机没有 Swift 工具链（`swift` / `swiftc` / `xcodebuild` / `git` / `gh` 全部不存在），
因此用 GitHub Actions 的托管 macOS 机器做一次真实编译。

## 前置

- 一个 GitHub 账号
- 一个空仓库（private 或 public 都行，public 更容易用免费额度排队）

## 上传方式 A：网页拖拽（不需要装任何东西）

1. 在 GitHub 新建空仓库，例如 `byd-carkey-ios`
2. 打开仓库页面 → **Add file** → **Upload files**
3. 把本目录下的 `ci-upload.zip` 解压，**把解压出来的 `BydCarKey/` 文件夹和 `.github/` 文件夹一起拖进去**
   - 注意：`.github` 是隐藏目录，Windows 资源管理器需要先开启「显示隐藏项目」
   - 也可以用命令行解压：`tar -xf ci-upload.zip`
4. 提交（Commit changes）

> 关键：`swift.yml` 必须在仓库根目录的 `.github/workflows/` 下，否则 Actions 不会识别。

## 上传方式 B：命令行（装了 git 的话更省事）

```bash
mkdir byd-carkey-ios && cd byd-carkey-ios
git init
tar -xf /path/to/ci-upload.zip
git add -A
git commit -m "add BydCarKey SwiftPM package + CI"
git branch -M main
git remote add origin https://github.com/<你的账号>/byd-carkey-ios.git
git push -u origin main
```

## 跑编译

推送后 Actions 会自动启动。也可以手动触发：

1. 仓库页面 → **Actions** 标签
2. 左侧选 **Swift Build & Test**
3. 右侧 **Run workflow** → **Run workflow**

## 会跑什么

两个 macOS runner 并行，`fail-fast: false`，所以任一个失败不影响另一个：

| Job | Runner | Xcode | Swift |
|---|---|---|---|
| macos-14 / Xcode 15.4 | `macos-14` | 15.4 | 5.10 |
| macos-15 / Xcode 16.2 | `macos-15` | 16.2 | 6.x（Swift 5 语言模式） |

每个 job 做四件事，全部 `continue-on-error: true`，目的是**尽可能多收集错误而不是第一个错误就停**：

1. `swift build`（调试）
2. `swift build -c release`（发布）
3. `swift test`
4. 用 `grep -E "error:"` 汇总去重后的错误清单

日志会作为 artifact 上传，名字 `logs-<index>`。

## 拿回结果

**看日志的最快路径**：Actions → 点进那次运行的 job → 展开 **汇总错误** 那一步，
里面是去重后的全部 `error:` 行。

**要我修错误的话**，把下面任一项贴给我就够：

- 「汇总错误」步骤的完整输出，或
- `build-debug.log` / `test.log` 里所有 `error:` 开头的行

如果错误太多，优先给 **macos-14 / Xcode 15.4** 那个 job 的（Swift 5.10，离目标的 Swift 5 语言模式最近）。

## 已知会踩的坑（我提前标出来，便于对上号）

| 位置 | 现象 | 原因 |
|---|---|---|
| `BydKeyCodes.ResponseCode` | 找不到 `crtl` | 真实成员是 `ctrl`；测试里若残留拼写会报错 |
| `Bytes.fromHexUnchecked` | 可选值误用 | 它返回 `[UInt8]?`，必须解包 |
| `CRCChecks.crc32` | 参数个数不对 | 第二位置参数是**长度**，没有偏移参数 |
| `BydFrame.decryptData12` | 标签不匹配 | 签名是 `(keys:cipher:)`，随机数已烘焙进密钥 |
| `BydFrame.decryptAndVerify` | 不能当数组用 | 返回元组 `(data12:, macValid:)` |
| `BleDistance.median` / `average` | 不能加括号 | 是计算**属性**，返回 `Int?` |
| `BleAutoJudge.thresholds` | 类型不匹配 | 返回 `(enter: Int, exit: Int)` |
| `BleTuneConfig(suiteName:)` | 传了 nil | `suiteName` 是非可选 `String` 且有默认值 |
| `CarKeyStore(suiteName:)` | 类型混淆 | 这个的 `suiteName` 是 `String?`（可选），与上一条相反 |
| `PocketDetector` | macOS 降级 | 已用 `#if canImport(UIKit)` 守卫，macOS 上走降级分支，属预期 |
| `CarStates.Diag.sink` | 并发警告 | 用了 `nonisolated(unsafe)`，需要 Swift 5.10+；两个 runner 都满足 |

## 这一步的真正目的

四个自制静态检查器（`dl_re/ios/*.py`）只核对名称、参数个数、参数标签，
**不检查类型、访问控制、泛型、协议一致性**。此前已出现 12 次以上
「检查器全绿但实际编译不过」的情况。所以这次 CI 的唯一目的就是
把那些检查器看不见的错误一次性挖出来。
