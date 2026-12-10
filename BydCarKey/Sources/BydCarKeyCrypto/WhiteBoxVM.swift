//
//  WhiteBoxVM.swift
//  BydCarKeyCrypto
//
//  WatchChan 白盒 AES 通道的纯 Swift ARM64 子集解释器。
//
//  背景：安卓侧 com.qinl.car.pub.cloud.WatchChan 把明文交给
//  libwbsk_crypto_tool.so 的 wbsk_AES_cbc_encrypt / wbsk_AES_cbc_decrypt。
//  该 .so 是白盒实现：180 字节混合调度密钥 + 1537 张 256 字节置换表把
//  标准 AES 彻底打散，算法主体是一段 AArch64 代码，靠查表完成分组密码。
//
//  iOS 禁止 JIT / W^X，不能 mmap 后执行 .so；这里改为在离线阶段把
//  AArch64 指令流编译成 12 字节定长的中间 opcode 记录，运行时用纯 Swift
//  解释器执行同一套语义。
//
//  正确性来源：Python 版解释器（dl_re/dump/wbvm.py + vmrun.py）与
//  Unicorn 逐指令、逐字节对齐，并通过真机活体 fixture 验证：
//      b("hello") = "FsFbBBn9/qw4cYEF9S1Jk6w=="
//      0..4000 字节任意长度、UTF-8/JSON 载荷、F/S 双前缀全部往返一致。
//
//  原生 ABI（wbsk_AES_cbc_encrypt @0x0e14 / _decrypt @0x0ef4）：
//      x0 = 输入指针      w1 = 输入长度
//      x2 = 输出指针      x3 = &容量单元（初值 ((n+15)&~15)+16，回写输出长度）
//      x4 = IV 指针       w5 = IV 长度
//      x6 = 密钥指针      w7 = 密钥长度（180，整块 blob，不做 hex 解码）
//      [sp] = 1           [sp+8] = 1
//
//  字节码记录：u8 op, u8 a, u8 b, u8 c, u32 d, u32 e
//  d / e 保留**原始语义**（跳转目标是绝对地址，立即数按各 opcode 自行解释），
//  且都是无符号 32 位，与 wbvm.py 完全一致。
//

import Foundation

/// 白盒 VM。加载后是只读状态；每次加解密各自构造一份 `Machine`，
/// 所以同一个实例可以被多个线程共享调用。
public final class WhiteBoxVM {

    // MARK: - 常量

    /// 向量寄存器起始编号（GP 0..32 之后）
    static let V0 = 33
    static let SP = 31
    static let ZR = 32
    static let M64: UInt64 = 0xFFFF_FFFF_FFFF_FFFF
    static let M32: UInt64 = 0x0000_0000_FFFF_FFFF

    /// 加密 / 解密入口
    public static let encryptEntry: UInt64 = 0x0e14
    public static let decryptEntry: UInt64 = 0x0ef4

    /// 堆与栈的虚拟地址（只需内部自洽，绝对值无意义）
    static let heapBase: UInt64 = 0x1000_0000
    /// 一次 native 调用实际只用到 33KB 左右（OUT 缓冲区 0x8000 最大）
    static let heapSize = 0x0010_0000          // 1 MB
    static let stackBase: UInt64 = 0x2000_0000
    static let stackSize = 0x0002_0000         // 128 KB
    /// 栈指针初始位置
    static let spInit = stackBase + 0x0001_0000

    // MARK: - 资源

    /// 已编译的 opcode 流，每条 12 字节
    private let prog: [UInt8]
    /// 每条指令的原始地址（升序，与 prog 一一对应）
    private let addrIndex: [UInt32]
    /// 镜像扁平副本，覆盖 0x0 .. flatHi；下标即地址
    private let image: [UInt8]
    /// 哨兵单元地址与值
    private let guardCell: UInt32
    private let guardValue: UInt64
    /// 前置表 6 × 256（IV0, IN0, OUT0, IV1, IN1, OUT1）
    private let tables: [[UInt8]]
    /// 4 把 180 字节密钥（enc0, enc1, dec0, dec1）
    private let keys: [[UInt8]]
    /// opcode 名称，下标即字节码里的 op 字段
    public let opNames: [String]
    /// opcode 名 -> 名称下标
    let opId: [String: Int]
    /// 出现过的指令总数
    public let count: Int

    // MARK: - 加载

    public enum LoadError: Error, CustomStringConvertible {
        case missingResource(String)
        case badResource(String, Int)

        public var description: String {
            switch self {
            case .missingResource(let n): return "缺少资源 \(n)"
            case .badResource(let n, let s): return "资源 \(n) 尺寸异常（\(s) 字节）"
            }
        }
    }

    /// 资源所在目录的候选列表（按优先级）。
    ///
    /// 不能用 `Bundle.module`：它只在 SwiftPM 自己生成的
    /// `resource_bundle_accessor.swift` 存在时才编得过，而本项目同时会被
    /// XcodeGen 生成的 Xcode 工程和裸 `swiftc` 编译，那两种场景下
    /// `Bundle.module` 要么不存在，要么指向不存在的子 bundle。
    /// 所以这里改成运行时探测真实文件系统：
    ///   1) 显式传入的 bundle
    ///   2) .app 根目录（裸 swiftc / 手工打包）
    ///   3) .app 内的各 *.bundle 子目录（XcodeGen / SwiftPM 资源包）
    static func resourceDirectories(explicit: Bundle?) -> [URL] {
        var out: [URL] = []
        func push(_ u: URL?) {
            guard let u = u else { return }
            if !out.contains(u) { out.append(u) }
        }
        push(explicit?.bundleURL)
        let main = Bundle.main
        push(main.bundleURL)
        push(main.resourceURL)
        push(main.privateFrameworksURL)
        // 扫 .app 里的 *.bundle（SwiftPM 的 BydCarKey_BydCarKeyCrypto.bundle 就在这）
        let root = main.bundleURL
        if let kids = try? FileManager.default.contentsOfDirectory(
                at: root, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) {
            for k in kids where k.pathExtension == "bundle" {
                push(k)
                push(k.appendingPathComponent("Contents/Resources"))
            }
        }
        return out
    }

    public static func load(bundle: Bundle? = nil) throws -> WhiteBoxVM {
        let dirs = resourceDirectories(explicit: bundle)

        func read(_ name: String) throws -> Data {
            for d in dirs {
                let u = d.appendingPathComponent(name)
                if FileManager.default.fileExists(atPath: u.path),
                   let data = try? Data(contentsOf: u) {
                    return data
                }
            }
            throw LoadError.missingResource(name)
        }
        return try WhiteBoxVM(prog: try read("wb_prog.bin"),
                              index: try read("wb_index.bin"),
                              flat: try read("wb_flat.bin"),
                              meta: try read("wb_meta.bin"),
                              tables: try read("wb_tab.bin"),
                              keys: try read("wb_key.bin"),
                              ops: try read("wb_ops.txt"))
    }

    public init(prog progData: Data, index: Data, flat: Data, meta: Data,
                tables tabData: Data, keys keyData: Data,
                ops opsData: Data) throws {
        // ---- opcode 名表 ----
        let txt = String(decoding: opsData, as: UTF8.self)
        self.opNames = txt.split(separator: "\n").map(String.init)
            .filter { !$0.isEmpty }
        guard !opNames.isEmpty else {
            throw LoadError.badResource("wb_ops.txt", 0)
        }
        var m = [String: Int]()
        for (n, nm) in opNames.enumerated() { m[nm] = n }
        self.opId = m

        // ---- 地址索引 ----
        var ai = [UInt32]()
        ai.reserveCapacity(index.count / 4)
        var i = 0
        while i + 4 <= index.count {
            ai.append(UInt32(index[i]) | (UInt32(index[i + 1]) << 8)
                      | (UInt32(index[i + 2]) << 16)
                      | (UInt32(index[i + 3]) << 24))
            i += 4
        }
        self.addrIndex = ai
        self.prog = [UInt8](progData)
        self.count = ai.count

        // ---- 元信息 ----
        guard meta.count >= 24 else {
            throw LoadError.badResource("wb_meta.bin", meta.count)
        }
        func m32(_ o: Int) -> UInt32 {
            UInt32(meta[o]) | (UInt32(meta[o + 1]) << 8)
            | (UInt32(meta[o + 2]) << 16) | (UInt32(meta[o + 3]) << 24)
        }
        func m64(_ o: Int) -> UInt64 {
            var v: UInt64 = 0
            for k in 0..<8 { v |= UInt64(meta[o + k]) << (8 * k) }
            return v
        }
        let flatHi = Int(m32(0))
        self.guardCell = m32(4)
        self.guardValue = m64(8)
        guard flatHi > 0, flat.count >= flatHi else {
            throw LoadError.badResource("wb_flat.bin", flat.count)
        }
        self.image = [UInt8](flat.prefix(flatHi))

        // ---- 前置表 ----
        var t = [[UInt8]]()
        for k in 0..<6 {
            let s = k * 256
            guard s + 256 <= tabData.count else {
                throw LoadError.badResource("wb_tab.bin", tabData.count)
            }
            t.append([UInt8](tabData[s..<s + 256]))
        }
        self.tables = t

        // ---- 密钥 ----
        var kk = [[UInt8]]()
        for k in 0..<4 {
            let s = k * 180
            guard s + 180 <= keyData.count else {
                throw LoadError.badResource("wb_key.bin", keyData.count)
            }
            kk.append([UInt8](keyData[s..<s + 180]))
        }
        self.keys = kk
    }

    // MARK: - 前置表

    public enum Table: Int {
        case iv0 = 0, in0 = 1, out0 = 2, iv1 = 3, in1 = 4, out1 = 5
    }

    /// 把输入逐字节过一遍置换表。长度跟随 input。
    public func map(_ which: Table, _ input: [UInt8]) -> [UInt8] {
        let t = tables[which.rawValue]
        var out = [UInt8](repeating: 0, count: input.count)
        for i in 0..<input.count { out[i] = t[Int(input[i])] }
        return out
    }

    /// IV = 16 个零过 IV 表
    public func iv0() -> [UInt8] { map(.iv0, [UInt8](repeating: 0, count: 16)) }
    public func iv1() -> [UInt8] { map(.iv1, [UInt8](repeating: 0, count: 16)) }

    /// 第 i 把加密密钥 / 解密密钥（完整 180 字节 blob）
    public func encryptionKey(_ i: Int) -> [UInt8] { keys[i & 1] }
    public func decryptionKey(_ i: Int) -> [UInt8] { keys[2 + (i & 1)] }

    // MARK: - 原生调用

    /// 等价 `vmrun.enc`：返回 (ret, outlen, outBytes)
    public func nativeEncrypt(key: [UInt8], iv: [UInt8],
                              input: [UInt8],
                              capacity: Int? = nil) -> (Int, Int, [UInt8]) {
        native(key: key, iv: iv, input: input,
               entry: WhiteBoxVM.encryptEntry, capacity: capacity)
    }

    /// 等价 `vmrun.dec`
    ///
    /// ★ 返回的 `outlen` **不可信**，调用方必须固定取 16 字节。
    ///
    /// `wbsk_AES_cbc_decrypt` 写回 outlen 时用的不是本次输出字节数，
    /// 而是某个与输入内容相关的内部计数。实测（Unicorn 与自研 VM 双向确认）：
    ///
    ///     in=0e0f…1c1d  ret=0  ol=4   OUT[0:16]=daf2c7e24d79e965903c327e6454840c
    ///     in=696a…7778  ret=0  ol=6   OUT[0:16]=b8430584c3e0bad7f714fa31b4da3e0a
    ///     in=9a9b…a8a9  ret=0  ol=0   OUT[0:16]=df3b81b42a30376830fe461066c5c010
    ///
    /// OUT 缓冲里**始终是完整的 16 字节正确明文**，只有 outlen 错。
    /// 按 outlen 截断会把明文腰斩（表现为 "serviceTi00000000000" 这种半截数据）。
    /// 加密侧的 outlen 恒等于 ((n/16)+1)*16，是可信的，没有这个问题。
    public func nativeDecrypt(key: [UInt8], iv: [UInt8],
                              input: [UInt8],
                              capacity: Int? = nil) -> (Int, Int, [UInt8]) {
        native(key: key, iv: iv, input: input,
               entry: WhiteBoxVM.decryptEntry, capacity: capacity,
               forceOutLen: 16)
    }

    func native(key: [UInt8], iv: [UInt8], input: [UInt8],
                entry: UInt64, capacity: Int?,
                forceOutLen: Int? = nil) -> (Int, Int, [UInt8]) {
        let n = input.count
        let cap = capacity ?? (((n + 15) & ~15) + 16)

        let m = Machine(self)

        // ---- 按 vmrun.setup 的 JNI 约定布置内存 ----
        let inPtr = m.alloc(n + 16)
        m.fill(inPtr, n + 16, 0)
        m.put(inPtr, input)

        let outPtr = m.alloc(0x8000)
        m.fill(outPtr, 0x8000, 0xAA)

        let cellPtr = m.alloc(16)
        m.putU32(cellPtr, UInt32(truncatingIfNeeded: Int64(cap)))

        let keyPtr = m.alloc(max(key.count, 16))
        m.put(keyPtr, key)

        let ivLen = max(iv.count, 16)
        let ivPtr = m.alloc(ivLen)
        m.fill(ivPtr, ivLen, 0)
        m.put(ivPtr, iv)

        let sp = WhiteBoxVM.spInit
        m.putU64(sp, 1)
        m.putU64(sp + 8, 1)

        m.x[WhiteBoxVM.SP] = sp
        m.x[0] = inPtr
        m.x[1] = UInt64(n)
        m.x[2] = outPtr
        m.x[3] = cellPtr
        m.x[4] = ivPtr
        m.x[5] = UInt64(iv.count)
        m.x[6] = keyPtr
        m.x[7] = UInt64(key.count)

        let ret = m.run(entry: entry)
        let reported = Int(m.readU32(cellPtr))
        // 解密时 outlen 不可信，固定读 16 字节；加密时 outlen 可信。
        let outlen = forceOutLen ?? reported
        let out = (outlen > 0 && outlen <= 0x8000) ? m.get(outPtr, outlen) : []
        return (ret, outlen, out)
    }

    // MARK: - 指令名集合

    /// 加减族（享受 ADD/SUB 那套立即数/移位/扩展解释）
    static let addSubOps: Set<String> = [
        "ADD_IMM", "ADD_SH", "ADD_EXT", "ADDS_IMM", "ADDS_SH", "ADDS_EXT",
        "SUB_IMM", "SUB_SH", "SUB_EXT", "SUBS_IMM", "SUBS_SH", "SUBS_EXT",
    ]
    static let logicOps: Set<String> = [
        "AND_IMM", "ORR_IMM", "EOR_IMM", "ANDS_IMM", "ORRS_IMM",
        "AND_SH", "ORR_SH", "EOR_SH", "BIC_SH", "ANDS_SH", "ORRS_SH",
    ]
    static let shiftOps: Set<String> = [
        "LSL_I", "LSR_I", "ASR_I", "ROR_I", "LSL_R", "LSR_R", "ASR_R",
    ]

    // MARK: - 解释器

    /// 一次 native 调用的机器状态。
    /// 可写内存 = 镜像副本 + 堆 + 栈，放在同一块连续 buffer 里：
    /// 下标 0 ..< imgLen 是镜像，之后是堆，再之后是栈。
    final class Machine {
        let vm: WhiteBoxVM
        var x = [UInt64](repeating: 0, count: 33)
        var v = [[UInt8]](repeating: [UInt8](repeating: 0, count: 16),
                          count: 32)
        var N: UInt64 = 0
        var Z: UInt64 = 0
        var C: UInt64 = 0
        var V: UInt64 = 0

        private var pool: [UInt8]
        private let imgLen: Int
        private let heapOff: Int
        private let stackOff: Int
        private var heapTop: Int = 0x1000

        init(_ vm: WhiteBoxVM) {
            self.vm = vm
            self.imgLen = vm.image.count
            self.heapOff = imgLen
            self.stackOff = imgLen + WhiteBoxVM.heapSize
            let total = imgLen + WhiteBoxVM.heapSize + WhiteBoxVM.stackSize
            self.pool = [UInt8](repeating: 0, count: total)
            // 只拷一次镜像；堆栈区域已经是 0
            pool.withUnsafeMutableBufferPointer { dst in
                vm.image.withUnsafeBufferPointer { src in
                    guard let db = dst.baseAddress,
                          let sb = src.baseAddress else { return }
                    db.update(from: sb, count: imgLen)
                }
            }
        }

        // ---- 地址换算 ----

        @inline(__always)
        private func offset(of a: UInt64, _ n: Int) -> Int? {
            if a < UInt64(imgLen) {
                let o = Int(a)
                return (o + n <= imgLen) ? o : nil
            }
            let hb = WhiteBoxVM.heapBase
            if a >= hb && a &- hb < UInt64(WhiteBoxVM.heapSize)
                && (a &- hb) &+ UInt64(n) <= UInt64(WhiteBoxVM.heapSize) {
                return heapOff + Int(a - hb)
            }
            let sb = WhiteBoxVM.stackBase
            if a >= sb && a &- sb < UInt64(WhiteBoxVM.stackSize)
                && (a &- sb) &+ UInt64(n) <= UInt64(WhiteBoxVM.stackSize) {
                return stackOff + Int(a - sb)
            }
            return nil
        }

        func read(_ a: UInt64, _ n: Int) -> [UInt8] {
            guard n > 0 else { return [] }
            guard let o = offset(of: a, n) else {
                assertionFailure("RD oob 0x\(String(a, radix: 16)) +\(n)")
                return [UInt8](repeating: 0, count: n)
            }
            return Array(pool[o..<o + n])
        }

        func write(_ a: UInt64, _ bytes: [UInt8]) {
            let n = bytes.count
            guard n > 0 else { return }
            guard let o = offset(of: a, n) else {
                assertionFailure("WR oob 0x\(String(a, radix: 16)) +\(n)")
                return
            }
            for i in 0..<n { pool[o + i] = bytes[i] }
        }

        /// 无符号小端整块读
        @inline(__always)
        func u(_ a: UInt64, _ n: Int) -> UInt64 {
            guard let o = offset(of: a, n) else {
                assertionFailure("U oob 0x\(String(a, radix: 16)) +\(n)")
                return 0
            }
            var r: UInt64 = 0
            for i in 0..<min(n, 8) { r |= UInt64(pool[o + i]) << (8 * i) }
            return r
        }

        @inline(__always)
        func w(_ a: UInt64, _ n: Int, _ val: UInt64) {
            guard let o = offset(of: a, n) else {
                assertionFailure("W oob 0x\(String(a, radix: 16)) +\(n)")
                return
            }
            var vv = val
            for i in 0..<n {
                pool[o + i] = UInt8(truncatingIfNeeded: vv)
                vv >>= 8
            }
        }

        func put(_ a: UInt64, _ bytes: [UInt8]) { write(a, bytes) }
        func get(_ a: UInt64, _ n: Int) -> [UInt8] { read(a, n) }
        func fill(_ a: UInt64, _ n: Int, _ byte: UInt8) {
            guard let o = offset(of: a, n) else {
                assertionFailure("FILL oob 0x\(String(a, radix: 16)) +\(n)")
                return
            }
            for i in 0..<n { pool[o + i] = byte }
        }
        func putU32(_ a: UInt64, _ val: UInt32) { w(a, 4, UInt64(val)) }
        func readU32(_ a: UInt64) -> UInt32 {
            UInt32(truncatingIfNeeded: u(a, 4))
        }
        func putU64(_ a: UInt64, _ val: UInt64) { w(a, 8, val) }

        /// 等价 `Mem.alloc`：16 字节对齐，最小 16 字节
        func alloc(_ n: Int) -> UInt64 {
            let p = WhiteBoxVM.heapBase + UInt64(heapTop)
            heapTop = (heapTop + max(n, 16) + 15) & ~15
            return p
        }

        // ---- 位宽工具 ----

        @inline(__always)
        static func mask(_ bits: Int) -> UInt64 {
            bits >= 64 ? WhiteBoxVM.M64 : ((UInt64(1) << UInt64(bits)) - 1)
        }

        // ---- 标志 ----

        @inline(__always)
        func nz(_ r: UInt64, _ bits: Int) -> UInt64 {
            let m = Machine.mask(bits)
            let rv = r & m
            Z = rv == 0 ? 1 : 0
            N = (rv >> UInt64(bits - 1)) & 1
            return rv
        }

        @inline(__always)
        func addf(_ a: UInt64, _ b: UInt64, _ bits: Int,
                  _ carry: UInt64 = 0) -> UInt64 {
            let m = Machine.mask(bits)
            let sign: UInt64 = UInt64(1) << UInt64(bits - 1)
            let av = a & m
            let bv = b & m
            let s1 = av &+ bv
            let c1: UInt64 = (s1 < av) ? 1 : 0          // 64 位回绕即进位
            let s2 = s1 &+ carry
            let c2: UInt64 = (s2 < s1) ? 1 : 0
            let r = s2 & m
            Z = r == 0 ? 1 : 0
            N = (r >> UInt64(bits - 1)) & 1
            // bits<64 时不会回绕，用是否越过掩码判断；bits==64 用回绕
            C = bits >= 64 ? (c1 | c2) : ((s2 > m) ? 1 : 0)
            V = (((av ^ r) & (bv ^ r)) & sign) != 0 ? 1 : 0
            return r
        }

        @inline(__always)
        func subf(_ a: UInt64, _ b: UInt64, _ bits: Int,
                  _ carry: UInt64 = 1) -> UInt64 {
            let m = Machine.mask(bits)
            let sign: UInt64 = UInt64(1) << UInt64(bits - 1)
            let av = a & m
            let bv = b & m
            let borrow: UInt64 = (carry == 1) ? 0 : 1
            let r = av &- bv &- borrow & m
            Z = r == 0 ? 1 : 0
            N = (r >> UInt64(bits - 1)) & 1
            // Python 语义：无符号 a 减 b 减借位不产生借位 ⇒ C = 1
            C = (av > bv || (av == bv && borrow == 0)) ? 1 : 0
            V = (((av ^ bv) & (av ^ r)) & sign) != 0 ? 1 : 0
            return r
        }

        @inline(__always)
        func cond(_ c: Int) -> Bool {
            switch c {
            case 0:  return Z == 1                 // eq
            case 1:  return Z == 0                 // ne
            case 2:  return C == 1                 // cs / hs
            case 3:  return C == 0                 // cc / lo
            case 4:  return N == 1                 // mi
            case 5:  return N == 0                 // pl
            case 6:  return V == 1                 // vs
            case 7:  return V == 0                 // vc
            case 8:  return C == 1 && Z == 0       // hi
            case 9:  return C == 0 || Z == 1       // ls
            case 10: return N == V                 // ge
            case 11: return N != V                 // lt
            case 12: return Z == 0 && N == V       // gt
            case 13: return Z == 1 || N != V       // le
            default: return true                   // al / nv
            }
        }

        // ---- 寄存器 ----

        @inline(__always)
        func g(_ r: Int, _ bits: Int = 64) -> UInt64 {
            if r == WhiteBoxVM.ZR { return 0 }
            return x[r] & Machine.mask(bits)
        }

        @inline(__always)
        func s(_ r: Int, _ bits: Int = 64) -> Int64 {
            if r == WhiteBoxVM.ZR { return 0 }
            var val = x[r] & Machine.mask(bits)
            if (val >> UInt64(bits - 1)) & 1 == 1 {
                val = val &- (UInt64(1) << UInt64(bits))
            }
            return Int64(bitPattern: val)
        }

        /// 注意：bits < 64 时直接截断，不保留高半部分（与 wbvm.py L184 一致）
        @inline(__always)
        func st(_ r: Int, _ val: UInt64, _ bits: Int = 64) {
            if r == WhiteBoxVM.ZR { return }
            x[r] = val & Machine.mask(bits)
        }

        @inline(__always)
        func gv(_ r: Int, _ n: Int) -> UInt64 {
            let vv = v[r - WhiteBoxVM.V0]
            var val: UInt64 = 0
            for i in 0..<min(n, 16) { val |= UInt64(vv[i]) << (8 * i) }
            return val
        }

        @inline(__always)
        func sv(_ r: Int, _ val: UInt64, _ n: Int) {
            var vvv = val & (n >= 8 ? WhiteBoxVM.M64
                                    : ((UInt64(1) << UInt64(8 * n)) - 1))
            for i in 0..<min(n, 16) {
                v[r - WhiteBoxVM.V0][i] = UInt8(truncatingIfNeeded: vvv)
                vvv >>= 8
            }
        }

        // ---- 有效地址 ----

        /// disp 是符号扩展后的有符号位移（程序里存在 -56 / -16 / -1）
        @inline(__always)
        func ea(_ bn: Int, _ idxn: Int, _ disp: Int64, _ sh: UInt32) -> UInt64 {
            let base = (bn == WhiteBoxVM.SP) ? x[WhiteBoxVM.SP] : g(bn, 64)
            let dispU = UInt64(bitPattern: disp)
            if idxn == 0xff {
                return (base &+ dispU) & WhiteBoxVM.M64
            }
            let ext = Int((sh >> 8) & 0xFF)
            let extamt = UInt64((sh >> 16) & 0xFF)
            let shift = UInt64(sh & 0xFF)
            var iv: UInt64
            if ext == 0xff {
                iv = (g(idxn, 64) << (shift & 63)) & WhiteBoxVM.M64
            } else {
                iv = (WhiteBoxVM.extend(g(idxn, 64), ext) << (extamt & 63))
                    & WhiteBoxVM.M64
            }
            return (base &+ iv &+ dispU) & WhiteBoxVM.M64
        }

        // ---- 宿主函数 ----

        func host(_ sid: Int, _ addr: UInt64) {
            let name = vm.symName(sid)
            let A = (0..<8).map { x[$0] }
            switch name {
            case "malloc", "calloc":
                let n = name == "malloc" ? A[0] : A[0] &* A[1]
                let ni = max(Int(truncatingIfNeeded: n), 16)
                let p = alloc(ni)
                if name == "calloc" { fill(p, ni, 0) }
                x[0] = p
            case "free", "__cxa_finalize", "srandom":
                x[0] = 0
            case "memset":
                fill(A[0], Int(truncatingIfNeeded: A[2]),
                     UInt8(truncatingIfNeeded: A[1]))
                x[0] = A[0]
            case "memcpy":
                write(A[0], read(A[1], Int(truncatingIfNeeded: A[2])))
                x[0] = A[0]
            case "strcmp":
                var i: UInt64 = 0
                while true {
                    let xx = read(A[0] + i, 1)[0]
                    let yy = read(A[1] + i, 1)[0]
                    if xx != yy {
                        x[0] = (UInt64(xx) &- UInt64(yy)) & WhiteBoxVM.M64
                        return
                    }
                    if xx == 0 { x[0] = 0; return }
                    i += 1
                }
            case "strchr":
                let ch = UInt8(truncatingIfNeeded: A[1])
                var i: UInt64 = 0
                while true {
                    let c = read(A[0] + i, 1)[0]
                    if c == ch { x[0] = A[0] + i; return }
                    if c == 0 { x[0] = 0; return }
                    i += 1
                }
            case "strtoul":
                var i: UInt64 = 0
                var val: UInt64 = 0
                let base: UInt64 = A[2] == 0 ? 10 : A[2]
                while true {
                    let ch = read(A[0] + i, 1)[0]
                    var digit: UInt64 = .max
                    if ch >= 48 && ch <= 57 { digit = UInt64(ch - 48) }
                    else if ch >= 97 && ch <= 122 { digit = UInt64(ch - 87) }
                    else if ch >= 65 && ch <= 90 { digit = UInt64(ch - 55) }
                    if digit == .max || digit >= base { break }
                    val = val &* base &+ digit
                    i += 1
                }
                x[0] = val & WhiteBoxVM.M64
            case "random":
                x[0] = 123_456_789
            case "getpid":
                x[0] = 4242
            case "gettimeofday":
                w(A[0], 8, 1_758_800_000)
                w(A[0] + 8, 8, 0)
                x[0] = 0
            case "__android_log_print":
                x[0] = 0
            case "__stack_chk_fail":
                assertionFailure("stack_chk_fail @0x\(String(addr, radix: 16))")
            default:
                assertionFailure("host \(name) not implemented")
            }
        }

        // ---- 主循环 ----

        func run(entry: UInt64) -> Int {
            let names = vm.opNames
            let ids = vm.opId

            // 缺失的 opcode 分到一个不会命中的编号：opi 恒 < opNames.count，
            // 而哨兵编号从 0x4000 起。这样 case 分支互不重复也不会误吞。
            var sentinel = 0x4000
            func id(_ n: String) -> Int {
                if let v = ids[n] { return v }
                sentinel += 1
                return sentinel
            }

            let OP_NOP = id("NOP"), OP_HOST = id("HOST")
            let OP_B = id("B"), OP_BC = id("BC"), OP_BL = id("BL")
            let OP_RET = id("RET"), OP_BR = id("BR"), OP_BLR = id("BLR")
            let OP_CBZ = id("CBZ"), OP_CBNZ = id("CBNZ")
            let OP_TBNZ = id("TBNZ"), OP_TBZ = id("TBZ")
            let OP_ADR = id("ADR"), OP_ADRP = id("ADRP")
            let OP_MOVK = id("MOVK")
            let OP_MOV_IMM = id("MOV_IMM"), OP_MOV_REG = id("MOV_REG")
            let OP_MUL = id("MUL"), OP_MADD = id("MADD"), OP_MSUB = id("MSUB")
            let OP_SDIV = id("SDIV"), OP_UDIV = id("UDIV")
            let OP_UBFX = id("UBFX"), OP_SBFX = id("SBFX")
            let OP_UBFIZ = id("UBFIZ"), OP_SBFIZ = id("SBFIZ")
            let OP_EXT = id("EXT"), OP_CSEL = id("CSEL"), OP_CSET = id("CSET")
            let OP_CMP_IMM = id("CMP_IMM"), OP_CMP_REG = id("CMP_REG")
            let OP_TST = id("TST"), OP_DUP = id("DUP")
            let OP_LDP = id("LDP"), OP_STP = id("STP")
            let OP_FMOV = id("FMOV"), OP_FMOV_ZR = id("FMOV_ZR")
            let OP_USHR = id("USHR"), OP_SHL = id("SHL"), OP_SSHR = id("SSHR")
            let OP_UMOV = id("UMOV")

            // 名字族集合编译成 opcode 编号集合
            let addSubIds = Set(WhiteBoxVM.addSubOps.compactMap { ids[$0] })
            let logicIds = Set(WhiteBoxVM.logicOps.compactMap { ids[$0] })
            let shiftIds = Set(WhiteBoxVM.shiftOps.compactMap { ids[$0] })
            let loadIds = Set((1...8).compactMap { ids["LDR\($0)"] })
            let storeIds = Set([1, 2, 4, 8].compactMap { ids["STR\($0)"] })

            var pc = vm.indexOf(entry)
            guard pc >= 0 else {
                assertionFailure("entry 0x\(String(entry, radix: 16)) not found")
                return 0
            }
            var steps = 0
            let limit = 40_000_000

            while true {
                steps += 1
                if steps > limit {
                    assertionFailure("step limit")
                    return Int(truncatingIfNeeded: s(0, 32))
                }
                let o = pc * 12
                let opi = Int(vm.prog[o])
                let a = Int(vm.prog[o + 1])
                let b = Int(vm.prog[o + 2])
                let c = Int(vm.prog[o + 3])
                // d / e 都是无符号 32 位（与 wbvm.py 一致）
                let d = UInt32(vm.prog[o + 4]) | (UInt32(vm.prog[o + 5]) << 8)
                    | (UInt32(vm.prog[o + 6]) << 16)
                    | (UInt32(vm.prog[o + 7]) << 24)
                let e = UInt32(vm.prog[o + 8]) | (UInt32(vm.prog[o + 9]) << 8)
                    | (UInt32(vm.prog[o + 10]) << 16)
                    | (UInt32(vm.prog[o + 11]) << 24)
                let addr = UInt64(vm.addrIndex[pc])
                let nextPC = pc + 1
                let dU = UInt64(d)
                // 程序里确实存在负位移（stp …, #-16 / str w[x22, #-56]）
                let dS = Int64(Int32(bitPattern: d))
                // 立即数：先按 Int32 符号扩展，再按目标位宽掩码
                // （mov w20, #-1 的 d 在文件里是 0xFFFFFFFF）
                let dI = UInt64(bitPattern: dS)

                /// 跳到绝对地址；返回 false 表示停机
                @inline(__always)
                func go(_ target: UInt64) -> Bool {
                    let i = vm.indexOf(target)
                    if i < 0 { return false }
                    pc = i
                    return true
                }

                switch opi {
                case OP_NOP:
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                case OP_HOST:
                    host(a, addr)
                    // wbvm.py L337：x30 非零就跳回去，否则停机
                    if x[30] != 0 {
                        if !go(x[30]) {
                            return Int(truncatingIfNeeded: s(0, 32))
                        }
                    } else {
                        return Int(truncatingIfNeeded: s(0, 32))
                    }

                // ---------- 分支 ----------
                case OP_B:
                    if !go(dU) { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_BC:
                    if cond(a) {
                        if !go(dU) { return Int(truncatingIfNeeded: s(0, 32)) }
                    } else {
                        pc = nextPC
                        if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                    }
                case OP_BL:
                    x[30] = (addr &+ 4) & WhiteBoxVM.M64
                    if !go(dU) { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_RET:
                    if x[30] == 0 { return Int(truncatingIfNeeded: s(0, 32)) }
                    if !go(x[30]) { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_BR:
                    let t = g(a, 64)
                    if t == 0 { return Int(truncatingIfNeeded: s(0, 32)) }
                    if !go(t) { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_BLR:
                    x[30] = (addr &+ 4) & WhiteBoxVM.M64
                    let t = g(a, 64)
                    if t == 0 { return Int(truncatingIfNeeded: s(0, 32)) }
                    if !go(t) { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_CBZ, OP_CBNZ:
                    let val = g(a, b != 0 ? 64 : 32)
                    let take = (opi == OP_CBZ) ? (val == 0) : (val != 0)
                    if take {
                        if !go(dU) { return Int(truncatingIfNeeded: s(0, 32)) }
                    } else {
                        pc = nextPC
                        if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                    }
                case OP_TBNZ, OP_TBZ:
                    // 位索引在 e，宽度由 b 决定（wbvm.py L359）
                    let val = g(a, b != 0 ? 64 : 32)
                    let bit = (val >> UInt64(e & 0x3F)) & 1
                    let take = (opi == OP_TBNZ) ? (bit == 1) : (bit == 0)
                    if take {
                        if !go(dU) { return Int(truncatingIfNeeded: s(0, 32)) }
                    } else {
                        pc = nextPC
                        if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                    }

                // ---------- 地址 ----------
                case OP_ADR:
                    // 编译期已算成绝对地址
                    st(a, dU, 64)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_ADRP:
                    st(a, dS >= 0 ? (UInt64(dS) & ~0xFFF) : UInt64(bitPattern: dS), 64)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                // ---------- 加减 ----------
                case _ where addSubIds.contains(opi):
                    let nm = names[opi]
                    let parts = nm.split(separator: "_", maxSplits: 1)
                    let head = String(parts[0])
                    let tail = parts.count > 1 ? String(parts[1]) : ""
                    // 只有 ADDS_* / SUBS_* 置标志位
                    let setsf = (head == "ADDS" || head == "SUBS")
                    let isadd = head.hasPrefix("ADD")
                    let bits = (e >> 8) & 1 == 1 ? 64 : 32
                    let m = Machine.mask(bits)
                    let av = (b == WhiteBoxVM.SP) ? x[WhiteBoxVM.SP] : g(b, bits)
                    var rv: UInt64
                    if tail == "IMM" {
                        rv = dI & m
                    } else if tail == "SH" {
                        let sh = Int(d)
                        let amt = UInt64(e & 0xFF)
                        let src = g(c, bits)
                        switch sh {
                        case 0: rv = src
                        case 1: rv = (src << amt) & WhiteBoxVM.M64
                        case 2: rv = src >> amt
                        case 3:
                            rv = UInt64(bitPattern: s(c, bits) >> Int64(amt))
                        default:
                            rv = ((src >> amt)
                                  | (src << (UInt64(bits) &- amt)))
                                & WhiteBoxVM.M64
                        }
                        rv &= m
                    } else {
                        let ext = Int(d & 0xFF)
                        let amt = UInt64(e & 0xFF)
                        rv = (WhiteBoxVM.extend(g(c, 64), ext) << (amt & 63))
                            & WhiteBoxVM.M64
                        rv &= m
                    }
                    if setsf {
                        if isadd {
                            _ = addf(av & m, rv, bits)
                        } else {
                            _ = subf(av & m, rv, bits)
                        }
                    }
                    let res = isadd ? ((av &+ rv) & m) : ((av &- rv) & m)
                    if a == WhiteBoxVM.SP {
                        x[WhiteBoxVM.SP] = res & WhiteBoxVM.M64
                    } else {
                        st(a, res, bits)
                    }
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                // ---------- 逻辑 ----------
                case _ where logicIds.contains(opi):
                    let nm = names[opi]
                    let immForm = nm.hasSuffix("_IMM")
                    // IMM 形式用 e（非 0 即 64 位）选宽度；SH 形式用 (e>>8)&1
                    let bits = immForm ? (e != 0 ? 64 : 32)
                                       : ((e >> 8) & 1 == 1 ? 64 : 32)
                    let m = Machine.mask(bits)
                    let av = g(b, bits)
                    var rv: UInt64
                    if immForm {
                        rv = dI & m
                    } else {
                        rv = g(c, bits)
                        let amt = UInt64(e & 0xFF)
                        switch Int(d) {
                        case 0: break
                        case 1: rv = (rv << amt) & WhiteBoxVM.M64
                        case 2: rv = rv >> amt
                        case 3:
                            rv = UInt64(bitPattern: s(c, bits) >> Int64(amt))
                        default:
                            rv = ((rv >> amt)
                                  | (rv << (UInt64(bits) &- amt)))
                                & WhiteBoxVM.M64
                        }
                    }
                    let bare = nm.replacingOccurrences(of: "ANDS_", with: "AND_")
                        .replacingOccurrences(of: "ORRS_", with: "ORR_")
                    var res: UInt64
                    switch bare {
                    case "AND_IMM", "AND_SH": res = av & rv
                    case "ORR_IMM", "ORR_SH": res = av | rv
                    case "EOR_IMM", "EOR_SH": res = av ^ rv
                    case "BIC_SH": res = av & ~rv & m
                    default: res = av & rv
                    }
                    // wbvm.py L414/L429：置标志由 e 的 0x200 位决定
                    if (e & 0x200) != 0 { _ = nz(res, bits) }
                    st(a, res, bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                // ---------- 移位 ----------
                case _ where shiftIds.contains(opi):
                    let nm = names[opi]
                    let bits = e != 0 ? 64 : 32
                    let m = Machine.mask(bits)
                    let immForm = nm.hasSuffix("_I")
                    let amt = immForm ? (UInt64(d) % UInt64(bits))
                                      : (g(c, bits) % UInt64(bits))
                    var res: UInt64
                    if nm.hasPrefix("LSL") {
                        res = (g(b, bits) << amt) & m
                    } else if nm.hasPrefix("LSR") {
                        res = g(b, bits) >> amt
                    } else if nm.hasPrefix("ASR") {
                        res = UInt64(bitPattern: s(b, bits) >> Int64(amt)) & m
                    } else {
                        let av = g(b, bits)
                        res = ((av >> amt) | (av << (UInt64(bits) &- amt))) & m
                    }
                    st(a, res & m, bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                // ---------- 访存 ----------
                case _ where loadIds.contains(opi):
                    let nm = names[opi]
                    let wid = Int(nm.dropFirst(3)) ?? 4
                    let wb = (e >> 24) & 1 == 1
                    let signed = (e >> 25) & 1 == 1
                    let addr2 = ea(b, c, dS, e)
                    var raw = u(addr2, wid)
                    if signed {
                        let bits = 8 * wid
                        if ((raw >> UInt64(bits - 1)) & 1) == 1 {
                            raw = (raw &- (UInt64(1) << UInt64(bits)))
                                & WhiteBoxVM.M64
                        }
                    }
                    if a >= WhiteBoxVM.V0 {
                        // 载入向量寄存器：先清零再写低 wid 字节
                        for i in 0..<16 { v[a - WhiteBoxVM.V0][i] = 0 }
                        for i in 0..<wid {
                            v[a - WhiteBoxVM.V0][i] =
                                UInt8(truncatingIfNeeded: raw >> (8 * i))
                        }
                    } else if a == WhiteBoxVM.SP {
                        x[WhiteBoxVM.SP] = raw & WhiteBoxVM.M64
                    } else {
                        st(a, raw, wid >= 8 ? 64 : 32)
                    }
                    if wb {
                        x[b] = (x[b] &+ UInt64(bitPattern: dS)) & WhiteBoxVM.M64
                    }
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                case _ where storeIds.contains(opi):
                    let nm = names[opi]
                    let wid = Int(nm.dropFirst(3)) ?? 4
                    let wb = (e >> 24) & 1 == 1
                    let addr2 = ea(b, c, dS, e)
                    if a >= WhiteBoxVM.V0 {
                        w(addr2, wid, gv(a, wid))
                    } else if a == WhiteBoxVM.SP {
                        w(addr2, wid, x[WhiteBoxVM.SP])
                    } else {
                        // 宽度必须跟随指令后缀：str x9 是 64 位
                        w(addr2, wid, g(a, wid >= 8 ? 64 : 32))
                    }
                    if wb {
                        x[b] = (x[b] &+ UInt64(bitPattern: dS)) & WhiteBoxVM.M64
                    }
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                // ---------- 成对 ----------
                case OP_LDP, OP_STP:
                    let wid = Int(e & 0xFF)
                    let isfp = (e >> 8) & 1 == 1
                    let bn = c
                    let base = (bn == WhiteBoxVM.SP) ? x[WhiteBoxVM.SP] : g(bn, 64)
                    let ad = (base &+ UInt64(bitPattern: dS)) & WhiteBoxVM.M64
                    if opi == OP_LDP {
                        if isfp {
                            sv(a, u(ad, wid), wid)
                            sv(b, u(ad &+ UInt64(wid), wid), wid)
                        } else {
                            st(a, u(ad, wid), wid == 8 ? 64 : 32)
                            st(b, u(ad &+ UInt64(wid), wid),
                               wid == 8 ? 64 : 32)
                        }
                    } else {
                        if isfp {
                            w(ad, wid, gv(a, wid))
                            w(ad &+ UInt64(wid), wid, gv(b, wid))
                        } else {
                            w(ad, wid, g(a, wid == 8 ? 64 : 32))
                            w(ad &+ UInt64(wid), wid, g(b, wid == 8 ? 64 : 32))
                        }
                    }
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                // ---------- FP/NEON ----------
                case OP_FMOV:
                    // 宽度字段在 d，不在 e（wbvm.py L630）
                    let dw = Int(d & 0xFF)
                    let sw = Int((d >> 8) & 0xFF)
                    let dstV = a >= WhiteBoxVM.V0
                    let srcV = b >= WhiteBoxVM.V0
                    if dstV && !srcV {
                        sv(a, g(b, 8 * sw), dw)
                    } else if srcV && !dstV {
                        st(a, gv(b, dw), sw == 8 ? 64 : 32)
                    } else if dstV && srcV {
                        sv(a, gv(b, dw), dw)
                    } else {
                        assertionFailure("FMOV gp/gp @0x"
                                         + String(addr, radix: 16))
                    }
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                case OP_FMOV_ZR:
                    let wid = Int(d)
                    if a >= WhiteBoxVM.V0 {
                        sv(a, 0, wid)
                    } else {
                        st(a, 0, wid == 8 ? 64 : 32)
                    }
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                case OP_USHR, OP_SHL, OP_SSHR:
                    let amt = UInt64(d)
                    let src = gv(b, 8)
                    var outB = [UInt8](repeating: 0, count: 8)
                    for i in 0..<2 {
                        let e32 = UInt32(truncatingIfNeeded:
                                         src >> UInt64(32 * i))
                        var r: UInt32
                        if opi == OP_USHR {
                            r = amt >= 32 ? 0 : (e32 >> UInt32(amt))
                        } else if opi == OP_SHL {
                            r = amt >= 32 ? 0 : (e32 << UInt32(amt))
                        } else {
                            let sv32 = Int32(bitPattern: e32)
                            r = amt >= 32
                                ? (sv32 < 0 ? 0xFFFF_FFFF : 0)
                                : UInt32(bitPattern: sv32 >> Int32(amt))
                        }
                        for k in 0..<4 {
                            outB[4 * i + k] =
                                UInt8(truncatingIfNeeded: r >> (8 * k))
                        }
                    }
                    for i in 0..<8 { v[a - WhiteBoxVM.V0][i] = outB[i] }
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                case OP_UMOV:
                    let idx = UInt64(d)
                    let src = gv(b, 16)
                    st(a, (src >> (8 * idx)) & 0xFF, 32)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                case OP_MOVK:
                    let bits = (e >> 8) & 1 == 1 ? 64 : 32
                    let m = Machine.mask(bits)
                    let sh = UInt64(e & 0xFF)
                    let cur = g(a, bits) & ~(UInt64(0xFFFF) << sh) & m
                    st(a, cur | ((dI & 0xFFFF) << sh), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                // ---------- 乘除 ----------
                case OP_MUL:
                    let bits = e != 0 ? 64 : 32
                    st(a, g(b, bits) &* g(c, bits), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_MADD:
                    let bits = e != 0 ? 64 : 32
                    st(a, g(b, bits) &* g(c, bits) &+ g(Int(d), bits), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_MSUB:
                    let bits = e != 0 ? 64 : 32
                    st(a, g(Int(d), bits) &- g(b, bits) &* g(c, bits), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_SDIV:
                    let bits = e != 0 ? 64 : 32
                    let dv = s(c, bits)
                    let nv = s(b, bits)
                    st(a, dv == 0 ? 0 : UInt64(bitPattern: nv / dv), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_UDIV:
                    let bits = e != 0 ? 64 : 32
                    let dv = g(c, bits)
                    st(a, dv == 0 ? 0 : (g(b, bits) / dv), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                // ---------- 位域 ----------
                case OP_UBFX, OP_SBFX:
                    let bits = (e >> 8) & 1 == 1 ? 64 : 32
                    let lsb = UInt64(d)
                    let width = UInt64(e & 0xFF)
                    let wm: UInt64 = width >= 64
                        ? WhiteBoxVM.M64 : ((UInt64(1) << width) - 1)
                    var val = (g(b, bits) >> lsb) & wm
                    if opi == OP_SBFX && width > 0
                        && ((val >> (width - 1)) & 1) == 1 {
                        val = val &- (UInt64(1) << width)
                        val &= Machine.mask(bits)
                    }
                    st(a, val, bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_UBFIZ, OP_SBFIZ:
                    let bits = (e >> 8) & 1 == 1 ? 64 : 32
                    let lsb = UInt64(d)
                    let width = UInt64(e & 0xFF)
                    let wm: UInt64 = width >= 64
                        ? WhiteBoxVM.M64 : ((UInt64(1) << width) - 1)
                    let val = g(b, bits) & wm
                    st(a, val << lsb, bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_EXT:
                    let bits = e != 0 ? 64 : 32
                    if a != WhiteBoxVM.ZR {
                        st(a, WhiteBoxVM.extend(g(b, 64), Int(d)), bits)
                    }
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                // ---------- 条件 ----------
                case OP_CSEL:
                    let bits = e != 0 ? 64 : 32
                    st(a, cond(Int(d)) ? g(b, bits) : g(c, bits), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_CSET:
                    let bits = e != 0 ? 64 : 32
                    let m = Machine.mask(bits)
                    var cv: UInt64 = cond(Int(d)) ? 1 : 0
                    if b == 1 { cv = cv == 1 ? m : 0 }    // csetm 语义
                    st(a, cv, bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_CMP_IMM:
                    let bits = e != 0 ? 64 : 32
                    _ = subf(g(a, bits), dI & Machine.mask(bits), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_CMP_REG:
                    let bits = e != 0 ? 64 : 32
                    _ = subf(g(a, bits), g(b, bits), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_TST:
                    let bits = e != 0 ? 64 : 32
                    _ = nz(g(a, bits) & g(b, bits), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                // ---------- mov ----------
                case OP_MOV_IMM:
                    let bits = e != 0 ? 64 : 32
                    st(a, dI & Machine.mask(bits), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }
                case OP_MOV_REG:
                    let bits = e != 0 ? 64 : 32
                    st(a, g(b, bits), bits)
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                case OP_DUP:
                    pc = nextPC
                    if pc >= vm.count { return Int(truncatingIfNeeded: s(0, 32)) }

                default:
                    assertionFailure("未知 opcode \(opi) (\(names[opi])) @0x"
                                     + String(addr, radix: 16))
                    return Int(truncatingIfNeeded: s(0, 32))
                }
            }
        }
    }
}

// MARK: - 静态工具

extension WhiteBoxVM {

    /// ARM64 extend：kind 0..7 = uxtb/uxth/uxtw/uxtx/sxtb/sxth/sxtw/sxtx
    static func extend(_ val: UInt64, _ kind: Int) -> UInt64 {
        switch kind {
        case 0: return val & 0xFF                    // uxtb
        case 1: return val & 0xFFFF                  // uxth
        case 2: return val & M32                     // uxtw
        case 3: return val & M64                     // uxtx
        case 4:                                      // sxtb
            return UInt64(bitPattern: Int64(Int8(truncatingIfNeeded: val)))
        case 5:                                      // sxth
            return UInt64(bitPattern: Int64(Int16(truncatingIfNeeded: val)))
        case 6:                                      // sxtw
            return UInt64(bitPattern: Int64(Int32(truncatingIfNeeded: val)))
        default: return val & M64                    // sxtx
        }
    }

    /// HOST 符号名（与 wbc.SYMS 顺序一致）
    static let symNames: [String] = [
        "__android_log_print", "__cxa_finalize", "__stack_chk_fail", "calloc",
        "free", "getpid", "gettimeofday", "malloc", "memcpy", "memset",
        "random", "srandom", "strchr", "strcmp", "strtok", "strtoul",
    ]

    func symName(_ sid: Int) -> String {
        (sid >= 0 && sid < WhiteBoxVM.symNames.count)
            ? WhiteBoxVM.symNames[sid] : "?"
    }

    func indexOf(_ addr: UInt64) -> Int {
        let a = UInt32(truncatingIfNeeded: addr)
        var lo = 0
        var hi = addrIndex.count - 1
        while lo <= hi {
            let mid = (lo + hi) / 2
            let mv = addrIndex[mid]
            if mv == a { return mid }
            if mv < a { lo = mid + 1 } else { hi = mid - 1 }
        }
        return -1
    }
}
