// util.s -- 内存复制、安全清零、十六进制与整数编码工具。
//
// 所有函数只依赖寄存器与栈空间，安全清零结束时执行内存屏障以避免敏感材料残留。

.include "sys.inc"
.include "nezha.inc"

.text

// 按字节复制内存块，优先使用 8 字节批量复制并在末尾处理剩余字节。
// 调用约定：x0 为目标地址，x1 为源地址，x2 为长度，返回原始目标地址。
.globl  _memcpy
.p2align 2
_memcpy:
    mov     x3, x0
    cbz     x2, .Lmc_done
    cmp     x2, #8
    b.lo    .Lmc_tail

.Lmc_loop8:
    ldr     x4, [x1], #8
    str     x4, [x0], #8
    sub     x2, x2, #8
    cmp     x2, #8
    b.hs    .Lmc_loop8

.Lmc_tail:
    cbz     x2, .Lmc_done

.Lmc_tail1:
    ldrb    w4, [x1], #1
    strb    w4, [x0], #1
    subs    x2, x2, #1
    b.ne    .Lmc_tail1

.Lmc_done:
    mov     x0, x3
    ret

// 支持源与目标区域重叠的内存搬移。
// 先判断区间重叠方向，必要时从尾部向前复制，避免覆盖尚未读取的数据。
.globl  _memmove
.p2align 2
_memmove:
    mov     x3, x0
    cmp     x0, x1
    b.lo    _memcpy
    b.eq    .Lmm_done
    sub     x4, x0, x1
    cmp     x4, x2
    b.hs    _memcpy

    add     x4, x0, x2
    add     x5, x1, x2
    cbz     x2, .Lmm_done

.Lmm_back:
    ldrb    w6, [x5, #-1]!
    strb    w6, [x4, #-1]!
    subs    x2, x2, #1
    b.ne    .Lmm_back

.Lmm_done:
    mov     x0, x3
    ret

// 显式安全清零：逐 8 字节循环写入零寄存器并处理尾部字节。
// 结束时执行 dmb ishst 内存屏障，防止敏感数据残留在密钥、明文或缓冲区中。
.globl  _secure_zero
.p2align 2
_secure_zero:
    cbz     x1, .Lsz_done
    cmp     x1, #8
    b.lo    .Lsz_tail

.Lsz_loop8:
    str     xzr, [x0], #8
    sub     x1, x1, #8
    cmp     x1, #8
    b.hs    .Lsz_loop8

.Lsz_tail:
    cbz     x1, .Lsz_done

.Lsz_tail1:
    strb    wzr, [x0], #1
    subs    x1, x1, #1
    b.ne    .Lsz_tail1

.Lsz_done:
    dmb     ishst
    ret

// 常量时间比较两个等长字节串。
// 逐字节异或并累计到结果寄存器，最后根据是否为零返回 1 或 0，避免基于时序的泄漏。
.globl  _ct_equal
.p2align 2
_ct_equal:
    mov     x3, #0

.Lct_loop:
    cbz     x2, .Lct_done
    ldrb    w4, [x0], #1
    ldrb    w5, [x1], #1
    eor     w4, w4, w5
    orr     x3, x3, x4
    sub     x2, x2, #1
    b       .Lct_loop

.Lct_done:
    cmp     x3, #0
    cset    x0, eq
    ret

// 计算以 NUL 结尾的 C 字符串长度，不包含结尾 NUL 字节。
// 返回值为字节长度，常用于路径、名称与状态字符串处理。
.globl  _strlen
.p2align 2
_strlen:
    mov     x1, x0

.Lsl_loop:
    ldrb    w2, [x1], #1
    cbnz    w2, .Lsl_loop
    sub     x0, x1, x0
    sub     x0, x0, #1
    ret

// 比较两个指定长度的字节串是否完全相等，返回 1 表示相等。
// 用于协议字段与固定关键字的精确匹配。
.globl  _str_eq_n
.p2align 2
_str_eq_n:
    cbz     x2, .Lseq_yes

.Lseq_loop:
    ldrb    w3, [x0], #1
    ldrb    w4, [x1], #1
    cmp     w3, w4
    b.ne    .Lseq_no
    subs    x2, x2, #1
    b.ne    .Lseq_loop

.Lseq_yes:
    mov     x0, #1
    ret

.Lseq_no:
    mov     x0, #0
    ret

// 从给定地址读取大端序 16 位整数并零扩展返回。
// 用于 TLV 标签、长度及审计名称长度字段的解析。
.globl  _be16_load
.p2align 2
_be16_load:
    ldrb    w1, [x0]
    ldrb    w2, [x0, #1]
    orr     w0, w2, w1, lsl #8
    ret

// 读取大端序 32 位整数，通过字节反转适配小端寄存器。
// 用于协议版本号、权限位与版本号的解析。
.globl  _be32_load
.p2align 2
_be32_load:
    ldr     w1, [x0]
    rev     w0, w1
    ret

// 读取大端序 64 位整数，用于协议与审计字段解析。
// 时间戳、请求编号与审计序号均通过该函数读取。
.globl  _be64_load
.p2align 2
_be64_load:
    ldr     x1, [x0]
    rev     x0, x1
    ret

// 把低 16 位整数按大端序写入给定地址。
// 响应构造器与审计写入器使用它生成网络字节序字段。
.globl  _be16_store
.p2align 2
_be16_store:
    rev16   w1, w1
    strh    w1, [x0]
    ret

// 把低 32 位整数按大端序写入给定地址。
// 用于头部长度、状态字段和 TLV 数值编码。
.globl  _be32_store
.p2align 2
_be32_store:
    rev     w1, w1
    str     w1, [x0]
    ret

// 把 64 位整数按大端序写入给定地址。
// 用于时间戳、请求编号与审计序号编码。
.globl  _be64_store
.p2align 2
_be64_store:
    rev     x1, x1
    str     x1, [x0]
    ret

// 把原始字节编码为小写十六进制字符串。
// 每字节拆成高低两个半字节，经十六进制字符表写入目标缓冲区。
.globl  _hex_encode
.p2align 2
_hex_encode:
    adrp    x3, _hexdigits@PAGE
    add     x3, x3, _hexdigits@PAGEOFF

.Lhe_loop:
    cbz     x2, .Lhe_done
    ldrb    w4, [x1], #1
    lsr     w5, w4, #4
    and     w6, w4, #0xf
    ldrb    w5, [x3, x5]
    ldrb    w6, [x3, x6]
    strb    w5, [x0], #1
    strb    w6, [x0], #1
    sub     x2, x2, #1
    b       .Lhe_loop

.Lhe_done:
    ret

// 把十六进制字符串解码为原始字节。
// 只接受偶数长度输入，同时兼容大小写字母，遇到非法字符返回 -1。
.globl  _hex_decode
.p2align 2
_hex_decode:
    tst     x2, #1
    b.ne    .Lhd_bad
    mov     x3, x2
    lsr     x2, x2, #1

.Lhd_loop:
    cbz     x2, .Lhd_ok
    ldrb    w4, [x1]
    ldrb    w5, [x1, #1]
    add     x1, x1, #2

    sub     w6, w4, #'0'
    cmp     w6, #9
    b.ls    .Lhd_a_ok
    orr     w6, w4, #0x20
    sub     w6, w6, #'a'
    cmp     w6, #5
    b.hi    .Lhd_bad
    add     w6, w6, #10

.Lhd_a_ok:
    sub     w7, w5, #'0'
    cmp     w7, #9
    b.ls    .Lhd_b_ok
    orr     w7, w5, #0x20
    sub     w7, w7, #'a'
    cmp     w7, #5
    b.hi    .Lhd_bad
    add     w7, w7, #10

.Lhd_b_ok:
    lsl     w6, w6, #4
    orr     w6, w6, w7
    strb    w6, [x0], #1
    sub     x2, x2, #1
    b       .Lhd_loop

.Lhd_ok:
    lsr     x0, x3, #1
    ret

.Lhd_bad:
    mov     x0, #-1
    ret

// 把无符号 64 位整数转换为十进制 ASCII 表示。
// 使用除法求余在栈上反向生成数字，再复制到目标缓冲区并返回字符数。
.globl  _u64_to_dec
.p2align 2
_u64_to_dec:
    sub     sp, sp, #32

    add     x2, sp, #24
    mov     x3, x1
    cbnz    x3, .Lud_loop
    mov     w4, #'0'
    strb    w4, [x2, #-1]!
    b       .Lud_copy

.Lud_loop:
    mov     x5, #10
    udiv    x6, x3, x5
    msub    x7, x6, x5, x3
    add     w7, w7, #'0'
    strb    w7, [x2, #-1]!
    mov     x3, x6
    cbnz    x3, .Lud_loop

.Lud_copy:
    add     x4, sp, #24
    sub     x4, x4, x2
    mov     x9, x4
    mov     x5, x0

.Lud_cp:
    cbz     x4, .Lud_done
    ldrb    w6, [x2], #1
    strb    w6, [x5], #1
    sub     x4, x4, #1
    b       .Lud_cp

.Lud_done:
    mov     x0, x9

    add     sp, sp, #32
    ret

// 解析十进制字符串为无符号 64 位整数。
// 逐位检查数字范围并使用高位乘法检测溢出，成功写入输出指针并返回 0，失败返回 -1。
.globl  _dec_to_u64
.p2align 2
_dec_to_u64:
    cbz     x1, .Ldt_bad
    cmp     x1, #20
    b.hi    .Ldt_bad
    mov     x3, #0

.Ldt_loop:
    cbz     x1, .Ldt_ok
    ldrb    w4, [x0], #1
    sub     w4, w4, #'0'
    cmp     w4, #9
    b.hi    .Ldt_bad
    mov     x5, #10
    mul     x6, x3, x5
    umulh   x7, x3, x5
    cbnz    x7, .Ldt_bad
    adds    x6, x6, x4
    b.cs    .Ldt_bad
    mov     x3, x6
    sub     x1, x1, #1
    b       .Ldt_loop

.Ldt_ok:
    str     x3, [x2]
    mov     x0, #0
    ret

.Ldt_bad:
    mov     x0, #-1
    ret

// 调用 gettimeofday 获取当前 Unix 秒级时间戳并返回。
// Darwin AArch64 的 SYS_gettimeofday 接收三个参数 (tp, tzp, mach_abs_time)，
// 必须把 x2 置零，避免内核向无关地址执行 copyout 写入或返回 EFAULT。
.globl  _now_sec
.p2align 2
_now_sec:
    sub     sp, sp, #16
    stp     xzr, xzr, [sp]

    mov     x0, sp
    mov     x1, #0
    mov     x2, #0
    SYS     SYS_gettimeofday
    cmp     x0, #0
    b.lt    .Lns_err

    ldr     x0, [sp]
    add     sp, sp, #16
    ret

.Lns_err:
    mov     x0, #0
    add     sp, sp, #16
    ret

// 循环调用 write 系统调用直到缓冲区全部写完。
// 遇到 EINTR 自动重试；成功返回 0，失败返回负 errno，供审计与存储路径判断错误。
.globl  _write_all
.p2align 2
_write_all:
    stp     x19, x20, [sp, #-32]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2

.Lwa_loop:
    cbz     x21, .Lwa_ok
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    SYS     SYS_write
    cmp     x0, #0
    b.le    .Lwa_err
    add     x20, x20, x0
    sub     x21, x21, x0
    b       .Lwa_loop

.Lwa_err:
    cmp     x0, #-EINTR
    b.eq    .Lwa_loop
    cbnz    x0, .Lwa_ret
    mov     x0, #-EIO
    b       .Lwa_ret

.Lwa_ok:
    mov     x0, #0

.Lwa_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret

// 从指定文件描述符逐字节读取一行口令或配置。
// 读取到换行或 EOF 即停止，不把换行写入缓冲区，自动剥离末尾 \r；
// 若输入超出最大长度则返回 -EINVAL 并清零已读字节，系统调用失败亦清零后返回负 errno。
.globl  _read_line
.p2align 2
_read_line:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    sub     sp, sp, #16

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, #0

.Lrl_loop:
    mov     x0, x19
    mov     x1, sp
    mov     x2, #1
    SYS     SYS_read
    cmp     x0, #0
    b.lt    .Lrl_err
    b.eq    .Lrl_done
    ldrb    w4, [sp]
    cmp     w4, #'\n'
    b.eq    .Lrl_done
    cmp     x22, x21
    b.hs    .Lrl_overlong
    strb    w4, [x20, x22]
    add     x22, x22, #1
    b       .Lrl_loop

.Lrl_overlong:
    mov     x0, x20
    mov     x1, x22
    bl      _secure_zero
    strb    wzr, [sp]
    mov     x0, #-EINVAL
    b       .Lrl_ret

.Lrl_err:
    cmp     x0, #-EINTR
    b.eq    .Lrl_loop
    mov     x21, x0
    mov     x0, x20
    mov     x1, x22
    bl      _secure_zero
    strb    wzr, [sp]
    mov     x0, x21
    b       .Lrl_ret

.Lrl_done:
    strb    wzr, [sp]
    cbz     x22, .Lrl_out
    sub     x4, x22, #1
    ldrb    w5, [x20, x4]
    cmp     w5, #'\r'
    b.ne    .Lrl_out
    strb    wzr, [x20, x4]
    mov     x22, x4

.Lrl_out:
    mov     x0, x22

.Lrl_ret:
    add     sp, sp, #16
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 校验标识符字节串：长度位于指定范围，且只包含小写字母、数字、下划线或连字符。
// 秘密名、能力前缀、开发者标识与仓库标识都使用此规则。
.globl  _valid_ident
.p2align 2
_valid_ident:
    cmp     x1, x2
    b.lo    .Lvi_no
    cmp     x1, x3
    b.hi    .Lvi_no

.Lvi_loop:
    cbz     x1, .Lvi_yes
    ldrb    w4, [x0], #1
    sub     w5, w4, #'a'
    cmp     w5, #25
    b.ls    .Lvi_ok
    sub     w5, w4, #'0'
    cmp     w5, #9
    b.ls    .Lvi_ok
    cmp     w4, #'_'
    b.eq    .Lvi_ok
    cmp     w4, #'-'
    b.eq    .Lvi_ok
    b       .Lvi_no

.Lvi_ok:
    sub     x1, x1, #1
    b       .Lvi_loop

.Lvi_yes:
    mov     x0, #1
    ret

.Lvi_no:
    mov     x0, #0
    ret

// 校验能力编号是否为 16 位小写十六进制字符。
// 该规则保证能力编号可以安全地作为文件名后缀、审计字段和协议字节串。
.globl  _valid_capid
.p2align 2
_valid_capid:
    cmp     x1, #16
    b.ne    .Lci_no

.Lci_loop:
    cbz     x1, .Lci_yes
    ldrb    w4, [x0], #1
    sub     w5, w4, #'0'
    cmp     w5, #9
    b.ls    .Lci_ok
    sub     w5, w4, #'a'
    cmp     w5, #5
    b.hi    .Lci_no

.Lci_ok:
    sub     x1, x1, #1
    b       .Lci_loop

.Lci_yes:
    mov     x0, #1
    ret

.Lci_no:
    mov     x0, #0
    ret

// 持久化落盘同步：在 macOS 上优先调用 fcntl(fd, F_FULLFSYNC) 确保数据刷入持久介质，
// 遇到 EINTR 自动重试；若底层文件系统不支持 F_FULLFSYNC 则回退至 SYS_fsync。
// 成功返回 0，失败返回负 errno。
.globl  _fsync_durable
.p2align 2
_fsync_durable:
    stp     x19, x20, [sp, #-16]!
    mov     x19, x0

.Lfd_full:
    mov     x0, x19
    mov     x1, #F_FULLFSYNC
    mov     x2, #0
    SYS     SYS_fcntl
    cmp     x0, #-EINTR
    b.eq    .Lfd_full
    cmp     x0, #0
    b.ge    .Lfd_ok

.Lfd_fallback:
    mov     x0, x19
    SYS     SYS_fsync
    cmp     x0, #-EINTR
    b.eq    .Lfd_fallback
    cmp     x0, #0
    b.lt    .Lfd_ret

.Lfd_ok:
    mov     x0, #0

.Lfd_ret:
    ldp     x19, x20, [sp], #16
    ret

// 同步路径所在父目录的文件系统元数据（在 rename 之后保证目录项抗掉电）。
// 提取最后一个 '/' 之前的前缀（无 '/' 时使用 "."），以只读方式打开并调用 _fsync_durable。
.globl  _fsync_parent_dir
.p2align 2
_fsync_parent_dir:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-32]!
    sub     sp, sp, #528

    mov     x19, x0
    bl      _strlen
    cmp     x0, #511
    b.hi    .Lfpd_done
    mov     x20, x0
    mov     x1, x0

.Lfpd_scan:
    cbz     x1, .Lfpd_dot
    sub     x1, x1, #1
    ldrb    w2, [x19, x1]
    cmp     w2, #'/'
    b.ne    .Lfpd_scan
    cbz     x1, .Lfpd_root
    mov     x20, x1
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      _memcpy
    strb    wzr, [sp, x20]
    b       .Lfpd_open

.Lfpd_root:
    mov     w2, #'/'
    strb    w2, [sp]
    strb    wzr, [sp, #1]
    b       .Lfpd_open

.Lfpd_dot:
    mov     w2, #'.'
    strb    w2, [sp]
    strb    wzr, [sp, #1]

.Lfpd_open:
    mov     x0, sp
    mov     x1, #O_RDONLY
    mov     x2, #0
    SYS     SYS_open
    cmp     x0, #0
    b.lt    .Lfpd_done
    mov     x19, x0
    bl      _fsync_durable
    mov     x0, x19
    SYS     SYS_close

.Lfpd_done:
    mov     x0, #0
    add     sp, sp, #528
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

.section __TEXT,__const
.p2align 3

.globl  _hexdigits
_hexdigits: .ascii "0123456789abcdef"
