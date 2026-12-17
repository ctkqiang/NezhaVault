// linebuf.s -- 存储文本行缓冲、字段前缀与路径构造。
//
// 提供行缓冲追加、十六进制与十进制编码、状态字符串映射、
// 字段前缀构造及存储路径生成。

.include "sys.inc"
.include "nezha.inc"

.text

// 重置全局行缓冲区长度计数器与溢出标志。
// 随后所有行追加函数都会从缓冲区起始位置开始构造下一行 key=value 文本。
.globl  _line_reset
.p2align 2
_line_reset:
    adrp    x0, _g_line_len@PAGE
    add     x0, x0, _g_line_len@PAGEOFF
    str     xzr, [x0]
    adrp    x0, _g_line_err@PAGE
    add     x0, x0, _g_line_err@PAGEOFF
    str     wzr, [x0]
    ret

// 把任意字节片段追加到全局行缓冲区并推进长度计数。
// 若追加后将超过 16384 字节容量，则置位 _g_line_err 并放弃写入，防止 BSS 越界。
.globl  _line_add
.p2align 2
_line_add:
    adrp    x2, _g_line_len@PAGE
    add     x2, x2, _g_line_len@PAGEOFF
    ldr     x2, [x2]
    mov     x6, #16384
    cmp     x2, x6
    b.hi    .Lla_ovf
    sub     x6, x6, x2
    cmp     x1, x6
    b.hi    .Lla_ovf
    adrp    x3, _g_linebuf@PAGE
    add     x3, x3, _g_linebuf@PAGEOFF
    add     x3, x3, x2
    mov     x4, x1

.Lla_loop:
    cbz     x4, .Lla_done
    ldrb    w5, [x0], #1
    strb    w5, [x3], #1
    sub     x4, x4, #1
    b       .Lla_loop

.Lla_done:
    add     x2, x2, x1
    adrp    x0, _g_line_len@PAGE
    add     x0, x0, _g_line_len@PAGEOFF
    str     x2, [x0]
    ret

.Lla_ovf:
    adrp    x0, _g_line_err@PAGE
    add     x0, x0, _g_line_err@PAGEOFF
    mov     w1, #1
    str     w1, [x0]
    ret

// 向行缓冲区追加单个字节，超出 16384 字节时置位溢出标志。
// 主要用于换行符、等号及其他单字节分隔符的序列化。
.globl  _line_add_c
.p2align 2
_line_add_c:
    adrp    x1, _g_line_len@PAGE
    add     x1, x1, _g_line_len@PAGEOFF
    ldr     x2, [x1]
    cmp     x2, #16384
    b.hs    .Llac_ovf
    adrp    x3, _g_linebuf@PAGE
    add     x3, x3, _g_linebuf@PAGEOFF
    strb    w0, [x3, x2]
    add     x2, x2, #1
    str     x2, [x1]
    ret

.Llac_ovf:
    adrp    x0, _g_line_err@PAGE
    add     x0, x0, _g_line_err@PAGEOFF
    mov     w1, #1
    str     w1, [x0]
    ret

// 把 64 位无符号整数转换为十进制文本并追加到行缓冲区。
// 先检查至少保留 20 字节空闲空间，防止越界写入。
.globl  _line_add_dec
.p2align 2
_line_add_dec:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-32]!

    mov     x19, x0
    adrp    x0, _g_line_len@PAGE
    add     x0, x0, _g_line_len@PAGEOFF
    ldr     x20, [x0]
    mov     x1, #16364
    cmp     x20, x1
    b.hi    .Llad_ovf
    adrp    x1, _g_linebuf@PAGE
    add     x1, x1, _g_linebuf@PAGEOFF
    add     x0, x1, x20
    mov     x1, x19
    bl      _u64_to_dec
    add     x20, x20, x0
    adrp    x1, _g_line_len@PAGE
    add     x1, x1, _g_line_len@PAGEOFF
    str     x20, [x1]
    b       .Llad_ret

.Llad_ovf:
    adrp    x0, _g_line_err@PAGE
    add     x0, x0, _g_line_err@PAGEOFF
    mov     w1, #1
    str     w1, [x0]

.Llad_ret:
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 把二进制字节编码为小写十六进制并追加到行缓冲区。
// 编码前校验 2*len 不超过剩余缓冲区空间，越界则置位 _g_line_err。
.globl  _line_add_hex
.p2align 2
_line_add_hex:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-32]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x20, x1
    adrp    x0, _g_line_len@PAGE
    add     x0, x0, _g_line_len@PAGEOFF
    ldr     x21, [x0]
    mov     x1, #16384
    cmp     x21, x1
    b.hi    .Llah_ovf
    sub     x1, x1, x21
    lsr     x1, x1, #1
    cmp     x20, x1
    b.hi    .Llah_ovf
    adrp    x1, _g_linebuf@PAGE
    add     x1, x1, _g_linebuf@PAGEOFF
    add     x0, x1, x21
    mov     x1, x19
    mov     x2, x20
    bl      _hex_encode
    lsl     x20, x20, #1
    add     x21, x21, x20
    adrp    x0, _g_line_len@PAGE
    add     x0, x0, _g_line_len@PAGEOFF
    str     x21, [x0]
    b       .Llah_ret

.Llah_ovf:
    adrp    x0, _g_line_err@PAGE
    add     x0, x0, _g_line_err@PAGEOFF
    mov     w1, #1
    str     w1, [x0]

.Llah_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 把 32 位整数转换为 4 字节大端表示，再编码为 8 位十六进制追加到行缓冲区。
// 主要用于权限位等固定宽度数值字段的序列化。
.globl  _line_add_hex32
.p2align 2
_line_add_hex32:
    stp     x29, x30, [sp, #-16]!
    sub     sp, sp, #16

    rev     w2, w0
    str     w2, [sp]
    add     x0, sp, #4
    mov     x1, sp
    mov     x2, #4
    bl      _hex_encode
    add     x0, sp, #4
    mov     x1, #8
    bl      _line_add

    add     sp, sp, #16
    ldp     x29, x30, [sp], #16
    ret

// 向当前行追加换行符。
// 完成一行 key=value 记录后调用，随后可由行输出函数写入文件并更新摘要。
.globl  _line_nl
.p2align 2
_line_nl:
    stp     x29, x30, [sp, #-16]!

    mov     w0, #'\n'
    bl      _line_add_c

    ldp     x29, x30, [sp], #16
    ret

// 把当前行缓冲区写入文件描述符，并在提供 HMAC 上下文时同步更新摘要。
// 写入成功后返回 0，写入失败返回负 errno；meta.mac 行通过传入空上下文跳过摘要更新。
.globl  _line_emit
.p2align 2
_line_emit:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x20, x1
    adrp    x0, _g_line_err@PAGE
    add     x0, x0, _g_line_err@PAGEOFF
    ldr     w1, [x0]
    cbz     w1, .Lle_no_err
    mov     x0, #-EINVAL
    b       .Lle_ret

.Lle_no_err:
    adrp    x0, _g_line_len@PAGE
    add     x0, x0, _g_line_len@PAGEOFF
    ldr     x21, [x0]
    cmp     x19, #-1
    b.eq    .Lle_mem
    mov     x0, x19
    adrp    x1, _g_linebuf@PAGE
    add     x1, x1, _g_linebuf@PAGEOFF
    mov     x2, x21
    bl      _write_all
    cbnz    x0, .Lle_ret
    b       .Lle_hmac

.Lle_mem:
    adrp    x0, _g_stage_buf@PAGE
    add     x0, x0, _g_stage_buf@PAGEOFF
    ldr     x22, [x0]
    cbz     x22, .Lle_mem_err
    adrp    x0, _g_stage_len@PAGE
    add     x0, x0, _g_stage_len@PAGEOFF
    ldr     x2, [x0]
    adrp    x0, _g_stage_cap@PAGE
    add     x0, x0, _g_stage_cap@PAGEOFF
    ldr     x3, [x0]
    cmp     x2, x3
    b.hi    .Lle_mem_err
    sub     x3, x3, x2
    cmp     x21, x3
    b.hi    .Lle_mem_err
    add     x0, x22, x2
    adrp    x1, _g_linebuf@PAGE
    add     x1, x1, _g_linebuf@PAGEOFF
    mov     x2, x21
    bl      _memcpy
    adrp    x0, _g_stage_len@PAGE
    add     x0, x0, _g_stage_len@PAGEOFF
    ldr     x2, [x0]
    add     x2, x2, x21
    str     x2, [x0]

.Lle_hmac:
    cbz     x20, .Lle_ok
    mov     x0, x20
    adrp    x1, _g_linebuf@PAGE
    add     x1, x1, _g_linebuf@PAGEOFF
    mov     x2, x21
    bl      _hmac_update

.Lle_ok:
    mov     x0, #0
    b       .Lle_ret

.Lle_mem_err:
    mov     x0, #-EINVAL

.Lle_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 把版本状态数值映射为文本字符串并返回指针与长度。
// 用于序列化状态字段以及构造协议响应内容。
.globl  _state_str
.p2align 2
_state_str:
    cmp     w0, #ST_ACTIVE
    b.eq    .Lst_act
    cmp     w0, #ST_DEPRECATED
    b.eq    .Lst_dep
    cmp     w0, #ST_REVOKED
    b.eq    .Lst_rev
    adrp    x0, _s_destroyed@PAGE
    add     x0, x0, _s_destroyed@PAGEOFF
    mov     x1, #LEN_DESTROYED
    ret

.Lst_act:
    adrp    x0, _s_active@PAGE
    add     x0, x0, _s_active@PAGEOFF
    mov     x1, #LEN_ACTIVE
    ret

.Lst_dep:
    adrp    x0, _s_deprecated@PAGE
    add     x0, x0, _s_deprecated@PAGEOFF
    mov     x1, #LEN_DEPRECATED
    ret

.Lst_rev:
    adrp    x0, _s_revoked@PAGE
    add     x0, x0, _s_revoked@PAGEOFF
    mov     x1, #LEN_REVOKED
    ret

// 把能力类型数值映射为 dev 或 admin 文本。
// 返回的字符串指针与长度可直接交给行构造器或 TLV 输出函数。
.globl  _kind_str
.p2align 2
_kind_str:
    cmp     w0, #CAP_KIND_ADMIN
    b.eq    .Lks_admin
    adrp    x0, _s_dev@PAGE
    add     x0, x0, _s_dev@PAGEOFF
    mov     x1, #LEN_DEV
    ret

.Lks_admin:
    adrp    x0, _s_admin@PAGE
    add     x0, x0, _s_admin@PAGEOFF
    mov     x1, #LEN_ADMIN
    ret

// 把能力状态数值映射为 active 或 revoked 文本。
// 该文本用于能力记录序列化与持久化恢复。
.globl  _cap_state_str
.p2align 2
_cap_state_str:
    cmp     w0, #CAP_ST_REVOKED
    b.eq    .Lcs_rev
    adrp    x0, _s_active@PAGE
    add     x0, x0, _s_active@PAGEOFF
    mov     x1, #LEN_ACTIVE
    ret

.Lcs_rev:
    adrp    x0, _s_revoked@PAGE
    add     x0, x0, _s_revoked@PAGEOFF
    mov     x1, #LEN_REVOKED
    ret

// 构造秘密字段键前缀 secret.<name>.v<version><field>。
// 先重置行缓冲，再依次追加固定前缀、名称、版本号与字段名，供调用者继续追加值。
.globl  _store_prefix_secret
.p2align 2
_store_prefix_secret:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    mov     w21, w2
    mov     x22, x3
    mov     x23, x4
    bl      _line_reset
    adrp    x1, s_c_secret@PAGE
    add     x1, x1, s_c_secret@PAGEOFF
    mov     x0, x1
    mov     x1, #7
    bl      _line_add
    mov     x0, x19
    mov     x1, x20
    bl      _line_add
    adrp    x1, s_c_dotv@PAGE
    add     x1, x1, s_c_dotv@PAGEOFF
    mov     x0, x1
    mov     x1, #2
    bl      _line_add
    mov     x0, x21
    bl      _line_add_dec
    mov     x0, x22
    mov     x1, x23
    bl      _line_add

    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 构造能力字段键前缀 cap.<cap_id><field>。
// 能力编号从记录结构体中直接读取 16 字节 ASCII 十六进制文本。
.globl  _store_prefix_cap
.p2align 2
_store_prefix_cap:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    bl      _line_reset
    adrp    x1, s_c_cap@PAGE
    add     x1, x1, s_c_cap@PAGEOFF
    mov     x0, x1
    mov     x1, #4
    bl      _line_add
    add     x0, x19, CAP_ID
    mov     x1, #16
    bl      _line_add
    mov     x0, x20
    mov     x1, x21
    bl      _line_add

    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 把源路径与后缀拼接为新的以 NUL 结尾路径，并检查长度不超过 500 字节。
// 成功返回 0，长度超限返回 -1，用于生成临时存储与审计文件路径。
.globl  _path_with_suffix
.p2align 2
_path_with_suffix:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x20
    bl      _strlen
    mov     x23, x0
    cbz     x23, .Lps_bad
    cmp     x23, #511
    b.hi    .Lps_bad
    cmp     x22, #511
    b.hi    .Lps_bad
    add     x0, x23, x22
    cmp     x0, #511
    b.hi    .Lps_bad
    mov     x0, x19
    mov     x1, x20
    mov     x2, x23
    bl      _memcpy
    add     x0, x19, x23
    mov     x1, x21
    mov     x2, x22
    bl      _memcpy
    add     x0, x19, x23
    add     x0, x0, x22
    strb    wzr, [x0]
    mov     x0, #0
    b       .Lps_ret

.Lps_bad:
    mov     x0, #-1

.Lps_ret:
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 根据全局存储路径生成临时文件路径和审计日志路径。
// 临时路径追加 .tmp，审计路径追加 .audit，供序列化与审计模块直接使用。
.globl  _build_store_paths
.p2align 2
_build_store_paths:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp

    adrp    x0, _g_tmp_path@PAGE
    add     x0, x0, _g_tmp_path@PAGEOFF
    adrp    x1, _g_store_path@PAGE
    add     x1, x1, _g_store_path@PAGEOFF
    adrp    x2, s_suffix_tmp@PAGE
    add     x2, x2, s_suffix_tmp@PAGEOFF
    mov     x3, #4
    bl      _path_with_suffix
    cbnz    x0, .Lbsp_ret
    adrp    x0, _g_audit_path@PAGE
    add     x0, x0, _g_audit_path@PAGEOFF
    adrp    x1, _g_store_path@PAGE
    add     x1, x1, _g_store_path@PAGEOFF
    adrp    x2, s_suffix_audit@PAGE
    add     x2, x2, s_suffix_audit@PAGEOFF
    mov     x3, #6
    bl      _path_with_suffix

.Lbsp_ret:
    ldp     x29, x30, [sp], #16
    ret

// 存储行与前缀构造使用的固定字符串常量。
// 包括行分隔、能力/秘密前缀、临时与审计文件后缀等。

.section __TEXT,__const
.p2align 3

s_c_secret:     .ascii "secret."
s_c_dotv:       .ascii ".v"
s_c_cap:        .ascii "cap."
s_suffix_tmp:   .ascii ".tmp"
s_suffix_audit: .ascii ".audit"
