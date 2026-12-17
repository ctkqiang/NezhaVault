// log.s -- 追加式哈希链审计日志的构造、持久化与验证。
//
// 构造固定头加名称与主体载荷的审计记录，计算 SM3 链式哈希与 HMAC-SM3 标签。
// 追加写入在回复前完成，启动与 AUDIT_VERIFY 查询会重新验证整条哈希链。

.include "sys.inc"
.include "nezha.inc"

.text

// 从全局审计上下文构造一条完整审计记录并持久化追加到审计文件。
// 函数写入魔数、操作码、结论、原因、序号、服务器时间、请求编号、目标版本、
// 名称与主体，计算 entry_hash 与 HMAC-SM3 标签，执行单次写与 fsync
// 后才更新内存链头。
.globl  _audit_append
.p2align 2
_audit_append:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #640
    mov     x19, sp

    movz    w1, #0x414c
    movk    w1, #0x4e5a, lsl #16
    mov     x0, x19
    bl      _be32_store
    mov     w0, #1
    strb    w0, [x19, AUD_VER]
    adrp    x0, _g_audit_op@PAGE
    add     x0, x0, _g_audit_op@PAGEOFF
    ldr     w0, [x0]
    strb    w0, [x19, AUD_OP]
    adrp    x0, _g_audit_dec@PAGE
    add     x0, x0, _g_audit_dec@PAGEOFF
    ldr     w0, [x0]
    strb    w0, [x19, AUD_DEC]
    adrp    x0, _g_audit_reason@PAGE
    add     x0, x0, _g_audit_reason@PAGEOFF
    ldr     w0, [x0]
    strb    w0, [x19, AUD_REASON]
    adrp    x0, _g_audit_seq@PAGE
    add     x0, x0, _g_audit_seq@PAGEOFF
    ldr     x20, [x0]
    add     x20, x20, #1
    add     x0, x19, #AUD_SEQ
    mov     x1, x20
    bl      _be64_store
    bl      _now_sec
    mov     x1, x0
    add     x0, x19, #AUD_TS
    bl      _be64_store
    adrp    x0, _g_cur_reqid@PAGE
    add     x0, x0, _g_cur_reqid@PAGEOFF
    ldr     x21, [x0]
    add     x0, x19, #AUD_REQID
    mov     x1, x21
    bl      _be64_store
    adrp    x0, _g_audit_version@PAGE
    add     x0, x0, _g_audit_version@PAGEOFF
    ldr     w22, [x0]
    add     x0, x19, #AUD_VERNUM
    mov     w1, w22
    bl      _be32_store
    adrp    x0, _g_audit_name_len@PAGE
    add     x0, x0, _g_audit_name_len@PAGEOFF
    ldr     x23, [x0]
    cmp     x23, #MAX_NAME
    b.ls    .Laa_nl_ok
    mov     x23, #MAX_NAME

.Laa_nl_ok:
    adrp    x0, _g_who_len@PAGE
    add     x0, x0, _g_who_len@PAGEOFF
    ldr     x24, [x0]
    cmp     x24, #120
    b.ls    .Laa_wl_ok
    mov     x24, #120

.Laa_wl_ok:
    add     x0, x19, #AUD_NAMELEN
    mov     w1, w23
    bl      _be16_store
    add     x0, x19, #AUD_WHOLEN
    mov     w1, w24
    bl      _be16_store
    add     x0, x19, #AUD_PREV
    adrp    x1, _g_audit_head@PAGE
    add     x1, x1, _g_audit_head@PAGEOFF
    mov     x2, #32
    bl      _memcpy
    add     x0, x19, #AUD_HDR
    adrp    x1, _g_audit_name@PAGE
    add     x1, x1, _g_audit_name@PAGEOFF
    mov     x2, x23
    bl      _memcpy
    add     x0, x19, #AUD_HDR
    add     x0, x0, x23
    adrp    x1, _g_who@PAGE
    add     x1, x1, _g_who@PAGEOFF
    mov     x2, x24
    bl      _memcpy
    add     x25, x23, x24
    add     x25, x25, #AUD_HDR
    add     x26, sp, #512
    mov     x0, x26
    bl      _sm3_init
    mov     x0, x26
    mov     x1, x19
    mov     x2, #72
    bl      _sm3_update
    mov     x0, x26
    add     x1, x19, #AUD_HDR
    add     x2, x23, x24
    bl      _sm3_update
    mov     x0, x26
    add     x1, x19, #AUD_ENTRY
    bl      _sm3_final
    add     x0, x19, #AUD_MAC
    adrp    x1, _g_k_audit@PAGE
    add     x1, x1, _g_k_audit@PAGEOFF
    mov     x2, #32
    add     x3, x19, #AUD_ENTRY
    mov     x4, #32
    bl      _hmac_hash
    adrp    x0, _g_audit_fd@PAGE
    add     x0, x0, _g_audit_fd@PAGEOFF
    ldrsw   x27, [x0]
    cmp     x27, #0
    b.lt    .Laa_bad_fd
    mov     x0, x27
    mov     x1, #0
    mov     x2, #2
    SYS     SYS_lseek
    cmp     x0, #0
    b.lt    .Laa_fail
    mov     x28, x0
    mov     x0, x27
    mov     x1, x19
    mov     x2, x25
    bl      _write_all
    cbnz    x0, .Laa_fail_trunc

.Laa_fsync_retry:
    mov     x0, x27
    SYS     SYS_fsync
    cmp     x0, #-EINTR
    b.eq    .Laa_fsync_retry
    cmp     x0, #0
    b.lt    .Laa_fail_trunc
    adrp    x0, _g_audit_seq@PAGE
    add     x0, x0, _g_audit_seq@PAGEOFF
    str     x20, [x0]
    adrp    x0, _g_audit_head@PAGE
    add     x0, x0, _g_audit_head@PAGEOFF
    add     x1, x19, #AUD_ENTRY
    mov     x2, #32
    bl      _memcpy
    mov     x0, #0
    b       .Laa_ret

// 审计写入或 fsync 失败时回滚不完整尾部并保持序号与链头不变。
// 错误以负值返回给请求调度器，由调度器执行停机保护并禁止发送未审计回复。

.Laa_fail_trunc:
    mov     x26, x0
    mov     x0, x27
    mov     x1, x28
    SYS     SYS_ftruncate
    mov     x0, x26
    b       .Laa_fail

.Laa_bad_fd:
    mov     x0, #-EINVAL

.Laa_fail:

    cmp     x0, #0
    b.lt    .Laa_ret
    mov     x0, #-1

.Laa_ret:
    add     sp, sp, #640
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret

// 在内存缓冲区中逐条验证审计记录链。
// 检查魔数、版本、决策值、连续序号、记录长度边界、前驱哈希一致性、entry_hash
// 重算结果以及 HMAC-SM3 标签。
.globl  _audit_verify_data
.p2align 2
_audit_verify_data:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #192

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, #0
    mov     x24, #1
    add     x9, sp, #128
    stp     xzr, xzr, [x9]
    stp     xzr, xzr, [x9, #16]

// 逐条读取审计记录并验证序列字段。
// 解析名称与主体长度后比较前一条 entry_hash，再重算当前记录哈希并校验标签。

.Lavd_loop:
    cmp     x23, x20
    b.hs    .Lavd_done
    add     x25, x19, x23
    sub     x26, x20, x23
    cmp     x26, #AUD_HDR
    b.lo    .Lavd_bad
    ldr     w0, [x25]
    rev     w0, w0
    movz    w1, #0x414c
    movk    w1, #0x4e5a, lsl #16
    cmp     w0, w1
    b.ne    .Lavd_bad
    ldrb    w0, [x25, AUD_VER]
    cmp     w0, #1
    b.ne    .Lavd_bad
    ldrb    w0, [x25, AUD_DEC]
    cmp     w0, #1
    b.hi    .Lavd_bad
    ldrb    w1, [x25, AUD_REASON]
    cbnz    w0, .Lavd_dec_deny
    cbnz    w1, .Lavd_bad
    b       .Lavd_dec_ok

.Lavd_dec_deny:
    cbz     w1, .Lavd_bad

.Lavd_dec_ok:
    add     x0, x25, #AUD_SEQ
    bl      _be64_load
    cmp     x0, x24
    b.ne    .Lavd_bad
    add     x0, x25, #AUD_NAMELEN
    bl      _be16_load
    mov     x27, x0
    cmp     x27, #MAX_NAME
    b.hi    .Lavd_bad
    add     x0, x25, #AUD_WHOLEN
    bl      _be16_load
    mov     x28, x0
    cmp     x28, #120
    b.hi    .Lavd_bad
    add     x0, x27, x28
    add     x0, x0, #AUD_HDR
    cmp     x0, x26
    b.hi    .Lavd_bad

    add     x0, x25, #AUD_PREV
    add     x1, sp, #128
    mov     x2, #32
    bl      _ct_equal
    cbz     x0, .Lavd_bad

    mov     x0, sp
    bl      _sm3_init
    mov     x0, sp
    mov     x1, x25
    mov     x2, #72
    bl      _sm3_update
    mov     x0, sp
    add     x1, x25, #AUD_HDR
    add     x2, x27, x28
    bl      _sm3_update
    mov     x0, sp
    add     x1, sp, #160
    bl      _sm3_final
    add     x0, sp, #160
    add     x1, x25, #AUD_ENTRY
    mov     x2, #32
    bl      _ct_equal
    cbz     x0, .Lavd_bad
    adrp    x0, _g_k_audit@PAGE
    add     x0, x0, _g_k_audit@PAGEOFF
    mov     x1, #32
    add     x2, sp, #160
    mov     x3, #32
    add     x4, x25, #AUD_MAC
    bl      _hmac_verify
    cmp     x0, #1
    b.ne    .Lavd_bad
    add     x0, sp, #128
    add     x1, sp, #160
    mov     x2, #32
    bl      _memcpy
    add     x27, x27, x28
    add     x27, x27, #AUD_HDR
    add     x23, x23, x27
    add     x24, x24, #1
    b       .Lavd_loop

.Lavd_done:
    sub     x0, x24, #1
    cbz     x21, .Lavd_no_count
    str     x0, [x21]

.Lavd_no_count:
    cbz     x22, .Lavd_no_head
    mov     x0, x22
    add     x1, sp, #128
    mov     x2, #32
    bl      _memcpy

.Lavd_no_head:
    mov     x0, #0
    b       .Lavd_ret

.Lavd_bad:
    mov     x0, #-1

.Lavd_ret:
    add     sp, sp, #192
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret

// 以追加模式打开审计文件，并验证已有内容的完整链。
// 空文件直接认为链头为零序号与全零哈希；非空文件映射后调用验证函数，
// 再扫描记录长度统计序号并保留可追加的描述符。
.globl  _audit_open_verify
.p2align 2
_audit_open_verify:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    adrp    x0, _g_audit_path@PAGE
    add     x0, x0, _g_audit_path@PAGEOFF
    mov     x1, #(O_RDWR|O_CREAT|O_APPEND|O_NOFOLLOW)
    mov     x2, #0600
    SYS     SYS_open
    cmp     x0, #0
    b.lt    .Laov_bad
    mov     x19, x0
    mov     x0, x19
    mov     x1, #0600
    SYS     SYS_fchmod
    cmp     x0, #0
    b.lt    .Laov_close_bad
    mov     x0, x19
    mov     x1, #0
    mov     x2, #2
    SYS     SYS_lseek
    cmp     x0, #0
    b.lt    .Laov_close_bad
    mov     x20, x0
    cbz     x20, .Laov_empty
    mov     x0, #0
    mov     x1, x20
    mov     x2, #PROT_READ
    mov     x3, #MAP_PRIVATE
    mov     x4, x19
    mov     x5, #0
    SYS     SYS_mmap
    cmp     x0, #0
    b.lt    .Laov_close_bad
    mov     x21, x0
    sub     sp, sp, #16
    mov     x0, x21
    mov     x1, x20
    mov     x2, sp
    adrp    x3, _g_audit_head@PAGE
    add     x3, x3, _g_audit_head@PAGEOFF
    bl      _audit_verify_data
    mov     x22, x0
    ldr     x23, [sp]
    add     sp, sp, #16
    mov     x0, x21
    mov     x1, x20
    SYS     SYS_munmap
    cbnz    x22, .Laov_close_bad
    adrp    x0, _g_audit_seq@PAGE
    add     x0, x0, _g_audit_seq@PAGEOFF
    str     x23, [x0]
    b       .Laov_keep

.Laov_empty:
    adrp    x0, _g_audit_seq@PAGE
    add     x0, x0, _g_audit_seq@PAGEOFF
    str     xzr, [x0]
    adrp    x0, _g_audit_head@PAGE
    add     x0, x0, _g_audit_head@PAGEOFF
    mov     x1, #32
    bl      _secure_zero

.Laov_keep:
    adrp    x0, _g_audit_fd@PAGE
    add     x0, x0, _g_audit_fd@PAGEOFF
    str     w19, [x0]
    mov     x0, #0
    b       .Laov_ret

.Laov_close_bad:
    mov     x0, x19
    SYS     SYS_close

.Laov_bad:
    mov     x0, #-1

.Laov_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x23, x24, [sp, #32]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 通过当前审计描述符获取文件大小并以只读方式映射整个审计文件。
// 文件为空时返回空指针与零长度，其他错误返回负值供调用者转换为内部错误。
.globl  _audit_map
.p2align 2
_audit_map:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    adrp    x0, _g_audit_fd@PAGE
    add     x0, x0, _g_audit_fd@PAGEOFF
    ldrsw   x19, [x0]
    cmp     x19, #0
    b.lt    .Lam_bad
    mov     x0, x19
    mov     x1, #0
    mov     x2, #2
    SYS     SYS_lseek
    cmp     x0, #0
    b.lt    .Lam_bad
    mov     x20, x0
    cbz     x20, .Lam_empty
    mov     x0, #0
    mov     x1, x20
    mov     x2, #PROT_READ
    mov     x3, #MAP_PRIVATE
    mov     x4, x19
    mov     x5, #0
    SYS     SYS_mmap
    cmp     x0, #0
    b.lt    .Lam_bad
    mov     x1, x20
    b       .Lam_ret

.Lam_empty:
    mov     x0, #0
    mov     x1, #0
    b       .Lam_ret

.Lam_bad:
    mov     x0, #-1
    mov     x1, #0

.Lam_ret:
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 在已映射的审计文件中查找第一条序号大于等于指定起始序号的记录。
// 函数依据记录头中的名称长度与主体长度跳过前置记录，返回匹配记录指针或空指针。
.globl  _audit_scan_seq
.p2align 2
_audit_scan_seq:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    cbz     x19, .Lasq_none
    mov     x22, #0

.Lasq_loop:
    cmp     x22, x20
    b.hs    .Lasq_none
    sub     x0, x20, x22
    cmp     x0, #AUD_HDR
    b.lo    .Lasq_none
    add     x23, x19, x22
    add     x0, x23, #AUD_NAMELEN
    bl      _be16_load
    mov     x24, x0
    cmp     x24, #MAX_NAME
    b.hi    .Lasq_none
    add     x0, x23, #AUD_WHOLEN
    bl      _be16_load
    cmp     x0, #120
    b.hi    .Lasq_none
    add     x0, x0, x24
    add     x0, x0, #AUD_HDR
    sub     x1, x20, x22
    cmp     x0, x1
    b.hi    .Lasq_none
    mov     x24, x0
    add     x0, x23, #AUD_SEQ
    bl      _be64_load
    cmp     x0, x21
    b.hs    .Lasq_found
    add     x22, x22, x24
    b       .Lasq_loop

.Lasq_found:
    mov     x0, x23
    b       .Lasq_ret

.Lasq_none:
    mov     x0, #0

.Lasq_ret:
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret
