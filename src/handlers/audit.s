// audit.s -- 审计查询处理器。
//
// 实现 AUDIT_HEAD、AUDIT_VERIFY 与 AUDIT_TAIL，读取并验证日志链或返回链头元数据。

.include "sys.inc"
.include "nezha.inc"

.text

// 处理 AUDIT_HEAD：返回当前审计链头序号与最新 entry_hash。
// 响应体包含 64 位审计序号和 32 字节链头哈希，不读取或修改审计文件内容。
.globl  _op_audit_head
.p2align 2
_op_audit_head:
    stp     x29, x30, [sp, #-16]!

    bl      _tlv_reset
    mov     w0, #TAG_AUDIT_SEQ
    adrp    x1, _g_audit_seq@PAGE
    add     x1, x1, _g_audit_seq@PAGEOFF
    ldr     x1, [x1]
    bl      _tlv_put_u64
    mov     w0, #TAG_AUDIT_HASH
    adrp    x1, _g_audit_head@PAGE
    add     x1, x1, _g_audit_head@PAGEOFF
    mov     x2, #32
    bl      _tlv_put
    mov     x0, #0

    ldp     x29, x30, [sp], #16
    ret

// 处理 AUDIT_VERIFY：重新映射审计文件并验证完整哈希链。
// 验证成功后返回记录总数、链头序号与链头哈希；验证失败或不一致时返回内部错误。
.globl  _op_audit_verify
.p2align 2
_op_audit_verify:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    sub     sp, sp, #48

    bl      _audit_map
    cmp     x0, #0
    b.lt    .Lavf_internal
    mov     x19, x0
    mov     x20, x1
    cbz     x19, .Lavf_empty
    mov     x0, x19
    mov     x1, x20
    mov     x2, sp
    add     x3, sp, #16
    bl      _audit_verify_data
    mov     x21, x0
    mov     x0, x19
    mov     x1, x20
    SYS     SYS_munmap
    cbnz    x21, .Lavf_internal
    ldr     x22, [sp, #0]
    b       .Lavf_build

.Lavf_empty:
    stp     xzr, xzr, [sp]
    stp     xzr, xzr, [sp, #16]
    stp     xzr, xzr, [sp, #32]
    mov     x22, #0

.Lavf_build:
    // 校验磁盘链头与内存记录的 _g_audit_seq / _g_audit_head 完全一致，防止外部截断绕过。
    adrp    x0, _g_audit_seq@PAGE
    add     x0, x0, _g_audit_seq@PAGEOFF
    ldr     x0, [x0]
    cmp     x22, x0
    b.ne    .Lavf_internal
    add     x0, sp, #16
    adrp    x1, _g_audit_head@PAGE
    add     x1, x1, _g_audit_head@PAGEOFF
    mov     x2, #32
    bl      _ct_equal
    cbz     x0, .Lavf_internal
    bl      _tlv_reset
    mov     w0, #TAG_COUNT
    mov     w1, w22
    bl      _tlv_put_u32
    mov     w0, #TAG_AUDIT_SEQ
    mov     x1, x22
    bl      _tlv_put_u64
    mov     w0, #TAG_AUDIT_HASH
    add     x1, sp, #16
    mov     x2, #32
    bl      _tlv_put
    mov     x0, #0
    b       .Lavf_ret

.Lavf_internal:
    mov     x0, #E_INTERNAL

.Lavf_ret:
    add     sp, sp, #48
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 处理 AUDIT_TAIL：按起始序号分页读取最多 32 条审计记录。
// 函数映射审计文件、定位起始记录并构造嵌套 TLV 响应，最后在返回前解除映射。
.globl  _op_audit_tail
.p2align 2
_op_audit_tail:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #288

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    mov     x2, #1
    ldr     w0, [x19, R_AUDIT_FROM_PRES]
    cbz     w0, .Ltail_from_ok
    ldr     x2, [x19, R_AUDIT_FROM]

.Ltail_from_ok:
    str     x2, [sp, #264]
    mov     x3, #16
    ldr     w0, [x19, R_COUNT_PRES]
    cbz     w0, .Ltail_want_ok
    ldr     w3, [x19, R_COUNT]
    cbz     w3, .Ltail_bad
    cmp     w3, #MAX_AUDIT_TAIL
    b.ls    .Ltail_want_ok
    mov     x3, #MAX_AUDIT_TAIL

.Ltail_want_ok:
    str     x3, [sp, #256]
    bl      _audit_map
    cmp     x0, #0
    b.lt    .Ltail_internal
    str     x0, [sp, #272]
    str     x1, [sp, #280]
    mov     x20, #0
    cbz     x0, .Ltail_mapped_empty
    ldr     x2, [sp, #264]
    ldr     x1, [sp, #280]
    bl      _audit_scan_seq
    mov     x21, x0

.Ltail_scan_loop:
    cbz     x21, .Ltail_scanned
    ldr     x0, [sp, #256]
    cmp     x20, x0
    b.hs    .Ltail_scanned
    ldr     x0, [sp, #272]
    ldr     x1, [sp, #280]
    add     x26, x0, x1
    cmp     x21, x26
    b.hs    .Ltail_scanned
    sub     x27, x26, x21
    cmp     x27, #AUD_HDR
    b.lo    .Ltail_scanned
    add     x0, x21, #AUD_NAMELEN
    bl      _be16_load
    mov     x22, x0
    cmp     x22, #MAX_NAME
    b.hi    .Ltail_scanned
    add     x0, x21, #AUD_WHOLEN
    bl      _be16_load
    cmp     x0, #120
    b.hi    .Ltail_scanned
    add     x23, x0, x22
    add     x23, x23, #AUD_HDR
    cmp     x23, x27
    b.hi    .Ltail_scanned
    add     x0, sp, x20, lsl #3
    str     x21, [x0]
    add     x20, x20, #1
    add     x21, x21, x23
    b       .Ltail_scan_loop

.Ltail_scanned:
    b       .Ltail_build

.Ltail_mapped_empty:
    mov     x20, #0

.Ltail_build:
    bl      _tlv_reset
    mov     w0, #TAG_COUNT
    mov     w1, w20
    bl      _tlv_put_u32
    mov     x24, #0

.Ltail_emit_loop:
    cmp     x24, x20
    b.hs    .Ltail_ok
    add     x0, sp, x24, lsl #3
    ldr     x21, [x0]
    bl      _tlv_open_record
    cmp     x0, #0
    b.lt    .Ltail_ok
    mov     x25, x0
    add     x0, x21, #AUD_SEQ
    bl      _be64_load
    mov     x1, x0
    mov     w0, #TAG_AUDIT_SEQ
    bl      _tlv_put_u64
    add     x0, x21, #AUD_TS
    bl      _be64_load
    mov     x1, x0
    mov     w0, #TAG_TIMESTAMP
    bl      _tlv_put_u64
    mov     w0, #TAG_OPCODE
    ldrb    w1, [x21, AUD_OP]
    bl      _tlv_put_u8
    mov     w0, #TAG_DECISION
    ldrb    w1, [x21, AUD_DEC]
    bl      _tlv_put_u8
    mov     w0, #TAG_REASON
    ldrb    w1, [x21, AUD_REASON]
    bl      _tlv_put_u16
    add     x0, x21, #AUD_VERNUM
    bl      _be32_load
    mov     w1, w0
    mov     w0, #TAG_VERSION
    bl      _tlv_put_u32
    add     x0, x21, #AUD_NAMELEN
    bl      _be16_load
    mov     x22, x0
    mov     w0, #TAG_NAME
    add     x1, x21, #AUD_HDR
    mov     x2, x22
    bl      _tlv_put
    add     x0, x21, #AUD_WHOLEN
    bl      _be16_load
    mov     x23, x0
    mov     w0, #TAG_WHO
    add     x1, x21, #AUD_HDR
    add     x1, x1, x22
    mov     x2, x23
    bl      _tlv_put
    mov     x0, x25
    bl      _tlv_close_record
    add     x24, x24, #1
    b       .Ltail_emit_loop

.Ltail_ok:
    ldr     x0, [sp, #272]
    cbz     x0, .Ltail_ok_free
    ldr     x1, [sp, #280]
    SYS     SYS_munmap

.Ltail_ok_free:
    mov     x0, #0
    b       .Ltail_ret

.Ltail_bad:
    mov     x0, #E_INVALID_ARG
    b       .Ltail_ret

.Ltail_internal:
    mov     x0, #E_INTERNAL

.Ltail_ret:
    add     sp, sp, #288
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret
