// tlv.s -- TLV 响应构造与请求字段解析。
//
// 提供标签长度值写入、嵌套记录开闭以及请求字段解析与校验。

.include "sys.inc"
.include "nezha.inc"

.text

// 重置响应 TLV 缓冲区长度与溢出标记。
// 每个请求开始时调用，确保新响应体从缓冲区起始位置写入并清除旧的溢出状态。
.globl  _tlv_reset
.p2align 2
_tlv_reset:
    adrp    x0, _g_resp_len@PAGE
    add     x0, x0, _g_resp_len@PAGEOFF
    str     xzr, [x0]
    adrp    x0, _g_tlv_err@PAGE
    add     x0, x0, _g_tlv_err@PAGEOFF
    str     wzr, [x0]
    ret

// 把标签、长度和值编码为一个 TLV 并追加到响应缓冲区。
// 检查长度是否超出 16 位以及缓冲区是否超出最大帧长度，失败时设置全局溢出标记并返回
// -1。
.globl  _tlv_put
.p2align 2
_tlv_put:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     w4, #65535
    cmp     x21, x4
    b.hi    .Ltp_bad
    adrp    x0, _g_resp_len@PAGE
    add     x0, x0, _g_resp_len@PAGEOFF
    ldr     x22, [x0]
    add     x2, x21, #4
    add     x2, x2, x22
    mov     x4, #(MAX_FRAME - RESP_HDR)
    cmp     x2, x4
    b.hi    .Ltp_bad
    adrp    x3, _g_resp_body@PAGE
    add     x3, x3, _g_resp_body@PAGEOFF
    add     x3, x3, x22
    rev16   w4, w19
    strh    w4, [x3]
    rev16   w4, w21
    strh    w4, [x3, #2]
    mov     x0, x3
    add     x0, x0, #4
    mov     x1, x20
    mov     x2, x21
    bl      _memcpy
    add     x22, x22, x21
    add     x22, x22, #4
    adrp    x0, _g_resp_len@PAGE
    add     x0, x0, _g_resp_len@PAGEOFF
    str     x22, [x0]
    mov     x0, #0
    b       .Ltp_ret

.Ltp_bad:
    adrp    x0, _g_tlv_err@PAGE
    add     x0, x0, _g_tlv_err@PAGEOFF
    mov     w1, #1
    str     w1, [x0]
    mov     x0, #-1

.Ltp_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 把 1 字节值包装为 TLV 并追加到响应体。
// 用于状态、能力类型、协议版本与审计字段等单字节标签。
.globl  _tlv_put_u8
.p2align 2
_tlv_put_u8:
    stp     x29, x30, [sp, #-16]!
    sub     sp, sp, #16

    strb    w1, [sp]
    mov     x1, sp
    mov     x2, #1
    bl      _tlv_put

    add     sp, sp, #16
    ldp     x29, x30, [sp], #16
    ret

// 把 16 位值按大端编码后包装为 TLV。
// 用于错误原因和审计原因等 16 位标签。
.globl  _tlv_put_u16
.p2align 2
_tlv_put_u16:
    stp     x29, x30, [sp, #-16]!
    sub     sp, sp, #16

    rev16   w2, w1
    strh    w2, [sp]
    mov     x1, sp
    mov     x2, #2
    bl      _tlv_put

    add     sp, sp, #16
    ldp     x29, x30, [sp], #16
    ret

// 把 32 位值按大端编码后包装为 TLV。
// 用于版本号、权限位、计数和最大帧等标签。
.globl  _tlv_put_u32
.p2align 2
_tlv_put_u32:
    stp     x29, x30, [sp, #-16]!
    sub     sp, sp, #16

    rev     w2, w1
    str     w2, [sp]
    mov     x1, sp
    mov     x2, #4
    bl      _tlv_put

    add     sp, sp, #16
    ldp     x29, x30, [sp], #16
    ret

// 把 64 位值按大端编码后包装为 TLV。
// 用于时间戳、能力有效期、审计序号和哈希请求号等标签。
.globl  _tlv_put_u64
.p2align 2
_tlv_put_u64:
    stp     x29, x30, [sp, #-16]!
    sub     sp, sp, #16

    rev     x2, x1
    str     x2, [sp]
    mov     x1, sp
    mov     x2, #8
    bl      _tlv_put

    add     sp, sp, #16
    ldp     x29, x30, [sp], #16
    ret

// 在响应缓冲区中预留 4 字节嵌套 TLV 头部并返回其偏移。
// 后续写入的子 TLV 构成长度由关闭函数回填，用于检查和审计记录等复合响应项。
.globl  _tlv_open_record
.p2align 2
_tlv_open_record:
    adrp    x1, _g_resp_len@PAGE
    add     x1, x1, _g_resp_len@PAGEOFF
    ldr     x0, [x1]
    add     x2, x0, #4
    mov     x4, #(MAX_FRAME - RESP_HDR)
    cmp     x2, x4
    b.hi    .Ltor_bad
    adrp    x3, _g_resp_body@PAGE
    add     x3, x3, _g_resp_body@PAGEOFF
    str     wzr, [x3, x0]
    str     x2, [x1]
    ret

.Ltor_bad:
    adrp    x1, _g_tlv_err@PAGE
    add     x1, x1, _g_tlv_err@PAGEOFF
    mov     w2, #1
    str     w2, [x1]
    mov     x0, #-1
    ret

// 根据之前记录的偏移计算嵌套记录长度并写入 RECORD 标签与长度字段。
// 拒绝非法偏移或长度越界，失败时置位 _g_tlv_err 并返回 -1。
.globl  _tlv_close_record
.p2align 2
_tlv_close_record:
    cmp     x0, #0
    b.lt    .Ltcr_bad
    adrp    x1, _g_resp_len@PAGE
    add     x1, x1, _g_resp_len@PAGEOFF
    ldr     x1, [x1]
    add     x3, x0, #4
    cmp     x1, x3
    b.lo    .Ltcr_bad
    sub     x2, x1, x3
    mov     w4, #65535
    cmp     x2, x4
    b.hi    .Ltcr_bad
    adrp    x3, _g_resp_body@PAGE
    add     x3, x3, _g_resp_body@PAGEOFF
    add     x3, x3, x0
    mov     w4, #TAG_RECORD
    rev16   w4, w4
    strh    w4, [x3]
    rev16   w4, w2
    strh    w4, [x3, #2]
    mov     x0, #0
    ret

.Ltcr_bad:
    adrp    x1, _g_tlv_err@PAGE
    add     x1, x1, _g_tlv_err@PAGEOFF
    mov     w2, #1
    str     w2, [x1]
    mov     x0, #-1
    ret

// 把请求 TLV 字节流解析到请求暂存结构。
// 函数校验剩余长度、拒绝重复已知标签、跳过未知标签，并分别验证名称、值、版本、
// 开发者标识、权限、过期时间、前缀、能力编号、审计序号与计数字段。
.globl  _parse_tlvs
.p2align 2
_parse_tlvs:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x0, x21
    mov     x1, #R_SIZE
    bl      _secure_zero

.Lptl_loop:
    cbz     x20, .Lptl_ok
    cmp     x20, #4
    b.lo    .Lptl_bad
    mov     x0, x19
    bl      _be16_load
    mov     x24, x0
    add     x0, x19, #2
    bl      _be16_load
    mov     x23, x0
    add     x19, x19, #4
    sub     x20, x20, #4
    cmp     x23, x20
    b.hi    .Lptl_bad
    mov     x22, x19
    add     x19, x19, x23
    sub     x20, x20, x23
    cmp     x24, #TAG_NAME
    b.ne    .Lptl_t_value
    ldr     x0, [x21, R_NAME]
    cbnz    x0, .Lptl_bad
    mov     x0, x22
    mov     x1, x23
    mov     x2, #1
    mov     x3, #MAX_NAME
    bl      _valid_ident
    cbz     x0, .Lptl_bad
    str     x22, [x21, R_NAME]
    str     x23, [x21, R_NAME_LEN]
    b       .Lptl_loop

.Lptl_t_value:
    cmp     x24, #TAG_VALUE
    b.ne    .Lptl_t_version
    ldr     x0, [x21, R_VALUE]
    cbnz    x0, .Lptl_bad
    cmp     x23, #1
    b.lo    .Lptl_bad
    cmp     x23, #MAX_VALUE
    b.hi    .Lptl_bad
    str     x22, [x21, R_VALUE]
    str     x23, [x21, R_VALUE_LEN]
    b       .Lptl_loop

.Lptl_t_version:
    cmp     x24, #TAG_VERSION
    b.ne    .Lptl_t_dev
    ldr     w0, [x21, R_VERSION_PRESENT]
    cbnz    w0, .Lptl_bad
    cmp     x23, #4
    b.ne    .Lptl_bad
    mov     x0, x22
    bl      _be32_load
    str     w0, [x21, R_VERSION]
    mov     w0, #1
    str     w0, [x21, R_VERSION_PRESENT]
    b       .Lptl_loop

.Lptl_t_dev:
    cmp     x24, #TAG_DEV_ID
    b.ne    .Lptl_t_scopes
    ldr     x0, [x21, R_DEV]
    cbnz    x0, .Lptl_bad
    mov     x0, x22
    mov     x1, x23
    mov     x2, #1
    mov     x3, #31
    bl      _valid_ident
    cbz     x0, .Lptl_bad
    str     x22, [x21, R_DEV]
    str     x23, [x21, R_DEV_LEN]
    b       .Lptl_loop

.Lptl_t_scopes:
    cmp     x24, #TAG_SCOPES
    b.ne    .Lptl_t_expires
    ldr     w0, [x21, R_SCOPES_PRESENT]
    cbnz    w0, .Lptl_bad
    cmp     x23, #4
    b.ne    .Lptl_bad
    mov     x0, x22
    bl      _be32_load
    str     w0, [x21, R_SCOPES]
    mov     w0, #1
    str     w0, [x21, R_SCOPES_PRESENT]
    b       .Lptl_loop

.Lptl_t_expires:
    cmp     x24, #TAG_EXPIRES
    b.ne    .Lptl_t_prefix
    ldr     w0, [x21, R_EXPIRES_PRESENT]
    cbnz    w0, .Lptl_bad
    cmp     x23, #8
    b.ne    .Lptl_bad
    mov     x0, x22
    bl      _be64_load
    str     x0, [x21, R_EXPIRES]
    mov     w0, #1
    str     w0, [x21, R_EXPIRES_PRESENT]
    b       .Lptl_loop

.Lptl_t_prefix:
    cmp     x24, #TAG_NAME_PREFIX
    b.ne    .Lptl_t_capid
    ldr     w0, [x21, R_PREFIX_PRESENT]
    cbnz    w0, .Lptl_bad
    cmp     x23, #MAX_PREFIX
    b.hi    .Lptl_bad
    cbz     x23, .Lptl_prefix_ok
    mov     x0, x22
    mov     x1, x23
    mov     x2, #1
    mov     x3, #MAX_PREFIX
    bl      _valid_ident
    cbz     x0, .Lptl_bad

.Lptl_prefix_ok:
    str     x22, [x21, R_PREFIX]
    str     x23, [x21, R_PREFIX_LEN]
    mov     w0, #1
    str     w0, [x21, R_PREFIX_PRESENT]
    b       .Lptl_loop

.Lptl_t_capid:
    cmp     x24, #TAG_CAP_ID
    b.ne    .Lptl_t_afrom
    ldr     x0, [x21, R_CAPID]
    cbnz    x0, .Lptl_bad
    mov     x0, x22
    mov     x1, x23
    bl      _valid_capid
    cbz     x0, .Lptl_bad
    str     x22, [x21, R_CAPID]
    str     x23, [x21, R_CAPID_LEN]
    b       .Lptl_loop

.Lptl_t_afrom:
    cmp     x24, #TAG_AUDIT_SEQ
    b.ne    .Lptl_t_count
    ldr     w0, [x21, R_AUDIT_FROM_PRES]
    cbnz    w0, .Lptl_bad
    cmp     x23, #8
    b.ne    .Lptl_bad
    mov     x0, x22
    bl      _be64_load
    str     x0, [x21, R_AUDIT_FROM]
    mov     w0, #1
    str     w0, [x21, R_AUDIT_FROM_PRES]
    b       .Lptl_loop

.Lptl_t_count:
    cmp     x24, #TAG_COUNT
    b.ne    .Lptl_loop
    ldr     w0, [x21, R_COUNT_PRES]
    cbnz    w0, .Lptl_bad
    cmp     x23, #4
    b.ne    .Lptl_bad
    mov     x0, x22
    bl      _be32_load
    str     w0, [x21, R_COUNT]
    mov     w0, #1
    str     w0, [x21, R_COUNT_PRES]
    b       .Lptl_loop

.Lptl_ok:
    mov     x0, #0
    b       .Lptl_ret

.Lptl_bad:
    mov     x0, #E_INVALID_ARG

.Lptl_ret:
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret
