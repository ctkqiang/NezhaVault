// TLV 编解码、请求字段解析、审计主体构造、操作码权限表与能力鉴权模块。
// 该模块负责把二进制请求体还原为结构化请求字段，构建响应 TLV，并完成 HMAC-SM3 认证、过期检查与重放检测。

.include "nezha.inc"

.section __TEXT,__text

// 重置响应 TLV 缓冲区长度与溢出标记。
// 每个请求开始时调用，确保新响应体从缓冲区起始位置写入并清除旧的溢出状态。
.globl _tlv_reset
.p2align 2
_tlv_reset:
    adrp x0, _g_resp_len@PAGE
    add x0, x0, _g_resp_len@PAGEOFF
    str xzr, [x0]
    adrp x0, _g_tlv_err@PAGE
    add x0, x0, _g_tlv_err@PAGEOFF
    str wzr, [x0]
    ret

// 把标签、长度和值编码为一个 TLV 并追加到响应缓冲区。
// 检查长度是否超出 16 位以及缓冲区是否超出最大帧长度，失败时设置全局溢出标记并返回 -1。
.globl _tlv_put
.p2align 2
_tlv_put:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov w4, #65535
    cmp x21, x4
    b.hi .Ltp_bad
    adrp x0, _g_resp_len@PAGE
    add x0, x0, _g_resp_len@PAGEOFF
    ldr x22, [x0]
    add x2, x21, #4
    add x2, x2, x22
    cmp x2, #MAX_FRAME
    b.hi .Ltp_bad
    adrp x3, _g_resp_body@PAGE
    add x3, x3, _g_resp_body@PAGEOFF
    add x3, x3, x22
    rev16 w4, w19
    strh w4, [x3]
    rev16 w4, w21
    strh w4, [x3, #2]
    mov x0, x3
    add x0, x0, #4
    mov x1, x20
    mov x2, x21
    bl _memcpy
    add x22, x22, x21
    add x22, x22, #4
    adrp x0, _g_resp_len@PAGE
    add x0, x0, _g_resp_len@PAGEOFF
    str x22, [x0]
    mov x0, #0
    b .Ltp_ret

.Ltp_bad:
    adrp x0, _g_tlv_err@PAGE
    add x0, x0, _g_tlv_err@PAGEOFF
    mov w1, #1
    str w1, [x0]
    mov x0, #-1

.Ltp_ret:
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// 把 1 字节值包装为 TLV 并追加到响应体。
// 用于状态、能力类型、协议版本与审计字段等单字节标签。
.globl _tlv_put_u8
.p2align 2
_tlv_put_u8:
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #16
    strb w1, [sp]
    mov x1, sp
    mov x2, #1
    bl _tlv_put
    add sp, sp, #16
    ldp x29, x30, [sp], #16
    ret

// 把 16 位值按大端编码后包装为 TLV。
// 用于错误原因和审计原因等 16 位标签。
.globl _tlv_put_u16
.p2align 2
_tlv_put_u16:
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #16
    rev16 w2, w1
    strh w2, [sp]
    mov x1, sp
    mov x2, #2
    bl _tlv_put
    add sp, sp, #16
    ldp x29, x30, [sp], #16
    ret

// 把 32 位值按大端编码后包装为 TLV。
// 用于版本号、权限位、计数和最大帧等标签。
.globl _tlv_put_u32
.p2align 2
_tlv_put_u32:
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #16
    rev w2, w1
    str w2, [sp]
    mov x1, sp
    mov x2, #4
    bl _tlv_put
    add sp, sp, #16
    ldp x29, x30, [sp], #16
    ret

// 把 64 位值按大端编码后包装为 TLV。
// 用于时间戳、能力有效期、审计序号和哈希请求号等标签。
.globl _tlv_put_u64
.p2align 2
_tlv_put_u64:
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #16
    rev x2, x1
    str x2, [sp]
    mov x1, sp
    mov x2, #8
    bl _tlv_put
    add sp, sp, #16
    ldp x29, x30, [sp], #16
    ret

// 在响应缓冲区中预留 4 字节嵌套 TLV 头部并返回其偏移。
// 后续写入的子 TLV 构成长度由关闭函数回填，用于检查和审计记录等复合响应项。
.globl _tlv_open_record
.p2align 2
_tlv_open_record:
    adrp x1, _g_resp_len@PAGE
    add x1, x1, _g_resp_len@PAGEOFF
    ldr x0, [x1]
    add x2, x0, #4
    cmp x2, #MAX_FRAME
    b.hi .Ltor_bad
    adrp x3, _g_resp_body@PAGE
    add x3, x3, _g_resp_body@PAGEOFF
    str wzr, [x3, x0]
    str x2, [x1]
    ret

.Ltor_bad:
    mov x0, #-1
    ret

// 根据之前记录的偏移计算嵌套记录长度并写入 RECORD 标签与长度字段。
// 长度超出 16 位限制时返回 -1。
.globl _tlv_close_record
.p2align 2
_tlv_close_record:
    adrp x1, _g_resp_len@PAGE
    add x1, x1, _g_resp_len@PAGEOFF
    ldr x1, [x1]
    sub x2, x1, x0
    sub x2, x2, #4
    mov w4, #65535
    cmp x2, x4
    b.hi .Ltcr_bad
    adrp x3, _g_resp_body@PAGE
    add x3, x3, _g_resp_body@PAGEOFF
    add x3, x3, x0
    mov w4, #TAG_RECORD
    rev16 w4, w4
    strh w4, [x3]
    rev16 w4, w2
    strh w4, [x3, #2]
    mov x0, #0
    ret

.Ltcr_bad:
    mov x0, #-1
    ret

// 把请求 TLV 字节流解析到请求暂存结构。
// 函数校验剩余长度、拒绝重复已知标签、跳过未知标签，并分别验证名称、值、版本、开发者标识、权限、过期时间、前缀、能力编号、审计序号与计数字段。
.globl _parse_tlvs
.p2align 2
_parse_tlvs:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x0, x21
    mov x1, #R_SIZE
    bl _secure_zero

.Lptl_loop:
    cbz x20, .Lptl_ok
    cmp x20, #4
    b.lo .Lptl_bad
    mov x0, x19
    bl _be16_load
    mov x24, x0
    add x0, x19, #2
    bl _be16_load
    mov x23, x0
    add x19, x19, #4
    sub x20, x20, #4
    cmp x23, x20
    b.hi .Lptl_bad
    mov x22, x19
    add x19, x19, x23
    sub x20, x20, x23
    cmp x24, #TAG_NAME
    b.ne .Lptl_t_value
    ldr x0, [x21, R_NAME]
    cbnz x0, .Lptl_bad
    mov x0, x22
    mov x1, x23
    mov x2, #1
    mov x3, #MAX_NAME
    bl _valid_ident
    cbz x0, .Lptl_bad
    str x22, [x21, R_NAME]
    str x23, [x21, R_NAME_LEN]
    b .Lptl_loop

.Lptl_t_value:
    cmp x24, #TAG_VALUE
    b.ne .Lptl_t_version
    ldr x0, [x21, R_VALUE]
    cbnz x0, .Lptl_bad
    cmp x23, #1
    b.lo .Lptl_bad
    cmp x23, #MAX_VALUE
    b.hi .Lptl_bad
    str x22, [x21, R_VALUE]
    str x23, [x21, R_VALUE_LEN]
    b .Lptl_loop

.Lptl_t_version:
    cmp x24, #TAG_VERSION
    b.ne .Lptl_t_dev
    ldr w0, [x21, R_VERSION_PRESENT]
    cbnz w0, .Lptl_bad
    cmp x23, #4
    b.ne .Lptl_bad
    mov x0, x22
    bl _be32_load
    str w0, [x21, R_VERSION]
    mov w0, #1
    str w0, [x21, R_VERSION_PRESENT]
    b .Lptl_loop

.Lptl_t_dev:
    cmp x24, #TAG_DEV_ID
    b.ne .Lptl_t_scopes
    ldr x0, [x21, R_DEV]
    cbnz x0, .Lptl_bad
    mov x0, x22
    mov x1, x23
    mov x2, #1
    mov x3, #31
    bl _valid_ident
    cbz x0, .Lptl_bad
    str x22, [x21, R_DEV]
    str x23, [x21, R_DEV_LEN]
    b .Lptl_loop

.Lptl_t_scopes:
    cmp x24, #TAG_SCOPES
    b.ne .Lptl_t_expires
    ldr w0, [x21, R_SCOPES_PRESENT]
    cbnz w0, .Lptl_bad
    cmp x23, #4
    b.ne .Lptl_bad
    mov x0, x22
    bl _be32_load
    str w0, [x21, R_SCOPES]
    mov w0, #1
    str w0, [x21, R_SCOPES_PRESENT]
    b .Lptl_loop

.Lptl_t_expires:
    cmp x24, #TAG_EXPIRES
    b.ne .Lptl_t_prefix
    ldr w0, [x21, R_EXPIRES_PRESENT]
    cbnz w0, .Lptl_bad
    cmp x23, #8
    b.ne .Lptl_bad
    mov x0, x22
    bl _be64_load
    str x0, [x21, R_EXPIRES]
    mov w0, #1
    str w0, [x21, R_EXPIRES_PRESENT]
    b .Lptl_loop

.Lptl_t_prefix:
    cmp x24, #TAG_NAME_PREFIX
    b.ne .Lptl_t_capid
    ldr w0, [x21, R_PREFIX_PRESENT]
    cbnz w0, .Lptl_bad
    cmp x23, #MAX_PREFIX
    b.hi .Lptl_bad
    cbz x23, .Lptl_prefix_ok
    mov x0, x22
    mov x1, x23
    mov x2, #1
    mov x3, #MAX_PREFIX
    bl _valid_ident
    cbz x0, .Lptl_bad

.Lptl_prefix_ok:
    str x22, [x21, R_PREFIX]
    str x23, [x21, R_PREFIX_LEN]
    mov w0, #1
    str w0, [x21, R_PREFIX_PRESENT]
    b .Lptl_loop

.Lptl_t_capid:
    cmp x24, #TAG_CAP_ID
    b.ne .Lptl_t_afrom
    ldr x0, [x21, R_CAPID]
    cbnz x0, .Lptl_bad
    mov x0, x22
    mov x1, #16
    bl _valid_capid
    cbz x0, .Lptl_bad
    str x22, [x21, R_CAPID]
    str x23, [x21, R_CAPID_LEN]
    b .Lptl_loop

.Lptl_t_afrom:
    cmp x24, #TAG_AUDIT_SEQ
    b.ne .Lptl_t_count
    ldr w0, [x21, R_AUDIT_FROM_PRES]
    cbnz w0, .Lptl_bad
    cmp x23, #8
    b.ne .Lptl_bad
    mov x0, x22
    bl _be64_load
    str x0, [x21, R_AUDIT_FROM]
    mov w0, #1
    str w0, [x21, R_AUDIT_FROM_PRES]
    b .Lptl_loop

.Lptl_t_count:
    cmp x24, #TAG_COUNT
    b.ne .Lptl_loop
    ldr w0, [x21, R_COUNT_PRES]
    cbnz w0, .Lptl_bad
    cmp x23, #4
    b.ne .Lptl_bad
    mov x0, x22
    bl _be32_load
    str w0, [x21, R_COUNT]
    mov w0, #1
    str w0, [x21, R_COUNT_PRES]
    b .Lptl_loop

.Lptl_ok:
    mov x0, #0
    b .Lptl_ret

.Lptl_bad:
    mov x0, #E_INVALID_ARG

.Lptl_ret:
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 根据认证块构造审计主体字符串。
// 认证类型 0 输出 anon，管理员输出 admin:<principal>，开发者输出 dev:<principal>:<key_id>；空或畸形认证块输出 anon 并返回错误标记。
.globl _build_who
.p2align 2
_build_who:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, x0
    mov x20, x1
    adrp x0, _g_who_len@PAGE
    add x0, x0, _g_who_len@PAGEOFF
    str xzr, [x0]
    adrp x23, _g_who@PAGE
    add x23, x23, _g_who@PAGEOFF
    cbz x20, .Lbw_anon
    cmp x20, #AUTH_HDR
    b.lo .Lbw_anon_bad
    ldrb w21, [x19, A_TYPE]
    add x0, x19, #A_PLEN
    bl _be16_load
    mov x22, x0
    add x0, x19, #A_IDLEN
    bl _be16_load
    mov x24, x0
    add x1, x22, x24
    add x1, x1, #AUTH_HDR
    cmp x1, x20
    b.ne .Lbw_anon_bad
    cmp x22, #64
    b.hi .Lbw_anon_bad
    cmp x24, #32
    b.hi .Lbw_anon_bad
    cmp w21, #1
    b.eq .Lbw_admin
    cmp w21, #2
    b.eq .Lbw_dev
    b .Lbw_anon_bad

.Lbw_admin:
    mov x0, x23
    adrp x1, s_w_admin@PAGE
    add x1, x1, s_w_admin@PAGEOFF
    mov x2, #6
    bl _memcpy
    add x0, x23, #6
    add x1, x19, #AUTH_HDR
    mov x2, x22
    bl _memcpy
    add x23, x22, #6
    adrp x0, _g_who_len@PAGE
    add x0, x0, _g_who_len@PAGEOFF
    str x23, [x0]
    mov x0, #0
    b .Lbw_ret

.Lbw_dev:
    mov x0, x23
    adrp x1, s_w_dev@PAGE
    add x1, x1, s_w_dev@PAGEOFF
    mov x2, #4
    bl _memcpy
    add x0, x23, #4
    add x1, x19, #AUTH_HDR
    mov x2, x22
    bl _memcpy
    add x0, x23, #4
    add x0, x0, x22
    mov w1, #':'
    strb w1, [x0]
    add x0, x0, #1
    add x1, x19, #AUTH_HDR
    add x1, x1, x22
    mov x2, x24
    bl _memcpy
    add x23, x22, #4
    add x23, x23, #1
    add x23, x23, x24
    adrp x0, _g_who_len@PAGE
    add x0, x0, _g_who_len@PAGEOFF
    str x23, [x0]
    mov x0, #0
    b .Lbw_ret

.Lbw_anon_bad:
    mov x24, #-1
    b .Lbw_anon_copy

.Lbw_anon:
    mov x24, #0

.Lbw_anon_copy:
    adrp x23, _g_who@PAGE
    add x23, x23, _g_who@PAGEOFF
    mov x0, x23
    adrp x1, s_w_anon@PAGE
    add x1, x1, s_w_anon@PAGEOFF
    mov x2, #4
    bl _memcpy
    adrp x0, _g_who_len@PAGE
    add x0, x0, _g_who_len@PAGEOFF
    mov x1, #4
    str x1, [x0]
    mov x0, x24

.Lbw_ret:
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 把操作码映射为执行该操作所需的能力权限位。
// 未知操作码返回 0，由请求调度器转换为不支持操作错误。
.globl _op_required_scope
.p2align 2
_op_required_scope:
    cmp w0, #OP_SECRET_PUT
    b.ne 1f
    mov w0, #SCOPE_WRITE
    ret
1:  cmp w0, #OP_SECRET_GET
    b.ne 2f
    mov w0, #SCOPE_READ
    ret
2:  cmp w0, #OP_SECRET_INSPECT
    b.ne 3f
    mov w0, #SCOPE_INSPECT
    ret
3:  cmp w0, #OP_SECRET_LIST
    b.ne 4f
    mov w0, #SCOPE_LIST
    ret
4:  cmp w0, #OP_SECRET_DEPRECATE
    b.ne 5f
    mov w0, #SCOPE_DEPRECATE
    ret
5:  cmp w0, #OP_SECRET_ACTIVATE
    b.ne 6f
    mov w0, #SCOPE_ACTIVATE
    ret
6:  cmp w0, #OP_SECRET_REVOKE
    b.ne 7f
    mov w0, #SCOPE_REVOKE
    ret
7:  cmp w0, #OP_SECRET_DESTROY
    b.ne 8f
    mov w0, #SCOPE_DESTROY
    ret
8:  cmp w0, #OP_CAP_ISSUE
    b.ne 9f
    mov w0, #SCOPE_CAP_MANAGE
    ret
9:  cmp w0, #OP_CAP_LIST
    b.ne 10f
    mov w0, #SCOPE_CAP_MANAGE
    ret
10: cmp w0, #OP_CAP_REVOKE
    b.ne 11f
    mov w0, #SCOPE_CAP_MANAGE
    ret
11: cmp w0, #OP_CAP_ROTATE
    b.ne 12f
    mov w0, #SCOPE_CAP_MANAGE
    ret
12: cmp w0, #OP_CAP_INSPECT
    b.ne 13f
    mov w0, #SCOPE_CAP_MANAGE
    ret
13: cmp w0, #OP_AUDIT_VERIFY
    b.ne 14f
    mov w0, #SCOPE_AUDIT_READ
    ret
14: cmp w0, #OP_AUDIT_TAIL
    b.ne 15f
    mov w0, #SCOPE_AUDIT_READ
    ret
15: cmp w0, #OP_AUDIT_HEAD
    b.ne 16f
    mov w0, #SCOPE_AUDIT_READ
    ret
16: cmp w0, #OP_SHUTDOWN
    b.ne 17f
    mov w0, #SCOPE_CAP_MANAGE
    ret
17: mov w0, #0
    ret

// 验证请求认证块并设置当前已认证能力索引。
// 流程包括认证块结构检查、能力查找、类型与主体匹配、吊销和过期判断、时间戳窗口、使用 K_wrap 解包能力密钥并校验指纹、HMAC-SM3 规范请求摘要验证以及随机数重放缓存检查。
.globl _auth_verify
.p2align 2
_auth_verify:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    sub sp, sp, #528
    str x0, [sp, #480]
    str x1, [sp, #488]
    str x2, [sp, #496]
    str x3, [sp, #504]
    mov x26, #E_AUTH
    cmp x4, #AUTH_HDR
    b.lo .Lav_exit
    mov x19, x3
    ldrb w0, [x19, A_SCHEME]
    cmp w0, #1
    b.ne .Lav_exit
    ldrh w0, [x19, A_RSV]
    cbnz w0, .Lav_exit
    ldrb w0, [x19, A_TYPE]
    mov x21, x0
    cmp w0, #1
    b.eq .Lav_type_ok
    cmp w0, #2
    b.ne .Lav_exit

.Lav_type_ok:
    add x0, x19, #A_PLEN
    bl _be16_load
    mov x22, x0
    add x0, x19, #A_IDLEN
    bl _be16_load
    mov x23, x0
    add x0, x22, x23
    add x0, x0, #AUTH_HDR
    cmp x0, x4
    b.ne .Lav_exit
    cmp x22, #64
    b.hi .Lav_exit
    cmp x23, #16
    b.ne .Lav_exit
    add x24, x19, #AUTH_HDR
    add x25, x24, x22
    mov x0, x25
    bl _find_cap
    cmp x0, #0
    b.lt .Lav_exit
    mov x20, x0
    mov x0, x20
    bl _cap_ptr
    mov x19, x0
    ldr w0, [x19, CAP_KIND]
    cmp x21, #1
    b.ne .Lav_kind_dev
    cmp w0, #CAP_KIND_ADMIN
    b.ne .Lav_exit
    b .Lav_kind_ok

.Lav_kind_dev:
    cmp w0, #CAP_KIND_DEV
    b.ne .Lav_exit

.Lav_kind_ok:
    add x0, x19, CAP_DEV
    bl _strlen
    mov x27, x0
    cmp x27, x22
    b.ne .Lav_exit
    add x0, x19, CAP_DEV
    mov x1, x24
    mov x2, x22
    bl _ct_equal
    cbz x0, .Lav_exit
    ldr w0, [x19, CAP_STATE]
    cmp w0, #CAP_ST_REVOKED
    b.ne .Lav_st_ok
    mov x26, #E_CAP_REVOKED
    b .Lav_exit

.Lav_st_ok:
    bl _now_sec
    str x0, [sp, #512]
    ldr x1, [x19, CAP_EXPIRES]
    cbz x1, .Lav_exp_ok
    cmp x0, x1
    b.ls .Lav_exp_ok
    mov x26, #E_EXPIRED
    b .Lav_exit

.Lav_exp_ok:
    ldr x0, [sp, #480]
    add x0, x0, #RH_TS
    bl _be64_load
    mov x1, x0
    ldr x2, [sp, #512]
    sub x3, x2, x1
    cmp x3, #0
    b.ge .Lav_ts_abs
    neg x3, x3

.Lav_ts_abs:
    cmp x3, #300
    b.ls .Lav_ts_ok
    mov x26, #E_EXPIRED
    b .Lav_exit

.Lav_ts_ok:
    add x0, sp, #0
    add x1, x19, #CAP_ID
    add x2, x19, #CAP_DEV
    mov x3, x27
    bl _build_aad_cap
    mov x28, x0
    adrp x0, _g_k_wrap@PAGE
    add x0, x0, _g_k_wrap@PAGEOFF
    add x1, x19, #CAP_WNONCE
    mov x2, sp
    mov x3, x28
    add x4, x19, #CAP_WCT
    mov x5, #32
    add x6, sp, #128
    add x7, x19, #CAP_WTAG
    bl _aes_gcm_decrypt_key
    cbnz x0, .Lav_exit

// 校验解包得到的能力密钥指纹是否与存储记录中的 SM3 指纹一致。
// 指纹不匹配说明包裹密钥或能力记录损坏，直接按认证失败处理。
    add x0, sp, #192
    adrp x1, _s_capfp@PAGE
    add x1, x1, _s_capfp@PAGEOFF
    mov x2, #LEN_CAPFP
    bl _memcpy
    add x0, sp, #207
    add x1, sp, #128
    mov x2, #32
    bl _memcpy
    add x0, sp, #160
    add x1, sp, #192
    mov x2, #47
    bl _sm3_hash
    add x0, sp, #160
    add x1, x19, #CAP_FP
    mov x2, #32
    bl _ct_equal
    cbz x0, .Lav_fail_zero

// 对请求头、认证前缀、主体、能力编号与请求体计算 HMAC-SM3。
// 使用解包后的 32 字节能力密钥进行增量摘要，并与认证块中的 MAC 字段常量时间比较。
    add x0, sp, #256
    add x1, sp, #128
    mov x2, #32
    bl _hmac_init
    add x0, sp, #256
    ldr x1, [sp, #480]
    mov x2, #48
    bl _hmac_update
    add x0, sp, #256
    ldr x1, [sp, #504]
    mov x2, #8
    bl _hmac_update
    add x0, sp, #256
    mov x1, x24
    mov x2, x22
    bl _hmac_update
    add x0, sp, #256
    mov x1, x25
    mov x2, x23
    bl _hmac_update
    add x0, sp, #256
    ldr x1, [sp, #488]
    ldr x2, [sp, #496]
    bl _hmac_update
    add x0, sp, #256
    add x1, sp, #448
    bl _hmac_final
    add x0, sp, #448
    ldr x1, [sp, #504]
    add x1, x1, #A_MAC
    mov x2, #32
    bl _ct_equal
    cbz x0, .Lav_fail_zero

    mov x28, #0

// 扫描进程内重放缓存，检查当前能力编号与请求随机数是否已出现过。
// 未命中时写入环形缓存槽并推进索引，命中则返回 E_REPLAY 拒绝重放请求。
.Lav_replay_loop:
    cmp x28, #REPLAY_SLOTS
    b.hs .Lav_replay_add
    lsl x1, x28, #5
    adrp x2, _g_replay@PAGE
    add x2, x2, _g_replay@PAGEOFF
    add x27, x2, x1
    mov x0, x27
    mov x1, x25
    mov x2, #16
    bl _ct_equal
    cbz x0, .Lav_replay_next
    add x0, x27, #16
    ldr x1, [sp, #480]
    add x1, x1, #RH_NONCE
    mov x2, #16
    bl _ct_equal
    cbnz x0, .Lav_replay_hit

.Lav_replay_next:
    add x28, x28, #1
    b .Lav_replay_loop

.Lav_replay_add:
    adrp x0, _g_replay_idx@PAGE
    add x0, x0, _g_replay_idx@PAGEOFF
    ldr x1, [x0]
    add x2, x1, #1
    str x2, [x0]
    and x1, x1, #(REPLAY_SLOTS-1)
    lsl x1, x1, #5
    adrp x2, _g_replay@PAGE
    add x2, x2, _g_replay@PAGEOFF
    add x27, x2, x1
    mov x0, x27
    mov x1, x25
    mov x2, #16
    bl _memcpy
    add x0, x27, #16
    ldr x1, [sp, #480]
    add x1, x1, #RH_NONCE
    mov x2, #16
    bl _memcpy
    adrp x0, _g_auth_cap_idx@PAGE
    add x0, x0, _g_auth_cap_idx@PAGEOFF
    str w20, [x0]
    mov x26, #0
    b .Lav_exit

.Lav_replay_hit:
    mov x26, #E_REPLAY
    b .Lav_exit

.Lav_fail_zero:
    mov x26, #E_AUTH

.Lav_exit:
    mov x0, sp
    mov x1, #528
    bl _secure_zero
    mov x0, x26
    add sp, sp, #528
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

.section __TEXT,__const

s_w_admin: .ascii "admin:"
s_w_dev:   .ascii "dev:"
s_w_anon:  .ascii "anon"
