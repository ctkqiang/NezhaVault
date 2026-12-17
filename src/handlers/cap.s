// cap.s -- 能力管理处理器。
//
// 实现 CAP_ISSUE、CAP_LIST、CAP_INSPECT、CAP_REVOKE 与 CAP_ROTATE 的签发、查询、
// 轮换和吊销逻辑。

.include "sys.inc"
.include "nezha.inc"

.text

// 处理 CAP_ISSUE：由具备能力管理权限的调用者签发开发者能力。
// 函数校验开发者标识、权限位与有效期，生成编号和随机密钥，构造指纹与包裹记录，
// 暂存存储并在响应中一次性返回能力密钥。
.globl  _op_cap_issue
.p2align 2
_op_cap_issue:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #64

    // 仅允许管理员能力签发新能力，防止持有 SCOPE_CAP_MANAGE 的开发者能力越权提权。
    adrp    x0, _g_auth_cap_idx@PAGE
    add     x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr     w0, [x0]
    cmp     w0, #0
    b.lt    .Lci_scope
    bl      _cap_ptr
    ldr     w0, [x0, CAP_KIND]
    cmp     w0, #CAP_KIND_ADMIN
    b.ne    .Lci_scope

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    ldr     x0, [x19, R_DEV]
    cbz     x0, .Lci_bad
    ldr     w0, [x19, R_SCOPES_PRESENT]
    cbz     w0, .Lci_bad
    ldr     w24, [x19, R_SCOPES]
    cbz     w24, .Lci_bad
    mov     w0, #SCOPE_ALL
    bic     w0, w24, w0
    cbnz    w0, .Lci_bad
    mov     x25, #0
    ldr     w0, [x19, R_EXPIRES_PRESENT]
    cbz     w0, .Lci_exp_ok
    ldr     x25, [x19, R_EXPIRES]
    cbz     x25, .Lci_exp_ok
    bl      _now_sec
    cmp     x25, x0
    b.ls    .Lci_bad

.Lci_exp_ok:
    bl      _state_backup
    bl      _alloc_cap
    cmp     x0, #0
    b.lt    .Lci_limit
    mov     x20, x0
    mov     x0, x20
    bl      _cap_ptr
    mov     x21, x0
    mov     x0, sp
    bl      _cap_generate_id
    cbnz    x0, .Lci_fail_internal
    mov     x0, x21
    mov     x1, sp
    mov     x2, #16
    bl      _memcpy
    add     x0, x21, CAP_DEV
    mov     x1, #32
    bl      _secure_zero
    add     x0, x21, CAP_DEV
    ldr     x1, [x19, R_DEV]
    ldr     x2, [x19, R_DEV_LEN]
    bl      _memcpy
    mov     w0, #CAP_KIND_DEV
    str     w0, [x21, CAP_KIND]
    str     w24, [x21, CAP_SCOPES]
    bl      _now_sec
    str     x0, [x21, CAP_CREATED]
    str     x25, [x21, CAP_EXPIRES]
    mov     w0, #CAP_ST_ACTIVE
    str     w0, [x21, CAP_STATE]
    add     x0, x21, CAP_PREFIX
    mov     x1, #72
    bl      _secure_zero
    ldr     w0, [x19, R_PREFIX_PRESENT]
    cbz     w0, .Lci_prefix_ok
    add     x0, x21, CAP_PREFIX
    ldr     x1, [x19, R_PREFIX]
    ldr     x2, [x19, R_PREFIX_LEN]
    bl      _memcpy

.Lci_prefix_ok:
    add     x0, sp, #16
    mov     x1, #32
    bl      _rng_bytes
    cbnz    x0, .Lci_fail_internal
    mov     x0, x21
    add     x1, sp, #16
    bl      _cap_init_crypto
    cbnz    x0, .Lci_fail_internal
    bl      _stage_after_mutation
    cbnz    w0, .Lci_fail_stage
    bl      _tlv_reset
    mov     w0, #TAG_CAP_ID
    add     x1, x21, CAP_ID
    mov     x2, #16
    bl      _tlv_put
    mov     w0, #TAG_CAP_SECRET
    add     x1, sp, #16
    mov     x2, #32
    bl      _tlv_put
    mov     w0, #TAG_DEV_ID
    ldr     x1, [x19, R_DEV]
    ldr     x2, [x19, R_DEV_LEN]
    bl      _tlv_put
    mov     w0, #TAG_SCOPES
    mov     w1, w24
    bl      _tlv_put_u32
    mov     w0, #TAG_EXPIRES
    mov     x1, x25
    bl      _tlv_put_u64
    mov     w0, #TAG_CREATED
    ldr     x1, [x21, CAP_CREATED]
    bl      _tlv_put_u64
    mov     w0, #TAG_CAP_KIND
    mov     w1, #CAP_KIND_DEV
    bl      _tlv_put_u8
    mov     w0, #TAG_NAME_PREFIX
    ldr     w1, [x19, R_PREFIX_PRESENT]
    cbz     w1, .Lci_no_pref
    ldr     x1, [x19, R_PREFIX]
    ldr     x2, [x19, R_PREFIX_LEN]
    b       .Lci_put_pref

.Lci_no_pref:
    adrp    x1, _s_zeros4@PAGE
    add     x1, x1, _s_zeros4@PAGEOFF
    mov     x2, #0

.Lci_put_pref:
    bl      _tlv_put
    mov     w0, #TAG_FP
    add     x1, x21, CAP_FP
    mov     x2, #32
    bl      _tlv_put
    add     x0, x21, CAP_ID
    mov     x1, #16
    bl      _audit_name_set
    add     x0, sp, #16
    mov     x1, #32
    bl      _secure_zero
    mov     x0, #0
    b       .Lci_ret

.Lci_fail_internal:
    mov     x22, #E_INTERNAL
    b       .Lci_fail_restore

.Lci_fail_stage:
    mov     w22, w0
    add     x0, sp, #16
    mov     x1, #32
    bl      _secure_zero
    mov     w0, w22
    b       .Lci_ret

.Lci_fail_restore:
    bl      _state_restore
    add     x0, sp, #16
    mov     x1, #32
    bl      _secure_zero
    mov     w0, w22
    b       .Lci_ret

.Lci_scope:
    mov     x0, #E_SCOPE
    b       .Lci_ret

.Lci_bad:
    mov     x0, #E_INVALID_ARG
    b       .Lci_ret

.Lci_limit:
    mov     x0, #E_LIMIT

.Lci_ret:
    add     sp, sp, #64
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret

// 处理 CAP_LIST：列出能力记录元数据并支持按开发者标识过滤。
// 每个匹配记录以嵌套 TLV 返回编号、开发者、类型、权限、有效期、创建时间、状态、
// 前缀与指纹。
.globl  _op_cap_list
.p2align 2
_op_cap_list:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    ldr     x0, [x19, R_DEV]
    cbz     x0, .Lcl_no_filter
    ldr     x22, [x19, R_DEV]
    ldr     x23, [x19, R_DEV_LEN]
    b       .Lcl_filter_ok

.Lcl_no_filter:
    mov     x22, #0
    mov     x23, #0

.Lcl_filter_ok:
    mov     x24, #0
    mov     x25, #0

.Lcl_count_loop:
    cmp     x24, #MAX_CAPS
    b.hs    .Lcl_count_done
    mov     x0, x24
    bl      _cap_ptr
    mov     x26, x0
    ldr     w1, [x26, CAP_USED]
    cbz     w1, .Lcl_count_next
    cbz     x23, .Lcl_count_match
    add     x0, x26, CAP_DEV
    bl      _strlen
    cmp     x0, x23
    b.ne    .Lcl_count_next
    add     x0, x26, CAP_DEV
    mov     x1, x22
    mov     x2, x23
    bl      _ct_equal
    cbz     x0, .Lcl_count_next

.Lcl_count_match:
    add     x25, x25, #1

.Lcl_count_next:
    add     x24, x24, #1
    b       .Lcl_count_loop

.Lcl_count_done:
    bl      _tlv_reset
    mov     w0, #TAG_COUNT
    mov     w1, w25
    bl      _tlv_put_u32
    mov     x24, #0

.Lcl_emit_loop:
    cmp     x24, #MAX_CAPS
    b.hs    .Lcl_ok
    mov     x0, x24
    bl      _cap_ptr
    mov     x26, x0
    ldr     w1, [x26, CAP_USED]
    cbz     w1, .Lcl_emit_next
    cbz     x23, .Lcl_emit_match
    add     x0, x26, CAP_DEV
    bl      _strlen
    cmp     x0, x23
    b.ne    .Lcl_emit_next
    add     x0, x26, CAP_DEV
    mov     x1, x22
    mov     x2, x23
    bl      _ct_equal
    cbz     x0, .Lcl_emit_next

.Lcl_emit_match:
    bl      _tlv_open_record
    cmp     x0, #0
    b.lt    .Lcl_ok
    mov     x20, x0
    mov     x0, x26
    bl      _put_cap_meta
    mov     x0, x20
    bl      _tlv_close_record

.Lcl_emit_next:
    add     x24, x24, #1
    b       .Lcl_emit_loop

.Lcl_ok:
    mov     x0, #0
    b       .Lcl_ret

.Lcl_ret:
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 处理 CAP_INSPECT：按能力编号返回单条能力记录的元数据。
// 响应不包含能力密钥与包裹密文。
.globl  _op_cap_inspect
.p2align 2
_op_cap_inspect:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-32]!

    adrp    x0, _g_req@PAGE
    add     x0, x0, _g_req@PAGEOFF
    mov     x19, x0
    ldr     x0, [x19, R_CAPID]
    cbz     x0, .Lcin_bad
    bl      _find_cap
    cmp     x0, #0
    b.lt    .Lcin_notfound
    bl      _cap_ptr
    mov     x20, x0
    bl      _tlv_reset
    mov     x0, x20
    bl      _put_cap_meta
    add     x0, x20, CAP_ID
    mov     x1, #16
    bl      _audit_name_set
    mov     x0, #0
    b       .Lcin_ret

.Lcin_bad:
    mov     x0, #E_INVALID_ARG
    b       .Lcin_ret

.Lcin_notfound:
    mov     x0, #E_NOT_FOUND

.Lcin_ret:
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 处理 CAP_REVOKE：吊销开发者能力并清零其包裹密钥。
// 拒绝吊销管理员能力；对已吊销能力返回状态错误，
// 成功时暂存存储并仅返回编号与吊销状态。
.globl  _op_cap_revoke
.p2align 2
_op_cap_revoke:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    // 仅允许管理员能力吊销能力。
    adrp    x0, _g_auth_cap_idx@PAGE
    add     x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr     w0, [x0]
    cmp     w0, #0
    b.lt    .Lcrv_scope
    bl      _cap_ptr
    ldr     w0, [x0, CAP_KIND]
    cmp     w0, #CAP_KIND_ADMIN
    b.ne    .Lcrv_scope

    adrp    x0, _g_req@PAGE
    add     x0, x0, _g_req@PAGEOFF
    mov     x19, x0
    ldr     x0, [x19, R_CAPID]
    cbz     x0, .Lcrv_bad
    bl      _find_cap
    cmp     x0, #0
    b.lt    .Lcrv_notfound
    mov     x20, x0
    bl      _cap_ptr
    mov     x21, x0
    ldr     w0, [x21, CAP_KIND]
    cmp     w0, #CAP_KIND_ADMIN
    b.eq    .Lcrv_bad
    ldr     w0, [x21, CAP_STATE]
    cmp     w0, #CAP_ST_REVOKED
    b.eq    .Lcrv_state
    bl      _state_backup
    mov     w0, #CAP_ST_REVOKED
    str     w0, [x21, CAP_STATE]
    add     x0, x21, CAP_WNONCE
    mov     x1, #60
    bl      _secure_zero
    bl      _stage_after_mutation
    cbnz    w0, .Lcrv_ret
    bl      _tlv_reset
    mov     w0, #TAG_CAP_ID
    add     x1, x21, CAP_ID
    mov     x2, #16
    bl      _tlv_put
    mov     w0, #TAG_CAP_STATE
    mov     w1, #CAP_ST_REVOKED
    bl      _tlv_put_u8
    add     x0, x21, CAP_ID
    mov     x1, #16
    bl      _audit_name_set
    mov     x0, #0
    b       .Lcrv_ret

.Lcrv_scope:
    mov     x0, #E_SCOPE
    b       .Lcrv_ret

.Lcrv_bad:
    mov     x0, #E_INVALID_ARG
    b       .Lcrv_ret

.Lcrv_notfound:
    mov     x0, #E_NOT_FOUND
    b       .Lcrv_ret

.Lcrv_state:
    mov     x0, #E_STATE

.Lcrv_ret:
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 处理 CAP_ROTATE：为活跃开发者能力签发替代能力。
// 新能力继承开发者、权限、前缀与有效期；旧能力被标记为已吊销并清零包裹密钥，
// 响应返回新能力编号与一次性密钥。
.globl  _op_cap_rotate
.p2align 2
_op_cap_rotate:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #64

    // 仅允许管理员能力轮换能力。
    adrp    x0, _g_auth_cap_idx@PAGE
    add     x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr     w0, [x0]
    cmp     w0, #0
    b.lt    .Lcrot_scope
    bl      _cap_ptr
    ldr     w0, [x0, CAP_KIND]
    cmp     w0, #CAP_KIND_ADMIN
    b.ne    .Lcrot_scope

    adrp    x0, _g_req@PAGE
    add     x0, x0, _g_req@PAGEOFF
    mov     x19, x0
    ldr     x0, [x19, R_CAPID]
    cbz     x0, .Lcrot_bad
    bl      _find_cap
    cmp     x0, #0
    b.lt    .Lcrot_notfound
    mov     x22, x0
    bl      _cap_ptr
    mov     x23, x0
    ldr     w0, [x23, CAP_KIND]
    cmp     w0, #CAP_KIND_DEV
    b.ne    .Lcrot_bad
    ldr     w0, [x23, CAP_STATE]
    cmp     w0, #CAP_ST_ACTIVE
    b.ne    .Lcrot_state
    ldr     x24, [x23, CAP_EXPIRES]
    cbz     x24, .Lcrot_exp_ok
    bl      _now_sec
    cmp     x0, x24
    b.hi    .Lcrot_expired

.Lcrot_exp_ok:
    bl      _state_backup
    bl      _alloc_cap
    cmp     x0, #0
    b.lt    .Lcrot_limit_restore
    mov     x20, x0
    bl      _cap_ptr
    mov     x21, x0
    mov     x0, x21
    mov     x1, #CAP_SIZE
    bl      _secure_zero
    mov     w0, #1
    str     w0, [x21, CAP_USED]
    mov     x0, sp
    bl      _cap_generate_id
    cbnz    x0, .Lcrot_internal
    mov     x0, x21
    mov     x1, sp
    mov     x2, #16
    bl      _memcpy
    add     x0, x21, CAP_DEV
    mov     x1, #32
    bl      _secure_zero
    add     x0, x23, CAP_DEV
    bl      _strlen
    mov     x25, x0
    add     x0, x21, CAP_DEV
    add     x1, x23, CAP_DEV
    mov     x2, x25
    bl      _memcpy
    ldr     w0, [x23, CAP_SCOPES]
    str     w0, [x21, CAP_SCOPES]
    mov     w0, #CAP_KIND_DEV
    str     w0, [x21, CAP_KIND]
    bl      _now_sec
    str     x0, [x21, CAP_CREATED]
    str     x24, [x21, CAP_EXPIRES]
    mov     w0, #CAP_ST_ACTIVE
    str     w0, [x21, CAP_STATE]
    add     x0, x21, CAP_PREFIX
    mov     x1, #72
    bl      _secure_zero
    add     x0, x23, CAP_PREFIX
    bl      _strlen
    mov     x25, x0
    add     x0, x21, CAP_PREFIX
    add     x1, x23, CAP_PREFIX
    mov     x2, x25
    bl      _memcpy
    add     x0, sp, #16
    mov     x1, #32
    bl      _rng_bytes
    cbnz    x0, .Lcrot_internal
    mov     x0, x21
    add     x1, sp, #16
    bl      _cap_init_crypto
    cbnz    x0, .Lcrot_internal
    mov     w0, #CAP_ST_REVOKED
    str     w0, [x23, CAP_STATE]
    add     x0, x23, CAP_WNONCE
    mov     x1, #60
    bl      _secure_zero
    bl      _stage_after_mutation
    cbnz    w0, .Lcrot_fail_stage
    bl      _tlv_reset
    mov     w0, #TAG_CAP_ID
    add     x1, x21, CAP_ID
    mov     x2, #16
    bl      _tlv_put
    mov     w0, #TAG_CAP_SECRET
    add     x1, sp, #16
    mov     x2, #32
    bl      _tlv_put
    add     x0, x21, CAP_DEV
    bl      _strlen
    mov     x2, x0
    mov     w0, #TAG_DEV_ID
    add     x1, x21, CAP_DEV
    bl      _tlv_put
    mov     w0, #TAG_SCOPES
    ldr     w1, [x21, CAP_SCOPES]
    bl      _tlv_put_u32
    mov     w0, #TAG_EXPIRES
    mov     x1, x24
    bl      _tlv_put_u64
    mov     w0, #TAG_CREATED
    ldr     x1, [x21, CAP_CREATED]
    bl      _tlv_put_u64
    mov     w0, #TAG_CAP_KIND
    mov     w1, #CAP_KIND_DEV
    bl      _tlv_put_u8
    add     x0, x21, CAP_PREFIX
    bl      _strlen
    mov     x2, x0
    mov     w0, #TAG_NAME_PREFIX
    add     x1, x21, CAP_PREFIX
    bl      _tlv_put
    mov     w0, #TAG_FP
    add     x1, x21, CAP_FP
    mov     x2, #32
    bl      _tlv_put
    add     x0, x21, CAP_ID
    mov     x1, #16
    bl      _audit_name_set
    add     x0, sp, #16
    mov     x1, #32
    bl      _secure_zero
    mov     x0, #0
    b       .Lcrot_ret

.Lcrot_internal:
    mov     x25, #E_INTERNAL
    b       .Lcrot_fail_restore

.Lcrot_fail_stage:
    mov     w25, w0
    add     x0, sp, #16
    mov     x1, #32
    bl      _secure_zero
    mov     w0, w25
    b       .Lcrot_ret

.Lcrot_fail_restore:
    bl      _state_restore
    add     x0, sp, #16
    mov     x1, #32
    bl      _secure_zero
    mov     w0, w25
    b       .Lcrot_ret

.Lcrot_limit_restore:
    bl      _state_restore
    mov     x0, #E_LIMIT
    b       .Lcrot_ret

.Lcrot_scope:
    mov     x0, #E_SCOPE
    b       .Lcrot_ret

.Lcrot_bad:
    mov     x0, #E_INVALID_ARG
    b       .Lcrot_ret

.Lcrot_notfound:
    mov     x0, #E_NOT_FOUND
    b       .Lcrot_ret

.Lcrot_state:
    mov     x0, #E_STATE
    b       .Lcrot_ret

.Lcrot_expired:
    mov     x0, #E_EXPIRED

.Lcrot_ret:
    add     sp, sp, #64
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret
