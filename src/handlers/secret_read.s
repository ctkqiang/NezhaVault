// secret_read.s -- 秘密读取与元数据查询处理器。
//
// 实现 HELLO、SECRET_GET、SECRET_INSPECT、SECRET_LIST 以及列表前缀匹配辅助函数。

.include "sys.inc"
.include "nezha.inc"

.text

// 判断秘密名称是否同时满足能力前缀与请求列表前缀过滤条件。
// 任一前缀非空时按字节前缀进行匹配，全部满足返回 1，否则返回 0。
.p2align 2
_list_match:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    add     x0, x19, SEC_NAME
    bl      _strlen
    mov     x24, x0
    cbz     x21, .Llm_cap_ok
    cmp     x24, x21
    b.lo    .Llm_no
    add     x0, x19, SEC_NAME
    add     x1, x20, CAP_PREFIX
    mov     x2, x21
    bl      _ct_equal
    cbz     x0, .Llm_no

.Llm_cap_ok:
    cbz     x23, .Llm_yes
    cmp     x24, x23
    b.lo    .Llm_no
    add     x0, x19, SEC_NAME
    mov     x1, x22
    mov     x2, x23
    bl      _ct_equal
    cbz     x0, .Llm_no

.Llm_yes:
    mov     x0, #1
    b       .Llm_ret

.Llm_no:
    mov     x0, #0

.Llm_ret:
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 处理未认证 HELLO 请求。
// 返回协议版本、仓库标识、密码套件名称、最大帧长度、最大值长度以及 PBKDF2
// 迭代次数。
.globl  _op_hello
.p2align 2
_op_hello:
    stp     x29, x30, [sp, #-16]!

    bl      _tlv_reset
    mov     w0, #TAG_PROTO_VER
    mov     w1, #1
    bl      _tlv_put_u8
    mov     w0, #TAG_VAULT_ID
    adrp    x1, _g_vault_id@PAGE
    add     x1, x1, _g_vault_id@PAGEOFF
    adrp    x2, _g_vault_id_len@PAGE
    add     x2, x2, _g_vault_id_len@PAGEOFF
    ldr     x2, [x2]
    bl      _tlv_put
    mov     w0, #TAG_SUITE
    adrp    x1, _s_suite@PAGE
    add     x1, x1, _s_suite@PAGEOFF
    mov     x2, #LEN_SUITE
    bl      _tlv_put
    mov     w0, #TAG_MAX_FRAME
    mov     w1, #MAX_FRAME
    bl      _tlv_put_u32
    mov     w0, #TAG_MAX_VALUE
    mov     w1, #MAX_VALUE
    bl      _tlv_put_u32
    mov     w0, #TAG_ITERATIONS
    adrp    x1, _g_iterations@PAGE
    add     x1, x1, _g_iterations@PAGEOFF
    ldr     w1, [x1]
    bl      _tlv_put_u32
    mov     x0, #0

    ldp     x29, x30, [sp], #16
    ret

// 处理 SECRET_GET：按默认活跃版本或显式版本读取秘密明文。
// 函数校验显式标志与版本字段配对，检查版本状态以及弃用版本所需权限，解密后将明文、
// 元数据与摘要写入响应，并立即清零明文临时缓冲。
.globl  _op_secret_get
.p2align 2
_op_secret_get:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    ldr     x0, [x19, R_NAME]
    cbz     x0, .Lget_bad
    adrp    x0, _g_req_flags@PAGE
    add     x0, x0, _g_req_flags@PAGEOFF
    ldr     w0, [x0]
    mov     w2, #FLAG_EXPLICIT_VERSION
    bic     w1, w0, w2
    cbnz    w1, .Lget_bad
    and     w24, w0, #FLAG_EXPLICIT_VERSION
    ldr     w25, [x19, R_VERSION_PRESENT]
    cmp     w24, #0
    b.eq    .Lget_flag0
    cbz     w25, .Lget_bad
    b       .Lget_flags_ok

.Lget_flag0:
    cbnz    w25, .Lget_bad

.Lget_flags_ok:
    ldr     x0, [x19, R_NAME]
    ldr     x1, [x19, R_NAME_LEN]
    bl      _find_secret
    cmp     x0, #0
    b.lt    .Lget_notfound
    mov     x20, x0
    mov     x0, x20
    bl      _secret_ptr
    mov     x21, x0
    cbz     w24, .Lget_default
    ldr     w22, [x19, R_VERSION]
    cmp     w22, #1
    b.lo    .Lget_notfound
    ldr     w0, [x21, SEC_VCOUNT]
    cmp     w22, w0
    b.hi    .Lget_notfound
    b       .Lget_have_ver

.Lget_default:
    ldr     w22, [x21, SEC_ACTIVE]
    cbz     w22, .Lget_explicit_req

.Lget_have_ver:
    mov     x0, x20
    mov     w1, w22
    bl      _version_ptr
    mov     x23, x0
    ldr     w0, [x23, V_STATE]
    cmp     w0, #ST_ACTIVE
    b.eq    .Lget_state_ok
    cmp     w0, #ST_DEPRECATED
    b.ne    .Lget_check_revoked
    adrp    x0, _g_auth_cap_idx@PAGE
    add     x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr     w0, [x0]
    bl      _cap_ptr
    ldr     w1, [x0, CAP_SCOPES]
    tst     w1, #SCOPE_DEPRECATED_OK
    b.ne    .Lget_state_ok
    mov     x0, #E_DEPRECATED_FORBIDDEN
    b       .Lget_ret

.Lget_check_revoked:
    cmp     w0, #ST_REVOKED
    b.ne    .Lget_check_destroyed
    mov     x0, #E_REVOKED
    b       .Lget_ret

.Lget_check_destroyed:
    cmp     w0, #ST_DESTROYED
    b.ne    .Lget_state_err
    mov     x0, #E_DESTROYED
    b       .Lget_ret

.Lget_state_err:
    mov     x0, #E_STATE
    b       .Lget_ret

.Lget_state_ok:
    ldr     x0, [x19, R_NAME]
    ldr     x1, [x19, R_NAME_LEN]
    mov     x2, x23
    mov     w3, w22
    ldr     x4, [x23, V_CREATED]
    adrp    x5, _g_secret_tmp@PAGE
    add     x5, x5, _g_secret_tmp@PAGEOFF
    bl      _decrypt_secret_value
    cmp     x0, #0
    b.lt    .Lget_internal
    mov     x24, x0
    bl      _tlv_reset
    mov     w0, #TAG_NAME
    ldr     x1, [x19, R_NAME]
    ldr     x2, [x19, R_NAME_LEN]
    bl      _tlv_put
    mov     w0, #TAG_VERSION
    mov     w1, w22
    bl      _tlv_put_u32
    mov     w0, #TAG_STATE
    ldr     w1, [x23, V_STATE]
    bl      _tlv_put_u8
    mov     w0, #TAG_VALUE
    adrp    x1, _g_secret_tmp@PAGE
    add     x1, x1, _g_secret_tmp@PAGEOFF
    mov     x2, x24
    bl      _tlv_put
    mov     w0, #TAG_DIGEST
    add     x1, x23, V_DIGEST
    mov     x2, #32
    bl      _tlv_put
    mov     w0, #TAG_LAST4
    add     x1, x23, V_LAST4
    mov     x2, #4
    bl      _tlv_put
    mov     w0, #TAG_CREATED
    ldr     x1, [x23, V_CREATED]
    bl      _tlv_put_u64
    mov     w0, #TAG_CHANGED
    ldr     x1, [x23, V_CHANGED]
    bl      _tlv_put_u64
    adrp    x0, _g_secret_tmp@PAGE
    add     x0, x0, _g_secret_tmp@PAGEOFF
    mov     x1, #MAX_VALUE
    bl      _secure_zero
    adrp    x0, _g_audit_version@PAGE
    add     x0, x0, _g_audit_version@PAGEOFF
    str     w22, [x0]
    mov     x0, #0
    b       .Lget_ret

.Lget_bad:
    mov     x0, #E_INVALID_ARG
    b       .Lget_ret

.Lget_notfound:
    mov     x0, #E_NOT_FOUND
    b       .Lget_ret

.Lget_explicit_req:
    mov     x0, #E_EXPLICIT_REQUIRED
    b       .Lget_ret

.Lget_internal:
    mov     x0, #E_INTERNAL

.Lget_ret:
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 处理 SECRET_INSPECT：返回指定秘密的只读元数据。
// 响应包含活跃版本、版本总数以及每个版本的嵌套记录，只暴露状态、时间、
// 末四位和摘要，绝不返回秘密值。
.globl  _op_secret_inspect
.p2align 2
_op_secret_inspect:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    ldr     x0, [x19, R_NAME]
    cbz     x0, .Linsp_bad
    ldr     x0, [x19, R_NAME]
    ldr     x1, [x19, R_NAME_LEN]
    bl      _find_secret
    cmp     x0, #0
    b.lt    .Linsp_notfound
    mov     x20, x0
    mov     x0, x20
    bl      _secret_ptr
    mov     x21, x0
    bl      _tlv_reset
    mov     w0, #TAG_NAME
    ldr     x1, [x19, R_NAME]
    ldr     x2, [x19, R_NAME_LEN]
    bl      _tlv_put
    mov     w0, #TAG_ACTIVE_VERSION
    ldr     w1, [x21, SEC_ACTIVE]
    bl      _tlv_put_u32
    mov     w0, #TAG_COUNT
    ldr     w1, [x21, SEC_VCOUNT]
    bl      _tlv_put_u32
    mov     x22, #1

.Linsp_loop:
    ldr     w0, [x21, SEC_VCOUNT]
    cmp     w22, w0
    b.hi    .Linsp_ok
    mov     x0, x20
    mov     x1, x22
    bl      _version_ptr
    mov     x23, x0
    bl      _tlv_open_record
    cmp     x0, #0
    b.lt    .Linsp_ok
    mov     x24, x0
    mov     x0, x23
    bl      _put_secret_meta
    mov     x0, x24
    bl      _tlv_close_record
    add     x22, x22, #1
    b       .Linsp_loop

.Linsp_ok:
    mov     x0, #0
    b       .Linsp_ret

.Linsp_bad:
    mov     x0, #E_INVALID_ARG
    b       .Linsp_ret

.Linsp_notfound:
    mov     x0, #E_NOT_FOUND

.Linsp_ret:
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 处理 SECRET_LIST：按能力前缀和可选请求前缀列出秘密元数据。
// 函数先统计匹配数量，再为每个匹配秘密输出名称、活跃版本、版本数、
// 最新状态与变更时间等记录。
.globl  _op_secret_list
.p2align 2
_op_secret_list:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    adrp    x0, _g_auth_cap_idx@PAGE
    add     x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr     w0, [x0]
    cmp     w0, #0
    b.lt    .Llist_internal
    bl      _cap_ptr
    mov     x20, x0
    add     x0, x20, CAP_PREFIX
    bl      _strlen
    mov     x21, x0
    ldr     w0, [x19, R_PREFIX_PRESENT]
    cbz     w0, .Llist_no_rpref
    ldr     x22, [x19, R_PREFIX]
    ldr     x23, [x19, R_PREFIX_LEN]
    b       .Llist_pref_ok

.Llist_no_rpref:
    mov     x22, #0
    mov     x23, #0

.Llist_pref_ok:
    mov     x27, #0
    mov     x24, #0

.Llist_pass1:
    cmp     x24, #MAX_SECRETS
    b.hs    .Llist_pass1_done
    mov     x0, x24
    bl      _secret_ptr
    mov     x25, x0
    ldr     w1, [x25, SEC_USED]
    cbz     w1, .Llist_p1_next
    mov     x0, x25
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      _list_match
    cbz     x0, .Llist_p1_next
    add     x27, x27, #1

.Llist_p1_next:
    add     x24, x24, #1
    b       .Llist_pass1

.Llist_pass1_done:
    bl      _tlv_reset
    mov     w0, #TAG_COUNT
    mov     w1, w27
    bl      _tlv_put_u32
    mov     x24, #0

.Llist_pass2:
    cmp     x24, #MAX_SECRETS
    b.hs    .Llist_ok
    mov     x0, x24
    bl      _secret_ptr
    mov     x25, x0
    ldr     w1, [x25, SEC_USED]
    cbz     w1, .Llist_p2_next
    mov     x0, x25
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    mov     x4, x23
    bl      _list_match
    cbz     x0, .Llist_p2_next
    bl      _tlv_open_record
    cmp     x0, #0
    b.lt    .Llist_ok
    mov     x26, x0
    add     x0, x25, SEC_NAME
    bl      _strlen
    mov     x2, x0
    mov     w0, #TAG_NAME
    add     x1, x25, SEC_NAME
    bl      _tlv_put
    mov     w0, #TAG_ACTIVE_VERSION
    ldr     w1, [x25, SEC_ACTIVE]
    bl      _tlv_put_u32
    mov     w0, #TAG_COUNT
    ldr     w1, [x25, SEC_VCOUNT]
    bl      _tlv_put_u32
    ldr     w1, [x25, SEC_VCOUNT]
    cbz     w1, .Llist_rec_close
    mov     x0, x24
    bl      _version_ptr
    mov     x28, x0
    mov     w0, #TAG_STATE
    ldr     w1, [x28, V_STATE]
    bl      _tlv_put_u8
    mov     w0, #TAG_CHANGED
    ldr     x1, [x28, V_CHANGED]
    bl      _tlv_put_u64

.Llist_rec_close:
    mov     x0, x26
    bl      _tlv_close_record

.Llist_p2_next:
    add     x24, x24, #1
    b       .Llist_pass2

.Llist_ok:
    mov     x0, #0
    b       .Llist_ret

.Llist_internal:
    mov     x0, #E_INTERNAL

.Llist_ret:
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret
