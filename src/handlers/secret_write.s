// secret_write.s -- 秘密写入与状态转换处理器。
//
// 实现 SECRET_PUT、DEPRECATE、ACTIVATE、REVOKE 与 DESTROY 的校验、
// 状态更新和存储暂存。

.include "sys.inc"
.include "nezha.inc"

.text

// 处理 SECRET_PUT：创建新秘密或为现有秘密分配下一个版本。
// 函数支持 CAS 预期版本校验，将旧活跃版本标记为已弃用，加密新版本并暂存存储，
// 最终返回新版本号与摘要元数据。
.globl  _op_secret_put
.p2align 2
_op_secret_put:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    ldr     x0, [x19, R_NAME]
    cbz     x0, .Lput_bad
    ldr     x0, [x19, R_VALUE]
    cbz     x0, .Lput_bad
    adrp    x0, _g_req_flags@PAGE
    add     x0, x0, _g_req_flags@PAGEOFF
    ldr     w0, [x0]
    mov     w2, #FLAG_CAS
    bic     w1, w0, w2
    cbnz    w1, .Lput_bad
    tst     w0, #FLAG_CAS
    b.eq    .Lput_no_cas
    ldr     w1, [x19, R_VERSION_PRESENT]
    cbz     w1, .Lput_bad
    b       .Lput_flags_ok

.Lput_no_cas:
    ldr     w1, [x19, R_VERSION_PRESENT]
    cbnz    w1, .Lput_bad

.Lput_flags_ok:
    ldr     x0, [x19, R_NAME]
    ldr     x1, [x19, R_NAME_LEN]
    bl      _find_secret
    mov     x20, x0
    cmp     x20, #0
    b.ge    .Lput_existing
    adrp    x0, _g_req_flags@PAGE
    add     x0, x0, _g_req_flags@PAGEOFF
    ldr     w0, [x0]
    tst     w0, #FLAG_CAS
    b.eq    .Lput_new_ok
    ldr     w1, [x19, R_VERSION]
    cbnz    w1, .Lput_conflict

.Lput_new_ok:
    bl      _state_backup
    bl      _alloc_secret
    cmp     x0, #0
    b.lt    .Lput_limit
    mov     x20, x0
    mov     x0, x20
    bl      _secret_ptr
    mov     x21, x0
    add     x0, x21, SEC_NAME
    mov     x1, #68
    bl      _secure_zero
    add     x0, x21, SEC_NAME
    ldr     x1, [x19, R_NAME]
    ldr     x2, [x19, R_NAME_LEN]
    bl      _memcpy
    mov     x22, #0
    mov     x23, #1
    bl      _now_sec
    mov     x24, x0
    b       .Lput_after_backup

.Lput_existing:
    mov     x0, x20
    bl      _secret_ptr
    mov     x21, x0
    adrp    x0, _g_req_flags@PAGE
    add     x0, x0, _g_req_flags@PAGEOFF
    ldr     w0, [x0]
    tst     w0, #FLAG_CAS
    b.eq    .Lput_after_find
    ldr     w1, [x19, R_VERSION]
    ldr     w2, [x21, SEC_VCOUNT]
    cmp     w1, w2
    b.ne    .Lput_conflict

.Lput_after_find:
    ldr     w22, [x21, SEC_VCOUNT]
    cmp     w22, #MAX_VERSIONS
    b.hs    .Lput_limit
    add     w23, w22, #1
    bl      _now_sec
    mov     x24, x0
    bl      _state_backup

.Lput_after_backup:
    ldr     w0, [x21, SEC_ACTIVE]
    cbz     w0, .Lput_no_old
    mov     x0, x20
    ldr     w1, [x21, SEC_ACTIVE]
    bl      _version_ptr
    mov     x25, x0
    mov     w0, #ST_DEPRECATED
    str     w0, [x25, V_STATE]
    str     x24, [x25, V_CHANGED]

.Lput_no_old:
    mov     x0, x20
    mov     w1, w23
    bl      _version_ptr
    mov     x25, x0
    str     w23, [x25, V_VERSION]
    mov     w0, #ST_ACTIVE
    str     w0, [x25, V_STATE]
    str     x24, [x25, V_CREATED]
    str     x24, [x25, V_CHANGED]
    strh    wzr, [x25, V_CTLEN]
    ldr     x0, [x19, R_NAME]
    ldr     x1, [x19, R_NAME_LEN]
    mov     x2, x25
    mov     w3, w23
    mov     x4, x24
    ldr     x5, [x19, R_VALUE]
    ldr     x6, [x19, R_VALUE_LEN]
    bl      _encrypt_secret_value
    cbnz    x0, .Lput_enc_fail
    str     w23, [x21, SEC_VCOUNT]
    str     w23, [x21, SEC_ACTIVE]
    bl      _stage_after_mutation
    cbnz    w0, .Lput_ret_status
    bl      _tlv_reset
    mov     w0, #TAG_NAME
    ldr     x1, [x19, R_NAME]
    ldr     x2, [x19, R_NAME_LEN]
    bl      _tlv_put
    mov     w0, #TAG_VERSION
    mov     w1, w23
    bl      _tlv_put_u32
    mov     w0, #TAG_STATE
    mov     w1, #ST_ACTIVE
    bl      _tlv_put_u8
    mov     w0, #TAG_CREATED
    mov     x1, x24
    bl      _tlv_put_u64
    mov     w0, #TAG_CHANGED
    mov     x1, x24
    bl      _tlv_put_u64
    mov     w0, #TAG_LAST4
    add     x1, x25, V_LAST4
    mov     x2, #4
    bl      _tlv_put
    mov     w0, #TAG_DIGEST
    add     x1, x25, V_DIGEST
    mov     x2, #32
    bl      _tlv_put
    adrp    x0, _g_audit_version@PAGE
    add     x0, x0, _g_audit_version@PAGEOFF
    str     w23, [x0]
    mov     x0, #0
    b       .Lput_ret

.Lput_enc_fail:
    bl      _state_restore
    mov     x0, #E_INTERNAL
    b       .Lput_ret

.Lput_bad:
    mov     x0, #E_INVALID_ARG
    b       .Lput_ret

.Lput_conflict:
    mov     x0, #E_VERSION_CONFLICT
    b       .Lput_ret

.Lput_limit:
    mov     x0, #E_LIMIT
    b       .Lput_ret

.Lput_ret_status:

.Lput_ret:
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 处理 SECRET_DEPRECATE：把指定活跃版本转换为已弃用状态。
// 转换前校验目标版本状态，修改状态与变更时间并在目标为活跃版本时清零活跃版本指针，
// 然后暂存存储并返回结果。
.globl  _op_secret_deprecate
.p2align 2
_op_secret_deprecate:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    adrp    x0, _g_req_flags@PAGE
    add     x0, x0, _g_req_flags@PAGEOFF
    ldr     w0, [x0]
    cbnz    w0, .Ldep_bad
    ldr     x0, [x19, R_NAME]
    cbz     x0, .Ldep_bad
    ldr     w0, [x19, R_VERSION_PRESENT]
    cbz     w0, .Ldep_bad
    ldr     x0, [x19, R_NAME]
    ldr     x1, [x19, R_NAME_LEN]
    bl      _find_secret
    cmp     x0, #0
    b.lt    .Ldep_notfound
    mov     x20, x0
    mov     x0, x20
    bl      _secret_ptr
    mov     x21, x0
    ldr     w22, [x19, R_VERSION]
    cmp     w22, #1
    b.lo    .Ldep_notfound
    ldr     w0, [x21, SEC_VCOUNT]
    cmp     w22, w0
    b.hi    .Ldep_notfound
    mov     x0, x20
    mov     w1, w22
    bl      _version_ptr
    mov     x23, x0
    ldr     w0, [x23, V_STATE]
    cmp     w0, #ST_REVOKED
    b.eq    .Ldep_revoked
    cmp     w0, #ST_DESTROYED
    b.eq    .Ldep_destroyed
    cmp     w0, #ST_ACTIVE
    b.ne    .Ldep_state
    bl      _state_backup
    bl      _now_sec
    mov     x24, x0
    mov     w0, #ST_DEPRECATED
    str     w0, [x23, V_STATE]
    str     x24, [x23, V_CHANGED]
    ldr     w0, [x21, SEC_ACTIVE]
    cmp     w0, w22
    b.ne    .Ldep_stage
    str     wzr, [x21, SEC_ACTIVE]

.Ldep_stage:
    bl      _stage_after_mutation
    cbnz    w0, .Ldep_ret
    bl      _tlv_reset
    mov     w0, #TAG_NAME
    ldr     x1, [x19, R_NAME]
    ldr     x2, [x19, R_NAME_LEN]
    bl      _tlv_put
    mov     w0, #TAG_VERSION
    mov     w1, w22
    bl      _tlv_put_u32
    mov     w0, #TAG_STATE
    mov     w1, #ST_DEPRECATED
    bl      _tlv_put_u8
    mov     w0, #TAG_CHANGED
    mov     x1, x24
    bl      _tlv_put_u64
    adrp    x0, _g_audit_version@PAGE
    add     x0, x0, _g_audit_version@PAGEOFF
    str     w22, [x0]
    mov     x0, #0
    b       .Ldep_ret

.Ldep_bad:
    mov     x0, #E_INVALID_ARG
    b       .Ldep_ret

.Ldep_notfound:
    mov     x0, #E_NOT_FOUND
    b       .Ldep_ret

.Ldep_revoked:
    mov     x0, #E_REVOKED
    b       .Ldep_ret

.Ldep_destroyed:
    mov     x0, #E_DESTROYED
    b       .Ldep_ret

.Ldep_state:
    mov     x0, #E_STATE

.Ldep_ret:
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 处理 SECRET_ACTIVATE：激活指定已弃用版本。
// 若之前存在其他活跃版本，则先把该版本降级为已弃用，再把目标版本设为活跃；
// 对已处于活跃状态的版本执行幂等成功返回。
.globl  _op_secret_activate
.p2align 2
_op_secret_activate:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    adrp    x0, _g_req_flags@PAGE
    add     x0, x0, _g_req_flags@PAGEOFF
    ldr     w0, [x0]
    cbnz    w0, .Lact_bad
    ldr     x0, [x19, R_NAME]
    cbz     x0, .Lact_bad
    ldr     w0, [x19, R_VERSION_PRESENT]
    cbz     w0, .Lact_bad
    ldr     x0, [x19, R_NAME]
    ldr     x1, [x19, R_NAME_LEN]
    bl      _find_secret
    cmp     x0, #0
    b.lt    .Lact_notfound
    mov     x20, x0
    mov     x0, x20
    bl      _secret_ptr
    mov     x21, x0
    ldr     w22, [x19, R_VERSION]
    cmp     w22, #1
    b.lo    .Lact_notfound
    ldr     w0, [x21, SEC_VCOUNT]
    cmp     w22, w0
    b.hi    .Lact_notfound
    mov     x0, x20
    mov     w1, w22
    bl      _version_ptr
    mov     x23, x0
    ldr     w0, [x23, V_STATE]
    cmp     w0, #ST_REVOKED
    b.eq    .Lact_revoked
    cmp     w0, #ST_DESTROYED
    b.eq    .Lact_destroyed
    cmp     w0, #ST_ACTIVE
    b.eq    .Lact_already
    cmp     w0, #ST_DEPRECATED
    b.ne    .Lact_state
    bl      _state_backup
    bl      _now_sec
    mov     x24, x0
    ldr     w25, [x21, SEC_ACTIVE]
    cbz     w25, .Lact_no_prev
    cmp     w25, w22
    b.eq    .Lact_no_prev
    mov     x0, x20
    mov     w1, w25
    bl      _version_ptr
    mov     x26, x0
    ldr     w0, [x26, V_STATE]
    cmp     w0, #ST_ACTIVE
    b.ne    .Lact_no_prev
    mov     w0, #ST_DEPRECATED
    str     w0, [x26, V_STATE]
    str     x24, [x26, V_CHANGED]

.Lact_no_prev:
    mov     w0, #ST_ACTIVE
    str     w0, [x23, V_STATE]
    str     x24, [x23, V_CHANGED]
    str     w22, [x21, SEC_ACTIVE]
    bl      _stage_after_mutation
    cbnz    w0, .Lact_ret
    ldr     x24, [x23, V_CHANGED]
    b       .Lact_resp

.Lact_already:
    mov     w0, #ST_ACTIVE
    ldr     x24, [x23, V_CHANGED]

.Lact_resp:
    bl      _tlv_reset
    mov     w0, #TAG_NAME
    ldr     x1, [x19, R_NAME]
    ldr     x2, [x19, R_NAME_LEN]
    bl      _tlv_put
    mov     w0, #TAG_VERSION
    mov     w1, w22
    bl      _tlv_put_u32
    mov     w0, #TAG_STATE
    mov     w1, #ST_ACTIVE
    bl      _tlv_put_u8
    mov     w0, #TAG_CHANGED
    mov     x1, x24
    bl      _tlv_put_u64
    adrp    x0, _g_audit_version@PAGE
    add     x0, x0, _g_audit_version@PAGEOFF
    str     w22, [x0]
    mov     x0, #0
    b       .Lact_ret

.Lact_bad:
    mov     x0, #E_INVALID_ARG
    b       .Lact_ret

.Lact_notfound:
    mov     x0, #E_NOT_FOUND
    b       .Lact_ret

.Lact_revoked:
    mov     x0, #E_REVOKED
    b       .Lact_ret

.Lact_destroyed:
    mov     x0, #E_DESTROYED
    b       .Lact_ret

.Lact_state:
    mov     x0, #E_STATE

.Lact_ret:
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 处理 SECRET_REVOKE：吊销活跃或已弃用版本。
// 函数安全清零该版本的密文、标签、随机数和包裹密钥区域，
// 把密文长度设为零并更新状态与变更时间，随后暂存存储。
.globl  _op_secret_revoke
.p2align 2
_op_secret_revoke:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    adrp    x0, _g_req_flags@PAGE
    add     x0, x0, _g_req_flags@PAGEOFF
    ldr     w0, [x0]
    cbnz    w0, .Lrev_bad
    ldr     x0, [x19, R_NAME]
    cbz     x0, .Lrev_bad
    ldr     w0, [x19, R_VERSION_PRESENT]
    cbz     w0, .Lrev_bad
    ldr     x0, [x19, R_NAME]
    ldr     x1, [x19, R_NAME_LEN]
    bl      _find_secret
    cmp     x0, #0
    b.lt    .Lrev_notfound
    mov     x20, x0
    mov     x0, x20
    bl      _secret_ptr
    mov     x21, x0
    ldr     w22, [x19, R_VERSION]
    cmp     w22, #1
    b.lo    .Lrev_notfound
    ldr     w0, [x21, SEC_VCOUNT]
    cmp     w22, w0
    b.hi    .Lrev_notfound
    mov     x0, x20
    mov     w1, w22
    bl      _version_ptr
    mov     x23, x0
    ldr     w0, [x23, V_STATE]
    cmp     w0, #ST_ACTIVE
    b.eq    .Lrev_state_ok
    cmp     w0, #ST_DEPRECATED
    b.ne    .Lrev_state

.Lrev_state_ok:
    bl      _state_backup
    bl      _now_sec
    mov     x24, x0
    add     x0, x23, V_NONCE
    mov     x1, #4124
    bl      _secure_zero
    add     x0, x23, #4096
    add     x0, x0, #92
    mov     x1, #60
    bl      _secure_zero
    strh    wzr, [x23, V_CTLEN]
    mov     w0, #ST_REVOKED
    str     w0, [x23, V_STATE]
    str     x24, [x23, V_CHANGED]
    ldr     w0, [x21, SEC_ACTIVE]
    cmp     w0, w22
    b.ne    .Lrev_stage
    str     wzr, [x21, SEC_ACTIVE]

.Lrev_stage:
    bl      _stage_after_mutation
    cbnz    w0, .Lrev_ret
    bl      _tlv_reset
    mov     w0, #TAG_NAME
    ldr     x1, [x19, R_NAME]
    ldr     x2, [x19, R_NAME_LEN]
    bl      _tlv_put
    mov     w0, #TAG_VERSION
    mov     w1, w22
    bl      _tlv_put_u32
    mov     w0, #TAG_STATE
    mov     w1, #ST_REVOKED
    bl      _tlv_put_u8
    mov     w0, #TAG_CHANGED
    mov     x1, x24
    bl      _tlv_put_u64
    adrp    x0, _g_audit_version@PAGE
    add     x0, x0, _g_audit_version@PAGEOFF
    str     w22, [x0]
    mov     x0, #0
    b       .Lrev_ret

.Lrev_bad:
    mov     x0, #E_INVALID_ARG
    b       .Lrev_ret

.Lrev_notfound:
    mov     x0, #E_NOT_FOUND
    b       .Lrev_ret

.Lrev_state:
    mov     x0, #E_STATE

.Lrev_ret:
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 处理 SECRET_DESTROY：销毁单个版本或全部未销毁版本。
// 销毁会清零密文相关字段、末四位，并把状态设为已销毁；
// 未指定版本时遍历所有版本并返回实际销毁数量，若无可销毁版本则返回状态错误。
.globl  _op_secret_destroy
.p2align 2
_op_secret_destroy:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]

    adrp    x19, _g_req@PAGE
    add     x19, x19, _g_req@PAGEOFF
    adrp    x0, _g_req_flags@PAGE
    add     x0, x0, _g_req_flags@PAGEOFF
    ldr     w0, [x0]
    mov     w1, #FLAG_DESTROY_ALL
    bic     w0, w0, w1
    cbnz    w0, .Ldst_bad
    ldr     x0, [x19, R_NAME]
    cbz     x0, .Ldst_bad
    ldr     x0, [x19, R_NAME]
    ldr     x1, [x19, R_NAME_LEN]
    bl      _find_secret
    cmp     x0, #0
    b.lt    .Ldst_notfound
    mov     x20, x0
    mov     x0, x20
    bl      _secret_ptr
    mov     x21, x0
    ldr     w0, [x19, R_VERSION_PRESENT]
    cbz     w0, .Ldst_all
    adrp    x0, _g_req_flags@PAGE
    add     x0, x0, _g_req_flags@PAGEOFF
    ldr     w0, [x0]
    tst     w0, #FLAG_DESTROY_ALL
    b.ne    .Ldst_bad
    ldr     w22, [x19, R_VERSION]
    cmp     w22, #1
    b.lo    .Ldst_notfound
    ldr     w0, [x21, SEC_VCOUNT]
    cmp     w22, w0
    b.hi    .Ldst_notfound
    mov     x0, x20
    mov     w1, w22
    bl      _version_ptr
    mov     x23, x0
    ldr     w0, [x23, V_STATE]
    cmp     w0, #ST_DESTROYED
    b.eq    .Ldst_state
    bl      _state_backup
    bl      _now_sec
    mov     x24, x0
    mov     x25, #1
    b       .Ldst_do_zero

.Ldst_all:
    bl      _state_backup
    bl      _now_sec
    mov     x24, x0
    mov     x25, #0
    mov     x26, #1

.Ldst_all_loop:
    ldr     w0, [x21, SEC_VCOUNT]
    cmp     w26, w0
    b.hi    .Ldst_all_done
    mov     x0, x20
    mov     w1, w26
    bl      _version_ptr
    mov     x23, x0
    ldr     w0, [x23, V_STATE]
    cmp     w0, #ST_DESTROYED
    b.eq    .Ldst_all_next
    add     x0, x23, V_NONCE
    mov     x1, #4124
    bl      _secure_zero
    add     x0, x23, #4096
    add     x0, x0, #92
    mov     x1, #60
    bl      _secure_zero
    add     x0, x23, V_LAST4
    mov     x1, #4
    bl      _secure_zero
    strh    wzr, [x23, V_CTLEN]
    mov     w0, #ST_DESTROYED
    str     w0, [x23, V_STATE]
    str     x24, [x23, V_CHANGED]
    ldr     w0, [x21, SEC_ACTIVE]
    cmp     w0, w26
    b.ne    .Ldst_all_inc
    str     wzr, [x21, SEC_ACTIVE]

.Ldst_all_inc:
    add     x25, x25, #1

.Ldst_all_next:
    add     x26, x26, #1
    b       .Ldst_all_loop

.Ldst_all_done:
    cbz     x25, .Ldst_all_empty
    mov     w22, #0
    b       .Ldst_stage

.Ldst_all_empty:
    bl      _state_restore
    mov     x0, #E_STATE
    b       .Ldst_ret

.Ldst_do_zero:
    add     x0, x23, V_NONCE
    mov     x1, #4124
    bl      _secure_zero
    add     x0, x23, #4096
    add     x0, x0, #92
    mov     x1, #60
    bl      _secure_zero
    add     x0, x23, V_LAST4
    mov     x1, #4
    bl      _secure_zero
    strh    wzr, [x23, V_CTLEN]
    mov     w0, #ST_DESTROYED
    str     w0, [x23, V_STATE]
    str     x24, [x23, V_CHANGED]
    ldr     w0, [x21, SEC_ACTIVE]
    cmp     w0, w22
    b.ne    .Ldst_stage
    str     wzr, [x21, SEC_ACTIVE]

.Ldst_stage:
    bl      _stage_after_mutation
    cbnz    w0, .Ldst_ret
    bl      _tlv_reset
    mov     w0, #TAG_NAME
    ldr     x1, [x19, R_NAME]
    ldr     x2, [x19, R_NAME_LEN]
    bl      _tlv_put
    mov     w0, #TAG_VERSION
    mov     w1, w22
    bl      _tlv_put_u32
    mov     w0, #TAG_STATE
    mov     w1, #ST_DESTROYED
    bl      _tlv_put_u8
    mov     w0, #TAG_COUNT
    mov     w1, w25
    bl      _tlv_put_u32
    adrp    x0, _g_audit_version@PAGE
    add     x0, x0, _g_audit_version@PAGEOFF
    str     w22, [x0]
    mov     x0, #0
    b       .Ldst_ret

.Ldst_bad:
    mov     x0, #E_INVALID_ARG
    b       .Ldst_ret

.Ldst_notfound:
    mov     x0, #E_NOT_FOUND
    b       .Ldst_ret

.Ldst_state:
    mov     x0, #E_STATE

.Ldst_ret:
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret
