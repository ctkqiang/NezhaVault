// request.s -- 请求调度、鉴权授权与关闭处理器。
//
// 完成请求解析、授权检查、处理器分派、预回复审计、存储提交、响应构造以及 SHUTDOWN。

.include "sys.inc"
.include "nezha.inc"

.text

// 处理 SHUTDOWN：仅允许管理员能力请求关闭服务。
// 设置全局关闭标志，调度器在发送响应后执行清理并退出进程。
.globl  _op_shutdown
.p2align 2
_op_shutdown:
    stp     x29, x30, [sp, #-16]!

    adrp    x0, _g_auth_cap_idx@PAGE
    add     x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr     w0, [x0]
    cmp     w0, #0
    b.lt    .Lshut_scope
    bl      _cap_ptr
    ldr     w0, [x0, CAP_KIND]
    cmp     w0, #CAP_KIND_ADMIN
    b.ne    .Lshut_scope
    adrp    x0, _g_shutdown@PAGE
    add     x0, x0, _g_shutdown@PAGEOFF
    mov     w1, #1
    str     w1, [x0]
    mov     x0, #0
    b       .Lshut_ret

.Lshut_scope:
    mov     x0, #E_SCOPE

.Lshut_ret:
    ldp     x29, x30, [sp], #16
    ret

// 请求调度主流程：解析请求头、构造审计主体、解析 TLV、验证能力与权限、
// 分派处理器并完成审计与响应。
// 所有成功与失败路径都统一进入结束阶段，确保先持久化审计记录再提交变更并发送响应，
// 并在异常时执行状态恢复与清零。
.globl  _process_request
.p2align 2
_process_request:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]

    ldr     x1, =CONN_STRIDE
    mul     x0, x0, x1
    adrp    x1, _g_conns@PAGE
    add     x1, x1, _g_conns@PAGEOFF
    add     x19, x1, x0
    add     x20, x19, #C_READBUF
    bl      _tlv_reset
    adrp    x0, _g_req@PAGE
    add     x0, x0, _g_req@PAGEOFF
    mov     x1, #R_SIZE
    bl      _secure_zero
    adrp    x0, _g_who_len@PAGE
    add     x0, x0, _g_who_len@PAGEOFF
    str     xzr, [x0]
    adrp    x0, _g_audit_name_len@PAGE
    add     x0, x0, _g_audit_name_len@PAGEOFF
    str     xzr, [x0]
    adrp    x0, _g_audit_version@PAGE
    add     x0, x0, _g_audit_version@PAGEOFF
    str     wzr, [x0]
    adrp    x0, _g_stage_flag@PAGE
    add     x0, x0, _g_stage_flag@PAGEOFF
    str     wzr, [x0]
    adrp    x0, _g_auth_cap_idx@PAGE
    add     x0, x0, _g_auth_cap_idx@PAGEOFF
    mov     w1, #-1
    str     w1, [x0]
    adrp    x0, _g_status@PAGE
    add     x0, x0, _g_status@PAGEOFF
    str     wzr, [x0]
    mov     x21, #0
    mov     x22, #0
    mov     x23, #0
    mov     x26, #0
    ldrb    w0, [x20, RH_OP]
    mov     x26, x0
    adrp    x1, _g_audit_op@PAGE
    add     x1, x1, _g_audit_op@PAGEOFF
    str     w0, [x1]
    add     x0, x20, #RH_REQID
    bl      _be64_load
    adrp    x1, _g_cur_reqid@PAGE
    add     x1, x1, _g_cur_reqid@PAGEOFF
    str     x0, [x1]
    mov     x0, x20
    bl      _be32_load
    movz    w1, #0x5631
    movk    w1, #0x4e5a, lsl #16
    cmp     w0, w1
    b.ne    .Lpr_bad_proto
    ldrb    w0, [x20, RH_PROTO]
    cmp     w0, #1
    b.ne    .Lpr_bad_proto
    add     x0, x20, #RH_FLAGS
    bl      _be16_load
    mov     x21, x0
    adrp    x1, _g_req_flags@PAGE
    add     x1, x1, _g_req_flags@PAGEOFF
    str     w0, [x1]
    add     x0, x20, #RH_BODYLEN
    bl      _be32_load
    mov     x23, x0
    add     x0, x20, #RH_AUTHLEN
    bl      _be32_load
    mov     x22, x0
    cmp     x22, #MAX_AUTH
    b.hi    .Lpr_frame_too_large
    mov     x1, #(MAX_FRAME-REQ_HDR)
    cmp     x23, x1
    b.hi    .Lpr_frame_too_large
    add     x1, x22, x23
    add     x1, x1, #REQ_HDR
    cmp     x1, #MAX_FRAME
    b.hi    .Lpr_frame_too_large
    add     x24, x20, #REQ_HDR
    add     x25, x24, x22
    mov     x0, x24
    mov     x1, x22
    bl      _build_who
    cmp     w0, #0
    b.ne    .Lpr_bad_proto
    mov     x0, x25
    mov     x1, x23
    adrp    x2, _g_req@PAGE
    add     x2, x2, _g_req@PAGEOFF
    bl      _parse_tlvs
    cbnz    w0, .Lpr_set_status
    adrp    x27, _g_req@PAGE
    add     x27, x27, _g_req@PAGEOFF
    ldr     x1, [x27, R_NAME]
    cbz     x1, .Lpr_name_capid
    ldr     x2, [x27, R_NAME_LEN]
    mov     x0, x1
    mov     x1, x2
    bl      _audit_name_set
    b       .Lpr_name_done

.Lpr_name_capid:
    ldr     x1, [x27, R_CAPID]
    cbz     x1, .Lpr_name_dev
    mov     x2, #16
    mov     x0, x1
    mov     x1, x2
    bl      _audit_name_set
    b       .Lpr_name_done

.Lpr_name_dev:
    ldr     x1, [x27, R_DEV]
    cbz     x1, .Lpr_name_done
    ldr     x2, [x27, R_DEV_LEN]
    mov     x0, x1
    mov     x1, x2
    bl      _audit_name_set

.Lpr_name_done:
    ldr     w0, [x27, R_VERSION_PRESENT]
    cbz     w0, .Lpr_ver_done
    ldr     w0, [x27, R_VERSION]
    adrp    x1, _g_audit_version@PAGE
    add     x1, x1, _g_audit_version@PAGEOFF
    str     w0, [x1]

.Lpr_ver_done:
    cmp     x26, #OP_HELLO
    b.ne    .Lpr_need_auth
    cbnz    x22, .Lpr_bad_proto
    cbnz    x21, .Lpr_invalid_arg
    cbnz    x23, .Lpr_invalid_arg
    bl      _op_hello
    b       .Lpr_set_status

// 进入认证与授权阶段：校验认证块、检查操作所需权限位。
// 对秘密操作还会按能力前缀检查目标名称是否符合授权范围。

.Lpr_need_auth:
    cbz     x22, .Lpr_auth_fail
    mov     x0, x20
    mov     x1, x25
    mov     x2, x23
    mov     x3, x24
    mov     x4, x22
    bl      _auth_verify
    cbnz    w0, .Lpr_set_status
    mov     w0, w26
    bl      _op_required_scope
    mov     w27, w0
    cbz     w27, .Lpr_unsupported
    adrp    x0, _g_auth_cap_idx@PAGE
    add     x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr     w0, [x0]
    bl      _cap_ptr
    mov     x28, x0
    ldr     w1, [x28, CAP_SCOPES]
    tst     w1, w27
    b.ne    .Lpr_scope_ok
    mov     w0, #E_SCOPE
    b       .Lpr_set_status

.Lpr_scope_ok:
    cmp     x26, #OP_SECRET_PUT
    b.lo    .Lpr_dispatch
    cmp     x26, #OP_SECRET_DESTROY
    b.hi    .Lpr_dispatch
    add     x0, x28, CAP_PREFIX
    bl      _strlen
    cbz     x0, .Lpr_dispatch
    mov     x27, x0
    adrp    x28, _g_req@PAGE
    add     x28, x28, _g_req@PAGEOFF
    ldr     x1, [x28, R_NAME]
    cbz     x1, .Lpr_dispatch
    ldr     x2, [x28, R_NAME_LEN]
    cmp     x2, x27
    b.lo    .Lpr_scope_deny
    adrp    x0, _g_auth_cap_idx@PAGE
    add     x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr     w0, [x0]
    bl      _cap_ptr
    add     x1, x0, CAP_PREFIX
    adrp    x0, _g_req@PAGE
    add     x0, x0, _g_req@PAGEOFF
    ldr     x0, [x0, R_NAME]
    mov     x2, x27
    bl      _ct_equal
    cbnz    x0, .Lpr_dispatch

.Lpr_scope_deny:
    mov     w0, #E_SCOPE
    b       .Lpr_set_status

// 根据操作码分派到具体处理器。
// 每个处理器返回状态码，零表示成功，非零错误码将进入统一拒绝审计路径。

.Lpr_dispatch:
    cmp     x26, #OP_SECRET_PUT
    b.ne    .Lpr_d1
    bl      _op_secret_put
    b       .Lpr_set_status

.Lpr_d1:
    cmp     x26, #OP_SECRET_GET
    b.ne    .Lpr_d2
    bl      _op_secret_get
    b       .Lpr_set_status

.Lpr_d2:
    cmp     x26, #OP_SECRET_INSPECT
    b.ne    .Lpr_d3
    cbnz    x21, .Lpr_invalid_arg
    bl      _op_secret_inspect
    b       .Lpr_set_status

.Lpr_d3:
    cmp     x26, #OP_SECRET_LIST
    b.ne    .Lpr_d4
    cbnz    x21, .Lpr_invalid_arg
    bl      _op_secret_list
    b       .Lpr_set_status

.Lpr_d4:
    cmp     x26, #OP_SECRET_DEPRECATE
    b.ne    .Lpr_d5
    bl      _op_secret_deprecate
    b       .Lpr_set_status

.Lpr_d5:
    cmp     x26, #OP_SECRET_ACTIVATE
    b.ne    .Lpr_d6
    bl      _op_secret_activate
    b       .Lpr_set_status

.Lpr_d6:
    cmp     x26, #OP_SECRET_REVOKE
    b.ne    .Lpr_d7
    bl      _op_secret_revoke
    b       .Lpr_set_status

.Lpr_d7:
    cmp     x26, #OP_SECRET_DESTROY
    b.ne    .Lpr_d8
    bl      _op_secret_destroy
    b       .Lpr_set_status

.Lpr_d8:
    cmp     x26, #OP_CAP_ISSUE
    b.ne    .Lpr_d9
    cbnz    x21, .Lpr_invalid_arg
    bl      _op_cap_issue
    b       .Lpr_set_status

.Lpr_d9:
    cmp     x26, #OP_CAP_LIST
    b.ne    .Lpr_d10
    cbnz    x21, .Lpr_invalid_arg
    bl      _op_cap_list
    b       .Lpr_set_status

.Lpr_d10:
    cmp     x26, #OP_CAP_REVOKE
    b.ne    .Lpr_d11
    cbnz    x21, .Lpr_invalid_arg
    bl      _op_cap_revoke
    b       .Lpr_set_status

.Lpr_d11:
    cmp     x26, #OP_CAP_ROTATE
    b.ne    .Lpr_d12
    cbnz    x21, .Lpr_invalid_arg
    bl      _op_cap_rotate
    b       .Lpr_set_status

.Lpr_d12:
    cmp     x26, #OP_CAP_INSPECT
    b.ne    .Lpr_d13
    cbnz    x21, .Lpr_invalid_arg
    bl      _op_cap_inspect
    b       .Lpr_set_status

.Lpr_d13:
    cmp     x26, #OP_AUDIT_VERIFY
    b.ne    .Lpr_d14
    cbnz    x21, .Lpr_invalid_arg
    cbnz    x23, .Lpr_invalid_arg
    bl      _op_audit_verify
    b       .Lpr_set_status

.Lpr_d14:
    cmp     x26, #OP_AUDIT_TAIL
    b.ne    .Lpr_d15
    cbnz    x21, .Lpr_invalid_arg
    bl      _op_audit_tail
    b       .Lpr_set_status

.Lpr_d15:
    cmp     x26, #OP_AUDIT_HEAD
    b.ne    .Lpr_d16
    cbnz    x21, .Lpr_invalid_arg
    cbnz    x23, .Lpr_invalid_arg
    bl      _op_audit_head
    b       .Lpr_set_status

.Lpr_d16:
    cmp     x26, #OP_SHUTDOWN
    b.ne    .Lpr_unsupported
    cbnz    x21, .Lpr_invalid_arg
    cbnz    x23, .Lpr_invalid_arg
    bl      _op_shutdown
    b       .Lpr_set_status

.Lpr_invalid_arg:
    mov     w0, #E_INVALID_ARG
    b       .Lpr_set_status

.Lpr_unsupported:
    mov     w0, #E_UNSUPPORTED
    b       .Lpr_set_status

.Lpr_auth_fail:
    mov     w0, #E_AUTH
    b       .Lpr_set_status

.Lpr_frame_too_large:
    mov     x0, #0
    mov     x1, #0
    bl      _build_who
    ldr     w0, [x19, C_FLAGS]
    orr     w0, w0, #C_FLAG_CLOSE
    str     w0, [x19, C_FLAGS]
    mov     w0, #E_FRAME_TOO_LARGE
    b       .Lpr_set_status

.Lpr_bad_proto:
    mov     x0, #0
    mov     x1, #0
    bl      _build_who
    ldr     w0, [x19, C_FLAGS]
    orr     w0, w0, #C_FLAG_CLOSE
    str     w0, [x19, C_FLAGS]
    mov     w0, #E_PROTO

.Lpr_set_status:
    adrp    x1, _g_status@PAGE
    add     x1, x1, _g_status@PAGEOFF
    str     w0, [x1]
    cbnz    w0, .Lpr_denied
    adrp    x1, _g_tlv_err@PAGE
    add     x1, x1, _g_tlv_err@PAGEOFF
    ldr     w1, [x1]
    cbz     w1, .Lpr_allow_clean
    mov     w0, #E_LIMIT
    adrp    x1, _g_status@PAGE
    add     x1, x1, _g_status@PAGEOFF
    str     w0, [x1]
    b       .Lpr_denied

.Lpr_allow_clean:
    adrp    x0, _g_audit_dec@PAGE
    add     x0, x0, _g_audit_dec@PAGEOFF
    str     wzr, [x0]
    adrp    x0, _g_audit_reason@PAGE
    add     x0, x0, _g_audit_reason@PAGEOFF
    str     wzr, [x0]
    b       .Lpr_audit

// 拒绝路径：若已有暂存修改则恢复状态快照并删除临时文件。
// 随后构造只包含原因码的错误响应体，并设置审计结论为拒绝。

.Lpr_denied:
    adrp    x0, _g_stage_flag@PAGE
    add     x0, x0, _g_stage_flag@PAGEOFF
    ldr     w1, [x0]
    cbz     w1, .Lpr_deny_body
    str     wzr, [x0]
    bl      _state_restore
    adrp    x0, _g_tmp_path@PAGE
    add     x0, x0, _g_tmp_path@PAGEOFF
    SYS     SYS_unlink

.Lpr_deny_body:
    bl      _tlv_reset
    mov     w0, #TAG_REASON
    adrp    x1, _g_status@PAGE
    add     x1, x1, _g_status@PAGEOFF
    ldr     w1, [x1]
    bl      _tlv_put_u16
    adrp    x0, _g_audit_dec@PAGE
    add     x0, x0, _g_audit_dec@PAGEOFF
    mov     w1, #1
    str     w1, [x0]
    adrp    x0, _g_audit_reason@PAGE
    add     x0, x0, _g_audit_reason@PAGEOFF
    adrp    x1, _g_status@PAGE
    add     x1, x1, _g_status@PAGEOFF
    ldr     w1, [x1]
    str     w1, [x0]

// 统一审计阶段：写入并 fsync 审计记录。
// 审计失败会触发致命停机；成功则继续提交暂存的存储变更。

.Lpr_audit:
    bl      _audit_append
    cbnz    x0, .Lpr_audit_fail
    adrp    x0, _g_status@PAGE
    add     x0, x0, _g_status@PAGEOFF
    ldr     w1, [x0]
    cbnz    w1, .Lpr_no_commit
    adrp    x0, _g_stage_flag@PAGE
    add     x0, x0, _g_stage_flag@PAGEOFF
    ldr     w1, [x0]
    cbz     w1, .Lpr_no_commit
    adrp    x0, _g_tmp_path@PAGE
    add     x0, x0, _g_tmp_path@PAGEOFF
    adrp    x1, _g_store_path@PAGE
    add     x1, x1, _g_store_path@PAGEOFF
    SYS     SYS_rename
    cmp     x0, #0
    b.lt    .Lpr_commit_fail
    adrp    x0, _g_store_path@PAGE
    add     x0, x0, _g_store_path@PAGEOFF
    bl      _fsync_parent_dir
    adrp    x0, _g_stage_flag@PAGE
    add     x0, x0, _g_stage_flag@PAGEOFF
    str     wzr, [x0]
    // 提交成功后擦除状态快照，防止已吊销/销毁的秘密密文与能力密钥残留在备份区。
    adrp    x0, _g_state_backup@PAGE
    add     x0, x0, _g_state_backup@PAGEOFF
    ldr     x1, =4235264
    bl      _secure_zero

// 构造 32 字节响应头与响应体并写入连接写缓冲区。
// 写入前清零全局响应体，完成后设置连接进入写状态，
// 并在管理员请求关闭服务时设置关闭标志。

.Lpr_no_commit:
    add     x27, x19, #C_READBUF
    add     x27, x27, #MAX_FRAME
    mov     x0, x27
    movz    w1, #0x5231
    movk    w1, #0x4e5a, lsl #16
    bl      _be32_store
    mov     w0, #1
    strb    w0, [x27, RS_PROTO]
    adrp    x0, _g_status@PAGE
    add     x0, x0, _g_status@PAGEOFF
    ldr     w0, [x0]
    strb    w0, [x27, RS_STATUS]
    mov     w0, #1
    rev16   w0, w0
    strh    w0, [x27, #6]
    adrp    x0, _g_resp_len@PAGE
    add     x0, x0, _g_resp_len@PAGEOFF
    ldr     x28, [x0]
    mov     x1, #(MAX_FRAME - RESP_HDR)
    cmp     x28, x1
    b.ls    .Lpr_rlen_ok
    mov     x28, x1

.Lpr_rlen_ok:
    add     x0, x27, #RS_BODYLEN
    mov     w1, w28
    bl      _be32_store
    str     wzr, [x27, #12]
    add     x0, x27, #RS_REQID
    adrp    x1, _g_cur_reqid@PAGE
    add     x1, x1, _g_cur_reqid@PAGEOFF
    ldr     x1, [x1]
    bl      _be64_store
    add     x0, x27, #RS_AUDITSEQ
    adrp    x1, _g_audit_seq@PAGE
    add     x1, x1, _g_audit_seq@PAGEOFF
    ldr     x1, [x1]
    bl      _be64_store
    add     x0, x27, #RESP_HDR
    adrp    x1, _g_resp_body@PAGE
    add     x1, x1, _g_resp_body@PAGEOFF
    mov     x2, x28
    bl      _memcpy
    adrp    x0, _g_resp_body@PAGE
    add     x0, x0, _g_resp_body@PAGEOFF
    mov     x1, x28
    bl      _secure_zero
    add     x28, x28, #RESP_HDR
    str     x28, [x19, C_WLEN]
    str     xzr, [x19, C_WSENT]
    mov     w0, #C_WRITE
    str     w0, [x19, C_STATE]
    cmp     x26, #OP_SHUTDOWN
    b.ne    .Lpr_ret
    adrp    x0, _g_shutdown@PAGE
    add     x0, x0, _g_shutdown@PAGEOFF
    ldr     w0, [x0]
    cbz     w0, .Lpr_ret
    adrp    x0, _g_status@PAGE
    add     x0, x0, _g_status@PAGEOFF
    ldr     w0, [x0]
    cbnz    w0, .Lpr_ret
    ldr     w0, [x19, C_FLAGS]
    orr     w0, w0, #C_FLAG_SHUTDOWN
    str     w0, [x19, C_FLAGS]
    b       .Lpr_ret

.Lpr_audit_fail:
    mov     w0, #E_AUDIT_FAIL
    bl      _fatal_exit

.Lpr_commit_fail:
    mov     w0, #E_STORE_FAIL
    bl      _fatal_exit

.Lpr_ret:
    mov     x0, x28

    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret
