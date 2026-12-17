// 请求处理器模块：实现全部秘密、能力与审计操作，并编排认证、审计、提交与响应流程。
// 每个处理器负责参数校验、权限与状态检查、必要时的内存修改与存储暂存，以及响应 TLV 构造。

.include "nezha.inc"

.section __TEXT,__text

// 把目标名称复制到全局审计名称缓冲区并记录截断后的长度。
// 用于在请求早期以及能力操作完成后更新审计记录中的 what 字段。
.globl _audit_name_set
.p2align 2
_audit_name_set:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, x0
    mov x20, x1
    cmp x20, #MAX_NAME
    b.ls .Lans_len_ok
    mov x20, #MAX_NAME

.Lans_len_ok:
    adrp x0, _g_audit_name_len@PAGE
    add x0, x0, _g_audit_name_len@PAGEOFF
    str x20, [x0]
    adrp x0, _g_audit_name@PAGE
    add x0, x0, _g_audit_name@PAGEOFF
    mov x1, x19
    mov x2, x20
    bl _memcpy
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 在状态已被修改且已调用状态备份后，把新状态暂存到临时存储文件。
// 若暂存失败则恢复状态快照、删除临时文件并返回存储失败错误；成功时设置暂存标志供调度器提交。
.globl _stage_after_mutation
.p2align 2
_stage_after_mutation:
    stp x29, x30, [sp, #-16]!
    bl _store_stage
    cbnz x0, .Lsam_fail
    adrp x0, _g_stage_flag@PAGE
    add x0, x0, _g_stage_flag@PAGEOFF
    mov w1, #1
    str w1, [x0]
    mov w0, #0
    b .Lsam_ret

.Lsam_fail:
    bl _state_restore
    adrp x0, _g_tmp_path@PAGE
    add x0, x0, _g_tmp_path@PAGEOFF
    SYS SYS_unlink
    mov w0, #E_STORE_FAIL

.Lsam_ret:
    ldp x29, x30, [sp], #16
    ret

// 向响应缓冲区追加秘密版本的公共元数据 TLV。
// 字段包括版本号、状态、创建时间、变更时间、末四位与 32 字节 SM3 键值摘要，不包含明文。
.globl _put_secret_meta
.p2align 2
_put_secret_meta:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, x0
    mov w0, #TAG_VERSION
    ldr w1, [x19, V_VERSION]
    bl _tlv_put_u32
    mov w0, #TAG_STATE
    ldr w1, [x19, V_STATE]
    bl _tlv_put_u8
    mov w0, #TAG_CREATED
    ldr x1, [x19, V_CREATED]
    bl _tlv_put_u64
    mov w0, #TAG_CHANGED
    ldr x1, [x19, V_CHANGED]
    bl _tlv_put_u64
    mov w0, #TAG_LAST4
    add x1, x19, V_LAST4
    mov x2, #4
    bl _tlv_put
    mov w0, #TAG_DIGEST
    add x1, x19, V_DIGEST
    mov x2, #32
    bl _tlv_put
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 向响应缓冲区追加能力记录的公共元数据 TLV。
// 字段包括能力编号、开发者、类型、权限、有效期、创建时间、状态、名称前缀与指纹，不包含能力密钥。
.globl _put_cap_meta
.p2align 2
_put_cap_meta:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, x0
    mov w0, #TAG_CAP_ID
    add x1, x19, CAP_ID
    mov x2, #16
    bl _tlv_put
    add x0, x19, CAP_DEV
    bl _strlen
    mov x20, x0
    mov w0, #TAG_DEV_ID
    add x1, x19, CAP_DEV
    mov x2, x20
    bl _tlv_put
    mov w0, #TAG_CAP_KIND
    ldr w1, [x19, CAP_KIND]
    bl _tlv_put_u8
    mov w0, #TAG_SCOPES
    ldr w1, [x19, CAP_SCOPES]
    bl _tlv_put_u32
    mov w0, #TAG_EXPIRES
    ldr x1, [x19, CAP_EXPIRES]
    bl _tlv_put_u64
    mov w0, #TAG_CREATED
    ldr x1, [x19, CAP_CREATED]
    bl _tlv_put_u64
    mov w0, #TAG_CAP_STATE
    ldr w1, [x19, CAP_STATE]
    bl _tlv_put_u8
    add x0, x19, CAP_PREFIX
    bl _strlen
    mov x20, x0
    mov w0, #TAG_NAME_PREFIX
    add x1, x19, CAP_PREFIX
    mov x2, x20
    bl _tlv_put
    mov w0, #TAG_FP
    add x1, x19, CAP_FP
    mov x2, #32
    bl _tlv_put
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 为秘密版本生成随机 DEK 并加密明文。
// 函数使用 K_wrap 以绑定名称、版本与创建时间的 AAD 包裹 DEK，再使用值标签 AAD 以 AES-256-GCM 加密明文，同时写入密文长度、SM3 键值摘要与末四位。
.globl _encrypt_secret_value
.p2align 2
_encrypt_secret_value:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    sub sp, sp, #128
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov w22, w3
    mov x23, x4
    mov x24, x5
    mov x25, x6
    mov x0, sp
    mov x1, #32
    bl _rng_bytes
    cbnz x0, .Lesv_fail
    add x0, x21, #4096
    add x0, x0, #92
    mov x1, #12
    bl _rng_bytes
    cbnz x0, .Lesv_fail
    add x0, sp, #32
    adrp x1, _s_wrap@PAGE
    add x1, x1, _s_wrap@PAGEOFF
    mov x2, #LEN_WRAP
    mov x3, x19
    mov x4, x20
    mov w5, w22
    mov x6, x23
    bl _build_aad_secret
    mov x26, x0
    adrp x0, _g_k_wrap@PAGE
    add x0, x0, _g_k_wrap@PAGEOFF
    add x1, x21, #4096
    add x1, x1, #92
    add x2, sp, #32
    mov x3, x26
    mov x4, sp
    mov x5, #32
    add x6, x21, #4096
    add x6, x6, #104
    add x7, x21, #4096
    add x7, x7, #136
    bl _aes_gcm_encrypt_key
    cbnz x0, .Lesv_fail
    add x0, x21, #V_NONCE
    mov x1, #12
    bl _rng_bytes
    cbnz x0, .Lesv_fail
    add x0, sp, #32
    adrp x1, _s_secaad@PAGE
    add x1, x1, _s_secaad@PAGEOFF
    mov x2, #LEN_SECAAD
    mov x3, x19
    mov x4, x20
    mov w5, w22
    mov x6, x23
    bl _build_aad_secret
    mov x26, x0
    mov x0, sp
    add x1, x21, #V_NONCE
    add x2, sp, #32
    mov x3, x26
    mov x4, x24
    mov x5, x25
    add x6, x21, #V_CT
    add x7, x21, #4096
    add x7, x7, #76
    bl _aes_gcm_encrypt_key
    cbnz x0, .Lesv_fail
    strh w25, [x21, V_CTLEN]
    add x0, x21, V_DIGEST
    mov x1, x19
    mov x2, x20
    mov x3, x24
    mov x4, x25
    bl _sm3_kv_digest
    cmp x25, #4
    b.lo .Lesv_short
    sub x0, x25, #4
    add x1, x24, x0
    add x0, x21, V_LAST4
    mov x2, #4
    bl _memcpy
    b .Lesv_ok

.Lesv_short:
    add x0, x21, V_LAST4
    adrp x1, _s_zeros4@PAGE
    add x1, x1, _s_zeros4@PAGEOFF
    mov x2, #4
    bl _memcpy

.Lesv_ok:
    mov x26, #0
    b .Lesv_wipe

.Lesv_fail:
    mov x26, #-1

.Lesv_wipe:
    mov x0, sp
    mov x1, #128
    bl _secure_zero
    mov x0, x26
    add sp, sp, #128
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 解密指定秘密版本到调用者缓冲区。
// 先用 K_wrap 解包该版本 DEK，再用版本随机数与 AAD 解密值密文；任一步认证失败或密文长度为 0 时返回 -1，并在结束时清零栈上临时密钥和 AAD。
.globl _decrypt_secret_value
.p2align 2
_decrypt_secret_value:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    sub sp, sp, #128
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov w22, w3
    mov x23, x4
    mov x24, x5
    add x0, sp, #32
    adrp x1, _s_wrap@PAGE
    add x1, x1, _s_wrap@PAGEOFF
    mov x2, #LEN_WRAP
    mov x3, x19
    mov x4, x20
    mov w5, w22
    mov x6, x23
    bl _build_aad_secret
    mov x25, x0
    adrp x0, _g_k_wrap@PAGE
    add x0, x0, _g_k_wrap@PAGEOFF
    add x1, x21, #4096
    add x1, x1, #92
    add x2, sp, #32
    mov x3, x25
    add x4, x21, #4096
    add x4, x4, #104
    mov x5, #32
    mov x6, sp
    add x7, x21, #4096
    add x7, x7, #136
    bl _aes_gcm_decrypt_key
    cbnz x0, .Ldsv_fail
    ldrh w26, [x21, V_CTLEN]
    cbz w26, .Ldsv_fail
    add x0, sp, #32
    adrp x1, _s_secaad@PAGE
    add x1, x1, _s_secaad@PAGEOFF
    mov x2, #LEN_SECAAD
    mov x3, x19
    mov x4, x20
    mov w5, w22
    mov x6, x23
    bl _build_aad_secret
    mov x25, x0
    mov x0, sp
    add x1, x21, #V_NONCE
    add x2, sp, #32
    mov x3, x25
    add x4, x21, #V_CT
    mov x5, x26
    mov x6, x24
    add x7, x21, #4096
    add x7, x7, #76
    bl _aes_gcm_decrypt_key
    cbnz x0, .Ldsv_fail
    mov x0, x26
    b .Ldsv_wipe

.Ldsv_fail:
    mov x0, #-1

.Ldsv_wipe:
    mov x25, x0
    mov x0, sp
    mov x1, #128
    bl _secure_zero
    mov x0, x25
    add sp, sp, #128
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 为新能力生成并保存加密相关字段。
// 函数根据能力标识与开发者构造 AAD，计算 SM3 指纹，生成包裹随机数并用 K_wrap 以 AES-256-GCM 包裹 32 字节能力密钥。
.globl _cap_init_crypto
.p2align 2
_cap_init_crypto:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    sub sp, sp, #192
    mov x19, x0
    mov x20, x1
    add x0, sp, #96
    adrp x1, _s_capfp@PAGE
    add x1, x1, _s_capfp@PAGEOFF
    mov x2, #LEN_CAPFP
    bl _memcpy
    add x0, sp, #111
    mov x1, x20
    mov x2, #32
    bl _memcpy
    add x0, x19, CAP_FP
    add x1, sp, #96
    mov x2, #47
    bl _sm3_hash
    add x0, x19, CAP_WNONCE
    mov x1, #12
    bl _rng_bytes
    cbnz x0, .Lcic_fail
    add x0, x19, CAP_DEV
    bl _strlen
    mov x21, x0
    mov x0, sp
    add x1, x19, CAP_ID
    add x2, x19, CAP_DEV
    mov x3, x21
    bl _build_aad_cap
    mov x22, x0
    adrp x0, _g_k_wrap@PAGE
    add x0, x0, _g_k_wrap@PAGEOFF
    add x1, x19, CAP_WNONCE
    mov x2, sp
    mov x3, x22
    mov x4, x20
    mov x5, #32
    add x6, x19, CAP_WCT
    add x7, x19, CAP_WTAG
    bl _aes_gcm_encrypt_key
    cbnz x0, .Lcic_fail
    mov x21, #0
    b .Lcic_wipe

.Lcic_fail:
    mov x21, #-1

.Lcic_wipe:
    mov x0, sp
    mov x1, #192
    bl _secure_zero
    mov x0, x21
    add sp, sp, #192
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// 生成 16 位小写十六进制能力编号并检查与现有能力是否冲突。
// 最多重试 16 次随机生成，成功后返回 0，失败返回 -1。
.globl _cap_generate_id
.p2align 2
_cap_generate_id:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    sub sp, sp, #16
    mov x19, x0
    mov x20, #0

.Lcgi_loop:
    cmp x20, #16
    b.hs .Lcgi_fail
    mov x0, sp
    mov x1, #8
    bl _rng_bytes
    cbnz x0, .Lcgi_fail
    mov x0, x19
    mov x1, sp
    mov x2, #8
    bl _hex_encode
    mov x0, x19
    bl _find_cap
    cmp x0, #0
    b.lt .Lcgi_ok
    add x20, x20, #1
    b .Lcgi_loop

.Lcgi_ok:
    mov x0, #0
    b .Lcgi_wipe

.Lcgi_fail:
    mov x0, #-1

.Lcgi_wipe:
    mov x20, x0
    mov x0, sp
    mov x1, #16
    bl _secure_zero
    mov x0, x20
    add sp, sp, #16
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 判断秘密名称是否同时满足能力前缀与请求列表前缀过滤条件。
// 任一前缀非空时按字节前缀进行匹配，全部满足返回 1，否则返回 0。
_list_match:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    add x0, x19, SEC_NAME
    bl _strlen
    mov x24, x0
    cbz x21, .Llm_cap_ok
    cmp x24, x21
    b.lo .Llm_no
    add x0, x19, SEC_NAME
    add x1, x20, CAP_PREFIX
    mov x2, x21
    bl _ct_equal
    cbz x0, .Llm_no

.Llm_cap_ok:
    cbz x23, .Llm_yes
    cmp x24, x23
    b.lo .Llm_no
    add x0, x19, SEC_NAME
    mov x1, x22
    mov x2, x23
    bl _ct_equal
    cbz x0, .Llm_no

.Llm_yes:
    mov x0, #1
    b .Llm_ret

.Llm_no:
    mov x0, #0

.Llm_ret:
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 处理未认证 HELLO 请求。
// 返回协议版本、仓库标识、密码套件名称、最大帧长度、最大值长度以及 PBKDF2 迭代次数。
.globl _op_hello
.p2align 2
_op_hello:
    stp x29, x30, [sp, #-16]!
    bl _tlv_reset
    mov w0, #TAG_PROTO_VER
    mov w1, #1
    bl _tlv_put_u8
    mov w0, #TAG_VAULT_ID
    adrp x1, _g_vault_id@PAGE
    add x1, x1, _g_vault_id@PAGEOFF
    adrp x2, _g_vault_id_len@PAGE
    add x2, x2, _g_vault_id_len@PAGEOFF
    ldr x2, [x2]
    bl _tlv_put
    mov w0, #TAG_SUITE
    adrp x1, _s_suite@PAGE
    add x1, x1, _s_suite@PAGEOFF
    mov x2, #LEN_SUITE
    bl _tlv_put
    mov w0, #TAG_MAX_FRAME
    mov w1, #MAX_FRAME
    bl _tlv_put_u32
    mov w0, #TAG_MAX_VALUE
    mov w1, #MAX_VALUE
    bl _tlv_put_u32
    mov w0, #TAG_ITERATIONS
    adrp x1, _g_iterations@PAGE
    add x1, x1, _g_iterations@PAGEOFF
    ldr w1, [x1]
    bl _tlv_put_u32
    mov x0, #0
    ldp x29, x30, [sp], #16
    ret

// 处理 SECRET_PUT：创建新秘密或为现有秘密分配下一个版本。
// 函数支持 CAS 预期版本校验，将旧活跃版本标记为已弃用，加密新版本并暂存存储，最终返回新版本号与摘要元数据。
.globl _op_secret_put
.p2align 2
_op_secret_put:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    ldr x0, [x19, R_NAME]
    cbz x0, .Lput_bad
    ldr x0, [x19, R_VALUE]
    cbz x0, .Lput_bad
    adrp x0, _g_req_flags@PAGE
    add x0, x0, _g_req_flags@PAGEOFF
    ldr w0, [x0]
    mov w2, #FLAG_CAS
    bic w1, w0, w2
    cbnz w1, .Lput_bad
    tst w0, #FLAG_CAS
    b.eq .Lput_flags_ok
    ldr w1, [x19, R_VERSION_PRESENT]
    cbz w1, .Lput_bad

.Lput_flags_ok:
    ldr x0, [x19, R_NAME]
    ldr x1, [x19, R_NAME_LEN]
    bl _find_secret
    mov x20, x0
    cmp x20, #0
    b.ge .Lput_existing
    adrp x0, _g_req_flags@PAGE
    add x0, x0, _g_req_flags@PAGEOFF
    ldr w0, [x0]
    tst w0, #FLAG_CAS
    b.eq .Lput_new_ok
    ldr w1, [x19, R_VERSION]
    cbnz w1, .Lput_conflict

.Lput_new_ok:
    bl _alloc_secret
    cmp x0, #0
    b.lt .Lput_limit
    mov x20, x0
    mov x0, x20
    bl _secret_ptr
    mov x21, x0
    add x0, x21, SEC_NAME
    mov x1, #MAX_NAME
    bl _secure_zero
    add x0, x21, SEC_NAME
    ldr x1, [x19, R_NAME]
    ldr x2, [x19, R_NAME_LEN]
    bl _memcpy
    b .Lput_after_find

.Lput_existing:
    mov x0, x20
    bl _secret_ptr
    mov x21, x0
    adrp x0, _g_req_flags@PAGE
    add x0, x0, _g_req_flags@PAGEOFF
    ldr w0, [x0]
    tst w0, #FLAG_CAS
    b.eq .Lput_after_find
    ldr w1, [x19, R_VERSION]
    ldr w2, [x21, SEC_VCOUNT]
    cmp w1, w2
    b.ne .Lput_conflict

.Lput_after_find:
    ldr w22, [x21, SEC_VCOUNT]
    cmp w22, #MAX_VERSIONS
    b.hs .Lput_limit
    add w23, w22, #1
    bl _now_sec
    mov x24, x0
    bl _state_backup
    ldr w0, [x21, SEC_ACTIVE]
    cbz w0, .Lput_no_old
    mov x0, x20
    ldr w1, [x21, SEC_ACTIVE]
    bl _version_ptr
    mov x25, x0
    mov w0, #ST_DEPRECATED
    str w0, [x25, V_STATE]
    str x24, [x25, V_CHANGED]

.Lput_no_old:
    mov x0, x20
    mov w1, w23
    bl _version_ptr
    mov x25, x0
    str w23, [x25, V_VERSION]
    mov w0, #ST_ACTIVE
    str w0, [x25, V_STATE]
    str x24, [x25, V_CREATED]
    str x24, [x25, V_CHANGED]
    strh wzr, [x25, V_CTLEN]
    ldr x0, [x19, R_NAME]
    ldr x1, [x19, R_NAME_LEN]
    mov x2, x25
    mov w3, w23
    mov x4, x24
    ldr x5, [x19, R_VALUE]
    ldr x6, [x19, R_VALUE_LEN]
    bl _encrypt_secret_value
    cbnz x0, .Lput_enc_fail
    str w23, [x21, SEC_VCOUNT]
    str w23, [x21, SEC_ACTIVE]
    bl _stage_after_mutation
    cbnz w0, .Lput_ret_status
    bl _tlv_reset
    mov w0, #TAG_NAME
    ldr x1, [x19, R_NAME]
    ldr x2, [x19, R_NAME_LEN]
    bl _tlv_put
    mov w0, #TAG_VERSION
    mov w1, w23
    bl _tlv_put_u32
    mov w0, #TAG_STATE
    mov w1, #ST_ACTIVE
    bl _tlv_put_u8
    mov w0, #TAG_CREATED
    mov x1, x24
    bl _tlv_put_u64
    mov w0, #TAG_CHANGED
    mov x1, x24
    bl _tlv_put_u64
    mov w0, #TAG_LAST4
    add x1, x25, V_LAST4
    mov x2, #4
    bl _tlv_put
    mov w0, #TAG_DIGEST
    add x1, x25, V_DIGEST
    mov x2, #32
    bl _tlv_put
    adrp x0, _g_audit_version@PAGE
    add x0, x0, _g_audit_version@PAGEOFF
    str w23, [x0]
    mov x0, #0
    b .Lput_ret

.Lput_enc_fail:
    bl _state_restore
    mov x0, #E_INTERNAL
    b .Lput_ret

.Lput_bad:
    mov x0, #E_INVALID_ARG
    b .Lput_ret

.Lput_conflict:
    mov x0, #E_VERSION_CONFLICT
    b .Lput_ret

.Lput_limit:
    mov x0, #E_LIMIT
    b .Lput_ret

.Lput_ret_status:

.Lput_ret:
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 处理 SECRET_GET：按默认活跃版本或显式版本读取秘密明文。
// 函数校验显式标志与版本字段配对，检查版本状态以及弃用版本所需权限，解密后将明文、元数据与摘要写入响应，并立即清零明文临时缓冲。
.globl _op_secret_get
.p2align 2
_op_secret_get:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    ldr x0, [x19, R_NAME]
    cbz x0, .Lget_bad
    adrp x0, _g_req_flags@PAGE
    add x0, x0, _g_req_flags@PAGEOFF
    ldr w0, [x0]
    mov w2, #FLAG_EXPLICIT_VERSION
    bic w1, w0, w2
    cbnz w1, .Lget_bad
    and w24, w0, #FLAG_EXPLICIT_VERSION
    ldr w25, [x19, R_VERSION_PRESENT]
    cmp w24, #0
    b.eq .Lget_flag0
    cbz w25, .Lget_bad
    b .Lget_flags_ok

.Lget_flag0:
    cbnz w25, .Lget_bad

.Lget_flags_ok:
    ldr x0, [x19, R_NAME]
    ldr x1, [x19, R_NAME_LEN]
    bl _find_secret
    cmp x0, #0
    b.lt .Lget_notfound
    mov x20, x0
    mov x0, x20
    bl _secret_ptr
    mov x21, x0
    cbz w24, .Lget_default
    ldr w22, [x19, R_VERSION]
    cmp w22, #1
    b.lo .Lget_notfound
    ldr w0, [x21, SEC_VCOUNT]
    cmp w22, w0
    b.hi .Lget_notfound
    b .Lget_have_ver

.Lget_default:
    ldr w22, [x21, SEC_ACTIVE]
    cbz w22, .Lget_explicit_req

.Lget_have_ver:
    mov x0, x20
    mov w1, w22
    bl _version_ptr
    mov x23, x0
    ldr w0, [x23, V_STATE]
    cmp w0, #ST_ACTIVE
    b.eq .Lget_state_ok
    cmp w0, #ST_DEPRECATED
    b.ne .Lget_check_revoked
    adrp x0, _g_auth_cap_idx@PAGE
    add x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr w0, [x0]
    bl _cap_ptr
    ldr w1, [x0, CAP_SCOPES]
    tst w1, #SCOPE_DEPRECATED_OK
    b.ne .Lget_state_ok
    mov x0, #E_DEPRECATED_FORBIDDEN
    b .Lget_ret

.Lget_check_revoked:
    cmp w0, #ST_REVOKED
    b.ne .Lget_check_destroyed
    mov x0, #E_REVOKED
    b .Lget_ret

.Lget_check_destroyed:
    cmp w0, #ST_DESTROYED
    b.ne .Lget_state_err
    mov x0, #E_DESTROYED
    b .Lget_ret

.Lget_state_err:
    mov x0, #E_STATE
    b .Lget_ret

.Lget_state_ok:
    ldr x0, [x19, R_NAME]
    ldr x1, [x19, R_NAME_LEN]
    mov x2, x23
    mov w3, w22
    ldr x4, [x23, V_CREATED]
    adrp x5, _g_secret_tmp@PAGE
    add x5, x5, _g_secret_tmp@PAGEOFF
    bl _decrypt_secret_value
    cmp x0, #0
    b.lt .Lget_internal
    mov x24, x0
    bl _tlv_reset
    mov w0, #TAG_NAME
    ldr x1, [x19, R_NAME]
    ldr x2, [x19, R_NAME_LEN]
    bl _tlv_put
    mov w0, #TAG_VERSION
    mov w1, w22
    bl _tlv_put_u32
    mov w0, #TAG_STATE
    ldr w1, [x23, V_STATE]
    bl _tlv_put_u8
    mov w0, #TAG_VALUE
    adrp x1, _g_secret_tmp@PAGE
    add x1, x1, _g_secret_tmp@PAGEOFF
    mov x2, x24
    bl _tlv_put
    mov w0, #TAG_DIGEST
    add x1, x23, V_DIGEST
    mov x2, #32
    bl _tlv_put
    mov w0, #TAG_LAST4
    add x1, x23, V_LAST4
    mov x2, #4
    bl _tlv_put
    mov w0, #TAG_CREATED
    ldr x1, [x23, V_CREATED]
    bl _tlv_put_u64
    mov w0, #TAG_CHANGED
    ldr x1, [x23, V_CHANGED]
    bl _tlv_put_u64
    adrp x0, _g_secret_tmp@PAGE
    add x0, x0, _g_secret_tmp@PAGEOFF
    mov x1, #MAX_VALUE
    bl _secure_zero
    adrp x0, _g_audit_version@PAGE
    add x0, x0, _g_audit_version@PAGEOFF
    str w22, [x0]
    mov x0, #0
    b .Lget_ret

.Lget_bad:
    mov x0, #E_INVALID_ARG
    b .Lget_ret

.Lget_notfound:
    mov x0, #E_NOT_FOUND
    b .Lget_ret

.Lget_explicit_req:
    mov x0, #E_EXPLICIT_REQUIRED
    b .Lget_ret

.Lget_internal:
    mov x0, #E_INTERNAL

.Lget_ret:
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 处理 SECRET_INSPECT：返回指定秘密的只读元数据。
// 响应包含活跃版本、版本总数以及每个版本的嵌套记录，只暴露状态、时间、末四位和摘要，绝不返回秘密值。
.globl _op_secret_inspect
.p2align 2
_op_secret_inspect:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    ldr x0, [x19, R_NAME]
    cbz x0, .Linsp_bad
    ldr x0, [x19, R_NAME]
    ldr x1, [x19, R_NAME_LEN]
    bl _find_secret
    cmp x0, #0
    b.lt .Linsp_notfound
    mov x20, x0
    mov x0, x20
    bl _secret_ptr
    mov x21, x0
    bl _tlv_reset
    mov w0, #TAG_NAME
    ldr x1, [x19, R_NAME]
    ldr x2, [x19, R_NAME_LEN]
    bl _tlv_put
    mov w0, #TAG_ACTIVE_VERSION
    ldr w1, [x21, SEC_ACTIVE]
    bl _tlv_put_u32
    mov w0, #TAG_COUNT
    ldr w1, [x21, SEC_VCOUNT]
    bl _tlv_put_u32
    mov x22, #1

.Linsp_loop:
    ldr w0, [x21, SEC_VCOUNT]
    cmp w22, w0
    b.hi .Linsp_ok
    mov x0, x20
    mov x1, x22
    bl _version_ptr
    mov x23, x0
    bl _tlv_open_record
    mov x24, x0
    mov x0, x23
    bl _put_secret_meta
    mov x0, x24
    bl _tlv_close_record
    add x22, x22, #1
    b .Linsp_loop

.Linsp_ok:
    mov x0, #0
    b .Linsp_ret

.Linsp_bad:
    mov x0, #E_INVALID_ARG
    b .Linsp_ret

.Linsp_notfound:
    mov x0, #E_NOT_FOUND

.Linsp_ret:
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 处理 SECRET_LIST：按能力前缀和可选请求前缀列出秘密元数据。
// 函数先统计匹配数量，再为每个匹配秘密输出名称、活跃版本、版本数、最新状态与变更时间等记录。
.globl _op_secret_list
.p2align 2
_op_secret_list:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    adrp x0, _g_auth_cap_idx@PAGE
    add x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr w0, [x0]
    cmp w0, #0
    b.lt .Llist_internal
    bl _cap_ptr
    mov x20, x0
    add x0, x20, CAP_PREFIX
    bl _strlen
    mov x21, x0
    ldr w0, [x19, R_PREFIX_PRESENT]
    cbz w0, .Llist_no_rpref
    ldr x22, [x19, R_PREFIX]
    ldr x23, [x19, R_PREFIX_LEN]
    b .Llist_pref_ok

.Llist_no_rpref:
    mov x22, #0
    mov x23, #0

.Llist_pref_ok:
    mov x27, #0
    mov x24, #0

.Llist_pass1:
    cmp x24, #MAX_SECRETS
    b.hs .Llist_pass1_done
    mov x0, x24
    bl _secret_ptr
    mov x25, x0
    ldr w1, [x25, SEC_USED]
    cbz w1, .Llist_p1_next
    mov x0, x25
    mov x1, x20
    mov x2, x21
    mov x3, x22
    mov x4, x23
    bl _list_match
    cbz x0, .Llist_p1_next
    add x27, x27, #1

.Llist_p1_next:
    add x24, x24, #1
    b .Llist_pass1

.Llist_pass1_done:
    bl _tlv_reset
    mov w0, #TAG_COUNT
    mov w1, w27
    bl _tlv_put_u32
    mov x24, #0

.Llist_pass2:
    cmp x24, #MAX_SECRETS
    b.hs .Llist_ok
    mov x0, x24
    bl _secret_ptr
    mov x25, x0
    ldr w1, [x25, SEC_USED]
    cbz w1, .Llist_p2_next
    mov x0, x25
    mov x1, x20
    mov x2, x21
    mov x3, x22
    mov x4, x23
    bl _list_match
    cbz x0, .Llist_p2_next
    bl _tlv_open_record
    mov x26, x0
    add x0, x25, SEC_NAME
    bl _strlen
    mov x2, x0
    mov w0, #TAG_NAME
    add x1, x25, SEC_NAME
    bl _tlv_put
    mov w0, #TAG_ACTIVE_VERSION
    ldr w1, [x25, SEC_ACTIVE]
    bl _tlv_put_u32
    mov w0, #TAG_COUNT
    ldr w1, [x25, SEC_VCOUNT]
    bl _tlv_put_u32
    ldr w1, [x25, SEC_VCOUNT]
    cbz w1, .Llist_rec_close
    mov x0, x24
    bl _version_ptr
    mov x28, x0
    mov w0, #TAG_STATE
    ldr w1, [x28, V_STATE]
    bl _tlv_put_u8
    mov w0, #TAG_CHANGED
    ldr x1, [x28, V_CHANGED]
    bl _tlv_put_u64

.Llist_rec_close:
    mov x0, x26
    bl _tlv_close_record

.Llist_p2_next:
    add x24, x24, #1
    b .Llist_pass2

.Llist_ok:
    mov x0, #0
    b .Llist_ret

.Llist_internal:
    mov x0, #E_INTERNAL

.Llist_ret:
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 处理 SECRET_DEPRECATE：把指定活跃版本转换为已弃用状态。
// 转换前校验目标版本状态，修改状态与变更时间并在目标为活跃版本时清零活跃版本指针，然后暂存存储并返回结果。
.globl _op_secret_deprecate
.p2align 2
_op_secret_deprecate:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    adrp x0, _g_req_flags@PAGE
    add x0, x0, _g_req_flags@PAGEOFF
    ldr w0, [x0]
    cbnz w0, .Ldep_bad
    ldr x0, [x19, R_NAME]
    cbz x0, .Ldep_bad
    ldr w0, [x19, R_VERSION_PRESENT]
    cbz w0, .Ldep_bad
    ldr x0, [x19, R_NAME]
    ldr x1, [x19, R_NAME_LEN]
    bl _find_secret
    cmp x0, #0
    b.lt .Ldep_notfound
    mov x20, x0
    mov x0, x20
    bl _secret_ptr
    mov x21, x0
    ldr w22, [x19, R_VERSION]
    cmp w22, #1
    b.lo .Ldep_notfound
    ldr w0, [x21, SEC_VCOUNT]
    cmp w22, w0
    b.hi .Ldep_notfound
    mov x0, x20
    mov w1, w22
    bl _version_ptr
    mov x23, x0
    ldr w0, [x23, V_STATE]
    cmp w0, #ST_REVOKED
    b.eq .Ldep_revoked
    cmp w0, #ST_DESTROYED
    b.eq .Ldep_destroyed
    cmp w0, #ST_ACTIVE
    b.ne .Ldep_state
    bl _state_backup
    bl _now_sec
    mov x24, x0
    mov w0, #ST_DEPRECATED
    str w0, [x23, V_STATE]
    str x24, [x23, V_CHANGED]
    ldr w0, [x21, SEC_ACTIVE]
    cmp w0, w22
    b.ne .Ldep_stage
    str wzr, [x21, SEC_ACTIVE]

.Ldep_stage:
    bl _stage_after_mutation
    cbnz w0, .Ldep_ret
    bl _tlv_reset
    mov w0, #TAG_NAME
    ldr x1, [x19, R_NAME]
    ldr x2, [x19, R_NAME_LEN]
    bl _tlv_put
    mov w0, #TAG_VERSION
    mov w1, w22
    bl _tlv_put_u32
    mov w0, #TAG_STATE
    mov w1, #ST_DEPRECATED
    bl _tlv_put_u8
    mov w0, #TAG_CHANGED
    mov x1, x24
    bl _tlv_put_u64
    adrp x0, _g_audit_version@PAGE
    add x0, x0, _g_audit_version@PAGEOFF
    str w22, [x0]
    mov x0, #0
    b .Ldep_ret

.Ldep_bad:
    mov x0, #E_INVALID_ARG
    b .Ldep_ret

.Ldep_notfound:
    mov x0, #E_NOT_FOUND
    b .Ldep_ret

.Ldep_revoked:
    mov x0, #E_REVOKED
    b .Ldep_ret

.Ldep_destroyed:
    mov x0, #E_DESTROYED
    b .Ldep_ret

.Ldep_state:
    mov x0, #E_STATE

.Ldep_ret:
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 处理 SECRET_ACTIVATE：激活指定已弃用版本。
// 若之前存在其他活跃版本，则先把该版本降级为已弃用，再把目标版本设为活跃；对已处于活跃状态的版本执行幂等成功返回。
.globl _op_secret_activate
.p2align 2
_op_secret_activate:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    adrp x0, _g_req_flags@PAGE
    add x0, x0, _g_req_flags@PAGEOFF
    ldr w0, [x0]
    cbnz w0, .Lact_bad
    ldr x0, [x19, R_NAME]
    cbz x0, .Lact_bad
    ldr w0, [x19, R_VERSION_PRESENT]
    cbz w0, .Lact_bad
    ldr x0, [x19, R_NAME]
    ldr x1, [x19, R_NAME_LEN]
    bl _find_secret
    cmp x0, #0
    b.lt .Lact_notfound
    mov x20, x0
    mov x0, x20
    bl _secret_ptr
    mov x21, x0
    ldr w22, [x19, R_VERSION]
    cmp w22, #1
    b.lo .Lact_notfound
    ldr w0, [x21, SEC_VCOUNT]
    cmp w22, w0
    b.hi .Lact_notfound
    mov x0, x20
    mov w1, w22
    bl _version_ptr
    mov x23, x0
    ldr w0, [x23, V_STATE]
    cmp w0, #ST_REVOKED
    b.eq .Lact_revoked
    cmp w0, #ST_DESTROYED
    b.eq .Lact_destroyed
    cmp w0, #ST_ACTIVE
    b.eq .Lact_already
    cmp w0, #ST_DEPRECATED
    b.ne .Lact_state
    bl _state_backup
    bl _now_sec
    mov x24, x0
    ldr w25, [x21, SEC_ACTIVE]
    cbz w25, .Lact_no_prev
    cmp w25, w22
    b.eq .Lact_no_prev
    mov x0, x20
    mov w1, w25
    bl _version_ptr
    mov x26, x0
    ldr w0, [x26, V_STATE]
    cmp w0, #ST_ACTIVE
    b.ne .Lact_no_prev
    mov w0, #ST_DEPRECATED
    str w0, [x26, V_STATE]
    str x24, [x26, V_CHANGED]

.Lact_no_prev:
    mov w0, #ST_ACTIVE
    str w0, [x23, V_STATE]
    str x24, [x23, V_CHANGED]
    str w22, [x21, SEC_ACTIVE]
    bl _stage_after_mutation
    cbnz w0, .Lact_ret
    ldr x24, [x23, V_CHANGED]
    b .Lact_resp

.Lact_already:
    mov w0, #ST_ACTIVE
    ldr x24, [x23, V_CHANGED]

.Lact_resp:
    bl _tlv_reset
    mov w0, #TAG_NAME
    ldr x1, [x19, R_NAME]
    ldr x2, [x19, R_NAME_LEN]
    bl _tlv_put
    mov w0, #TAG_VERSION
    mov w1, w22
    bl _tlv_put_u32
    mov w0, #TAG_STATE
    mov w1, #ST_ACTIVE
    bl _tlv_put_u8
    mov w0, #TAG_CHANGED
    mov x1, x24
    bl _tlv_put_u64
    adrp x0, _g_audit_version@PAGE
    add x0, x0, _g_audit_version@PAGEOFF
    str w22, [x0]
    mov x0, #0
    b .Lact_ret

.Lact_bad:
    mov x0, #E_INVALID_ARG
    b .Lact_ret

.Lact_notfound:
    mov x0, #E_NOT_FOUND
    b .Lact_ret

.Lact_revoked:
    mov x0, #E_REVOKED
    b .Lact_ret

.Lact_destroyed:
    mov x0, #E_DESTROYED
    b .Lact_ret

.Lact_state:
    mov x0, #E_STATE

.Lact_ret:
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 处理 SECRET_REVOKE：吊销活跃或已弃用版本。
// 函数安全清零该版本的密文、标签、随机数和包裹密钥区域，把密文长度设为零并更新状态与变更时间，随后暂存存储。
.globl _op_secret_revoke
.p2align 2
_op_secret_revoke:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    adrp x0, _g_req_flags@PAGE
    add x0, x0, _g_req_flags@PAGEOFF
    ldr w0, [x0]
    cbnz w0, .Lrev_bad
    ldr x0, [x19, R_NAME]
    cbz x0, .Lrev_bad
    ldr w0, [x19, R_VERSION_PRESENT]
    cbz w0, .Lrev_bad
    ldr x0, [x19, R_NAME]
    ldr x1, [x19, R_NAME_LEN]
    bl _find_secret
    cmp x0, #0
    b.lt .Lrev_notfound
    mov x20, x0
    mov x0, x20
    bl _secret_ptr
    mov x21, x0
    ldr w22, [x19, R_VERSION]
    cmp w22, #1
    b.lo .Lrev_notfound
    ldr w0, [x21, SEC_VCOUNT]
    cmp w22, w0
    b.hi .Lrev_notfound
    mov x0, x20
    mov w1, w22
    bl _version_ptr
    mov x23, x0
    ldr w0, [x23, V_STATE]
    cmp w0, #ST_ACTIVE
    b.eq .Lrev_state_ok
    cmp w0, #ST_DEPRECATED
    b.ne .Lrev_state

.Lrev_state_ok:
    bl _state_backup
    bl _now_sec
    mov x24, x0
    add x0, x23, V_NONCE
    mov x1, #4124
    bl _secure_zero
    add x0, x23, #4096
    add x0, x0, #92
    mov x1, #60
    bl _secure_zero
    strh wzr, [x23, V_CTLEN]
    mov w0, #ST_REVOKED
    str w0, [x23, V_STATE]
    str x24, [x23, V_CHANGED]
    ldr w0, [x21, SEC_ACTIVE]
    cmp w0, w22
    b.ne .Lrev_stage
    str wzr, [x21, SEC_ACTIVE]

.Lrev_stage:
    bl _stage_after_mutation
    cbnz w0, .Lrev_ret
    bl _tlv_reset
    mov w0, #TAG_NAME
    ldr x1, [x19, R_NAME]
    ldr x2, [x19, R_NAME_LEN]
    bl _tlv_put
    mov w0, #TAG_VERSION
    mov w1, w22
    bl _tlv_put_u32
    mov w0, #TAG_STATE
    mov w1, #ST_REVOKED
    bl _tlv_put_u8
    mov w0, #TAG_CHANGED
    mov x1, x24
    bl _tlv_put_u64
    adrp x0, _g_audit_version@PAGE
    add x0, x0, _g_audit_version@PAGEOFF
    str w22, [x0]
    mov x0, #0
    b .Lrev_ret

.Lrev_bad:
    mov x0, #E_INVALID_ARG
    b .Lrev_ret

.Lrev_notfound:
    mov x0, #E_NOT_FOUND
    b .Lrev_ret

.Lrev_state:
    mov x0, #E_STATE

.Lrev_ret:
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 处理 SECRET_DESTROY：销毁单个版本或全部未销毁版本。
// 销毁会清零密文相关字段、末四位，并把状态设为已销毁；未指定版本时遍历所有版本并返回实际销毁数量，若无可销毁版本则返回状态错误。
.globl _op_secret_destroy
.p2align 2
_op_secret_destroy:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-96]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    adrp x0, _g_req_flags@PAGE
    add x0, x0, _g_req_flags@PAGEOFF
    ldr w0, [x0]
    mov w1, #FLAG_DESTROY_ALL
    bic w0, w0, w1
    cbnz w0, .Ldst_bad
    ldr x0, [x19, R_NAME]
    cbz x0, .Ldst_bad
    ldr x0, [x19, R_NAME]
    ldr x1, [x19, R_NAME_LEN]
    bl _find_secret
    cmp x0, #0
    b.lt .Ldst_notfound
    mov x20, x0
    mov x0, x20
    bl _secret_ptr
    mov x21, x0
    ldr w0, [x19, R_VERSION_PRESENT]
    cbz w0, .Ldst_all
    ldr w22, [x19, R_VERSION]
    cmp w22, #1
    b.lo .Ldst_notfound
    ldr w0, [x21, SEC_VCOUNT]
    cmp w22, w0
    b.hi .Ldst_notfound
    mov x0, x20
    mov w1, w22
    bl _version_ptr
    mov x23, x0
    ldr w0, [x23, V_STATE]
    cmp w0, #ST_DESTROYED
    b.eq .Ldst_state
    bl _state_backup
    bl _now_sec
    mov x24, x0
    mov x25, #1
    b .Ldst_do_zero

.Ldst_all:
    bl _state_backup
    bl _now_sec
    mov x24, x0
    mov x25, #0
    mov x26, #1

.Ldst_all_loop:
    ldr w0, [x21, SEC_VCOUNT]
    cmp w26, w0
    b.hi .Ldst_all_done
    mov x0, x20
    mov w1, w26
    bl _version_ptr
    mov x23, x0
    ldr w0, [x23, V_STATE]
    cmp w0, #ST_DESTROYED
    b.eq .Ldst_all_next
    add x0, x23, V_NONCE
    mov x1, #4124
    bl _secure_zero
    add x0, x23, #4096
    add x0, x0, #92
    mov x1, #60
    bl _secure_zero
    add x0, x23, V_LAST4
    mov x1, #4
    bl _secure_zero
    strh wzr, [x23, V_CTLEN]
    mov w0, #ST_DESTROYED
    str w0, [x23, V_STATE]
    str x24, [x23, V_CHANGED]
    ldr w0, [x21, SEC_ACTIVE]
    cmp w0, w26
    b.ne .Ldst_all_inc
    str wzr, [x21, SEC_ACTIVE]

.Ldst_all_inc:
    add x25, x25, #1

.Ldst_all_next:
    add x26, x26, #1
    b .Ldst_all_loop

.Ldst_all_done:
    cbz x25, .Ldst_all_empty
    mov w22, #0
    b .Ldst_stage

.Ldst_all_empty:
    bl _state_restore
    mov x0, #E_STATE
    b .Ldst_ret

.Ldst_do_zero:
    add x0, x23, V_NONCE
    mov x1, #4124
    bl _secure_zero
    add x0, x23, #4096
    add x0, x0, #92
    mov x1, #60
    bl _secure_zero
    add x0, x23, V_LAST4
    mov x1, #4
    bl _secure_zero
    strh wzr, [x23, V_CTLEN]
    mov w0, #ST_DESTROYED
    str w0, [x23, V_STATE]
    str x24, [x23, V_CHANGED]
    ldr w0, [x21, SEC_ACTIVE]
    cmp w0, w22
    b.ne .Ldst_stage
    str wzr, [x21, SEC_ACTIVE]

.Ldst_stage:
    bl _stage_after_mutation
    cbnz w0, .Ldst_ret
    bl _tlv_reset
    mov w0, #TAG_NAME
    ldr x1, [x19, R_NAME]
    ldr x2, [x19, R_NAME_LEN]
    bl _tlv_put
    mov w0, #TAG_VERSION
    mov w1, w22
    bl _tlv_put_u32
    mov w0, #TAG_STATE
    mov w1, #ST_DESTROYED
    bl _tlv_put_u8
    mov w0, #TAG_COUNT
    mov w1, w25
    bl _tlv_put_u32
    adrp x0, _g_audit_version@PAGE
    add x0, x0, _g_audit_version@PAGEOFF
    str w22, [x0]
    mov x0, #0
    b .Ldst_ret

.Ldst_bad:
    mov x0, #E_INVALID_ARG
    b .Ldst_ret

.Ldst_notfound:
    mov x0, #E_NOT_FOUND
    b .Ldst_ret

.Ldst_state:
    mov x0, #E_STATE

.Ldst_ret:
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #96
    ldp x29, x30, [sp], #16
    ret

// 处理 CAP_ISSUE：由具备能力管理权限的调用者签发开发者能力。
// 函数校验开发者标识、权限位与有效期，生成编号和随机密钥，构造指纹与包裹记录，暂存存储并在响应中一次性返回能力密钥。
.globl _op_cap_issue
.p2align 2
_op_cap_issue:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-96]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    sub sp, sp, #64
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    ldr x0, [x19, R_DEV]
    cbz x0, .Lci_bad
    ldr w0, [x19, R_DEV_LEN]
    mov x23, x0
    ldr w0, [x19, R_SCOPES_PRESENT]
    cbz w0, .Lci_bad
    ldr w24, [x19, R_SCOPES]
    cbz w24, .Lci_bad
    mov w0, #SCOPE_ALL
    bic w0, w24, w0
    cbnz w0, .Lci_bad
    mov x25, #0
    ldr w0, [x19, R_EXPIRES_PRESENT]
    cbz w0, .Lci_exp_ok
    ldr x25, [x19, R_EXPIRES]
    cbz x25, .Lci_exp_ok
    bl _now_sec
    cmp x25, x0
    b.ls .Lci_bad

.Lci_exp_ok:
    bl _alloc_cap
    cmp x0, #0
    b.lt .Lci_limit
    mov x20, x0
    mov x0, x20
    bl _cap_ptr
    mov x21, x0
    bl _state_backup
    mov x0, x21
    mov x1, #CAP_SIZE
    bl _secure_zero
    mov w0, #1
    str w0, [x21, CAP_USED]
    mov x0, sp
    bl _cap_generate_id
    cbnz x0, .Lci_fail_internal
    mov x0, x21
    mov x1, sp
    mov x2, #16
    bl _memcpy
    add x0, x21, CAP_DEV
    mov x1, #32
    bl _secure_zero
    add x0, x21, CAP_DEV
    ldr x1, [x19, R_DEV]
    ldr x2, [x19, R_DEV_LEN]
    bl _memcpy
    mov w0, #CAP_KIND_DEV
    str w0, [x21, CAP_KIND]
    str w24, [x21, CAP_SCOPES]
    bl _now_sec
    str x0, [x21, CAP_CREATED]
    str x25, [x21, CAP_EXPIRES]
    mov w0, #CAP_ST_ACTIVE
    str w0, [x21, CAP_STATE]
    add x0, x21, CAP_PREFIX
    mov x1, #MAX_PREFIX
    bl _secure_zero
    ldr w0, [x19, R_PREFIX_PRESENT]
    cbz w0, .Lci_prefix_ok
    add x0, x21, CAP_PREFIX
    ldr x1, [x19, R_PREFIX]
    ldr x2, [x19, R_PREFIX_LEN]
    bl _memcpy

.Lci_prefix_ok:
    add x0, sp, #16
    mov x1, #32
    bl _rng_bytes
    cbnz x0, .Lci_fail_internal
    mov x0, x21
    add x1, sp, #16
    bl _cap_init_crypto
    cbnz x0, .Lci_fail_internal
    bl _stage_after_mutation
    cbnz w0, .Lci_fail_stage
    bl _tlv_reset
    mov w0, #TAG_CAP_ID
    add x1, x21, CAP_ID
    mov x2, #16
    bl _tlv_put
    mov w0, #TAG_CAP_SECRET
    add x1, sp, #16
    mov x2, #32
    bl _tlv_put
    mov w0, #TAG_DEV_ID
    ldr x1, [x19, R_DEV]
    ldr x2, [x19, R_DEV_LEN]
    bl _tlv_put
    mov w0, #TAG_SCOPES
    mov w1, w24
    bl _tlv_put_u32
    mov w0, #TAG_EXPIRES
    mov x1, x25
    bl _tlv_put_u64
    mov w0, #TAG_CREATED
    ldr x1, [x21, CAP_CREATED]
    bl _tlv_put_u64
    mov w0, #TAG_CAP_KIND
    mov w1, #CAP_KIND_DEV
    bl _tlv_put_u8
    mov w0, #TAG_NAME_PREFIX
    ldr w1, [x19, R_PREFIX_PRESENT]
    cbz w1, .Lci_no_pref
    ldr x1, [x19, R_PREFIX]
    ldr x2, [x19, R_PREFIX_LEN]
    b .Lci_put_pref

.Lci_no_pref:
    adrp x1, _s_zeros4@PAGE
    add x1, x1, _s_zeros4@PAGEOFF
    mov x2, #0

.Lci_put_pref:
    bl _tlv_put
    mov w0, #TAG_FP
    add x1, x21, CAP_FP
    mov x2, #32
    bl _tlv_put
    add x0, x21, CAP_ID
    mov x1, #16
    bl _audit_name_set
    add x0, sp, #16
    mov x1, #32
    bl _secure_zero
    mov x0, #0
    b .Lci_ret

.Lci_fail_internal:
    mov x22, #E_INTERNAL
    b .Lci_fail_restore

.Lci_fail_stage:
    mov w22, w0

.Lci_fail_restore:
    bl _state_restore
    add x0, sp, #16
    mov x1, #32
    bl _secure_zero
    mov w0, w22
    b .Lci_ret

.Lci_bad:
    mov x0, #E_INVALID_ARG
    b .Lci_ret

.Lci_limit:
    mov x0, #E_LIMIT

.Lci_ret:
    add sp, sp, #64
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #96
    ldp x29, x30, [sp], #16
    ret

// 处理 CAP_LIST：列出能力记录元数据并支持按开发者标识过滤。
// 每个匹配记录以嵌套 TLV 返回编号、开发者、类型、权限、有效期、创建时间、状态、前缀与指纹。
.globl _op_cap_list
.p2align 2
_op_cap_list:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    ldr x0, [x19, R_DEV]
    cbz x0, .Lcl_no_filter
    ldr x22, [x19, R_DEV]
    ldr x23, [x19, R_DEV_LEN]
    b .Lcl_filter_ok

.Lcl_no_filter:
    mov x22, #0
    mov x23, #0

.Lcl_filter_ok:
    mov x24, #0
    mov x25, #0

.Lcl_count_loop:
    cmp x24, #MAX_CAPS
    b.hs .Lcl_count_done
    mov x0, x24
    bl _cap_ptr
    mov x26, x0
    ldr w1, [x26, CAP_USED]
    cbz w1, .Lcl_count_next
    cbz x23, .Lcl_count_match
    add x0, x26, CAP_DEV
    bl _strlen
    cmp x0, x23
    b.ne .Lcl_count_next
    add x0, x26, CAP_DEV
    mov x1, x22
    mov x2, x23
    bl _ct_equal
    cbz x0, .Lcl_count_next

.Lcl_count_match:
    add x25, x25, #1

.Lcl_count_next:
    add x24, x24, #1
    b .Lcl_count_loop

.Lcl_count_done:
    bl _tlv_reset
    mov w0, #TAG_COUNT
    mov w1, w25
    bl _tlv_put_u32
    mov x24, #0

.Lcl_emit_loop:
    cmp x24, #MAX_CAPS
    b.hs .Lcl_ok
    mov x0, x24
    bl _cap_ptr
    mov x26, x0
    ldr w1, [x26, CAP_USED]
    cbz w1, .Lcl_emit_next
    cbz x23, .Lcl_emit_match
    add x0, x26, CAP_DEV
    bl _strlen
    cmp x0, x23
    b.ne .Lcl_emit_next
    add x0, x26, CAP_DEV
    mov x1, x22
    mov x2, x23
    bl _ct_equal
    cbz x0, .Lcl_emit_next

.Lcl_emit_match:
    bl _tlv_open_record
    mov x20, x0
    mov x0, x26
    bl _put_cap_meta
    mov x0, x20
    bl _tlv_close_record

.Lcl_emit_next:
    add x24, x24, #1
    b .Lcl_emit_loop

.Lcl_ok:
    mov x0, #0
    b .Lcl_ret

.Lcl_ret:
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 处理 CAP_INSPECT：按能力编号返回单条能力记录的元数据。
// 响应不包含能力密钥与包裹密文。
.globl _op_cap_inspect
.p2align 2
_op_cap_inspect:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, x0
    adrp x0, _g_req@PAGE
    add x0, x0, _g_req@PAGEOFF
    mov x19, x0
    ldr x0, [x19, R_CAPID]
    cbz x0, .Lcin_bad
    bl _find_cap
    cmp x0, #0
    b.lt .Lcin_notfound
    bl _cap_ptr
    mov x20, x0
    bl _tlv_reset
    mov x0, x20
    bl _put_cap_meta
    add x0, x20, CAP_ID
    mov x1, #16
    bl _audit_name_set
    mov x0, #0
    b .Lcin_ret

.Lcin_bad:
    mov x0, #E_INVALID_ARG
    b .Lcin_ret

.Lcin_notfound:
    mov x0, #E_NOT_FOUND

.Lcin_ret:
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 处理 CAP_REVOKE：吊销开发者能力并清零其包裹密钥。
// 拒绝吊销管理员能力；对已吊销能力返回状态错误，成功时暂存存储并仅返回编号与吊销状态。
.globl _op_cap_revoke
.p2align 2
_op_cap_revoke:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    adrp x0, _g_req@PAGE
    add x0, x0, _g_req@PAGEOFF
    mov x19, x0
    ldr x0, [x19, R_CAPID]
    cbz x0, .Lcrv_bad
    bl _find_cap
    cmp x0, #0
    b.lt .Lcrv_notfound
    mov x20, x0
    bl _cap_ptr
    mov x21, x0
    ldr w0, [x21, CAP_KIND]
    cmp w0, #CAP_KIND_ADMIN
    b.eq .Lcrv_bad
    ldr w0, [x21, CAP_STATE]
    cmp w0, #CAP_ST_REVOKED
    b.eq .Lcrv_state
    bl _state_backup
    mov w0, #CAP_ST_REVOKED
    str w0, [x21, CAP_STATE]
    add x0, x21, CAP_WNONCE
    mov x1, #60
    bl _secure_zero
    bl _stage_after_mutation
    cbnz w0, .Lcrv_ret
    bl _tlv_reset
    mov w0, #TAG_CAP_ID
    add x1, x21, CAP_ID
    mov x2, #16
    bl _tlv_put
    mov w0, #TAG_CAP_STATE
    mov w1, #CAP_ST_REVOKED
    bl _tlv_put_u8
    add x0, x21, CAP_ID
    mov x1, #16
    bl _audit_name_set
    mov x0, #0
    b .Lcrv_ret

.Lcrv_bad:
    mov x0, #E_INVALID_ARG
    b .Lcrv_ret

.Lcrv_notfound:
    mov x0, #E_NOT_FOUND
    b .Lcrv_ret

.Lcrv_state:
    mov x0, #E_STATE

.Lcrv_ret:
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 处理 CAP_ROTATE：为活跃开发者能力签发替代能力。
// 新能力继承开发者、权限、前缀与有效期；旧能力被标记为已吊销并清零包裹密钥，响应返回新能力编号与一次性密钥。
.globl _op_cap_rotate
.p2align 2
_op_cap_rotate:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-96]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    sub sp, sp, #64
    adrp x0, _g_req@PAGE
    add x0, x0, _g_req@PAGEOFF
    mov x19, x0
    ldr x0, [x19, R_CAPID]
    cbz x0, .Lcrot_bad
    bl _find_cap
    cmp x0, #0
    b.lt .Lcrot_notfound
    mov x22, x0
    bl _cap_ptr
    mov x23, x0
    ldr w0, [x23, CAP_KIND]
    cmp w0, #CAP_KIND_DEV
    b.ne .Lcrot_bad
    ldr w0, [x23, CAP_STATE]
    cmp w0, #CAP_ST_ACTIVE
    b.ne .Lcrot_state
    ldr x24, [x23, CAP_EXPIRES]
    cbz x24, .Lcrot_exp_ok
    bl _now_sec
    cmp x24, x0
    b.ls .Lcrot_expired

.Lcrot_exp_ok:
    bl _state_backup
    bl _alloc_cap
    cmp x0, #0
    b.lt .Lcrot_limit_restore
    mov x20, x0
    bl _cap_ptr
    mov x21, x0
    mov x0, x21
    mov x1, #CAP_SIZE
    bl _secure_zero
    mov w0, #1
    str w0, [x21, CAP_USED]
    mov x0, sp
    bl _cap_generate_id
    cbnz x0, .Lcrot_internal
    mov x0, x21
    mov x1, sp
    mov x2, #16
    bl _memcpy
    add x0, x21, CAP_DEV
    mov x1, #32
    bl _secure_zero
    add x0, x23, CAP_DEV
    bl _strlen
    mov x25, x0
    add x0, x21, CAP_DEV
    add x1, x23, CAP_DEV
    mov x2, x25
    bl _memcpy
    ldr w0, [x23, CAP_SCOPES]
    str w0, [x21, CAP_SCOPES]
    mov w0, #CAP_KIND_DEV
    str w0, [x21, CAP_KIND]
    bl _now_sec
    str x0, [x21, CAP_CREATED]
    str x24, [x21, CAP_EXPIRES]
    mov w0, #CAP_ST_ACTIVE
    str w0, [x21, CAP_STATE]
    add x0, x21, CAP_PREFIX
    mov x1, #MAX_PREFIX
    bl _secure_zero
    add x0, x23, CAP_PREFIX
    bl _strlen
    mov x25, x0
    add x0, x21, CAP_PREFIX
    add x1, x23, CAP_PREFIX
    mov x2, x25
    bl _memcpy
    add x0, sp, #16
    mov x1, #32
    bl _rng_bytes
    cbnz x0, .Lcrot_internal
    mov x0, x21
    add x1, sp, #16
    bl _cap_init_crypto
    cbnz x0, .Lcrot_internal
    mov w0, #CAP_ST_REVOKED
    str w0, [x23, CAP_STATE]
    add x0, x23, CAP_WNONCE
    mov x1, #60
    bl _secure_zero
    bl _stage_after_mutation
    cbnz w0, .Lcrot_fail_stage
    bl _tlv_reset
    mov w0, #TAG_CAP_ID
    add x1, x21, CAP_ID
    mov x2, #16
    bl _tlv_put
    mov w0, #TAG_CAP_SECRET
    add x1, sp, #16
    mov x2, #32
    bl _tlv_put
    mov w0, #TAG_DEV_ID
    add x1, x21, CAP_DEV
    mov x2, #31

    add x0, x21, CAP_DEV
    bl _strlen
    mov x2, x0
    mov w0, #TAG_DEV_ID
    add x1, x21, CAP_DEV
    bl _tlv_put
    mov w0, #TAG_SCOPES
    ldr w1, [x21, CAP_SCOPES]
    bl _tlv_put_u32
    mov w0, #TAG_EXPIRES
    mov x1, x24
    bl _tlv_put_u64
    mov w0, #TAG_CREATED
    ldr x1, [x21, CAP_CREATED]
    bl _tlv_put_u64
    mov w0, #TAG_CAP_KIND
    mov w1, #CAP_KIND_DEV
    bl _tlv_put_u8
    mov w0, #TAG_NAME_PREFIX
    add x1, x21, CAP_PREFIX
    mov x2, #31
    add x0, x21, CAP_PREFIX
    bl _strlen
    mov x2, x0
    mov w0, #TAG_NAME_PREFIX
    add x1, x21, CAP_PREFIX
    bl _tlv_put
    mov w0, #TAG_FP
    add x1, x21, CAP_FP
    mov x2, #32
    bl _tlv_put
    add x0, x21, CAP_ID
    mov x1, #16
    bl _audit_name_set
    add x0, sp, #16
    mov x1, #32
    bl _secure_zero
    mov x0, #0
    b .Lcrot_ret

.Lcrot_internal:
    mov x25, #E_INTERNAL
    b .Lcrot_fail_restore

.Lcrot_fail_stage:
    mov w25, w0

.Lcrot_fail_restore:
    bl _state_restore
    add x0, sp, #16
    mov x1, #32
    bl _secure_zero
    mov w0, w25
    b .Lcrot_ret

.Lcrot_limit_restore:
    bl _state_restore
    mov x0, #E_LIMIT
    b .Lcrot_ret

.Lcrot_bad:
    mov x0, #E_INVALID_ARG
    b .Lcrot_ret

.Lcrot_notfound:
    mov x0, #E_NOT_FOUND
    b .Lcrot_ret

.Lcrot_state:
    mov x0, #E_STATE
    b .Lcrot_ret

.Lcrot_expired:
    mov x0, #E_EXPIRED

.Lcrot_ret:
    add sp, sp, #64
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #96
    ldp x29, x30, [sp], #16
    ret

// 处理 AUDIT_HEAD：返回当前审计链头序号与最新 entry_hash。
// 响应体包含 64 位审计序号和 32 字节链头哈希，不读取或修改审计文件内容。
.globl _op_audit_head
.p2align 2
_op_audit_head:
    stp x29, x30, [sp, #-16]!
    bl _tlv_reset
    mov w0, #TAG_AUDIT_SEQ
    adrp x1, _g_audit_seq@PAGE
    add x1, x1, _g_audit_seq@PAGEOFF
    ldr x1, [x1]
    bl _tlv_put_u64
    mov w0, #TAG_AUDIT_HASH
    adrp x1, _g_audit_head@PAGE
    add x1, x1, _g_audit_head@PAGEOFF
    mov x2, #32
    bl _tlv_put
    mov x0, #0
    ldp x29, x30, [sp], #16
    ret

// 处理 AUDIT_VERIFY：重新映射审计文件并验证完整哈希链。
// 验证成功后返回记录总数、链头序号与链头哈希；验证失败或不一致时返回内部错误。
.globl _op_audit_verify
.p2align 2
_op_audit_verify:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    sub sp, sp, #48
    bl _audit_map
    cmp x0, #0
    b.lt .Lavf_internal
    mov x19, x0
    mov x20, x1
    cbz x19, .Lavf_empty
    mov x0, x19
    mov x1, x20
    mov x2, sp
    add x3, sp, #16
    bl _audit_verify_data
    mov x21, x0
    mov x0, x19
    mov x1, x20
    SYS SYS_munmap
    cbnz x21, .Lavf_internal
    ldr x22, [sp, #0]
    b .Lavf_build

.Lavf_empty:
    stp xzr, xzr, [sp]
    stp xzr, xzr, [sp, #16]
    mov x22, #0

.Lavf_build:
    bl _tlv_reset
    mov w0, #TAG_COUNT
    mov w1, w22
    bl _tlv_put_u32
    mov w0, #TAG_AUDIT_SEQ
    mov x1, x22
    bl _tlv_put_u64
    mov w0, #TAG_AUDIT_HASH
    add x1, sp, #16
    mov x2, #32
    bl _tlv_put
    mov x0, #0
    b .Lavf_ret

.Lavf_internal:
    mov x0, #E_INTERNAL

.Lavf_ret:
    add sp, sp, #48
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 处理 AUDIT_TAIL：按起始序号分页读取最多 32 条审计记录。
// 函数映射审计文件、定位起始记录并构造嵌套 TLV 响应，最后在返回前解除映射。
.globl _op_audit_tail
.p2align 2
_op_audit_tail:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-96]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    sub sp, sp, #288
    adrp x19, _g_req@PAGE
    add x19, x19, _g_req@PAGEOFF
    mov x2, #1
    ldr w0, [x19, R_AUDIT_FROM_PRES]
    cbz w0, .Ltail_from_ok
    ldr x2, [x19, R_AUDIT_FROM]

.Ltail_from_ok:
    str x2, [sp, #264]
    mov x3, #16
    ldr w0, [x19, R_COUNT_PRES]
    cbz w0, .Ltail_want_ok
    ldr x3, [x19, R_COUNT]
    cbz x3, .Ltail_bad
    cmp x3, #MAX_AUDIT_TAIL
    b.ls .Ltail_want_ok
    mov x3, #MAX_AUDIT_TAIL

.Ltail_want_ok:
    str x3, [sp, #256]
    bl _audit_map
    cmp x0, #0
    b.lt .Ltail_internal
    str x0, [sp, #272]
    str x1, [sp, #280]
    mov x20, #0
    cbz x0, .Ltail_mapped_empty
    ldr x2, [sp, #264]
    ldr x1, [sp, #280]
    bl _audit_scan_seq
    mov x21, x0

.Ltail_scan_loop:
    cbz x21, .Ltail_scanned
    ldr x0, [sp, #256]
    cmp x20, x0
    b.hs .Ltail_scanned
    add x0, sp, x20, lsl #3
    str x21, [x0]
    add x20, x20, #1
    ldr x0, [sp, #256]
    cmp x20, x0
    b.hs .Ltail_scanned
    add x0, x21, #AUD_NAMELEN
    bl _be16_load
    mov x22, x0
    add x0, x21, #AUD_WHOLEN
    bl _be16_load
    add x0, x0, x22
    add x0, x0, #AUD_HDR
    add x21, x21, x0
    ldr x0, [sp, #272]
    ldr x1, [sp, #280]
    add x0, x0, x1
    cmp x21, x0
    b.hs .Ltail_scanned
    b .Ltail_scan_loop
 .Ltail_scanned:
    b .Ltail_build

.Ltail_mapped_empty:
    mov x20, #0

.Ltail_build:
    bl _tlv_reset
    mov w0, #TAG_COUNT
    mov w1, w20
    bl _tlv_put_u32
    mov x24, #0

.Ltail_emit_loop:
    cmp x24, x20
    b.hs .Ltail_ok
    add x0, sp, x24, lsl #3
    ldr x21, [x0]
    bl _tlv_open_record
    mov x25, x0
    add x0, x21, #AUD_SEQ
    bl _be64_load
    mov x1, x0
    mov w0, #TAG_AUDIT_SEQ
    bl _tlv_put_u64
    add x0, x21, #AUD_TS
    bl _be64_load
    mov x1, x0
    mov w0, #TAG_TIMESTAMP
    bl _tlv_put_u64
    mov w0, #TAG_OPCODE
    ldrb w1, [x21, AUD_OP]
    bl _tlv_put_u8
    mov w0, #TAG_DECISION
    ldrb w1, [x21, AUD_DEC]
    bl _tlv_put_u8
    mov w0, #TAG_REASON
    ldrb w1, [x21, AUD_REASON]
    bl _tlv_put_u16
    add x0, x21, #AUD_VERNUM
    bl _be32_load
    mov w1, w0
    mov w0, #TAG_VERSION
    bl _tlv_put_u32
    add x0, x21, #AUD_NAMELEN
    bl _be16_load
    mov x22, x0
    mov w0, #TAG_NAME
    add x1, x21, #AUD_HDR
    mov x2, x22
    bl _tlv_put
    add x0, x21, #AUD_WHOLEN
    bl _be16_load
    mov x23, x0
    mov w0, #TAG_WHO
    add x1, x21, #AUD_HDR
    add x1, x1, x22
    mov x2, x23
    bl _tlv_put
    mov x0, x25
    bl _tlv_close_record
    add x24, x24, #1
    b .Ltail_emit_loop

.Ltail_ok:
    ldr x0, [sp, #272]
    cbz x0, .Ltail_ok_free
    ldr x1, [sp, #280]
    SYS SYS_munmap

.Ltail_ok_free:
    mov x0, #0
    b .Ltail_ret

.Ltail_bad:
    mov x0, #E_INVALID_ARG
    b .Ltail_ret

.Ltail_internal:
    mov x0, #E_INTERNAL

.Ltail_ret:
    add sp, sp, #288
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #96
    ldp x29, x30, [sp], #16
    ret

// 处理 SHUTDOWN：仅允许管理员能力请求关闭服务。
// 设置全局关闭标志，调度器在发送响应后执行清理并退出进程。
.globl _op_shutdown
.p2align 2
_op_shutdown:
    stp x29, x30, [sp, #-16]!
    adrp x0, _g_auth_cap_idx@PAGE
    add x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr w0, [x0]
    cmp w0, #0
    b.lt .Lshut_scope
    bl _cap_ptr
    ldr w0, [x0, CAP_KIND]
    cmp w0, #CAP_KIND_ADMIN
    b.ne .Lshut_scope
    adrp x0, _g_shutdown@PAGE
    add x0, x0, _g_shutdown@PAGEOFF
    mov w1, #1
    str w1, [x0]
    mov x0, #0
    b .Lshut_ret

.Lshut_scope:
    mov x0, #E_SCOPE

.Lshut_ret:
    ldp x29, x30, [sp], #16
    ret

// 请求调度主流程：解析请求头、构造审计主体、解析 TLV、验证能力与权限、分派处理器并完成审计与响应。
// 所有成功与失败路径都统一进入结束阶段，确保先持久化审计记录再提交变更并发送响应，并在异常时执行状态恢复与清零。
.globl _process_request
.p2align 2
_process_request:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-96]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    ldr x1, =CONN_STRIDE
    mul x0, x0, x1
    adrp x1, _g_conns@PAGE
    add x1, x1, _g_conns@PAGEOFF
    add x19, x1, x0
    add x20, x19, #C_READBUF
    bl _tlv_reset
    adrp x0, _g_req@PAGE
    add x0, x0, _g_req@PAGEOFF
    mov x1, #R_SIZE
    bl _secure_zero
    adrp x0, _g_who_len@PAGE
    add x0, x0, _g_who_len@PAGEOFF
    str xzr, [x0]
    adrp x0, _g_audit_name_len@PAGE
    add x0, x0, _g_audit_name_len@PAGEOFF
    str xzr, [x0]
    adrp x0, _g_audit_version@PAGE
    add x0, x0, _g_audit_version@PAGEOFF
    str wzr, [x0]
    adrp x0, _g_stage_flag@PAGE
    add x0, x0, _g_stage_flag@PAGEOFF
    str wzr, [x0]
    adrp x0, _g_auth_cap_idx@PAGE
    add x0, x0, _g_auth_cap_idx@PAGEOFF
    mov w1, #-1
    str w1, [x0]
    adrp x0, _g_status@PAGE
    add x0, x0, _g_status@PAGEOFF
    str wzr, [x0]
    mov x21, #0
    mov x22, #0
    mov x23, #0
    mov x26, #0
    add x0, x20, #RH_OP
    ldrb w0, [x20, RH_OP]
    mov x26, x0
    adrp x1, _g_audit_op@PAGE
    add x1, x1, _g_audit_op@PAGEOFF
    str w0, [x1]
    add x0, x20, #RH_REQID
    bl _be64_load
    adrp x1, _g_cur_reqid@PAGE
    add x1, x1, _g_cur_reqid@PAGEOFF
    str x0, [x1]
    mov x0, x20
    bl _be32_load
    movz w1, #0x5631
    movk w1, #0x4e5a, lsl #16
    cmp w0, w1
    b.ne .Lpr_bad_proto
    ldrb w0, [x20, RH_PROTO]
    cmp w0, #1
    b.ne .Lpr_bad_proto
    add x0, x20, #RH_FLAGS
    bl _be16_load
    mov x21, x0
    adrp x1, _g_req_flags@PAGE
    add x1, x1, _g_req_flags@PAGEOFF
    str w0, [x1]
    add x0, x20, #RH_BODYLEN
    bl _be32_load
    mov x23, x0
    add x0, x20, #RH_AUTHLEN
    bl _be32_load
    mov x22, x0
    cmp x22, #MAX_AUTH
    b.hi .Lpr_bad_proto
    mov x1, #(MAX_FRAME-REQ_HDR)
    cmp x23, x1
    b.hi .Lpr_bad_proto
    add x1, x22, x23
    add x1, x1, #REQ_HDR
    cmp x1, #MAX_FRAME
    b.hi .Lpr_bad_proto
    add x24, x20, #REQ_HDR
    add x25, x24, x22
    mov x0, x24
    mov x1, x22
    bl _build_who
    cmp w0, #0
    b.ne .Lpr_bad_proto
    mov x0, x25
    mov x1, x23
    adrp x2, _g_req@PAGE
    add x2, x2, _g_req@PAGEOFF
    bl _parse_tlvs
    cbnz w0, .Lpr_set_status
    adrp x27, _g_req@PAGE
    add x27, x27, _g_req@PAGEOFF
    ldr x1, [x27, R_NAME]
    cbz x1, .Lpr_name_capid
    ldr x2, [x27, R_NAME_LEN]
    mov x0, x1
    mov x1, x2
    bl _audit_name_set
    b .Lpr_name_done

.Lpr_name_capid:
    ldr x1, [x27, R_CAPID]
    cbz x1, .Lpr_name_dev
    mov x2, #16
    mov x0, x1
    mov x1, x2
    bl _audit_name_set
    b .Lpr_name_done

.Lpr_name_dev:
    ldr x1, [x27, R_DEV]
    cbz x1, .Lpr_name_done
    ldr x2, [x27, R_DEV_LEN]
    mov x0, x1
    mov x1, x2
    bl _audit_name_set

.Lpr_name_done:
    ldr w0, [x27, R_VERSION_PRESENT]
    cbz w0, .Lpr_ver_done
    ldr w0, [x27, R_VERSION]
    adrp x1, _g_audit_version@PAGE
    add x1, x1, _g_audit_version@PAGEOFF
    str w0, [x1]

.Lpr_ver_done:
    cmp x26, #OP_HELLO
    b.ne .Lpr_need_auth
    cbnz x22, .Lpr_bad_proto
    bl _op_hello
    b .Lpr_set_status

// 进入认证与授权阶段：校验认证块、检查操作所需权限位。
// 对秘密操作还会按能力前缀检查目标名称是否符合授权范围。
.Lpr_need_auth:
    cbz x22, .Lpr_auth_fail
    mov x0, x20
    mov x1, x25
    mov x2, x23
    mov x3, x24
    mov x4, x22
    bl _auth_verify
    cbnz w0, .Lpr_set_status
    mov w0, w26
    bl _op_required_scope
    mov w27, w0
    cbz w27, .Lpr_unsupported
    adrp x0, _g_auth_cap_idx@PAGE
    add x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr w0, [x0]
    bl _cap_ptr
    mov x28, x0
    ldr w1, [x28, CAP_SCOPES]
    tst w1, w27
    b.ne .Lpr_scope_ok
    mov w0, #E_SCOPE
    b .Lpr_set_status

.Lpr_scope_ok:
    cmp x26, #OP_SECRET_PUT
    b.lo .Lpr_dispatch
    cmp x26, #OP_SECRET_DESTROY
    b.hi .Lpr_dispatch
    add x0, x28, CAP_PREFIX
    bl _strlen
    cbz x0, .Lpr_dispatch
    mov x27, x0
    adrp x28, _g_req@PAGE
    add x28, x28, _g_req@PAGEOFF
    ldr x1, [x28, R_NAME]
    cbz x1, .Lpr_dispatch
    ldr x2, [x28, R_NAME_LEN]
    cmp x2, x27
    b.lo .Lpr_scope_deny
    adrp x0, _g_auth_cap_idx@PAGE
    add x0, x0, _g_auth_cap_idx@PAGEOFF
    ldr w0, [x0]
    bl _cap_ptr
    add x1, x0, CAP_PREFIX
    adrp x0, _g_req@PAGE
    add x0, x0, _g_req@PAGEOFF
    ldr x0, [x0, R_NAME]
    mov x2, x27
    bl _ct_equal
    cbnz x0, .Lpr_dispatch

.Lpr_scope_deny:
    mov w0, #E_SCOPE
    b .Lpr_set_status

// 根据操作码分派到具体处理器。
// 每个处理器返回状态码，零表示成功，非零错误码将进入统一拒绝审计路径。
.Lpr_dispatch:
    cmp x26, #OP_SECRET_PUT
    b.ne .Lpr_d1
    bl _op_secret_put
    b .Lpr_set_status

.Lpr_d1:
    cmp x26, #OP_SECRET_GET
    b.ne .Lpr_d2
    bl _op_secret_get
    b .Lpr_set_status

.Lpr_d2:
    cmp x26, #OP_SECRET_INSPECT
    b.ne .Lpr_d3
    bl _op_secret_inspect
    b .Lpr_set_status

.Lpr_d3:
    cmp x26, #OP_SECRET_LIST
    b.ne .Lpr_d4
    bl _op_secret_list
    b .Lpr_set_status

.Lpr_d4:
    cmp x26, #OP_SECRET_DEPRECATE
    b.ne .Lpr_d5
    bl _op_secret_deprecate
    b .Lpr_set_status

.Lpr_d5:
    cmp x26, #OP_SECRET_ACTIVATE
    b.ne .Lpr_d6
    bl _op_secret_activate
    b .Lpr_set_status

.Lpr_d6:
    cmp x26, #OP_SECRET_REVOKE
    b.ne .Lpr_d7
    bl _op_secret_revoke
    b .Lpr_set_status

.Lpr_d7:
    cmp x26, #OP_SECRET_DESTROY
    b.ne .Lpr_d8
    bl _op_secret_destroy
    b .Lpr_set_status

.Lpr_d8:
    cmp x26, #OP_CAP_ISSUE
    b.ne .Lpr_d9
    bl _op_cap_issue
    b .Lpr_set_status

.Lpr_d9:
    cmp x26, #OP_CAP_LIST
    b.ne .Lpr_d10
    bl _op_cap_list
    b .Lpr_set_status

.Lpr_d10:
    cmp x26, #OP_CAP_REVOKE
    b.ne .Lpr_d11
    bl _op_cap_revoke
    b .Lpr_set_status

.Lpr_d11:
    cmp x26, #OP_CAP_ROTATE
    b.ne .Lpr_d12
    bl _op_cap_rotate
    b .Lpr_set_status

.Lpr_d12:
    cmp x26, #OP_CAP_INSPECT
    b.ne .Lpr_d13
    bl _op_cap_inspect
    b .Lpr_set_status

.Lpr_d13:
    cmp x26, #OP_AUDIT_VERIFY
    b.ne .Lpr_d14
    bl _op_audit_verify
    b .Lpr_set_status

.Lpr_d14:
    cmp x26, #OP_AUDIT_TAIL
    b.ne .Lpr_d15
    bl _op_audit_tail
    b .Lpr_set_status

.Lpr_d15:
    cmp x26, #OP_AUDIT_HEAD
    b.ne .Lpr_d16
    bl _op_audit_head
    b .Lpr_set_status

.Lpr_d16:
    cmp x26, #OP_SHUTDOWN
    b.ne .Lpr_unsupported
    bl _op_shutdown
    b .Lpr_set_status

.Lpr_unsupported:
    mov w0, #E_UNSUPPORTED
    b .Lpr_set_status

.Lpr_auth_fail:
    mov w0, #E_AUTH
    b .Lpr_set_status

.Lpr_bad_proto:
    mov x0, #0
    mov x1, #0
    bl _build_who
    mov w0, #E_PROTO

.Lpr_set_status:
    adrp x1, _g_status@PAGE
    add x1, x1, _g_status@PAGEOFF
    str w0, [x1]
    cbnz w0, .Lpr_denied
    adrp x1, _g_tlv_err@PAGE
    add x1, x1, _g_tlv_err@PAGEOFF
    ldr w1, [x1]
    cbz w1, .Lpr_allow_clean
    mov w0, #E_LIMIT
    adrp x1, _g_status@PAGE
    add x1, x1, _g_status@PAGEOFF
    str w0, [x1]
    b .Lpr_denied

.Lpr_allow_clean:
    adrp x0, _g_audit_dec@PAGE
    add x0, x0, _g_audit_dec@PAGEOFF
    str wzr, [x0]
    adrp x0, _g_audit_reason@PAGE
    add x0, x0, _g_audit_reason@PAGEOFF
    str wzr, [x0]
    b .Lpr_audit

// 拒绝路径：若已有暂存修改则恢复状态快照并删除临时文件。
// 随后构造只包含原因码的错误响应体，并设置审计结论为拒绝。
.Lpr_denied:
    adrp x0, _g_stage_flag@PAGE
    add x0, x0, _g_stage_flag@PAGEOFF
    ldr w1, [x0]
    cbz w1, .Lpr_deny_body
    str wzr, [x0]
    bl _state_restore
    adrp x0, _g_tmp_path@PAGE
    add x0, x0, _g_tmp_path@PAGEOFF
    SYS SYS_unlink

.Lpr_deny_body:
    bl _tlv_reset
    mov w0, #TAG_REASON
    adrp x1, _g_status@PAGE
    add x1, x1, _g_status@PAGEOFF
    ldr w1, [x1]
    bl _tlv_put_u16
    adrp x0, _g_audit_dec@PAGE
    add x0, x0, _g_audit_dec@PAGEOFF
    mov w1, #1
    str w1, [x0]
    adrp x0, _g_audit_reason@PAGE
    add x0, x0, _g_audit_reason@PAGEOFF
    adrp x1, _g_status@PAGE
    add x1, x1, _g_status@PAGEOFF
    ldr w1, [x1]
    str w1, [x0]

// 统一审计阶段：写入并 fsync 审计记录。
// 审计失败会触发致命停机；成功则继续提交暂存的存储变更。
.Lpr_audit:
    bl _audit_append
    cbnz x0, .Lpr_audit_fail
    adrp x0, _g_status@PAGE
    add x0, x0, _g_status@PAGEOFF
    ldr w1, [x0]
    cbnz w1, .Lpr_no_commit
    adrp x0, _g_stage_flag@PAGE
    add x0, x0, _g_stage_flag@PAGEOFF
    ldr w1, [x0]
    cbz w1, .Lpr_no_commit
    adrp x0, _g_tmp_path@PAGE
    add x0, x0, _g_tmp_path@PAGEOFF
    adrp x1, _g_store_path@PAGE
    add x1, x1, _g_store_path@PAGEOFF
    SYS SYS_rename
    cmp x0, #0
    b.lt .Lpr_commit_fail
    adrp x0, _g_stage_flag@PAGE
    add x0, x0, _g_stage_flag@PAGEOFF
    str wzr, [x0]

// 构造 32 字节响应头与响应体并写入连接写缓冲区。
// 写入前清零全局响应体，完成后设置连接进入写状态，并在管理员请求关闭服务时设置关闭标志。
.Lpr_no_commit:
    add x27, x19, #C_READBUF
    add x27, x27, #MAX_FRAME
    mov x0, x27
    movz w1, #0x5231
    movk w1, #0x4e5a, lsl #16
    bl _be32_store
    mov w0, #1
    strb w0, [x27, RS_PROTO]
    adrp x0, _g_status@PAGE
    add x0, x0, _g_status@PAGEOFF
    ldr w0, [x0]
    strb w0, [x27, RS_STATUS]
    mov w0, #1
    rev16 w0, w0
    strh w0, [x27, #6]
    adrp x0, _g_resp_len@PAGE
    add x0, x0, _g_resp_len@PAGEOFF
    ldr x28, [x0]
    add x0, x27, #RS_BODYLEN
    mov w1, w28
    bl _be32_store
    str wzr, [x27, #12]
    add x0, x27, #RS_REQID
    adrp x1, _g_cur_reqid@PAGE
    add x1, x1, _g_cur_reqid@PAGEOFF
    ldr x1, [x1]
    bl _be64_store
    add x0, x27, #RS_AUDITSEQ
    adrp x1, _g_audit_seq@PAGE
    add x1, x1, _g_audit_seq@PAGEOFF
    ldr x1, [x1]
    bl _be64_store
    add x0, x27, #RESP_HDR
    adrp x1, _g_resp_body@PAGE
    add x1, x1, _g_resp_body@PAGEOFF
    mov x2, x28
    bl _memcpy
    adrp x0, _g_resp_body@PAGE
    add x0, x0, _g_resp_body@PAGEOFF
    mov x1, x28
    bl _secure_zero
    add x28, x28, #RESP_HDR
    str x28, [x19, C_WLEN]
    str xzr, [x19, C_WSENT]
    mov w0, #C_WRITE
    str w0, [x19, C_STATE]
    adrp x0, _g_shutdown@PAGE
    add x0, x0, _g_shutdown@PAGEOFF
    ldr w0, [x0]
    cbz w0, .Lpr_ret
    adrp x0, _g_status@PAGE
    add x0, x0, _g_status@PAGEOFF
    ldr w0, [x0]
    cbnz w0, .Lpr_ret
    ldr w0, [x19, C_FLAGS]
    orr w0, w0, #C_FLAG_SHUTDOWN
    str w0, [x19, C_FLAGS]
    b .Lpr_ret

.Lpr_audit_fail:
    mov w0, #E_AUDIT_FAIL
    bl _fatal_exit

.Lpr_commit_fail:
    mov w0, #E_STORE_FAIL
    bl _fatal_exit

.Lpr_ret:
    mov x0, x28
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #96
    ldp x29, x30, [sp], #16
    ret
