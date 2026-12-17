// common.s -- 请求处理器共享辅助函数。
//
// 提供审计名称设置、暂存提交、秘密与能力元数据输出、加解密、
// 能力密钥初始化与编号生成。

.include "sys.inc"
.include "nezha.inc"

.text

// 把目标名称复制到全局审计名称缓冲区并记录截断后的长度。
// 用于在请求早期以及能力操作完成后更新审计记录中的 what 字段。
.globl  _audit_name_set
.p2align 2
_audit_name_set:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    mov     x19, x0
    mov     x20, x1
    cmp     x20, #MAX_NAME
    b.ls    .Lans_len_ok
    mov     x20, #MAX_NAME

.Lans_len_ok:
    adrp    x0, _g_audit_name_len@PAGE
    add     x0, x0, _g_audit_name_len@PAGEOFF
    str     x20, [x0]
    adrp    x0, _g_audit_name@PAGE
    add     x0, x0, _g_audit_name@PAGEOFF
    mov     x1, x19
    mov     x2, x20
    bl      _memcpy

    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 在状态已被修改且已调用状态备份后，把新状态暂存到临时存储文件。
// 若暂存失败则恢复状态快照、删除临时文件并返回存储失败错误；
// 成功时设置暂存标志供调度器提交。
.globl  _stage_after_mutation
.p2align 2
_stage_after_mutation:
    stp     x29, x30, [sp, #-16]!

    bl      _store_stage
    cbnz    x0, .Lsam_fail
    adrp    x0, _g_stage_flag@PAGE
    add     x0, x0, _g_stage_flag@PAGEOFF
    mov     w1, #1
    str     w1, [x0]
    mov     w0, #0
    b       .Lsam_ret

.Lsam_fail:
    bl      _state_restore
    adrp    x0, _g_tmp_path@PAGE
    add     x0, x0, _g_tmp_path@PAGEOFF
    SYS     SYS_unlink
    mov     w0, #E_STORE_FAIL

.Lsam_ret:
    ldp     x29, x30, [sp], #16
    ret

// 向响应缓冲区追加秘密版本的公共元数据 TLV。
// 字段包括版本号、状态、创建时间、变更时间、末四位与 32 字节 SM3 键值摘要，
// 不包含明文。
.globl  _put_secret_meta
.p2align 2
_put_secret_meta:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    mov     x19, x0
    mov     w0, #TAG_VERSION
    ldr     w1, [x19, V_VERSION]
    bl      _tlv_put_u32
    mov     w0, #TAG_STATE
    ldr     w1, [x19, V_STATE]
    bl      _tlv_put_u8
    mov     w0, #TAG_CREATED
    ldr     x1, [x19, V_CREATED]
    bl      _tlv_put_u64
    mov     w0, #TAG_CHANGED
    ldr     x1, [x19, V_CHANGED]
    bl      _tlv_put_u64
    mov     w0, #TAG_LAST4
    add     x1, x19, V_LAST4
    mov     x2, #4
    bl      _tlv_put
    mov     w0, #TAG_DIGEST
    add     x1, x19, V_DIGEST
    mov     x2, #32
    bl      _tlv_put

    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 向响应缓冲区追加能力记录的公共元数据 TLV。
// 字段包括能力编号、开发者、类型、权限、有效期、创建时间、状态、名称前缀与指纹，
// 不包含能力密钥。
.globl  _put_cap_meta
.p2align 2
_put_cap_meta:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    mov     x19, x0
    mov     w0, #TAG_CAP_ID
    add     x1, x19, CAP_ID
    mov     x2, #16
    bl      _tlv_put
    add     x0, x19, CAP_DEV
    bl      _strlen
    mov     x20, x0
    mov     w0, #TAG_DEV_ID
    add     x1, x19, CAP_DEV
    mov     x2, x20
    bl      _tlv_put
    mov     w0, #TAG_CAP_KIND
    ldr     w1, [x19, CAP_KIND]
    bl      _tlv_put_u8
    mov     w0, #TAG_SCOPES
    ldr     w1, [x19, CAP_SCOPES]
    bl      _tlv_put_u32
    mov     w0, #TAG_EXPIRES
    ldr     x1, [x19, CAP_EXPIRES]
    bl      _tlv_put_u64
    mov     w0, #TAG_CREATED
    ldr     x1, [x19, CAP_CREATED]
    bl      _tlv_put_u64
    mov     w0, #TAG_CAP_STATE
    ldr     w1, [x19, CAP_STATE]
    bl      _tlv_put_u8
    add     x0, x19, CAP_PREFIX
    bl      _strlen
    mov     x20, x0
    mov     w0, #TAG_NAME_PREFIX
    add     x1, x19, CAP_PREFIX
    mov     x2, x20
    bl      _tlv_put
    mov     w0, #TAG_FP
    add     x1, x19, CAP_FP
    mov     x2, #32
    bl      _tlv_put

    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 为秘密版本生成随机 DEK 并加密明文。
// 函数使用 K_wrap 以绑定名称、版本与创建时间的 AAD 包裹 DEK，再使用值标签 AAD 以
// AES-256-GCM 加密明文，同时写入密文长度、SM3 键值摘要与末四位。
.globl  _encrypt_secret_value
.p2align 2
_encrypt_secret_value:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #128

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     w22, w3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x0, sp
    mov     x1, #32
    bl      _rng_bytes
    cbnz    x0, .Lesv_fail
    add     x0, x21, #4096
    add     x0, x0, #92
    mov     x1, #12
    bl      _rng_bytes
    cbnz    x0, .Lesv_fail
    add     x0, sp, #32
    adrp    x1, _s_wrap@PAGE
    add     x1, x1, _s_wrap@PAGEOFF
    mov     x2, #LEN_WRAP
    mov     x3, x19
    mov     x4, x20
    mov     w5, w22
    mov     x6, x23
    bl      _build_aad_secret
    mov     x26, x0
    adrp    x0, _g_k_wrap@PAGE
    add     x0, x0, _g_k_wrap@PAGEOFF
    add     x1, x21, #4096
    add     x1, x1, #92
    add     x2, sp, #32
    mov     x3, x26
    mov     x4, sp
    mov     x5, #32
    add     x6, x21, #4096
    add     x6, x6, #104
    add     x7, x21, #4096
    add     x7, x7, #136
    bl      _aes_gcm_encrypt_key
    cbnz    x0, .Lesv_fail
    add     x0, x21, #V_NONCE
    mov     x1, #12
    bl      _rng_bytes
    cbnz    x0, .Lesv_fail
    add     x0, sp, #32
    adrp    x1, _s_secaad@PAGE
    add     x1, x1, _s_secaad@PAGEOFF
    mov     x2, #LEN_SECAAD
    mov     x3, x19
    mov     x4, x20
    mov     w5, w22
    mov     x6, x23
    bl      _build_aad_secret
    mov     x26, x0
    mov     x0, sp
    add     x1, x21, #V_NONCE
    add     x2, sp, #32
    mov     x3, x26
    mov     x4, x24
    mov     x5, x25
    add     x6, x21, #V_CT
    add     x7, x21, #4096
    add     x7, x7, #76
    bl      _aes_gcm_encrypt_key
    cbnz    x0, .Lesv_fail
    strh    w25, [x21, V_CTLEN]
    add     x0, x21, V_DIGEST
    mov     x1, x19
    mov     x2, x20
    mov     x3, x24
    mov     x4, x25
    bl      _sm3_kv_digest
    cmp     x25, #4
    b.lo    .Lesv_short
    sub     x0, x25, #4
    add     x1, x24, x0
    add     x0, x21, V_LAST4
    mov     x2, #4
    bl      _memcpy
    b       .Lesv_ok

.Lesv_short:
    add     x0, x21, V_LAST4
    adrp    x1, _s_zeros4@PAGE
    add     x1, x1, _s_zeros4@PAGEOFF
    mov     x2, #4
    bl      _memcpy

.Lesv_ok:
    mov     x26, #0
    b       .Lesv_wipe

.Lesv_fail:
    mov     x26, #-1

.Lesv_wipe:
    mov     x0, sp
    mov     x1, #128
    bl      _secure_zero
    mov     x0, x26

    add     sp, sp, #128
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 解密指定秘密版本到调用者缓冲区。
// 先用 K_wrap 解包该版本 DEK，再用版本随机数与 AAD 解密值密文；
// 任一步认证失败或密文长度为 0 时返回 -1，并在结束时清零栈上临时密钥和 AAD。
.globl  _decrypt_secret_value
.p2align 2
_decrypt_secret_value:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    sub     sp, sp, #128

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     w22, w3
    mov     x23, x4
    mov     x24, x5
    add     x0, sp, #32
    adrp    x1, _s_wrap@PAGE
    add     x1, x1, _s_wrap@PAGEOFF
    mov     x2, #LEN_WRAP
    mov     x3, x19
    mov     x4, x20
    mov     w5, w22
    mov     x6, x23
    bl      _build_aad_secret
    mov     x25, x0
    adrp    x0, _g_k_wrap@PAGE
    add     x0, x0, _g_k_wrap@PAGEOFF
    add     x1, x21, #4096
    add     x1, x1, #92
    add     x2, sp, #32
    mov     x3, x25
    add     x4, x21, #4096
    add     x4, x4, #104
    mov     x5, #32
    mov     x6, sp
    add     x7, x21, #4096
    add     x7, x7, #136
    bl      _aes_gcm_decrypt_key
    cbnz    x0, .Ldsv_fail
    ldrh    w26, [x21, V_CTLEN]
    cbz     w26, .Ldsv_fail
    cmp     w26, #MAX_VALUE
    b.hi    .Ldsv_fail
    add     x0, sp, #32
    adrp    x1, _s_secaad@PAGE
    add     x1, x1, _s_secaad@PAGEOFF
    mov     x2, #LEN_SECAAD
    mov     x3, x19
    mov     x4, x20
    mov     w5, w22
    mov     x6, x23
    bl      _build_aad_secret
    mov     x25, x0
    mov     x0, sp
    add     x1, x21, #V_NONCE
    add     x2, sp, #32
    mov     x3, x25
    add     x4, x21, #V_CT
    mov     x5, x26
    mov     x6, x24
    add     x7, x21, #4096
    add     x7, x7, #76
    bl      _aes_gcm_decrypt_key
    cbnz    x0, .Ldsv_fail
    mov     x0, x26
    b       .Ldsv_wipe

.Ldsv_fail:
    mov     x0, #-1

.Ldsv_wipe:
    mov     x25, x0
    mov     x0, sp
    mov     x1, #128
    bl      _secure_zero
    mov     x0, x25

    add     sp, sp, #128
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 为新能力生成并保存加密相关字段。
// 函数根据能力标识与开发者构造 AAD，计算 SM3 指纹，生成包裹随机数并用 K_wrap 以
// AES-256-GCM 包裹 32 字节能力密钥。
.globl  _cap_init_crypto
.p2align 2
_cap_init_crypto:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    sub     sp, sp, #192

    mov     x19, x0
    mov     x20, x1
    add     x0, sp, #96
    adrp    x1, _s_capfp@PAGE
    add     x1, x1, _s_capfp@PAGEOFF
    mov     x2, #LEN_CAPFP
    bl      _memcpy
    add     x0, sp, #111
    mov     x1, x20
    mov     x2, #32
    bl      _memcpy
    add     x0, x19, CAP_FP
    add     x1, sp, #96
    mov     x2, #47
    bl      _sm3_hash
    add     x0, x19, CAP_WNONCE
    mov     x1, #12
    bl      _rng_bytes
    cbnz    x0, .Lcic_fail
    add     x0, x19, CAP_DEV
    bl      _strlen
    mov     x21, x0
    mov     x0, sp
    add     x1, x19, CAP_ID
    add     x2, x19, CAP_DEV
    mov     x3, x21
    bl      _build_aad_cap
    mov     x22, x0
    adrp    x0, _g_k_wrap@PAGE
    add     x0, x0, _g_k_wrap@PAGEOFF
    add     x1, x19, CAP_WNONCE
    mov     x2, sp
    mov     x3, x22
    mov     x4, x20
    mov     x5, #32
    add     x6, x19, CAP_WCT
    add     x7, x19, CAP_WTAG
    bl      _aes_gcm_encrypt_key
    cbnz    x0, .Lcic_fail
    mov     x21, #0
    b       .Lcic_wipe

.Lcic_fail:
    mov     x21, #-1

.Lcic_wipe:
    mov     x0, sp
    mov     x1, #192
    bl      _secure_zero
    mov     x0, x21

    add     sp, sp, #192
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 生成 16 位小写十六进制能力编号并检查与现有能力是否冲突。
// 最多重试 16 次随机生成，成功后返回 0，失败返回 -1。
.globl  _cap_generate_id
.p2align 2
_cap_generate_id:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!
    sub     sp, sp, #16

    mov     x19, x0
    mov     x20, #0

.Lcgi_loop:
    cmp     x20, #16
    b.hs    .Lcgi_fail
    mov     x0, sp
    mov     x1, #8
    bl      _rng_bytes
    cbnz    x0, .Lcgi_fail
    mov     x0, x19
    mov     x1, sp
    mov     x2, #8
    bl      _hex_encode
    mov     x0, x19
    bl      _find_cap
    cmp     x0, #0
    b.lt    .Lcgi_ok
    add     x20, x20, #1
    b       .Lcgi_loop

.Lcgi_ok:
    mov     x0, #0
    b       .Lcgi_wipe

.Lcgi_fail:
    mov     x0, #-1

.Lcgi_wipe:
    mov     x20, x0
    mov     x0, sp
    mov     x1, #16
    bl      _secure_zero
    mov     x0, x20

    add     sp, sp, #16
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret
