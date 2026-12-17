// parse.s -- store.nezha 顶层解析、密封校验与文件映射。
//
// 逐行解析 key=value 文本，校验末尾 meta.mac，归一化活跃版本并以只读 mmap
// 映射存储文件。

.include "sys.inc"
.include "nezha.inc"

.text

// 解析单行 key=value 并将其分发到头部字段、秘密行或能力行。
// 函数区分 format、vault、kdf、iter、salt、verifier、master_fp、pepper 字段与
// meta.mac 密封行，并记录密封行在文件中的偏移。
.globl  _parse_line
.p2align 2
_parse_line:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4

    // meta.mac 之后不允许出现任何行
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w0, [x0]
    tst     w0, #0x400
    b.ne    .Lpl_bad

    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_format@PAGE
    add     x2, x2, s_p_format@PAGEOFF
    mov     x3, #6
    bl      _field_eq
    cbz     x0, .Lpl_try_vault
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x001
    b.ne    .Lpl_bad
    orr     w1, w1, #0x001
    str     w1, [x0]
    cmp     x22, #13
    b.ne    .Lpl_bad
    mov     x0, x21
    adrp    x1, _s_fmt@PAGE
    add     x1, x1, _s_fmt@PAGEOFF
    add     x1, x1, #7
    mov     x2, #13
    bl      _ct_equal
    cbz     x0, .Lpl_bad
    b       .Lpl_ok

.Lpl_try_vault:
    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_vault@PAGE
    add     x2, x2, s_p_vault@PAGEOFF
    mov     x3, #5
    bl      _field_eq
    cbz     x0, .Lpl_try_kdf
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x002
    b.ne    .Lpl_bad
    orr     w1, w1, #0x002
    str     w1, [x0]
    mov     x0, x21
    mov     x1, x22
    mov     x2, #1
    mov     x3, #63
    bl      _valid_ident
    cbz     x0, .Lpl_bad
    adrp    x0, _g_vault_id@PAGE
    add     x0, x0, _g_vault_id@PAGEOFF
    mov     x1, #64
    bl      _secure_zero
    adrp    x0, _g_vault_id@PAGE
    add     x0, x0, _g_vault_id@PAGEOFF
    mov     x1, x21
    mov     x2, x22
    bl      _memcpy
    adrp    x0, _g_vault_id_len@PAGE
    add     x0, x0, _g_vault_id_len@PAGEOFF
    str     x22, [x0]
    b       .Lpl_ok

.Lpl_try_kdf:
    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_kdf@PAGE
    add     x2, x2, s_p_kdf@PAGEOFF
    mov     x3, #3
    bl      _field_eq
    cbz     x0, .Lpl_try_iter
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x004
    b.ne    .Lpl_bad
    orr     w1, w1, #0x004
    str     w1, [x0]
    cmp     x22, #15
    b.ne    .Lpl_bad
    mov     x0, x21
    adrp    x1, s_hdr_kdfval@PAGE
    add     x1, x1, s_hdr_kdfval@PAGEOFF
    mov     x2, #15
    bl      _ct_equal
    cbz     x0, .Lpl_bad
    b       .Lpl_ok

.Lpl_try_iter:
    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_iter@PAGE
    add     x2, x2, s_p_iter@PAGEOFF
    mov     x3, #4
    bl      _field_eq
    cbz     x0, .Lpl_try_salt
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x008
    b.ne    .Lpl_bad
    orr     w1, w1, #0x008
    str     w1, [x0]
    sub     sp, sp, #16
    mov     x0, x21
    mov     x1, x22
    mov     x2, sp
    bl      _dec_to_u64
    ldr     x1, [sp]
    add     sp, sp, #16
    cbnz    x0, .Lpl_bad
    cmp     x1, #1
    b.lo    .Lpl_bad
    ldr     x2, =5000000
    cmp     x1, x2
    b.hi    .Lpl_bad
    adrp    x0, _g_iterations@PAGE
    add     x0, x0, _g_iterations@PAGEOFF
    str     w1, [x0]
    b       .Lpl_ok

.Lpl_try_salt:
    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_salt@PAGE
    add     x2, x2, s_p_salt@PAGEOFF
    mov     x3, #4
    bl      _field_eq
    cbz     x0, .Lpl_try_verifier
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x010
    b.ne    .Lpl_bad
    orr     w1, w1, #0x010
    str     w1, [x0]
    adrp    x0, _g_salt@PAGE
    add     x0, x0, _g_salt@PAGEOFF
    mov     x1, x21
    mov     x2, x22
    mov     x3, #32
    bl      _hex_field
    cbnz    x0, .Lpl_bad
    b       .Lpl_ok

.Lpl_try_verifier:
    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_verifier@PAGE
    add     x2, x2, s_p_verifier@PAGEOFF
    mov     x3, #8
    bl      _field_eq
    cbz     x0, .Lpl_try_masterfp
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x020
    b.ne    .Lpl_bad
    orr     w1, w1, #0x020
    str     w1, [x0]
    adrp    x0, _g_verifier@PAGE
    add     x0, x0, _g_verifier@PAGEOFF
    mov     x1, x21
    mov     x2, x22
    mov     x3, #32
    bl      _hex_field
    cbnz    x0, .Lpl_bad
    b       .Lpl_ok

.Lpl_try_masterfp:
    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_masterfp@PAGE
    add     x2, x2, s_p_masterfp@PAGEOFF
    mov     x3, #9
    bl      _field_eq
    cbz     x0, .Lpl_try_pepnonce
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x040
    b.ne    .Lpl_bad
    orr     w1, w1, #0x040
    str     w1, [x0]
    adrp    x0, _g_master_fp@PAGE
    add     x0, x0, _g_master_fp@PAGEOFF
    mov     x1, x21
    mov     x2, x22
    mov     x3, #32
    bl      _hex_field
    cbnz    x0, .Lpl_bad
    b       .Lpl_ok

.Lpl_try_pepnonce:
    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_pepnonce@PAGE
    add     x2, x2, s_p_pepnonce@PAGEOFF
    mov     x3, #12
    bl      _field_eq
    cbz     x0, .Lpl_try_pepct
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x080
    b.ne    .Lpl_bad
    orr     w1, w1, #0x080
    str     w1, [x0]
    adrp    x0, _g_pepper_nonce@PAGE
    add     x0, x0, _g_pepper_nonce@PAGEOFF
    mov     x1, x21
    mov     x2, x22
    mov     x3, #12
    bl      _hex_field
    cbnz    x0, .Lpl_bad
    b       .Lpl_ok

.Lpl_try_pepct:
    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_pepct@PAGE
    add     x2, x2, s_p_pepct@PAGEOFF
    mov     x3, #9
    bl      _field_eq
    cbz     x0, .Lpl_try_peptag
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x100
    b.ne    .Lpl_bad
    orr     w1, w1, #0x100
    str     w1, [x0]
    adrp    x0, _g_pepper_ct@PAGE
    add     x0, x0, _g_pepper_ct@PAGEOFF
    mov     x1, x21
    mov     x2, x22
    mov     x3, #32
    bl      _hex_field
    cbnz    x0, .Lpl_bad
    b       .Lpl_ok

.Lpl_try_peptag:
    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_peptag@PAGE
    add     x2, x2, s_p_peptag@PAGEOFF
    mov     x3, #10
    bl      _field_eq
    cbz     x0, .Lpl_try_metamac
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x200
    b.ne    .Lpl_bad
    orr     w1, w1, #0x200
    str     w1, [x0]
    adrp    x0, _g_pepper_tag@PAGE
    add     x0, x0, _g_pepper_tag@PAGEOFF
    mov     x1, x21
    mov     x2, x22
    mov     x3, #16
    bl      _hex_field
    cbnz    x0, .Lpl_bad
    b       .Lpl_ok

.Lpl_try_metamac:
    mov     x0, x19
    mov     x1, x20
    adrp    x2, s_p_metamac@PAGE
    add     x2, x2, s_p_metamac@PAGEOFF
    mov     x3, #8
    bl      _field_eq
    cbz     x0, .Lpl_try_secret
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w1, [x0]
    tst     w1, #0x400
    b.ne    .Lpl_bad
    orr     w1, w1, #0x400
    str     w1, [x0]
    adrp    x0, _g_meta_mac_val@PAGE
    add     x0, x0, _g_meta_mac_val@PAGEOFF
    mov     x1, x21
    mov     x2, x22
    mov     x3, #32
    bl      _hex_field
    cbnz    x0, .Lpl_bad
    adrp    x0, _g_meta_line_off@PAGE
    add     x0, x0, _g_meta_line_off@PAGEOFF
    str     x23, [x0]
    b       .Lpl_ok

.Lpl_try_secret:
    cmp     x20, #7
    b.lo    .Lpl_try_cap
    mov     x0, x19
    adrp    x1, s_p_secret@PAGE
    add     x1, x1, s_p_secret@PAGEOFF
    mov     x2, #7
    bl      _str_eq_n
    cbz     x0, .Lpl_try_cap
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      _parse_secret_line
    b       .Lpl_ret

.Lpl_try_cap:
    cmp     x20, #4
    b.lo    .Lpl_bad
    mov     x0, x19
    adrp    x1, s_p_cap@PAGE
    add     x1, x1, s_p_cap@PAGEOFF
    mov     x2, #4
    bl      _str_eq_n
    cbz     x0, .Lpl_bad
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    mov     x3, x22
    bl      _parse_cap_line
    b       .Lpl_ret

.Lpl_ok:
    mov     x0, #0
    b       .Lpl_ret

.Lpl_bad:
    mov     x0, #-1

.Lpl_ret:
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 按行扫描完整 store 缓冲区并重建内存状态。
// 函数校验每行 split 结果与字段格式，记录 meta.mac 行偏移，调用状态归一化，
// 并在缺少必要头部字段时返回失败。
.globl  _store_parse
.p2align 2
_store_parse:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]

    mov     x26, x0
    mov     x19, x0
    add     x20, x0, x1
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    str     wzr, [x0]
    adrp    x0, _g_meta_line_off@PAGE
    add     x0, x0, _g_meta_line_off@PAGEOFF
    str     xzr, [x0]
    adrp    x0, _g_vault_id_len@PAGE
    add     x0, x0, _g_vault_id_len@PAGEOFF
    str     xzr, [x0]
    adrp    x0, _g_iterations@PAGE
    add     x0, x0, _g_iterations@PAGEOFF
    str     wzr, [x0]
    adrp    x0, _g_salt@PAGE
    add     x0, x0, _g_salt@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_verifier@PAGE
    add     x0, x0, _g_verifier@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_master_fp@PAGE
    add     x0, x0, _g_master_fp@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_pepper_nonce@PAGE
    add     x0, x0, _g_pepper_nonce@PAGEOFF
    mov     x1, #12
    bl      _secure_zero
    adrp    x0, _g_pepper_ct@PAGE
    add     x0, x0, _g_pepper_ct@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_pepper_tag@PAGE
    add     x0, x0, _g_pepper_tag@PAGEOFF
    mov     x1, #16
    bl      _secure_zero
    bl      _state_clear

.Lstp_loop:
    cmp     x19, x20
    b.hs    .Lstp_done
    mov     x21, x19

.Lstp_scan:
    cmp     x19, x20
    b.hs    .Lstp_bad
    ldrb    w0, [x19]
    cmp     w0, #'\n'
    b.eq    .Lstp_nl
    add     x19, x19, #1
    b       .Lstp_scan

.Lstp_nl:
    mov     x22, x19
    add     x19, x19, #1
    sub     x23, x22, x21
    cbz     x23, .Lstp_bad
    mov     x24, x21

.Lstp_eq:
    cmp     x24, x22
    b.hs    .Lstp_bad
    ldrb    w0, [x24]
    cmp     w0, #'='
    b.eq    .Lstp_eq_found
    add     x24, x24, #1
    b       .Lstp_eq

.Lstp_eq_found:
    mov     x25, x24
    sub     x25, x25, x21
    add     x27, x24, #1
    sub     x28, x22, x27
    sub     x4, x21, x26
    mov     x0, x21
    mov     x1, x25
    mov     x2, x27
    mov     x3, x28
    bl      _parse_line
    cbnz    x0, .Lstp_bad
    b       .Lstp_loop

.Lstp_done:
    adrp    x0, s_hdr_mask@PAGE
    add     x0, x0, s_hdr_mask@PAGEOFF
    ldr     w0, [x0]
    cmp     w0, #0x7ff
    b.ne    .Lstp_bad
    adrp    x0, _g_meta_line_off@PAGE
    add     x0, x0, _g_meta_line_off@PAGEOFF
    ldr     x0, [x0]
    cbz     x0, .Lstp_bad
    adrp    x0, _g_vault_id_len@PAGE
    add     x0, x0, _g_vault_id_len@PAGEOFF
    ldr     x0, [x0]
    cbz     x0, .Lstp_bad
    adrp    x0, _g_iterations@PAGE
    add     x0, x0, _g_iterations@PAGEOFF
    ldr     w0, [x0]
    cbz     w0, .Lstp_bad
    bl      _state_normalize
    cbnz    x0, .Lstp_bad
    mov     x0, #0
    b       .Lstp_ret

.Lstp_bad:
    mov     x0, #-1

.Lstp_ret:
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret

// 验证 store.nezha 的最终密封行。
// 要求 meta.mac 行恰好占文件末尾 74 字节，并使用 K_meta 对密封行之前的全部内容执行
// HMAC-SM3 校验。
.globl  _store_verify_mac
.p2align 2
_store_verify_mac:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    mov     x19, x0
    mov     x20, x1
    adrp    x0, _g_meta_line_off@PAGE
    add     x0, x0, _g_meta_line_off@PAGEOFF
    ldr     x2, [x0]
    cbz     x2, .Lsvm_bad
    cmp     x2, x20
    b.hs    .Lsvm_bad
    sub     x3, x20, x2
    cmp     x3, #74
    b.ne    .Lsvm_bad
    adrp    x0, _g_k_meta@PAGE
    add     x0, x0, _g_k_meta@PAGEOFF
    mov     x1, #32
    mov     x3, x2
    mov     x2, x19
    adrp    x4, _g_meta_mac_val@PAGE
    add     x4, x4, _g_meta_mac_val@PAGEOFF
    bl      _hmac_verify
    cmp     x0, #1
    b.ne    .Lsvm_bad
    mov     x0, #0
    b       .Lsvm_ret

.Lsvm_bad:
    mov     x0, #-1

.Lsvm_ret:
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 根据版本状态重新计算每个秘密的活跃版本号，并校验存储不变量。
// 校验每个已用秘密不存在稀疏空版本与多个活跃版本，且每个已用能力具备合法类型、状态与权限位。
// 合法返回 0，违背不变量返回 -1。
.globl  _state_normalize
.p2align 2
_state_normalize:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, #0

.Lsn_sec_loop:
    cmp     x19, #MAX_SECRETS
    b.hs    .Lsn_caps
    mov     x0, x19
    bl      _secret_ptr
    mov     x20, x0
    ldr     w1, [x20, SEC_USED]
    cbz     w1, .Lsn_sec_next
    ldr     w0, [x20, SEC_VCOUNT]
    cbz     w0, .Lsn_bad
    cmp     w0, #MAX_VERSIONS
    b.hi    .Lsn_bad
    str     wzr, [x20, SEC_ACTIVE]
    mov     x21, #1

.Lsn_ver_loop:
    ldr     w0, [x20, SEC_VCOUNT]
    cmp     w21, w0
    b.hi    .Lsn_sec_next
    mov     x0, x19
    mov     x1, x21
    bl      _version_ptr
    mov     x22, x0
    ldr     w0, [x22, V_STATE]
    cmp     w0, #ST_ACTIVE
    b.lo    .Lsn_bad
    cmp     w0, #ST_DESTROYED
    b.hi    .Lsn_bad
    cmp     w0, #ST_ACTIVE
    b.ne    .Lsn_ver_next
    ldr     w1, [x20, SEC_ACTIVE]
    cbnz    w1, .Lsn_bad
    str     w21, [x20, SEC_ACTIVE]

.Lsn_ver_next:
    add     x21, x21, #1
    b       .Lsn_ver_loop

.Lsn_sec_next:
    add     x19, x19, #1
    b       .Lsn_sec_loop

.Lsn_caps:
    mov     x19, #0

.Lsn_cap_loop:
    cmp     x19, #MAX_CAPS
    b.hs    .Lsn_ok
    mov     x0, x19
    bl      _cap_ptr
    mov     x20, x0
    ldr     w1, [x20, CAP_USED]
    cbz     w1, .Lsn_cap_next
    ldr     w0, [x20, CAP_KIND]
    cmp     w0, #CAP_KIND_DEV
    b.eq    .Lsn_ck_ok
    cmp     w0, #CAP_KIND_ADMIN
    b.ne    .Lsn_bad

.Lsn_ck_ok:
    ldr     w0, [x20, CAP_STATE]
    cmp     w0, #CAP_ST_ACTIVE
    b.eq    .Lsn_cs_ok
    cmp     w0, #CAP_ST_REVOKED
    b.ne    .Lsn_bad

.Lsn_cs_ok:
    ldr     w0, [x20, CAP_SCOPES]
    cbz     w0, .Lsn_bad

.Lsn_cap_next:
    add     x19, x19, #1
    b       .Lsn_cap_loop

.Lsn_ok:
    mov     x0, #0
    b       .Lsn_done

.Lsn_bad:
    mov     x0, #-1

.Lsn_done:
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 以只读无符号链接方式打开 store.nezha，并将整个文件读入私密可读写匿名内存缓冲。
// 避免 MAP_PRIVATE 页缓存 TOCTOU 与外部截断导致的 SIGBUS，并允许原地解密 NZS2 容器。
// 成功返回 (buf_ptr, file_len)；空文件或超限返回 -EINVAL；其他错误返回负 errno。
.globl  _store_map_file
.p2align 2
_store_map_file:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    adrp    x0, _g_store_path@PAGE
    add     x0, x0, _g_store_path@PAGEOFF
    mov     x1, #(O_RDONLY|O_NOFOLLOW)
    mov     x2, #0
    SYS     SYS_open
    cmp     x0, #0
    b.lt    .Lsmf_ret
    mov     x19, x0
    mov     x0, x19
    mov     x1, #0
    mov     x2, #2
    SYS     SYS_lseek
    cmp     x0, #0
    b.lt    .Lsmf_bad
    cbz     x0, .Lsmf_empty
    ldr     x1, =NZS2_MAX_SIZE
    cmp     x0, x1
    b.hi    .Lsmf_empty
    mov     x20, x0
    mov     x0, x19
    mov     x1, #0
    mov     x2, #0
    SYS     SYS_lseek
    cmp     x0, #0
    b.lt    .Lsmf_bad
    mov     x0, #0
    mov     x1, x20
    mov     x2, #(PROT_READ|PROT_WRITE)
    mov     x3, #(MAP_PRIVATE|MAP_ANON)
    mov     x4, #-1
    mov     x5, #0
    SYS     SYS_mmap
    cmp     x0, #0
    b.lt    .Lsmf_bad
    mov     x21, x0
    mov     x22, #0

.Lsmf_rd_loop:
    cmp     x22, x20
    b.hs    .Lsmf_rd_done
    mov     x0, x19
    add     x1, x21, x22
    sub     x2, x20, x22
    SYS     SYS_read
    cmp     x0, #0
    b.gt    .Lsmf_rd_adv
    cmp     x0, #-EINTR
    b.eq    .Lsmf_rd_loop
    b       .Lsmf_rd_fail

.Lsmf_rd_adv:
    add     x22, x22, x0
    b       .Lsmf_rd_loop

.Lsmf_rd_done:
    mov     x0, x19
    SYS     SYS_close
    mov     x0, x21
    mov     x1, x20
    b       .Lsmf_ret

.Lsmf_rd_fail:
    mov     x0, x21
    mov     x1, x20
    bl      _secure_zero
    mov     x0, x21
    mov     x1, x20
    SYS     SYS_munmap
    mov     x0, #-EIO
    b       .Lsmf_bad

.Lsmf_empty:
    mov     x0, #-EINVAL

.Lsmf_bad:
    mov     x20, x0
    mov     x0, x19
    SYS     SYS_close
    mov     x0, x20

.Lsmf_ret:
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 检测并解析 NZS2 不透明加密存储的 192 字节头部。
// 返回值：0 = 合法 NZS2 头部（已加载 salt/verifier/master_fp/pepper_* 与 iterations）；
//         1 = 非 NZS2 魔数（调用方可回退解析旧版 v1 文本存储）；
//        -1 = 魔数为 NZS2 但头部或文件尺寸损坏。
.globl  _store_parse_nzs2_hdr
.p2align 2
_store_parse_nzs2_hdr:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-32]!

    mov     x19, x0
    mov     x20, x1
    cmp     x20, #4
    b.lo    .Lnz2_not
    mov     x0, x19
    bl      _be32_load
    movz    w1, #0x5332
    movk    w1, #0x4e5a, lsl #16
    cmp     w0, w1
    b.ne    .Lnz2_not

    // 确认总长度 >= 192 + 4096 + 16 且密文长度为 4096 的正整数倍。
    ldr     x1, =(NZS2_HDR + NZS2_PAD + 16)
    cmp     x20, x1
    b.lo    .Lnz2_bad
    sub     x1, x20, #(NZS2_HDR + 16)
    tst     x1, #(NZS2_PAD - 1)
    b.ne    .Lnz2_bad

    add     x0, x19, #NZ2_VER
    bl      _be32_load
    cmp     w0, #NZS2_VER
    b.ne    .Lnz2_bad
    add     x0, x19, #NZ2_FLAGS
    bl      _be32_load
    cbnz    w0, .Lnz2_bad
    add     x0, x19, #NZ2_RSV
    bl      _be64_load
    cbnz    x0, .Lnz2_bad
    add     x0, x19, #NZ2_ITER
    bl      _be32_load
    cmp     w0, #1
    b.lo    .Lnz2_bad
    ldr     w1, =5000000
    cmp     w0, w1
    b.hi    .Lnz2_bad
    adrp    x1, _g_iterations@PAGE
    add     x1, x1, _g_iterations@PAGEOFF
    str     w0, [x1]

    adrp    x0, _g_salt@PAGE
    add     x0, x0, _g_salt@PAGEOFF
    add     x1, x19, #NZ2_SALT
    mov     x2, #32
    bl      _memcpy
    adrp    x0, _g_verifier@PAGE
    add     x0, x0, _g_verifier@PAGEOFF
    add     x1, x19, #NZ2_VERIFIER
    mov     x2, #32
    bl      _memcpy
    adrp    x0, _g_master_fp@PAGE
    add     x0, x0, _g_master_fp@PAGEOFF
    add     x1, x19, #NZ2_MASTERFP
    mov     x2, #32
    bl      _memcpy
    adrp    x0, _g_pepper_nonce@PAGE
    add     x0, x0, _g_pepper_nonce@PAGEOFF
    add     x1, x19, #NZ2_PEPNONCE
    mov     x2, #12
    bl      _memcpy
    adrp    x0, _g_pepper_ct@PAGE
    add     x0, x0, _g_pepper_ct@PAGEOFF
    add     x1, x19, #NZ2_PEPCT
    mov     x2, #32
    bl      _memcpy
    adrp    x0, _g_pepper_tag@PAGE
    add     x0, x0, _g_pepper_tag@PAGEOFF
    add     x1, x19, #NZ2_PEPTAG
    mov     x2, #16
    bl      _memcpy
    mov     x0, #0
    b       .Lnz2_ret

.Lnz2_not:
    mov     x0, #1
    b       .Lnz2_ret

.Lnz2_bad:
    mov     x0, #-1

.Lnz2_ret:
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 使用已派生的 K_store 原地解密并认证 NZS2 容器载荷，随后解析并校验内部存储与 meta.mac。
// 任何标签失败、长度越界或内部格式错误均返回 -1。
.globl  _store_unlock_nzs2
.p2align 2
_store_unlock_nzs2:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x20, x1
    sub     x21, x20, #(NZS2_HDR + 16)
    adrp    x0, _g_k_store@PAGE
    add     x0, x0, _g_k_store@PAGEOFF
    add     x1, x19, #NZ2_OUTERNONCE
    mov     x2, x19
    mov     x3, #NZS2_HDR
    add     x4, x19, #NZS2_HDR
    mov     x5, x21
    add     x6, x19, #NZS2_HDR
    add     x7, x19, #NZS2_HDR
    add     x7, x7, x21
    bl      _aes_gcm_decrypt_key
    cbnz    x0, .Lnz2u_bad

    add     x0, x19, #NZS2_HDR
    bl      _be32_load
    mov     x22, x0
    cmp     x22, #74
    b.lo    .Lnz2u_bad
    add     x1, x22, #4
    cmp     x1, x21
    b.hi    .Lnz2u_bad

    // 校验填充字节全为零，避免隐蔽篡改或非规范填充。
    add     x2, x19, #NZS2_HDR
    add     x2, x2, x1
    sub     x3, x21, x1

.Lnz2u_pad:
    cbz     x3, .Lnz2u_parse
    ldrb    w4, [x2], #1
    cbnz    w4, .Lnz2u_bad
    sub     x3, x3, #1
    b       .Lnz2u_pad

.Lnz2u_parse:
    add     x0, x19, #(NZS2_HDR + 4)
    mov     x1, x22
    bl      _store_parse
    cbnz    x0, .Lnz2u_bad
    add     x0, x19, #(NZS2_HDR + 4)
    mov     x1, x22
    bl      _store_verify_mac
    cbnz    x0, .Lnz2u_bad
    mov     x0, #0
    b       .Lnz2u_ret

.Lnz2u_bad:
    mov     x0, #-1

.Lnz2u_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 存储头部与记录类型解析使用的键名字符串。
// 用于识别 format、vault、kdf、salt、secret.、cap. 与 meta.mac 等行前缀。

.section __TEXT,__const
.p2align 3

s_p_format:   .ascii "format"
s_p_vault:    .ascii "vault"
s_p_kdf:      .ascii "kdf"
s_p_iter:     .ascii "iter"
s_p_salt:     .ascii "salt"
s_p_verifier: .ascii "verifier"
s_p_masterfp: .ascii "master_fp"
s_p_pepnonce: .ascii "pepper_nonce"
s_p_pepct:    .ascii "pepper_ct"
s_p_peptag:   .ascii "pepper_tag"
s_p_metamac:  .ascii "meta.mac"
s_p_secret:   .ascii "secret."
s_p_cap:      .ascii "cap."

.section __DATA,__data
.p2align 2

s_hdr_mask:   .long 0
s_hdr_kdfval: .ascii "pbkdf2-hmac-sm3"
