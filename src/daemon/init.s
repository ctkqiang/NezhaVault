// init.s -- 仓库初始化子命令。
//
// 检查目标文件、生成盐与 pepper，派生密钥层级并签发管理员能力，
// 写入密封存储后打印一次性凭据。

.include "sys.inc"
.include "nezha.inc"

.text

// 执行仓库初始化流程。
// 函数检查目标文件不存在、读取并确认口令、生成随机盐与 pepper、派生密钥层级、
// 创建管理员能力、写出密封存储文件并仅在终端输出一次管理员编号与密钥。
.globl  _cmd_init
.p2align 2
_cmd_init:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #64

    bl      _ignore_sigpipe

    adrp    x0, _g_store_path@PAGE
    add     x0, x0, _g_store_path@PAGEOFF
    mov     x1, #O_RDONLY
    mov     x2, #0
    SYS     SYS_open
    cmp     x0, #-ENOENT
    b.eq    .Linit_no_store
    cmp     x0, #0
    b.lt    .Linit_fail
    SYS     SYS_close
    adrp    x0, s_err_store_exists@PAGE
    add     x0, x0, s_err_store_exists@PAGEOFF
    mov     x1, #LEN_ERR_STORE_EXISTS
    bl      _print2
    mov     x0, #2
    b       .Linit_ret

.Linit_no_store:
    bl      _build_store_paths
    cbnz    x0, .Linit_fail
    adrp    x0, _g_audit_path@PAGE
    add     x0, x0, _g_audit_path@PAGEOFF
    mov     x1, #O_RDONLY
    mov     x2, #0
    SYS     SYS_open
    cmp     x0, #-ENOENT
    b.eq    .Linit_no_audit
    cmp     x0, #0
    b.lt    .Linit_fail
    SYS     SYS_close
    adrp    x0, s_err_audit_exists@PAGE
    add     x0, x0, s_err_audit_exists@PAGEOFF
    mov     x1, #LEN_ERR_AUDIT_EXISTS
    bl      _print2
    mov     x0, #2
    b       .Linit_ret

.Linit_no_audit:
    mov     w0, #1
    bl      _read_passphrase
    cbz     x0, .Linit_pw_ok
    adrp    x0, s_init_err_pass@PAGE
    add     x0, x0, s_init_err_pass@PAGEOFF
    mov     x1, #LEN_INIT_ERR_PASS
    bl      _print2
    bl      _zero_key_material
    mov     x0, #2
    b       .Linit_ret

.Linit_pw_ok:
    adrp    x0, _g_salt@PAGE
    add     x0, x0, _g_salt@PAGEOFF
    mov     x1, #32
    bl      _rng_bytes
    cbnz    x0, .Linit_fail
    adrp    x0, _g_pepper@PAGE
    add     x0, x0, _g_pepper@PAGEOFF
    mov     x1, #32
    bl      _rng_bytes
    cbnz    x0, .Linit_fail
    adrp    x0, _g_passphrase@PAGE
    add     x0, x0, _g_passphrase@PAGEOFF
    adrp    x1, _g_pass_len@PAGE
    add     x1, x1, _g_pass_len@PAGEOFF
    ldr     x1, [x1]
    adrp    x2, _g_salt@PAGE
    add     x2, x2, _g_salt@PAGEOFF
    mov     x3, #32
    adrp    x4, _g_iterations@PAGE
    add     x4, x4, _g_iterations@PAGEOFF
    ldr     w4, [x4]
    adrp    x5, _g_k_pw@PAGE
    add     x5, x5, _g_k_pw@PAGEOFF
    bl      _pbkdf2_sm3
    adrp    x0, _g_verifier@PAGE
    add     x0, x0, _g_verifier@PAGEOFF
    adrp    x1, _g_salt@PAGE
    add     x1, x1, _g_salt@PAGEOFF
    adrp    x2, _g_k_pw@PAGE
    add     x2, x2, _g_k_pw@PAGEOFF
    bl      _derive_verifier
    adrp    x0, _g_pepper_nonce@PAGE
    add     x0, x0, _g_pepper_nonce@PAGEOFF
    mov     x1, #12
    bl      _rng_bytes
    cbnz    x0, .Linit_fail
    adrp    x0, _g_k_pw@PAGE
    add     x0, x0, _g_k_pw@PAGEOFF
    adrp    x1, _g_pepper_nonce@PAGE
    add     x1, x1, _g_pepper_nonce@PAGEOFF
    adrp    x2, _s_pepper@PAGE
    add     x2, x2, _s_pepper@PAGEOFF
    mov     x3, #LEN_PEPPER
    adrp    x4, _g_pepper@PAGE
    add     x4, x4, _g_pepper@PAGEOFF
    mov     x5, #32
    adrp    x6, _g_pepper_ct@PAGE
    add     x6, x6, _g_pepper_ct@PAGEOFF
    adrp    x7, _g_pepper_tag@PAGE
    add     x7, x7, _g_pepper_tag@PAGEOFF
    bl      _aes_gcm_encrypt_key
    cbnz    x0, .Linit_fail
    adrp    x0, _g_k_master@PAGE
    add     x0, x0, _g_k_master@PAGEOFF
    adrp    x1, _g_k_pw@PAGE
    add     x1, x1, _g_k_pw@PAGEOFF
    adrp    x2, _g_salt@PAGE
    add     x2, x2, _g_salt@PAGEOFF
    adrp    x3, _g_pepper@PAGE
    add     x3, x3, _g_pepper@PAGEOFF
    bl      _derive_master
    adrp    x0, _g_master_fp@PAGE
    add     x0, x0, _g_master_fp@PAGEOFF
    adrp    x1, _g_k_master@PAGE
    add     x1, x1, _g_k_master@PAGEOFF
    bl      _derive_master_fp
    bl      _derive_subkeys
    bl      _zero_working_keys
    bl      _state_clear
    bl      _alloc_cap
    cmp     x0, #0
    b.lt    .Linit_fail
    mov     x19, x0
    bl      _cap_ptr
    mov     x20, x0
    mov     x0, x20
    mov     x1, #CAP_SIZE
    bl      _secure_zero
    mov     w0, #1
    str     w0, [x20, CAP_USED]
    mov     x0, sp
    bl      _cap_generate_id
    cbnz    x0, .Linit_fail
    mov     x0, x20
    mov     x1, sp
    mov     x2, #16
    bl      _memcpy
    add     x0, x20, CAP_DEV
    adrp    x1, _s_admin@PAGE
    add     x1, x1, _s_admin@PAGEOFF
    mov     x2, #LEN_ADMIN
    bl      _memcpy
    mov     w0, #CAP_KIND_ADMIN
    str     w0, [x20, CAP_KIND]
    mov     w0, #SCOPE_ALL
    str     w0, [x20, CAP_SCOPES]
    bl      _now_sec
    str     x0, [x20, CAP_CREATED]
    str     xzr, [x20, CAP_EXPIRES]
    mov     w0, #CAP_ST_ACTIVE
    str     w0, [x20, CAP_STATE]
    add     x0, sp, #16
    mov     x1, #32
    bl      _rng_bytes
    cbnz    x0, .Linit_fail
    mov     x0, x20
    add     x1, sp, #16
    bl      _cap_init_crypto
    cbnz    x0, .Linit_fail
    bl      _store_stage
    cbnz    x0, .Linit_fail
    adrp    x0, _g_tmp_path@PAGE
    add     x0, x0, _g_tmp_path@PAGEOFF
    adrp    x1, _g_store_path@PAGE
    add     x1, x1, _g_store_path@PAGEOFF
    SYS     SYS_rename
    cmp     x0, #0
    b.lt    .Linit_fail_unlink_tmp
    adrp    x0, _g_store_path@PAGE
    add     x0, x0, _g_store_path@PAGEOFF
    bl      _fsync_parent_dir
    adrp    x0, _g_audit_path@PAGE
    add     x0, x0, _g_audit_path@PAGEOFF
    mov     x1, #(O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW)
    mov     x2, #0600
    SYS     SYS_open
    cmp     x0, #0
    b.lt    .Linit_fail
    SYS     SYS_close
    adrp    x0, _g_audit_path@PAGE
    add     x0, x0, _g_audit_path@PAGEOFF
    bl      _fsync_parent_dir
    bl      _line_reset
    adrp    x0, s_k_vault_out@PAGE
    add     x0, x0, s_k_vault_out@PAGEOFF
    mov     x1, #6
    bl      _line_add
    adrp    x0, _g_vault_id@PAGE
    add     x0, x0, _g_vault_id@PAGEOFF
    adrp    x1, _g_vault_id_len@PAGE
    add     x1, x1, _g_vault_id_len@PAGEOFF
    ldr     x1, [x1]
    bl      _line_add
    bl      _line_nl
    mov     x0, #1
    mov     x1, #0
    bl      _line_emit
    cbnz    x0, .Linit_fail
    bl      _line_reset
    adrp    x0, s_k_adminid@PAGE
    add     x0, x0, s_k_adminid@PAGEOFF
    mov     x1, #13
    bl      _line_add
    mov     x0, sp
    mov     x1, #16
    bl      _line_add
    bl      _line_nl
    mov     x0, #1
    mov     x1, #0
    bl      _line_emit
    cbnz    x0, .Linit_fail
    bl      _line_reset
    adrp    x0, s_k_adminkey@PAGE
    add     x0, x0, s_k_adminkey@PAGEOFF
    mov     x1, #14
    bl      _line_add
    add     x0, sp, #16
    mov     x1, #32
    bl      _line_add_hex
    bl      _line_nl
    mov     x0, #1
    mov     x1, #0
    bl      _line_emit
    cbnz    x0, .Linit_fail
    mov     x0, sp
    mov     x1, #64
    bl      _secure_zero
    bl      _zero_key_material
    mov     x0, #0
    b       .Linit_ret

.Linit_fail_unlink_tmp:
    adrp    x0, _g_tmp_path@PAGE
    add     x0, x0, _g_tmp_path@PAGEOFF
    SYS     SYS_unlink

.Linit_fail:
    mov     x0, sp
    mov     x1, #64
    bl      _secure_zero
    bl      _zero_key_material
    mov     x0, #3

.Linit_ret:
    add     sp, sp, #64
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret

// 初始化子命令使用的错误与输出字符串常量。
// 包含目标文件存在提示、口令错误以及管理员能力输出键名。

.section __TEXT,__const
.p2align 3

s_err_store_exists: .ascii "error: store exists\n"
.equ LEN_ERR_STORE_EXISTS, . - s_err_store_exists
s_err_audit_exists: .ascii "error: audit exists\n"
.equ LEN_ERR_AUDIT_EXISTS, . - s_err_audit_exists
s_init_err_pass:    .ascii "error: passphrase\n"
.equ LEN_INIT_ERR_PASS, . - s_init_err_pass
s_k_vault_out:      .ascii "vault="
s_k_adminid:        .ascii "admin_cap_id="
s_k_adminkey:       .ascii "admin_cap_key="
