// serve.s -- 服务启动子命令。
//
// 映射并解析存储、校验口令与密钥层级、验证存储密封与审计链，
// 然后初始化套接字并进入事件循环。

.include "sys.inc"
.include "nezha.inc"

.text

// 执行服务启动流程。
// 函数映射并解析 store.nezha、读取口令并校验、解密 pepper、派生主密钥与子密钥、
// 校验存储密封与审计链、初始化套接字并进入事件循环，退出时清理套接字与密钥。
.globl  _cmd_serve
.p2align 2
_cmd_serve:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    bl      _ignore_sigpipe
    bl      _build_store_paths
    cbnz    x0, .Lserve_nostore
    bl      _store_map_file
    cmp     x0, #-EINVAL
    b.eq    .Lserve_malformed_nomap
    cmp     x0, #0
    b.le    .Lserve_nostore
    mov     x19, x0
    mov     x20, x1
    mov     x0, x19
    mov     x1, x20
    bl      _store_parse_nzs2_hdr
    cmp     x0, #0
    b.lt    .Lserve_malformed
    b.eq    .Lserve_is_nzs2
    // 向后兼容旧版 v1 文本存储（下次写入将自动升级为 NZS2 加密容器）。
    mov     x22, #0
    mov     x0, x19
    mov     x1, x20
    bl      _store_parse
    cbnz    x0, .Lserve_malformed
    b       .Lserve_read_pw

.Lserve_is_nzs2:
    mov     x22, #1

.Lserve_read_pw:
    mov     w0, #0
    bl      _read_passphrase
    cbz     x0, .Lserve_pw_ok
    adrp    x0, s_serve_err_pass@PAGE
    add     x0, x0, s_serve_err_pass@PAGEOFF
    mov     x1, #LEN_SERVE_ERR_PASS
    bl      _print2
    mov     x0, #2
    b       .Lserve_ret_munmap

.Lserve_pw_ok:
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
    sub     sp, sp, #32
    mov     x0, sp
    adrp    x1, _g_salt@PAGE
    add     x1, x1, _g_salt@PAGEOFF
    adrp    x2, _g_k_pw@PAGE
    add     x2, x2, _g_k_pw@PAGEOFF
    bl      _derive_verifier
    mov     x0, sp
    adrp    x1, _g_verifier@PAGE
    add     x1, x1, _g_verifier@PAGEOFF
    mov     x2, #32
    bl      _ct_equal
    mov     x21, x0
    mov     x0, sp
    mov     x1, #32
    bl      _secure_zero
    add     sp, sp, #32
    cbnz    x21, .Lserve_auth_ok
    adrp    x0, s_err_auth@PAGE
    add     x0, x0, s_err_auth@PAGEOFF
    mov     x1, #LEN_ERR_AUTH
    bl      _print2
    mov     x0, #2
    b       .Lserve_ret_munmap

.Lserve_auth_ok:
    adrp    x0, _g_k_pw@PAGE
    add     x0, x0, _g_k_pw@PAGEOFF
    adrp    x1, _g_pepper_nonce@PAGE
    add     x1, x1, _g_pepper_nonce@PAGEOFF
    adrp    x2, _s_pepper@PAGE
    add     x2, x2, _s_pepper@PAGEOFF
    mov     x3, #LEN_PEPPER
    adrp    x4, _g_pepper_ct@PAGE
    add     x4, x4, _g_pepper_ct@PAGEOFF
    mov     x5, #32
    adrp    x6, _g_pepper@PAGE
    add     x6, x6, _g_pepper@PAGEOFF
    adrp    x7, _g_pepper_tag@PAGE
    add     x7, x7, _g_pepper_tag@PAGEOFF
    bl      _aes_gcm_decrypt_key
    cbnz    x0, .Lserve_fail_integrity
    adrp    x0, _g_k_master@PAGE
    add     x0, x0, _g_k_master@PAGEOFF
    adrp    x1, _g_k_pw@PAGE
    add     x1, x1, _g_k_pw@PAGEOFF
    adrp    x2, _g_salt@PAGE
    add     x2, x2, _g_salt@PAGEOFF
    adrp    x3, _g_pepper@PAGE
    add     x3, x3, _g_pepper@PAGEOFF
    bl      _derive_master
    sub     sp, sp, #32
    mov     x0, sp
    adrp    x1, _g_k_master@PAGE
    add     x1, x1, _g_k_master@PAGEOFF
    bl      _derive_master_fp
    mov     x0, sp
    adrp    x1, _g_master_fp@PAGE
    add     x1, x1, _g_master_fp@PAGEOFF
    mov     x2, #32
    bl      _ct_equal
    mov     x21, x0
    mov     x0, sp
    mov     x1, #32
    bl      _secure_zero
    add     sp, sp, #32
    cbz     x21, .Lserve_fail_integrity
    bl      _derive_subkeys
    bl      _zero_working_keys
    bl      _mlock_keys
    cbz     x22, .Lserve_v1_mac
    mov     x0, x19
    mov     x1, x20
    bl      _store_unlock_nzs2
    cbnz    x0, .Lserve_fail_integrity
    b       .Lserve_store_ok

.Lserve_v1_mac:
    mov     x0, x19
    mov     x1, x20
    bl      _store_verify_mac
    cbnz    x0, .Lserve_fail_integrity

.Lserve_store_ok:
    mov     x0, x19
    mov     x1, x20
    bl      _secure_zero
    mov     x0, x19
    mov     x1, x20
    SYS     SYS_munmap
    bl      _audit_open_verify
    cbnz    x0, .Lserve_fail_audit
    bl      _socket_setup
    cmp     x0, #0
    b.lt    .Lserve_fail_socket
    bl      _serve_loop
    adrp    x0, _g_listen_fd@PAGE
    add     x0, x0, _g_listen_fd@PAGEOFF
    ldr     w0, [x0]
    cmp     w0, #0
    b.lt    .Lserve_no_listen_close
    SYS     SYS_close

.Lserve_no_listen_close:
    adrp    x0, _g_socket_path@PAGE
    add     x0, x0, _g_socket_path@PAGEOFF
    SYS     SYS_unlink
    adrp    x0, _g_audit_fd@PAGE
    add     x0, x0, _g_audit_fd@PAGEOFF
    ldr     w0, [x0]
    cmp     w0, #0
    b.lt    .Lserve_no_audit_close
    SYS     SYS_close

.Lserve_no_audit_close:
    bl      _zero_key_material
    mov     x0, #0
    b       .Lserve_ret

.Lserve_nostore:
    adrp    x0, s_err_nostore@PAGE
    add     x0, x0, s_err_nostore@PAGEOFF
    mov     x1, #LEN_ERR_NOSTORE
    bl      _print2
    mov     x0, #2
    b       .Lserve_ret

.Lserve_malformed_nomap:
    adrp    x0, s_err_malformed@PAGE
    add     x0, x0, s_err_malformed@PAGEOFF
    mov     x1, #LEN_ERR_MALFORMED
    bl      _print2
    mov     x0, #4
    b       .Lserve_ret

.Lserve_malformed:
    adrp    x0, s_err_malformed@PAGE
    add     x0, x0, s_err_malformed@PAGEOFF
    mov     x1, #LEN_ERR_MALFORMED
    bl      _print2
    mov     x0, #4
    b       .Lserve_ret_munmap

.Lserve_fail_integrity:
    adrp    x0, s_err_integrity@PAGE
    add     x0, x0, s_err_integrity@PAGEOFF
    mov     x1, #LEN_ERR_INTEGRITY
    bl      _print2
    mov     x0, #4
    b       .Lserve_ret_munmap

.Lserve_fail_audit:
    adrp    x0, s_err_audit@PAGE
    add     x0, x0, s_err_audit@PAGEOFF
    mov     x1, #LEN_ERR_AUDIT
    bl      _print2
    bl      _zero_key_material
    mov     x0, #5
    b       .Lserve_ret

.Lserve_fail_socket:
    adrp    x0, s_err_socket@PAGE
    add     x0, x0, s_err_socket@PAGEOFF
    mov     x1, #LEN_ERR_SOCKET
    bl      _print2
    adrp    x0, _g_audit_fd@PAGE
    add     x0, x0, _g_audit_fd@PAGEOFF
    ldrsw   x0, [x0]
    cmp     x0, #0
    b.lt    .Lserve_fail_sock_clean
    SYS     SYS_close
    adrp    x0, _g_audit_fd@PAGE
    add     x0, x0, _g_audit_fd@PAGEOFF
    mov     w1, #-1
    str     w1, [x0]

.Lserve_fail_sock_clean:
    bl      _zero_key_material
    mov     x0, #6
    b       .Lserve_ret

.Lserve_ret_munmap:
    mov     x21, x0
    bl      _zero_key_material
    mov     x0, x19
    mov     x1, x20
    bl      _secure_zero
    mov     x0, x19
    mov     x1, x20
    SYS     SYS_munmap
    mov     x0, x21

.Lserve_ret:
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 服务启动子命令使用的错误提示字符串常量。
// 覆盖口令、存储缺失、格式错误、完整性、审计与套接字初始化失败。

.section __TEXT,__const
.p2align 3

s_serve_err_pass: .ascii "error: passphrase\n"
.equ LEN_SERVE_ERR_PASS, . - s_serve_err_pass
s_err_nostore:    .ascii "error: store not found\n"
.equ LEN_ERR_NOSTORE, . - s_err_nostore
s_err_malformed:  .ascii "error: store malformed\n"
.equ LEN_ERR_MALFORMED, . - s_err_malformed
s_err_auth:       .ascii "error: auth failed\n"
.equ LEN_ERR_AUTH, . - s_err_auth
s_err_integrity:  .ascii "error: integrity failed\n"
.equ LEN_ERR_INTEGRITY, . - s_err_integrity
s_err_audit:      .ascii "error: audit failed\n"
.equ LEN_ERR_AUDIT, . - s_err_audit
s_err_socket:     .ascii "error: socket failed\n"
.equ LEN_ERR_SOCKET, . - s_err_socket
