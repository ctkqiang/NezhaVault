// 命令行入口、初始化、密钥派生、解锁、服务启动与自检模块。
// 该模块把底层密码、存储、审计和网络模块串联成独立可执行程序，并负责口令输入、密钥清零与进程退出码管理。

.include "nezha.inc"

.section __TEXT,__text

// 进程入口：保存 argc 与 argv，调用主函数并根据返回值执行 exit 系统调用。
// 主函数返回的退出码直接作为进程退出状态。
.globl _start
.p2align 2
_start:
    mov x19, x0
    mov x20, x1
    bl _main
    mov w0, w0
    SYS SYS_exit

// 写入辅助函数的跳转入口。
// 该标签直接跳转到带重试与部分写处理的 write_all 实现。
.globl _write_fd
.p2align 2
_write_fd:
    b _write_all

// 把指定缓冲区按长度写入标准输出文件描述符 1。
// 用于输出版本信息、初始化管理员凭据与自检结果。
_print1:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, x0
    mov x20, x1
    mov x0, #1
    mov x1, x19
    mov x2, x20
    bl _write_all
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 把指定缓冲区按长度写入标准错误文件描述符 2。
// 用于报告口令、存储完整性、审计与套接字初始化错误。
_print2:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, x0
    mov x20, x1
    mov x0, #2
    mov x1, x19
    mov x2, x20
    bl _write_all
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 比较两个以 NUL 结尾字符串。
// 逐字节比较直到出现差异或到达结尾，相等返回 0，否则返回字节差值。
_strcmp_z:
    mov x2, x0

.Lsc_loop:
    ldrb w3, [x2], #1
    ldrb w4, [x1], #1
    cmp w3, w4
    b.ne .Lsc_diff
    cbnz w3, .Lsc_loop
    mov x0, #0
    ret

.Lsc_diff:
    sub w0, w3, w4
    ret

// 判断命令行选项字符串是否与给定字面量完全相等。
// 调用 c 字符串比较函数后把零结果转换为 1，用于命令行选项匹配。
_streq_arg:
    stp x29, x30, [sp, #-16]!
    bl _strcmp_z
    cmp w0, #0
    cset x0, eq
    ldp x29, x30, [sp], #16
    ret

// 把源路径复制到目标缓冲区并追加结尾 NUL。
// 路径长度超过 500 字节时返回 -1，用于保存存储路径与套接字路径。
_copy_path:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    mov x19, x0
    mov x20, x1
    mov x0, x20
    bl _strlen
    mov x21, x0
    cmp x21, #500
    b.hi .Lcp_bad
    mov x0, x19
    mov x1, x20
    mov x2, x21
    bl _memcpy
    add x0, x19, x21
    strb wzr, [x0]
    mov x0, #0
    b .Lcp_ret

.Lcp_bad:
    mov x0, #-1

.Lcp_ret:
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// 致命错误退出函数：先清零全部密钥材料，再以给定错误码终止进程。
// 审计失败或提交失败等不可继续状态通过该函数执行停机保护。
.globl _fatal_exit
.p2align 2
_fatal_exit:
    stp x29, x30, [sp, #-16]!
    mov x19, x0
    bl _zero_key_material
    mov w0, w19
    SYS SYS_exit

// 安全清零全部会话密钥与口令相关材料。
// 覆盖口令派生密钥、主密钥、包裹密钥、审计密钥、元数据密钥、pepper 明文与密文以及口令缓冲区。
.globl _zero_key_material
.p2align 2
_zero_key_material:
    stp x29, x30, [sp, #-16]!
    adrp x0, _g_k_pw@PAGE
    add x0, x0, _g_k_pw@PAGEOFF
    mov x1, #32
    bl _secure_zero
    adrp x0, _g_k_master@PAGE
    add x0, x0, _g_k_master@PAGEOFF
    mov x1, #32
    bl _secure_zero
    adrp x0, _g_k_wrap@PAGE
    add x0, x0, _g_k_wrap@PAGEOFF
    mov x1, #32
    bl _secure_zero
    adrp x0, _g_k_audit@PAGE
    add x0, x0, _g_k_audit@PAGEOFF
    mov x1, #32
    bl _secure_zero
    adrp x0, _g_k_meta@PAGE
    add x0, x0, _g_k_meta@PAGEOFF
    mov x1, #32
    bl _secure_zero
    adrp x0, _g_pepper@PAGE
    add x0, x0, _g_pepper@PAGEOFF
    mov x1, #32
    bl _secure_zero
    adrp x0, _g_pepper_ct@PAGE
    add x0, x0, _g_pepper_ct@PAGEOFF
    mov x1, #32
    bl _secure_zero
    adrp x0, _g_pepper_nonce@PAGE
    add x0, x0, _g_pepper_nonce@PAGEOFF
    mov x1, #12
    bl _secure_zero
    adrp x0, _g_pepper_tag@PAGE
    add x0, x0, _g_pepper_tag@PAGEOFF
    mov x1, #16
    bl _secure_zero
    adrp x0, _g_passphrase@PAGE
    add x0, x0, _g_passphrase@PAGEOFF
    mov x1, #256
    bl _secure_zero
    adrp x0, _g_pass_len@PAGE
    add x0, x0, _g_pass_len@PAGEOFF
    str xzr, [x0]
    ldp x29, x30, [sp], #16
    ret

// 清零解锁过程中的临时工作密钥并保留已派生的子密钥。
// 被清零的字段包括口令派生密钥、主密钥、pepper 与口令输入缓冲区。
_zero_working_keys:
    stp x29, x30, [sp, #-16]!
    adrp x0, _g_k_pw@PAGE
    add x0, x0, _g_k_pw@PAGEOFF
    mov x1, #32
    bl _secure_zero
    adrp x0, _g_k_master@PAGE
    add x0, x0, _g_k_master@PAGEOFF
    mov x1, #32
    bl _secure_zero
    adrp x0, _g_pepper@PAGE
    add x0, x0, _g_pepper@PAGEOFF
    mov x1, #32
    bl _secure_zero
    adrp x0, _g_passphrase@PAGE
    add x0, x0, _g_passphrase@PAGEOFF
    mov x1, #256
    bl _secure_zero
    adrp x0, _g_pass_len@PAGE
    add x0, x0, _g_pass_len@PAGEOFF
    str xzr, [x0]
    ldp x29, x30, [sp], #16
    ret

// 根据盐与 K_pw 计算口令校验值 SM3("nezha-verify-v1" || salt || K_pw)。
// 结果用于解锁时判断输入口令是否正确，而不存储口令本身。
_derive_verifier:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    sub sp, sp, #96
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x0, sp
    adrp x1, _s_verify@PAGE
    add x1, x1, _s_verify@PAGEOFF
    mov x2, #LEN_VERIFY
    bl _memcpy
    add x0, sp, #LEN_VERIFY
    mov x1, x20
    mov x2, #32
    bl _memcpy
    add x0, sp, #(LEN_VERIFY+32)
    mov x1, x21
    mov x2, #32
    bl _memcpy
    mov x0, x19
    mov x1, sp
    mov x2, #(LEN_VERIFY+64)
    bl _sm3_hash
    mov x0, sp
    mov x1, #96
    bl _secure_zero
    add sp, sp, #96
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// 根据 K_pw、盐与 pepper 使用 HMAC-SM3 派生主密钥。
// 派生输入为固定标签后接 32 字节盐与 32 字节 pepper，输出 32 字节主密钥。
_derive_master:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    sub sp, sp, #96
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x0, sp
    adrp x1, _s_master@PAGE
    add x1, x1, _s_master@PAGEOFF
    mov x2, #LEN_MASTER
    bl _memcpy
    add x0, sp, #LEN_MASTER
    mov x1, x21
    mov x2, #32
    bl _memcpy
    add x0, sp, #(LEN_MASTER+32)
    mov x1, x22
    mov x2, #32
    bl _memcpy
    mov x0, x19
    mov x1, x20
    mov x2, #32
    mov x3, sp
    mov x4, #(LEN_MASTER+64)
    bl _hmac_hash
    mov x0, sp
    mov x1, #96
    bl _secure_zero
    add sp, sp, #96
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 计算主密钥指纹 SM3("nezha-master-fp-v1" || K_master)。
// 该指纹写入存储头部，解锁派生后用于确认主密钥正确性。
_derive_master_fp:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    sub sp, sp, #64
    mov x19, x0
    mov x20, x1
    mov x0, sp
    adrp x1, _s_masterfp@PAGE
    add x1, x1, _s_masterfp@PAGEOFF
    mov x2, #LEN_MASTERFP
    bl _memcpy
    add x0, sp, #LEN_MASTERFP
    mov x1, x20
    mov x2, #32
    bl _memcpy
    mov x0, x19
    mov x1, sp
    mov x2, #(LEN_MASTERFP+32)
    bl _sm3_hash
    mov x0, sp
    mov x1, #64
    bl _secure_zero
    add sp, sp, #64
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 从主密钥派生包裹密钥、审计密钥与元数据密钥三个子密钥。
// 每个子密钥使用带独立标签的 HMAC-SM3 计算，分别用于密钥包裹、审计标签和存储密封。
_derive_subkeys:
    stp x29, x30, [sp, #-16]!
    adrp x0, _g_k_wrap@PAGE
    add x0, x0, _g_k_wrap@PAGEOFF
    adrp x1, _g_k_master@PAGE
    add x1, x1, _g_k_master@PAGEOFF
    mov x2, #32
    adrp x3, _s_wrap@PAGE
    add x3, x3, _s_wrap@PAGEOFF
    mov x4, #LEN_WRAP
    bl _hmac_hash
    adrp x0, _g_k_audit@PAGE
    add x0, x0, _g_k_audit@PAGEOFF
    adrp x1, _g_k_master@PAGE
    add x1, x1, _g_k_master@PAGEOFF
    mov x2, #32
    adrp x3, _s_audit@PAGE
    add x3, x3, _s_audit@PAGEOFF
    mov x4, #LEN_AUDIT
    bl _hmac_hash
    adrp x0, _g_k_meta@PAGE
    add x0, x0, _g_k_meta@PAGEOFF
    adrp x1, _g_k_master@PAGE
    add x1, x1, _g_k_master@PAGEOFF
    mov x2, #32
    adrp x3, _s_meta@PAGE
    add x3, x3, _s_meta@PAGEOFF
    mov x4, #LEN_META
    bl _hmac_hash
    ldp x29, x30, [sp], #16
    ret

// 读取安装或解锁口令。
// 若指定 --passphrase-fd，则从该描述符读取一行并检查最小长度；否则通过 readpassphrase 在终端无回显读取，初始化时还会二次确认并常量时间比较。
_read_passphrase:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    mov x19, x0
    adrp x0, _g_pass_fd@PAGE
    add x0, x0, _g_pass_fd@PAGEOFF
    ldr w20, [x0]
    cmp w20, #0
    b.lt .Lrp_tty
    mov x0, x20
    adrp x1, _g_passphrase@PAGE
    add x1, x1, _g_passphrase@PAGEOFF
    mov x2, #MAX_PASS
    bl _read_line
    cmp x0, #0
    b.lt .Lrp_fail
    cmp x0, #8
    b.lo .Lrp_fail
    adrp x1, _g_pass_len@PAGE
    add x1, x1, _g_pass_len@PAGEOFF
    str x0, [x1]
    mov x0, #0
    b .Lrp_ret

.Lrp_tty:
    adrp x0, s_prompt_pw@PAGE
    add x0, x0, s_prompt_pw@PAGEOFF
    adrp x1, _g_passphrase@PAGE
    add x1, x1, _g_passphrase@PAGEOFF
    mov x2, #MAX_PASS
    mov x3, #2
    bl _readpassphrase
    cbz x0, .Lrp_fail
    adrp x0, _g_passphrase@PAGE
    add x0, x0, _g_passphrase@PAGEOFF
    bl _strlen
    cmp x0, #8
    b.lo .Lrp_fail
    mov x21, x0
    adrp x1, _g_pass_len@PAGE
    add x1, x1, _g_pass_len@PAGEOFF
    str x21, [x1]
    cbz x19, .Lrp_ok
    sub sp, sp, #128
    adrp x0, s_prompt_confirm@PAGE
    add x0, x0, s_prompt_confirm@PAGEOFF
    mov x1, sp
    mov x2, #MAX_PASS
    mov x3, #2
    bl _readpassphrase
    cbz x0, .Lrp_confirm_fail
    mov x0, sp
    bl _strlen
    cmp x0, x21
    b.ne .Lrp_confirm_fail
    mov x2, x0
    mov x0, sp
    adrp x1, _g_passphrase@PAGE
    add x1, x1, _g_passphrase@PAGEOFF
    bl _ct_equal
    cbnz x0, .Lrp_confirm_ok

.Lrp_confirm_fail:
    mov x0, sp
    mov x1, #128
    bl _secure_zero
    add sp, sp, #128
    b .Lrp_fail

.Lrp_confirm_ok:
    mov x0, sp
    mov x1, #128
    bl _secure_zero
    add sp, sp, #128

.Lrp_ok:
    mov x0, #0
    b .Lrp_ret

.Lrp_fail:
    mov x0, #-1

.Lrp_ret:
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// 执行仓库初始化流程。
// 函数检查目标文件不存在、读取并确认口令、生成随机盐与 pepper、派生密钥层级、创建管理员能力、写出密封存储文件并仅在终端输出一次管理员编号与密钥。
_cmd_init:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-96]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    sub sp, sp, #64
    adrp x0, _g_store_path@PAGE
    add x0, x0, _g_store_path@PAGEOFF
    mov x1, #O_RDONLY
    mov x2, #0
    SYS SYS_open
    cmp x0, #-ENOENT
    b.eq .Linit_no_store
    cmp x0, #0
    b.lt .Linit_fail
    SYS SYS_close
    adrp x0, s_err_store_exists@PAGE
    add x0, x0, s_err_store_exists@PAGEOFF
    mov x1, #22
    bl _print2
    mov x0, #2
    b .Linit_ret

.Linit_no_store:
    bl _build_store_paths
    adrp x0, _g_audit_path@PAGE
    add x0, x0, _g_audit_path@PAGEOFF
    mov x1, #O_RDONLY
    mov x2, #0
    SYS SYS_open
    cmp x0, #-ENOENT
    b.eq .Linit_no_audit
    cmp x0, #0
    b.lt .Linit_fail
    SYS SYS_close
    adrp x0, s_err_audit_exists@PAGE
    add x0, x0, s_err_audit_exists@PAGEOFF
    mov x1, #22
    bl _print2
    mov x0, #2
    b .Linit_ret

.Linit_no_audit:
    mov w0, #1
    bl _read_passphrase
    cbz x0, .Linit_pw_ok
    adrp x0, s_err_pass@PAGE
    add x0, x0, s_err_pass@PAGEOFF
    mov x1, #22
    bl _print2
    mov x0, #2
    b .Linit_ret

.Linit_pw_ok:
    adrp x0, _g_salt@PAGE
    add x0, x0, _g_salt@PAGEOFF
    mov x1, #32
    bl _rng_bytes
    cbnz x0, .Linit_fail
    adrp x0, _g_pepper@PAGE
    add x0, x0, _g_pepper@PAGEOFF
    mov x1, #32
    bl _rng_bytes
    cbnz x0, .Linit_fail
    adrp x0, _g_passphrase@PAGE
    add x0, x0, _g_passphrase@PAGEOFF
    adrp x1, _g_pass_len@PAGE
    add x1, x1, _g_pass_len@PAGEOFF
    ldr x1, [x1]
    adrp x2, _g_salt@PAGE
    add x2, x2, _g_salt@PAGEOFF
    mov x3, #32
    adrp x4, _g_iterations@PAGE
    add x4, x4, _g_iterations@PAGEOFF
    ldr w4, [x4]
    adrp x5, _g_k_pw@PAGE
    add x5, x5, _g_k_pw@PAGEOFF
    bl _pbkdf2_sm3
    adrp x0, _g_verifier@PAGE
    add x0, x0, _g_verifier@PAGEOFF
    adrp x1, _g_salt@PAGE
    add x1, x1, _g_salt@PAGEOFF
    adrp x2, _g_k_pw@PAGE
    add x2, x2, _g_k_pw@PAGEOFF
    bl _derive_verifier
    adrp x0, _g_pepper_nonce@PAGE
    add x0, x0, _g_pepper_nonce@PAGEOFF
    mov x1, #12
    bl _rng_bytes
    cbnz x0, .Linit_fail
    adrp x0, _g_k_pw@PAGE
    add x0, x0, _g_k_pw@PAGEOFF
    adrp x1, _g_pepper_nonce@PAGE
    add x1, x1, _g_pepper_nonce@PAGEOFF
    adrp x2, _s_pepper@PAGE
    add x2, x2, _s_pepper@PAGEOFF
    mov x3, #LEN_PEPPER
    adrp x4, _g_pepper@PAGE
    add x4, x4, _g_pepper@PAGEOFF
    mov x5, #32
    adrp x6, _g_pepper_ct@PAGE
    add x6, x6, _g_pepper_ct@PAGEOFF
    adrp x7, _g_pepper_tag@PAGE
    add x7, x7, _g_pepper_tag@PAGEOFF
    bl _aes_gcm_encrypt_key
    cbnz x0, .Linit_fail
    adrp x0, _g_k_master@PAGE
    add x0, x0, _g_k_master@PAGEOFF
    adrp x1, _g_k_pw@PAGE
    add x1, x1, _g_k_pw@PAGEOFF
    adrp x2, _g_salt@PAGE
    add x2, x2, _g_salt@PAGEOFF
    adrp x3, _g_pepper@PAGE
    add x3, x3, _g_pepper@PAGEOFF
    bl _derive_master
    adrp x0, _g_master_fp@PAGE
    add x0, x0, _g_master_fp@PAGEOFF
    adrp x1, _g_k_master@PAGE
    add x1, x1, _g_k_master@PAGEOFF
    bl _derive_master_fp
    bl _derive_subkeys
    bl _zero_working_keys
    bl _state_clear
    bl _alloc_cap
    cmp x0, #0
    b.lt .Linit_fail
    mov x19, x0
    bl _cap_ptr
    mov x20, x0
    mov x0, x20
    mov x1, #CAP_SIZE
    bl _secure_zero
    mov w0, #1
    str w0, [x20, CAP_USED]
    mov x0, sp
    bl _cap_generate_id
    cbnz x0, .Linit_fail
    mov x0, x20
    mov x1, sp
    mov x2, #16
    bl _memcpy
    add x0, x20, CAP_DEV
    adrp x1, _s_admin@PAGE
    add x1, x1, _s_admin@PAGEOFF
    mov x2, #LEN_ADMIN
    bl _memcpy
    mov w0, #CAP_KIND_ADMIN
    str w0, [x20, CAP_KIND]
    mov w0, #SCOPE_ALL
    str w0, [x20, CAP_SCOPES]
    bl _now_sec
    str x0, [x20, CAP_CREATED]
    str xzr, [x20, CAP_EXPIRES]
    mov w0, #CAP_ST_ACTIVE
    str w0, [x20, CAP_STATE]
    add x0, sp, #16
    mov x1, #32
    bl _rng_bytes
    cbnz x0, .Linit_fail
    mov x0, x20
    add x1, sp, #16
    bl _cap_init_crypto
    cbnz x0, .Linit_fail
    bl _store_stage
    cbnz x0, .Linit_fail
    adrp x0, _g_tmp_path@PAGE
    add x0, x0, _g_tmp_path@PAGEOFF
    adrp x1, _g_store_path@PAGE
    add x1, x1, _g_store_path@PAGEOFF
    SYS SYS_rename
    cmp x0, #0
    b.lt .Linit_fail
    adrp x0, _g_audit_path@PAGE
    add x0, x0, _g_audit_path@PAGEOFF
    mov x1, #(O_WRONLY|O_CREAT|O_TRUNC)
    mov x2, #0600
    SYS SYS_open
    cmp x0, #0
    b.lt .Linit_fail
    SYS SYS_close
    bl _line_reset
    adrp x0, s_k_vault_out@PAGE
    add x0, x0, s_k_vault_out@PAGEOFF
    mov x1, #6
    bl _line_add
    adrp x0, _g_vault_id@PAGE
    add x0, x0, _g_vault_id@PAGEOFF
    adrp x1, _g_vault_id_len@PAGE
    add x1, x1, _g_vault_id_len@PAGEOFF
    ldr x1, [x1]
    bl _line_add
    bl _line_nl
    mov x0, #1
    mov x1, #0
    bl _line_emit
    bl _line_reset
    adrp x0, s_k_adminid@PAGE
    add x0, x0, s_k_adminid@PAGEOFF
    mov x1, #13
    bl _line_add
    mov x0, sp
    mov x1, #16
    bl _line_add
    bl _line_nl
    mov x0, #1
    mov x1, #0
    bl _line_emit
    bl _line_reset
    adrp x0, s_k_adminkey@PAGE
    add x0, x0, s_k_adminkey@PAGEOFF
    mov x1, #14
    bl _line_add
    add x0, sp, #16
    mov x1, #32
    bl _line_add_hex
    bl _line_nl
    mov x0, #1
    mov x1, #0
    bl _line_emit
    adrp x0, _g_linebuf@PAGE
    add x0, x0, _g_linebuf@PAGEOFF
    mov x1, #16384
    bl _secure_zero
    add x0, sp, #16
    mov x1, #32
    bl _secure_zero
    mov x0, #0
    b .Linit_ret

.Linit_fail:
    bl _zero_key_material
    mov x0, #3

.Linit_ret:
    add sp, sp, #64
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #96
    ldp x29, x30, [sp], #16
    ret

// 执行服务启动流程。
// 函数映射并解析 store.nezha、读取口令并校验、解密 pepper、派生主密钥与子密钥、校验存储密封与审计链、初始化套接字并进入事件循环，退出时清理套接字与密钥。
_cmd_serve:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    bl _build_store_paths
    bl _store_map_file
    cmp x0, #0
    b.lt .Lserve_nostore
    mov x19, x0
    mov x20, x1
    mov x0, x19
    mov x1, x20
    bl _store_parse
    cbnz x0, .Lserve_malformed
    mov w0, #0
    bl _read_passphrase
    cbz x0, .Lserve_pw_ok
    adrp x0, s_err_pass@PAGE
    add x0, x0, s_err_pass@PAGEOFF
    mov x1, #22
    bl _print2
    mov x0, #2
    b .Lserve_ret_munmap

.Lserve_pw_ok:
    adrp x0, _g_passphrase@PAGE
    add x0, x0, _g_passphrase@PAGEOFF
    adrp x1, _g_pass_len@PAGE
    add x1, x1, _g_pass_len@PAGEOFF
    ldr x1, [x1]
    adrp x2, _g_salt@PAGE
    add x2, x2, _g_salt@PAGEOFF
    mov x3, #32
    adrp x4, _g_iterations@PAGE
    add x4, x4, _g_iterations@PAGEOFF
    ldr w4, [x4]
    adrp x5, _g_k_pw@PAGE
    add x5, x5, _g_k_pw@PAGEOFF
    bl _pbkdf2_sm3
    sub sp, sp, #16
    mov x0, sp
    adrp x1, _g_salt@PAGE
    add x1, x1, _g_salt@PAGEOFF
    adrp x2, _g_k_pw@PAGE
    add x2, x2, _g_k_pw@PAGEOFF
    bl _derive_verifier
    mov x0, sp
    adrp x1, _g_verifier@PAGE
    add x1, x1, _g_verifier@PAGEOFF
    mov x2, #32
    bl _ct_equal
    mov x21, x0
    mov x0, sp
    mov x1, #16
    bl _secure_zero
    add sp, sp, #16
    cbnz x21, .Lserve_auth_ok
    adrp x0, s_err_auth@PAGE
    add x0, x0, s_err_auth@PAGEOFF
    mov x1, #22
    bl _print2
    mov x0, #2
    b .Lserve_ret_munmap

.Lserve_auth_ok:
    adrp x0, _g_k_pw@PAGE
    add x0, x0, _g_k_pw@PAGEOFF
    adrp x1, _g_pepper_nonce@PAGE
    add x1, x1, _g_pepper_nonce@PAGEOFF
    adrp x2, _s_pepper@PAGE
    add x2, x2, _s_pepper@PAGEOFF
    mov x3, #LEN_PEPPER
    adrp x4, _g_pepper_ct@PAGE
    add x4, x4, _g_pepper_ct@PAGEOFF
    mov x5, #32
    adrp x6, _g_pepper@PAGE
    add x6, x6, _g_pepper@PAGEOFF
    adrp x7, _g_pepper_tag@PAGE
    add x7, x7, _g_pepper_tag@PAGEOFF
    bl _aes_gcm_decrypt_key
    cbnz x0, .Lserve_fail_auth
    adrp x0, _g_k_master@PAGE
    add x0, x0, _g_k_master@PAGEOFF
    adrp x1, _g_k_pw@PAGE
    add x1, x1, _g_k_pw@PAGEOFF
    adrp x2, _g_salt@PAGE
    add x2, x2, _g_salt@PAGEOFF
    adrp x3, _g_pepper@PAGE
    add x3, x3, _g_pepper@PAGEOFF
    bl _derive_master
    sub sp, sp, #16
    mov x0, sp
    adrp x1, _g_k_master@PAGE
    add x1, x1, _g_k_master@PAGEOFF
    bl _derive_master_fp
    mov x0, sp
    adrp x1, _g_master_fp@PAGE
    add x1, x1, _g_master_fp@PAGEOFF
    mov x2, #32
    bl _ct_equal
    mov x21, x0
    mov x0, sp
    mov x1, #16
    bl _secure_zero
    add sp, sp, #16
    cbz x21, .Lserve_fail_integrity
    bl _derive_subkeys
    bl _zero_working_keys
    mov x0, x19
    mov x1, x20
    bl _store_verify_mac
    cbnz x0, .Lserve_fail_integrity
    mov x0, x19
    mov x1, x20
    SYS SYS_munmap
    bl _audit_open_verify
    cbnz x0, .Lserve_fail_audit
    bl _socket_setup
    cmp x0, #0
    b.lt .Lserve_fail_socket
    bl _serve_loop
    adrp x0, _g_listen_fd@PAGE
    add x0, x0, _g_listen_fd@PAGEOFF
    ldr w0, [x0]
    cmp w0, #0
    b.lt .Lserve_no_listen_close
    SYS SYS_close

.Lserve_no_listen_close:
    adrp x0, _g_socket_path@PAGE
    add x0, x0, _g_socket_path@PAGEOFF
    SYS SYS_unlink
    adrp x0, _g_audit_fd@PAGE
    add x0, x0, _g_audit_fd@PAGEOFF
    ldr w0, [x0]
    cmp w0, #0
    b.lt .Lserve_no_audit_close
    SYS SYS_close

.Lserve_no_audit_close:
    bl _zero_key_material
    mov x0, #0
    b .Lserve_ret

.Lserve_fail_auth:
    bl _zero_key_material
    mov x0, #2
    b .Lserve_ret_munmap

.Lserve_nostore:
    adrp x0, s_err_nostore@PAGE
    add x0, x0, s_err_nostore@PAGEOFF
    mov x1, #22
    bl _print2
    mov x0, #2
    b .Lserve_ret

.Lserve_malformed:
    adrp x0, s_err_malformed@PAGE
    add x0, x0, s_err_malformed@PAGEOFF
    mov x1, #22
    bl _print2
    mov x0, #4
    b .Lserve_ret_munmap

.Lserve_fail_integrity:
    adrp x0, s_err_integrity@PAGE
    add x0, x0, s_err_integrity@PAGEOFF
    mov x1, #22
    bl _print2
    mov x0, #4
    b .Lserve_ret_munmap

.Lserve_fail_audit:
    adrp x0, s_err_audit@PAGE
    add x0, x0, s_err_audit@PAGEOFF
    mov x1, #22
    bl _print2
    bl _zero_key_material
    mov x0, #5
    b .Lserve_ret

.Lserve_fail_socket:
    adrp x0, s_err_socket@PAGE
    add x0, x0, s_err_socket@PAGEOFF
    mov x1, #22
    bl _print2
    bl _zero_key_material
    mov x0, #6
    b .Lserve_ret

.Lserve_ret_munmap:
    mov x21, x0
    bl _zero_key_material
    mov x0, x19
    mov x1, x20
    SYS SYS_munmap
    mov x0, x21

.Lserve_ret:
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 运行内置密码学自检向量。
// 校验 SM3("abc")、FIPS AES-256 分组加密与 AES-256-GCM 已知标签，输出 selftest=ok 或 selftest=fail。
_cmd_selftest:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    sub sp, sp, #256
    mov x0, sp
    adrp x1, st_abc@PAGE
    add x1, x1, st_abc@PAGEOFF
    mov x2, #3
    bl _sm3_hash
    mov x0, sp
    adrp x1, st_sm3_abc@PAGE
    add x1, x1, st_sm3_abc@PAGEOFF
    mov x2, #32
    bl _ct_equal
    cbz x0, .Lst_fail
    adrp x0, st_aes_key@PAGE
    add x0, x0, st_aes_key@PAGEOFF
    adrp x1, st_aes_pt@PAGE
    add x1, x1, st_aes_pt@PAGEOFF
    add x2, sp, #32
    bl _aes256_encrypt_block
    add x0, sp, #32
    adrp x1, st_aes_ct@PAGE
    add x1, x1, st_aes_ct@PAGEOFF
    mov x2, #16
    bl _ct_equal
    cbz x0, .Lst_fail
    adrp x0, st_zero32@PAGE
    add x0, x0, st_zero32@PAGEOFF
    adrp x1, st_zero12@PAGE
    add x1, x1, st_zero12@PAGEOFF
    adrp x2, st_abc@PAGE
    add x2, x2, st_abc@PAGEOFF
    mov x3, #0
    mov x4, x2
    mov x5, #0
    add x6, sp, #64
    add x7, sp, #80
    bl _aes_gcm_encrypt_key
    add x0, sp, #80
    adrp x1, st_gcm_tag@PAGE
    add x1, x1, st_gcm_tag@PAGEOFF
    mov x2, #16
    bl _ct_equal
    cbz x0, .Lst_fail
    adrp x0, s_selftest_ok@PAGE
    add x0, x0, s_selftest_ok@PAGEOFF
    mov x1, #12
    bl _print1
    mov x0, #0
    b .Lst_ret

.Lst_fail:
    adrp x0, s_selftest_fail@PAGE
    add x0, x0, s_selftest_fail@PAGEOFF
    mov x1, #14
    bl _print1
    mov x0, #1

.Lst_ret:
    add sp, sp, #256
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 命令行主函数。
// 设置默认存储路径、套接字路径、仓库标识与迭代次数，解析 --store、--socket、--vault、--iterations 与 --passphrase-fd 选项，然后分派到 init、serve 或 selftest 子命令。
.globl _main
.p2align 2
_main:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, x0
    mov x20, x1
    cmp x19, #2
    b.lo .Lmain_usage
    adrp x0, _g_store_path@PAGE
    add x0, x0, _g_store_path@PAGEOFF
    adrp x1, s_def_store@PAGE
    add x1, x1, s_def_store@PAGEOFF
    bl _copy_path
    adrp x0, _g_socket_path@PAGE
    add x0, x0, _g_socket_path@PAGEOFF
    adrp x1, s_def_socket@PAGE
    add x1, x1, s_def_socket@PAGEOFF
    bl _copy_path
    adrp x0, _g_vault_id@PAGE
    add x0, x0, _g_vault_id@PAGEOFF
    adrp x1, s_def_vault@PAGE
    add x1, x1, s_def_vault@PAGEOFF
    mov x2, #7
    bl _memcpy
    adrp x0, _g_vault_id_len@PAGE
    add x0, x0, _g_vault_id_len@PAGEOFF
    mov x1, #7
    str x1, [x0]
    mov x21, #2

.Lmain_opt_loop:
    cmp x21, x19
    b.hs .Lmain_dispatch
    ldr x22, [x20, x21, lsl #3]
    mov x0, x22
    adrp x1, s_opt_store@PAGE
    add x1, x1, s_opt_store@PAGEOFF
    bl _streq_arg
    cbz x0, .Lmain_opt_socket
    add x21, x21, #1
    cmp x21, x19
    b.hs .Lmain_usage
    ldr x23, [x20, x21, lsl #3]
    adrp x0, _g_store_path@PAGE
    add x0, x0, _g_store_path@PAGEOFF
    mov x1, x23
    bl _copy_path
    cbnz x0, .Lmain_usage
    b .Lmain_opt_next

.Lmain_opt_socket:
    mov x0, x22
    adrp x1, s_opt_socket@PAGE
    add x1, x1, s_opt_socket@PAGEOFF
    bl _streq_arg
    cbz x0, .Lmain_opt_vault
    add x21, x21, #1
    cmp x21, x19
    b.hs .Lmain_usage
    ldr x23, [x20, x21, lsl #3]
    adrp x0, _g_socket_path@PAGE
    add x0, x0, _g_socket_path@PAGEOFF
    mov x1, x23
    bl _copy_path
    cbnz x0, .Lmain_usage
    b .Lmain_opt_next

.Lmain_opt_vault:
    mov x0, x22
    adrp x1, s_opt_vault@PAGE
    add x1, x1, s_opt_vault@PAGEOFF
    bl _streq_arg
    cbz x0, .Lmain_opt_iter
    add x21, x21, #1
    cmp x21, x19
    b.hs .Lmain_usage
    ldr x23, [x20, x21, lsl #3]
    mov x0, x23
    bl _strlen
    mov x1, x0
    mov x0, x23
    mov x2, #1
    mov x3, #63
    bl _valid_ident
    cbz x0, .Lmain_usage
    adrp x0, _g_vault_id@PAGE
    add x0, x0, _g_vault_id@PAGEOFF
    mov x1, #64
    bl _secure_zero
    mov x0, x23
    bl _strlen
    mov x24, x0
    mov x0, x23
    bl _strlen
    mov x2, x0
    adrp x0, _g_vault_id@PAGE
    add x0, x0, _g_vault_id@PAGEOFF
    mov x1, x23
    bl _memcpy
    adrp x0, _g_vault_id_len@PAGE
    add x0, x0, _g_vault_id_len@PAGEOFF
    str x24, [x0]
    b .Lmain_opt_next

.Lmain_opt_iter:
    mov x0, x22
    adrp x1, s_opt_iter@PAGE
    add x1, x1, s_opt_iter@PAGEOFF
    bl _streq_arg
    cbz x0, .Lmain_opt_passfd
    add x21, x21, #1
    cmp x21, x19
    b.hs .Lmain_usage
    ldr x23, [x20, x21, lsl #3]
    mov x0, x23
    bl _strlen
    mov x1, x0
    mov x0, x23
    sub sp, sp, #16
    mov x2, sp
    bl _dec_to_u64
    ldr x24, [sp]
    add sp, sp, #16
    cbnz x0, .Lmain_usage
    cmp x24, #1
    b.lo .Lmain_usage
    ldr x0, =5000000
    cmp x24, x0
    b.hi .Lmain_usage
    adrp x0, _g_iterations@PAGE
    add x0, x0, _g_iterations@PAGEOFF
    str w24, [x0]
    b .Lmain_opt_next

.Lmain_opt_passfd:
    mov x0, x22
    adrp x1, s_opt_passfd@PAGE
    add x1, x1, s_opt_passfd@PAGEOFF
    bl _streq_arg
    cbz x0, .Lmain_usage
    add x21, x21, #1
    cmp x21, x19
    b.hs .Lmain_usage
    ldr x23, [x20, x21, lsl #3]
    mov x0, x23
    bl _strlen
    mov x1, x0
    mov x0, x23
    sub sp, sp, #16
    mov x2, sp
    bl _dec_to_u64
    ldr x24, [sp]
    add sp, sp, #16
    cbnz x0, .Lmain_usage
    adrp x0, _g_pass_fd@PAGE
    add x0, x0, _g_pass_fd@PAGEOFF
    str w24, [x0]
    b .Lmain_opt_next

.Lmain_opt_next:
    add x21, x21, #1
    b .Lmain_opt_loop

.Lmain_dispatch:
    ldr x22, [x20, #8]
    mov x0, x22
    adrp x1, s_cmd_init@PAGE
    add x1, x1, s_cmd_init@PAGEOFF
    bl _streq_arg
    cbnz x0, .Lmain_init
    mov x0, x22
    adrp x1, s_cmd_serve@PAGE
    add x1, x1, s_cmd_serve@PAGEOFF
    bl _streq_arg
    cbnz x0, .Lmain_serve
    mov x0, x22
    adrp x1, s_cmd_selftest@PAGE
    add x1, x1, s_cmd_selftest@PAGEOFF
    bl _streq_arg
    cbnz x0, .Lmain_selftest
    b .Lmain_usage

.Lmain_init:
    bl _cmd_init
    b .Lmain_ret

.Lmain_serve:
    bl _cmd_serve
    b .Lmain_ret

.Lmain_selftest:
    bl _cmd_selftest
    b .Lmain_ret

.Lmain_usage:
    adrp x0, s_usage@PAGE
    add x0, x0, s_usage@PAGEOFF
    mov x1, #96
    bl _print2
    mov x0, #1

.Lmain_ret:
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

.section __TEXT,__const

s_def_store:  .asciz "store.nezha"
s_def_socket: .asciz "nezha.sock"
s_def_vault:  .ascii "default"
s_cmd_init:   .asciz "init"
s_cmd_serve:  .asciz "serve"
s_cmd_selftest: .asciz "selftest"
s_opt_store:  .asciz "--store"
s_opt_socket: .asciz "--socket"
s_opt_vault:  .asciz "--vault"
s_opt_iter:   .asciz "--iterations"
s_opt_passfd: .asciz "--passphrase-fd"
s_prompt_pw:  .asciz "NezhaVault passphrase: "
s_prompt_confirm: .asciz "Confirm passphrase: "
s_err_store_exists: .ascii "error: store exists\n"
s_err_audit_exists: .ascii "error: audit exists\n"
s_err_pass:   .ascii "error: passphrase\n"
s_err_nostore: .ascii "error: store not found\n"
s_err_malformed: .ascii "error: store malformed\n"
s_err_auth:   .ascii "error: auth failed\n"
s_err_integrity: .ascii "error: integrity failed\n"
s_err_audit:  .ascii "error: audit failed\n"
s_err_socket: .ascii "error: socket failed\n"
s_k_vault_out: .ascii "vault="
s_k_adminid:  .ascii "admin_cap_id="
s_k_adminkey: .ascii "admin_cap_key="
s_selftest_ok: .ascii "selftest=ok\n"
s_selftest_fail: .ascii "selftest=fail\n"
s_usage: .ascii "usage: nezha-vault init|serve|selftest [--store P] [--socket P] [--vault V] [--iterations N] [--passphrase-fd FD]\n"

.align 4
st_abc: .ascii "abc"
st_sm3_abc: .byte 0x66,0xc7,0xf0,0xf4,0x62,0xee,0xed,0xd9,0xd1,0xf2,0xd4,0x6b,0xdc,0x10,0xe4,0xe2,0x41,0x67,0xc4,0x87,0x5c,0xf2,0xf7,0xa2,0x29,0x7d,0xa0,0x2b,0x8f,0x4b,0xa8,0xe0
st_aes_key: .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
st_aes_pt: .byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
st_aes_ct: .byte 0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
st_zero32: .space 32, 0
st_zero12: .space 12, 0
st_gcm_tag: .byte 0x53,0x0f,0x8a,0xfb,0xc7,0x45,0x36,0xb9,0xa9,0x63,0xb4,0xf1,0xc4,0xcb,0x73,0x8b
