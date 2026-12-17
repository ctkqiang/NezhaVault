// keys.s -- 密钥层级派生、材料清零与无回显口令读取。
//
// 派生校验值、主密钥和各子密钥，擦除会话密钥，并支持终端或文件描述符输入口令。

.include "sys.inc"
.include "nezha.inc"

.text

// 致命错误退出函数：清理暂存临时文件与监听套接字，清零全部密钥与敏感缓冲区后停机退出。
// 审计失败或提交失败等不可继续状态通过该函数执行停机保护。
.globl  _fatal_exit
.p2align 2
_fatal_exit:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp

    mov     x19, x0
    adrp    x0, _g_stage_flag@PAGE
    add     x0, x0, _g_stage_flag@PAGEOFF
    ldr     w1, [x0]
    cbz     w1, .Lfe_no_tmp
    str     wzr, [x0]
    adrp    x0, _g_tmp_path@PAGE
    add     x0, x0, _g_tmp_path@PAGEOFF
    SYS     SYS_unlink

.Lfe_no_tmp:
    adrp    x0, _g_listen_fd@PAGE
    add     x0, x0, _g_listen_fd@PAGEOFF
    ldrsw   x1, [x0]
    cmp     x1, #0
    b.lt    .Lfe_no_sock
    mov     w2, #-1
    str     w2, [x0]
    mov     x0, x1
    SYS     SYS_close
    adrp    x0, _g_socket_path@PAGE
    add     x0, x0, _g_socket_path@PAGEOFF
    SYS     SYS_unlink

.Lfe_no_sock:
    adrp    x0, _g_audit_fd@PAGE
    add     x0, x0, _g_audit_fd@PAGEOFF
    ldrsw   x1, [x0]
    cmp     x1, #0
    b.lt    .Lfe_no_audit
    mov     w2, #-1
    str     w2, [x0]
    mov     x0, x1
    SYS     SYS_close

.Lfe_no_audit:
    bl      _zero_key_material
    mov     w0, w19
    SYS     SYS_exit

// 安全清零全部会话密钥、口令以及敏感临时与备份缓冲区。
// 覆盖派生密钥、pepper、口令、校验值、明文暂存、响应体、行缓冲与状态快照缓冲区。
.globl  _zero_key_material
.p2align 2
_zero_key_material:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp

    adrp    x0, _g_k_pw@PAGE
    add     x0, x0, _g_k_pw@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_k_master@PAGE
    add     x0, x0, _g_k_master@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_k_wrap@PAGE
    add     x0, x0, _g_k_wrap@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_k_audit@PAGE
    add     x0, x0, _g_k_audit@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_k_meta@PAGE
    add     x0, x0, _g_k_meta@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_k_store@PAGE
    add     x0, x0, _g_k_store@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_pepper@PAGE
    add     x0, x0, _g_pepper@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_pepper_ct@PAGE
    add     x0, x0, _g_pepper_ct@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_pepper_nonce@PAGE
    add     x0, x0, _g_pepper_nonce@PAGEOFF
    mov     x1, #12
    bl      _secure_zero
    adrp    x0, _g_pepper_tag@PAGE
    add     x0, x0, _g_pepper_tag@PAGEOFF
    mov     x1, #16
    bl      _secure_zero
    adrp    x0, _g_verifier@PAGE
    add     x0, x0, _g_verifier@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_master_fp@PAGE
    add     x0, x0, _g_master_fp@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_meta_mac_val@PAGE
    add     x0, x0, _g_meta_mac_val@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_passphrase@PAGE
    add     x0, x0, _g_passphrase@PAGEOFF
    mov     x1, #256
    bl      _secure_zero
    adrp    x0, _g_pass_len@PAGE
    add     x0, x0, _g_pass_len@PAGEOFF
    str     xzr, [x0]
    adrp    x0, _g_secret_tmp@PAGE
    add     x0, x0, _g_secret_tmp@PAGEOFF
    mov     x1, #MAX_VALUE
    bl      _secure_zero
    adrp    x0, _g_resp_body@PAGE
    add     x0, x0, _g_resp_body@PAGEOFF
    mov     x1, #MAX_FRAME
    bl      _secure_zero
    adrp    x0, _g_linebuf@PAGE
    add     x0, x0, _g_linebuf@PAGEOFF
    mov     x1, #16384
    bl      _secure_zero
    adrp    x0, _g_state_backup@PAGE
    add     x0, x0, _g_state_backup@PAGEOFF
    ldr     x1, =4235264
    bl      _secure_zero

    ldp     x29, x30, [sp], #16
    ret

// 清零解锁过程中的临时工作密钥并保留已派生的子密钥。
// 被清零的字段包括口令派生密钥、主密钥、pepper 与口令输入缓冲区。
.globl  _zero_working_keys
.p2align 2
_zero_working_keys:
    stp     x29, x30, [sp, #-16]!

    adrp    x0, _g_k_pw@PAGE
    add     x0, x0, _g_k_pw@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_k_master@PAGE
    add     x0, x0, _g_k_master@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_pepper@PAGE
    add     x0, x0, _g_pepper@PAGEOFF
    mov     x1, #32
    bl      _secure_zero
    adrp    x0, _g_passphrase@PAGE
    add     x0, x0, _g_passphrase@PAGEOFF
    mov     x1, #256
    bl      _secure_zero
    adrp    x0, _g_pass_len@PAGE
    add     x0, x0, _g_pass_len@PAGEOFF
    str     xzr, [x0]

    ldp     x29, x30, [sp], #16
    ret

// 根据盐与 K_pw 计算口令校验值 SM3("nezha-verify-v1" || salt || K_pw)。
// 结果用于解锁时判断输入口令是否正确，而不存储口令本身。
.globl  _derive_verifier
.p2align 2
_derive_verifier:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    sub     sp, sp, #96

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x0, sp
    adrp    x1, _s_verify@PAGE
    add     x1, x1, _s_verify@PAGEOFF
    mov     x2, #LEN_VERIFY
    bl      _memcpy
    add     x0, sp, #LEN_VERIFY
    mov     x1, x20
    mov     x2, #32
    bl      _memcpy
    add     x0, sp, #(LEN_VERIFY+32)
    mov     x1, x21
    mov     x2, #32
    bl      _memcpy
    mov     x0, x19
    mov     x1, sp
    mov     x2, #(LEN_VERIFY+64)
    bl      _sm3_hash
    mov     x0, sp
    mov     x1, #96
    bl      _secure_zero

    add     sp, sp, #96
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 根据 K_pw、盐与 pepper 使用 HMAC-SM3 派生主密钥。
// 派生输入为固定标签后接 32 字节盐与 32 字节 pepper，输出 32 字节主密钥。
.globl  _derive_master
.p2align 2
_derive_master:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    sub     sp, sp, #96

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, sp
    adrp    x1, _s_master@PAGE
    add     x1, x1, _s_master@PAGEOFF
    mov     x2, #LEN_MASTER
    bl      _memcpy
    add     x0, sp, #LEN_MASTER
    mov     x1, x21
    mov     x2, #32
    bl      _memcpy
    add     x0, sp, #(LEN_MASTER+32)
    mov     x1, x22
    mov     x2, #32
    bl      _memcpy
    mov     x0, x19
    mov     x1, x20
    mov     x2, #32
    mov     x3, sp
    mov     x4, #(LEN_MASTER+64)
    bl      _hmac_hash
    mov     x0, sp
    mov     x1, #96
    bl      _secure_zero

    add     sp, sp, #96
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 计算主密钥指纹 SM3("nezha-master-fp-v1" || K_master)。
// 该指纹写入存储头部，解锁派生后用于确认主密钥正确性。
.globl  _derive_master_fp
.p2align 2
_derive_master_fp:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!
    sub     sp, sp, #64

    mov     x19, x0
    mov     x20, x1
    mov     x0, sp
    adrp    x1, _s_masterfp@PAGE
    add     x1, x1, _s_masterfp@PAGEOFF
    mov     x2, #LEN_MASTERFP
    bl      _memcpy
    add     x0, sp, #LEN_MASTERFP
    mov     x1, x20
    mov     x2, #32
    bl      _memcpy
    mov     x0, x19
    mov     x1, sp
    mov     x2, #(LEN_MASTERFP+32)
    bl      _sm3_hash
    mov     x0, sp
    mov     x1, #64
    bl      _secure_zero

    add     sp, sp, #64
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 从主密钥派生包裹密钥、审计密钥与元数据密钥三个子密钥。
// 每个子密钥使用带独立标签的 HMAC-SM3 计算，分别用于密钥包裹、审计标签和存储密封。
.globl  _derive_subkeys
.p2align 2
_derive_subkeys:
    stp     x29, x30, [sp, #-16]!

    adrp    x0, _g_k_wrap@PAGE
    add     x0, x0, _g_k_wrap@PAGEOFF
    adrp    x1, _g_k_master@PAGE
    add     x1, x1, _g_k_master@PAGEOFF
    mov     x2, #32
    adrp    x3, _s_wrap@PAGE
    add     x3, x3, _s_wrap@PAGEOFF
    mov     x4, #LEN_WRAP
    bl      _hmac_hash
    adrp    x0, _g_k_audit@PAGE
    add     x0, x0, _g_k_audit@PAGEOFF
    adrp    x1, _g_k_master@PAGE
    add     x1, x1, _g_k_master@PAGEOFF
    mov     x2, #32
    adrp    x3, _s_audit@PAGE
    add     x3, x3, _s_audit@PAGEOFF
    mov     x4, #LEN_AUDIT
    bl      _hmac_hash
    adrp    x0, _g_k_meta@PAGE
    add     x0, x0, _g_k_meta@PAGEOFF
    adrp    x1, _g_k_master@PAGE
    add     x1, x1, _g_k_master@PAGEOFF
    mov     x2, #32
    adrp    x3, _s_meta@PAGE
    add     x3, x3, _s_meta@PAGEOFF
    mov     x4, #LEN_META
    bl      _hmac_hash
    adrp    x0, _g_k_store@PAGE
    add     x0, x0, _g_k_store@PAGEOFF
    adrp    x1, _g_k_master@PAGE
    add     x1, x1, _g_k_master@PAGEOFF
    mov     x2, #32
    adrp    x3, _s_store2@PAGE
    add     x3, x3, _s_store2@PAGEOFF
    mov     x4, #LEN_STORE2
    bl      _hmac_hash

    ldp     x29, x30, [sp], #16
    ret

// 将全局密钥页锁定在物理内存中，防止操作系统把会话密钥换出到 swap。
// 采用尽力锁定策略：在严格 ulimit -l 环境下即使返回 EPERM/ENOMEM 也不阻断启动。
.globl  _mlock_keys
.p2align 2
_mlock_keys:
    adrp    x0, _g_salt@PAGE
    add     x0, x0, _g_salt@PAGEOFF
    and     x0, x0, #~0x3fff
    mov     x1, #16384
    SYS     SYS_mlock
    ret

// 忽略 SIGPIPE（信号 13），避免对端断开导致守护进程异常终止。
.globl  _ignore_sigpipe
.p2align 2
_ignore_sigpipe:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    mov     x0, #13
    mov     x1, #1
    bl      _signal
    ldp     x29, x30, [sp], #16
    ret

// 读取安装或解锁口令。
// 若指定 --passphrase-fd，则从该描述符读取一行并检查最小长度；否则通过
// readpassphrase 在终端无回显读取，初始化时还会二次确认并常量时间比较。
.globl  _read_passphrase
.p2align 2
_read_passphrase:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    adrp    x0, _g_pass_fd@PAGE
    add     x0, x0, _g_pass_fd@PAGEOFF
    ldr     w20, [x0]
    cmp     w20, #0
    b.lt    .Lrp_tty
    mov     x0, x20
    adrp    x1, _g_passphrase@PAGE
    add     x1, x1, _g_passphrase@PAGEOFF
    mov     x2, #MAX_PASS
    bl      _read_line
    cmp     x0, #0
    b.lt    .Lrp_fail
    cmp     x0, #8
    b.lo    .Lrp_fail
    adrp    x1, _g_pass_len@PAGE
    add     x1, x1, _g_pass_len@PAGEOFF
    str     x0, [x1]
    mov     x0, #0
    b       .Lrp_ret

.Lrp_tty:
    adrp    x0, s_prompt_pw@PAGE
    add     x0, x0, s_prompt_pw@PAGEOFF
    adrp    x1, _g_passphrase@PAGE
    add     x1, x1, _g_passphrase@PAGEOFF
    mov     x2, #(MAX_PASS + 1)
    mov     x3, #2
    bl      _readpassphrase
    cbz     x0, .Lrp_fail
    adrp    x0, _g_passphrase@PAGE
    add     x0, x0, _g_passphrase@PAGEOFF
    bl      _strlen
    cmp     x0, #8
    b.lo    .Lrp_fail
    mov     x21, x0
    adrp    x1, _g_pass_len@PAGE
    add     x1, x1, _g_pass_len@PAGEOFF
    str     x21, [x1]
    cbz     w19, .Lrp_ok
    sub     sp, sp, #144
    adrp    x0, s_prompt_confirm@PAGE
    add     x0, x0, s_prompt_confirm@PAGEOFF
    mov     x1, sp
    mov     x2, #(MAX_PASS + 1)
    mov     x3, #2
    bl      _readpassphrase
    cbz     x0, .Lrp_confirm_fail
    mov     x0, sp
    bl      _strlen
    cmp     x0, x21
    b.ne    .Lrp_confirm_fail
    mov     x2, x0
    mov     x0, sp
    adrp    x1, _g_passphrase@PAGE
    add     x1, x1, _g_passphrase@PAGEOFF
    bl      _ct_equal
    cbnz    x0, .Lrp_confirm_ok

.Lrp_confirm_fail:
    mov     x0, sp
    mov     x1, #144
    bl      _secure_zero
    add     sp, sp, #144
    b       .Lrp_fail

.Lrp_confirm_ok:
    mov     x0, sp
    mov     x1, #144
    bl      _secure_zero
    add     sp, sp, #144

.Lrp_ok:
    mov     x0, #0
    b       .Lrp_ret

.Lrp_fail:
    adrp    x0, _g_passphrase@PAGE
    add     x0, x0, _g_passphrase@PAGEOFF
    mov     x1, #256
    bl      _secure_zero
    adrp    x0, _g_pass_len@PAGE
    add     x0, x0, _g_pass_len@PAGEOFF
    str     xzr, [x0]
    mov     x0, #-1

.Lrp_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 口令提示文本常量。
// 安装确认和常规解锁提示均在终端无回显模式下显示。

.section __TEXT,__const
.p2align 3

s_prompt_pw:      .asciz "NezhaVault passphrase: "
s_prompt_confirm: .asciz "Confirm passphrase: "
