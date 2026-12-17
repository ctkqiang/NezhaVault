// main.s -- 命令行入口、通用辅助函数与密码学自检。
//
// 解析 init、serve、selftest 选项并分派到对应模块，同时提供输出包装、
// 路径复制与自检向量。

.include "sys.inc"
.include "nezha.inc"

.text

// 进程入口：保存 argc 与 argv，调用主函数并根据返回值执行 exit 系统调用。
// 主函数返回的退出码直接作为进程退出状态。
.globl  _start
.p2align 2
_start:
    mov     x29, #0
    bl      _main
    SYS     SYS_exit

// 写入辅助函数的跳转入口。
// 该标签直接跳转到带重试与部分写处理的 write_all 实现。
.globl  _write_fd
.p2align 2
_write_fd:
    b       _write_all

// 把指定缓冲区按长度写入标准输出文件描述符 1。
// 用于输出版本信息、初始化管理员凭据与自检结果。
.p2align 2
_print1:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    mov     x19, x0
    mov     x20, x1
    mov     x0, #1
    mov     x1, x19
    mov     x2, x20
    bl      _write_all

    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 把指定缓冲区按长度写入标准错误文件描述符 2。
// 用于报告口令、存储完整性、审计与套接字初始化错误。
.globl  _print2
.p2align 2
_print2:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    mov     x19, x0
    mov     x20, x1
    mov     x0, #2
    mov     x1, x19
    mov     x2, x20
    bl      _write_all

    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 比较两个以 NUL 结尾字符串。
// 逐字节比较直到出现差异或到达结尾，相等返回 0，否则返回字节差值。
.p2align 2
_strcmp_z:
    mov     x2, x0

.Lsc_loop:
    ldrb    w3, [x2], #1
    ldrb    w4, [x1], #1
    cmp     w3, w4
    b.ne    .Lsc_diff
    cbnz    w3, .Lsc_loop
    mov     x0, #0
    ret

.Lsc_diff:
    sub     w0, w3, w4
    ret

// 判断命令行选项字符串是否与给定字面量完全相等。
// 调用 c 字符串比较函数后把零结果转换为 1，用于命令行选项匹配。
.p2align 2
_streq_arg:
    stp     x29, x30, [sp, #-16]!

    bl      _strcmp_z
    cmp     w0, #0
    cset    x0, eq

    ldp     x29, x30, [sp], #16
    ret

// 把源路径复制到目标缓冲区并追加结尾 NUL。
// 路径为空或长度超过 500 字节时返回 -1，用于保存存储路径与套接字路径。
.p2align 2
_copy_path:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x20, x1
    mov     x0, x20
    bl      _strlen
    mov     x21, x0
    cbz     x21, .Lcp_bad
    cmp     x21, #500
    b.hi    .Lcp_bad
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      _memcpy
    add     x0, x19, x21
    strb    wzr, [x0]
    mov     x0, #0
    b       .Lcp_ret

.Lcp_bad:
    mov     x0, #-1

.Lcp_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 运行内置密码学自检向量。
// 校验 SM3("abc")、SM3 64 字节标准向量、HMAC-SM3、FIPS AES-256 分组加密、
// AES-256-GCM 空载荷标签及非空 AAD/明文加解密与篡改标签拒绝，输出 selftest=ok 或 selftest=fail。
.p2align 2
_cmd_selftest:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-32]!
    sub     sp, sp, #256

    // 1. SM3("abc")
    mov     x0, sp
    adrp    x1, st_abc@PAGE
    add     x1, x1, st_abc@PAGEOFF
    mov     x2, #3
    bl      _sm3_hash
    mov     x0, sp
    adrp    x1, st_sm3_abc@PAGE
    add     x1, x1, st_sm3_abc@PAGEOFF
    mov     x2, #32
    bl      _ct_equal
    cbz     x0, .Lst_fail

    // 2. SM3("abcd" * 16) -- GM/T 0004-2012 附录 A.2 64 字节向量
    mov     x0, sp
    adrp    x1, st_sm3_64_in@PAGE
    add     x1, x1, st_sm3_64_in@PAGEOFF
    mov     x2, #64
    bl      _sm3_hash
    mov     x0, sp
    adrp    x1, st_sm3_64_exp@PAGE
    add     x1, x1, st_sm3_64_exp@PAGEOFF
    mov     x2, #32
    bl      _ct_equal
    cbz     x0, .Lst_fail

    // 3. HMAC-SM3("key", "The quick brown fox jumps over the lazy dog")
    mov     x0, sp
    adrp    x1, st_hmac_key@PAGE
    add     x1, x1, st_hmac_key@PAGEOFF
    mov     x2, #3
    adrp    x3, st_hmac_msg@PAGE
    add     x3, x3, st_hmac_msg@PAGEOFF
    mov     x4, #43
    bl      _hmac_hash
    mov     x0, sp
    adrp    x1, st_hmac_exp@PAGE
    add     x1, x1, st_hmac_exp@PAGEOFF
    mov     x2, #32
    bl      _ct_equal
    cbz     x0, .Lst_fail

    // 4. FIPS-197 AES-256 分组加密
    adrp    x0, st_aes_key@PAGE
    add     x0, x0, st_aes_key@PAGEOFF
    adrp    x1, st_aes_pt@PAGE
    add     x1, x1, st_aes_pt@PAGEOFF
    add     x2, sp, #32
    bl      _aes256_encrypt_block
    add     x0, sp, #32
    adrp    x1, st_aes_ct@PAGE
    add     x1, x1, st_aes_ct@PAGEOFF
    mov     x2, #16
    bl      _ct_equal
    cbz     x0, .Lst_fail

    // 5. NIST SP 800-38D AES-256-GCM 空明文/空 AAD 标签
    adrp    x0, st_zero32@PAGE
    add     x0, x0, st_zero32@PAGEOFF
    adrp    x1, st_zero12@PAGE
    add     x1, x1, st_zero12@PAGEOFF
    adrp    x2, st_abc@PAGE
    add     x2, x2, st_abc@PAGEOFF
    mov     x3, #0
    mov     x4, x2
    mov     x5, #0
    add     x6, sp, #64
    add     x7, sp, #96
    bl      _aes_gcm_encrypt_key
    cbnz    x0, .Lst_fail
    add     x0, sp, #96
    adrp    x1, st_gcm_tag@PAGE
    add     x1, x1, st_gcm_tag@PAGEOFF
    mov     x2, #16
    bl      _ct_equal
    cbz     x0, .Lst_fail

    // 6. AES-256-GCM 非空 AAD (18B) + 非空明文 (21B) 加密（覆盖 CTR 与 GHASH）
    adrp    x0, st_aes_key@PAGE
    add     x0, x0, st_aes_key@PAGEOFF
    adrp    x1, st_aes_key@PAGE
    add     x1, x1, st_aes_key@PAGEOFF
    adrp    x2, st_gcm_aad@PAGE
    add     x2, x2, st_gcm_aad@PAGEOFF
    mov     x3, #18
    adrp    x4, st_gcm_pt@PAGE
    add     x4, x4, st_gcm_pt@PAGEOFF
    mov     x5, #21
    add     x6, sp, #64
    add     x7, sp, #96
    bl      _aes_gcm_encrypt_key
    cbnz    x0, .Lst_fail
    add     x0, sp, #64
    adrp    x1, st_gcm_ct_exp@PAGE
    add     x1, x1, st_gcm_ct_exp@PAGEOFF
    mov     x2, #21
    bl      _ct_equal
    cbz     x0, .Lst_fail
    add     x0, sp, #96
    adrp    x1, st_gcm_tag_exp@PAGE
    add     x1, x1, st_gcm_tag_exp@PAGEOFF
    mov     x2, #16
    bl      _ct_equal
    cbz     x0, .Lst_fail

    // 7. AES-256-GCM 解密往返与篡改标签拒绝
    adrp    x0, st_aes_key@PAGE
    add     x0, x0, st_aes_key@PAGEOFF
    adrp    x1, st_aes_key@PAGE
    add     x1, x1, st_aes_key@PAGEOFF
    adrp    x2, st_gcm_aad@PAGE
    add     x2, x2, st_gcm_aad@PAGEOFF
    mov     x3, #18
    add     x4, sp, #64
    mov     x5, #21
    add     x6, sp, #112
    add     x7, sp, #96
    bl      _aes_gcm_decrypt_key
    cbnz    x0, .Lst_fail
    add     x0, sp, #112
    adrp    x1, st_gcm_pt@PAGE
    add     x1, x1, st_gcm_pt@PAGEOFF
    mov     x2, #21
    bl      _ct_equal
    cbz     x0, .Lst_fail

    // 篡改标签最后 1 位，解密必须返回非零错误
    ldrb    w0, [sp, #111]
    eor     w0, w0, #1
    strb    w0, [sp, #111]
    adrp    x0, st_aes_key@PAGE
    add     x0, x0, st_aes_key@PAGEOFF
    adrp    x1, st_aes_key@PAGE
    add     x1, x1, st_aes_key@PAGEOFF
    adrp    x2, st_gcm_aad@PAGE
    add     x2, x2, st_gcm_aad@PAGEOFF
    mov     x3, #18
    add     x4, sp, #64
    mov     x5, #21
    add     x6, sp, #112
    add     x7, sp, #96
    bl      _aes_gcm_decrypt_key
    cbz     x0, .Lst_fail

    adrp    x0, s_selftest_ok@PAGE
    add     x0, x0, s_selftest_ok@PAGEOFF
    mov     x1, #LEN_SELFTEST_OK
    bl      _print1
    mov     x0, #0
    b       .Lst_ret

.Lst_fail:
    adrp    x0, s_selftest_fail@PAGE
    add     x0, x0, s_selftest_fail@PAGEOFF
    mov     x1, #LEN_SELFTEST_FAIL
    bl      _print1
    mov     x0, #1

.Lst_ret:
    mov     x19, x0
    mov     x0, sp
    mov     x1, #256
    bl      _secure_zero
    mov     x0, x19
    add     sp, sp, #256
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 命令行主函数。
// 设置默认存储路径、套接字路径、仓库标识与迭代次数，解析 --store、--socket、
// --vault、--iterations 与 --passphrase-fd 选项，然后分派到 init、serve 或
// selftest子命令。
.globl  _main
.p2align 2
_main:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    cmp     x19, #2
    b.lo    .Lmain_usage
    adrp    x0, _g_store_path@PAGE
    add     x0, x0, _g_store_path@PAGEOFF
    adrp    x1, s_def_store@PAGE
    add     x1, x1, s_def_store@PAGEOFF
    bl      _copy_path
    adrp    x0, _g_socket_path@PAGE
    add     x0, x0, _g_socket_path@PAGEOFF
    adrp    x1, s_def_socket@PAGE
    add     x1, x1, s_def_socket@PAGEOFF
    bl      _copy_path
    adrp    x0, _g_vault_id@PAGE
    add     x0, x0, _g_vault_id@PAGEOFF
    adrp    x1, s_def_vault@PAGE
    add     x1, x1, s_def_vault@PAGEOFF
    mov     x2, #7
    bl      _memcpy
    adrp    x0, _g_vault_id_len@PAGE
    add     x0, x0, _g_vault_id_len@PAGEOFF
    mov     x1, #7
    str     x1, [x0]
    mov     x21, #2

.Lmain_opt_loop:
    cmp     x21, x19
    b.hs    .Lmain_dispatch
    ldr     x22, [x20, x21, lsl #3]
    mov     x0, x22
    adrp    x1, s_opt_store@PAGE
    add     x1, x1, s_opt_store@PAGEOFF
    bl      _streq_arg
    cbz     x0, .Lmain_opt_socket
    add     x21, x21, #1
    cmp     x21, x19
    b.hs    .Lmain_usage
    ldr     x23, [x20, x21, lsl #3]
    adrp    x0, _g_store_path@PAGE
    add     x0, x0, _g_store_path@PAGEOFF
    mov     x1, x23
    bl      _copy_path
    cbnz    x0, .Lmain_usage
    b       .Lmain_opt_next

.Lmain_opt_socket:
    mov     x0, x22
    adrp    x1, s_opt_socket@PAGE
    add     x1, x1, s_opt_socket@PAGEOFF
    bl      _streq_arg
    cbz     x0, .Lmain_opt_vault
    add     x21, x21, #1
    cmp     x21, x19
    b.hs    .Lmain_usage
    ldr     x23, [x20, x21, lsl #3]
    mov     x0, x23
    bl      _strlen
    cbz     x0, .Lmain_usage
    cmp     x0, #103
    b.hi    .Lmain_usage
    adrp    x0, _g_socket_path@PAGE
    add     x0, x0, _g_socket_path@PAGEOFF
    mov     x1, x23
    bl      _copy_path
    cbnz    x0, .Lmain_usage
    b       .Lmain_opt_next

.Lmain_opt_vault:
    mov     x0, x22
    adrp    x1, s_opt_vault@PAGE
    add     x1, x1, s_opt_vault@PAGEOFF
    bl      _streq_arg
    cbz     x0, .Lmain_opt_iter
    add     x21, x21, #1
    cmp     x21, x19
    b.hs    .Lmain_usage
    ldr     x23, [x20, x21, lsl #3]
    mov     x0, x23
    bl      _strlen
    mov     x24, x0
    mov     x0, x23
    mov     x1, x24
    mov     x2, #1
    mov     x3, #63
    bl      _valid_ident
    cbz     x0, .Lmain_usage
    adrp    x0, _g_vault_id@PAGE
    add     x0, x0, _g_vault_id@PAGEOFF
    mov     x1, #64
    bl      _secure_zero
    adrp    x0, _g_vault_id@PAGE
    add     x0, x0, _g_vault_id@PAGEOFF
    mov     x1, x23
    mov     x2, x24
    bl      _memcpy
    adrp    x0, _g_vault_id_len@PAGE
    add     x0, x0, _g_vault_id_len@PAGEOFF
    str     x24, [x0]
    b       .Lmain_opt_next

.Lmain_opt_iter:
    mov     x0, x22
    adrp    x1, s_opt_iter@PAGE
    add     x1, x1, s_opt_iter@PAGEOFF
    bl      _streq_arg
    cbz     x0, .Lmain_opt_passfd
    add     x21, x21, #1
    cmp     x21, x19
    b.hs    .Lmain_usage
    ldr     x23, [x20, x21, lsl #3]
    mov     x0, x23
    bl      _strlen
    mov     x1, x0
    mov     x0, x23
    sub     sp, sp, #16
    mov     x2, sp
    bl      _dec_to_u64
    ldr     x24, [sp]
    add     sp, sp, #16
    cbnz    x0, .Lmain_usage
    cmp     x24, #1
    b.lo    .Lmain_usage
    ldr     x0, =5000000
    cmp     x24, x0
    b.hi    .Lmain_usage
    adrp    x0, _g_iterations@PAGE
    add     x0, x0, _g_iterations@PAGEOFF
    str     w24, [x0]
    b       .Lmain_opt_next

.Lmain_opt_passfd:
    mov     x0, x22
    adrp    x1, s_opt_passfd@PAGE
    add     x1, x1, s_opt_passfd@PAGEOFF
    bl      _streq_arg
    cbz     x0, .Lmain_usage
    add     x21, x21, #1
    cmp     x21, x19
    b.hs    .Lmain_usage
    ldr     x23, [x20, x21, lsl #3]
    mov     x0, x23
    bl      _strlen
    mov     x1, x0
    mov     x0, x23
    sub     sp, sp, #16
    mov     x2, sp
    bl      _dec_to_u64
    ldr     x24, [sp]
    add     sp, sp, #16
    cbnz    x0, .Lmain_usage
    mov     x0, #65535
    cmp     x24, x0
    b.hi    .Lmain_usage
    adrp    x0, _g_pass_fd@PAGE
    add     x0, x0, _g_pass_fd@PAGEOFF
    str     w24, [x0]
    b       .Lmain_opt_next

.Lmain_opt_next:
    add     x21, x21, #1
    b       .Lmain_opt_loop

.Lmain_dispatch:
    ldr     x22, [x20, #8]
    mov     x0, x22
    adrp    x1, s_cmd_init@PAGE
    add     x1, x1, s_cmd_init@PAGEOFF
    bl      _streq_arg
    cbnz    x0, .Lmain_init
    mov     x0, x22
    adrp    x1, s_cmd_serve@PAGE
    add     x1, x1, s_cmd_serve@PAGEOFF
    bl      _streq_arg
    cbnz    x0, .Lmain_serve
    mov     x0, x22
    adrp    x1, s_cmd_selftest@PAGE
    add     x1, x1, s_cmd_selftest@PAGEOFF
    bl      _streq_arg
    cbnz    x0, .Lmain_selftest
    b       .Lmain_usage

.Lmain_init:
    bl      _cmd_init
    b       .Lmain_ret

.Lmain_serve:
    bl      _cmd_serve
    b       .Lmain_ret

.Lmain_selftest:
    bl      _cmd_selftest
    b       .Lmain_ret

.Lmain_usage:
    adrp    x0, s_usage@PAGE
    add     x0, x0, s_usage@PAGEOFF
    mov     x1, #LEN_USAGE
    bl      _print2
    mov     x0, #1

.Lmain_ret:
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 命令行默认值、选项名、自检输出与密码学测试向量常量。
// 这些字符串和向量只由入口解析与 selftest 子命令使用。

.section __TEXT,__const
.p2align 3

s_def_store:     .asciz "store.nezha"
s_def_socket:    .asciz "nezha.sock"
s_def_vault:     .ascii "default"
s_cmd_init:      .asciz "init"
s_cmd_serve:     .asciz "serve"
s_cmd_selftest:  .asciz "selftest"
s_opt_store:     .asciz "--store"
s_opt_socket:    .asciz "--socket"
s_opt_vault:     .asciz "--vault"
s_opt_iter:      .asciz "--iterations"
s_opt_passfd:    .asciz "--passphrase-fd"
s_selftest_ok:   .ascii "selftest=ok\n"
.equ LEN_SELFTEST_OK, . - s_selftest_ok
s_selftest_fail: .ascii "selftest=fail\n"
.equ LEN_SELFTEST_FAIL, . - s_selftest_fail
s_usage:         .ascii "usage: nezha-vault init|serve|selftest [--store P] [--socket P] [--vault V] [--iterations N] [--passphrase-fd FD]\n"
.equ LEN_USAGE, . - s_usage

.align 4

st_abc:          .ascii "abc"
st_sm3_abc:      .byte 0x66,0xc7,0xf0,0xf4,0x62,0xee,0xed,0xd9,0xd1,0xf2,0xd4,0x6b,0xdc,0x10,0xe4,0xe2,0x41,0x67,0xc4,0x87,0x5c,0xf2,0xf7,0xa2,0x29,0x7d,0xa0,0x2b,0x8f,0x4b,0xa8,0xe0
st_sm3_64_in:    .ascii "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd"
st_sm3_64_exp:   .byte 0xde,0xbe,0x9f,0xf9,0x22,0x75,0xb8,0xa1,0x38,0x60,0x48,0x89,0xc1,0x8e,0x5a,0x4d,0x6f,0xdb,0x70,0xe5,0x38,0x7e,0x57,0x65,0x29,0x3d,0xcb,0xa3,0x9c,0x0c,0x57,0x32
st_hmac_key:     .ascii "key"
st_hmac_msg:     .ascii "The quick brown fox jumps over the lazy dog"
st_hmac_exp:     .byte 0xbd,0x4a,0x34,0x07,0x78,0x88,0x16,0x2b,0x21,0x06,0x45,0xb8,0xeb,0xf7,0x4b,0x9a,0xf3,0x57,0x30,0x37,0x89,0x35,0x7a,0x27,0xc7,0xfc,0x45,0x72,0x44,0xeb,0xd3,0x98
st_aes_key:      .byte 0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
st_aes_pt:       .byte 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
st_aes_ct:       .byte 0x8e,0xa2,0xb7,0xca,0x51,0x67,0x45,0xbf,0xea,0xfc,0x49,0x90,0x4b,0x49,0x60,0x89
st_zero32:       .space 32, 0
st_zero12:       .space 12, 0
st_gcm_tag:      .byte 0x53,0x0f,0x8a,0xfb,0xc7,0x45,0x36,0xb9,0xa9,0x63,0xb4,0xf1,0xc4,0xcb,0x73,0x8b
st_gcm_aad:      .ascii "nezha-selftest-aad"
st_gcm_pt:       .ascii "nezha-vault-gcm-check"
st_gcm_ct_exp:   .byte 0x29,0x67,0xac,0x73,0xa4,0xc8,0xb4,0x7a,0xf8,0x2d,0xe3,0xa6,0xd6,0x8a,0x15,0x40,0xe0,0xbe,0xe2,0x57,0x9b
st_gcm_tag_exp:  .byte 0x8f,0xcc,0xd0,0xd0,0x4c,0x62,0x65,0xf8,0xc2,0xf7,0x15,0x86,0x6b,0x0f,0x0d,0xfe
