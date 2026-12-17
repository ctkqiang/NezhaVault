// aes.s -- AES-256 与 AES-256-GCM 的 AArch64 实现。
//
// 包含密钥扩展、ARMv8 AES 轮函数、GF(2^128) 乘法、软件 GHASH 以及带 AAD
// 的认证加解密接口。

.include "sys.inc"
.include "nezha.inc"

.text

// 对 32 位字执行 AES S 盒替换：逐字节通过 S 盒表映射后重新组合为字。
// 该宏供 AES-256 密钥扩展的第 0 与第 4 个字位置调用。
.macro SUBWORD
    lsr     w3, w0, #24
    ldrb    w3, [x1, x3]
    lsl     w4, w3, #24
    lsr     w3, w0, #16
    and     w3, w3, #0xff
    ldrb    w3, [x1, x3]
    lsl     w3, w3, #16
    orr     w4, w4, w3
    lsr     w3, w0, #8
    and     w3, w3, #0xff
    ldrb    w3, [x1, x3]
    lsl     w3, w3, #8
    orr     w4, w4, w3
    and     w3, w0, #0xff
    ldrb    w3, [x1, x3]
    orr     w0, w4, w3
.endm

// 把 32 字节 AES-256 密钥扩展为 15 个 16 字节轮密钥，共 60 个 32 位字。
// 每 8 个字执行 RotWord+SubWord+Rcon，其余第 4 个字位置只执行 SubWord，
// 结果按大端字节布局写入轮密钥缓冲区。
.globl  _aes256_expand
.p2align 2
_aes256_expand:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x20, x1
    mov     x0, x20
    mov     x1, x19
    mov     x2, #32
    bl      _memcpy
    adrp    x22, _aes_sbox@PAGE
    add     x22, x22, _aes_sbox@PAGEOFF
    mov     x21, #8

.Lak_loop:
    sub     x2, x21, #1
    ldr     w0, [x20, x2, lsl #2]
    rev     w0, w0
    and     x2, x21, #7
    cbnz    x2, .Lak_check4
    ror     w0, w0, #24
    mov     x1, x22
    SUBWORD
    lsr     x2, x21, #3
    adrp    x3, _aes_rcon@PAGE
    add     x3, x3, _aes_rcon@PAGEOFF
    ldrb    w4, [x3, x2]
    lsl     w4, w4, #24
    eor     w0, w0, w4
    b       .Lak_done

.Lak_check4:
    cmp     x2, #4
    b.ne    .Lak_done
    mov     x1, x22
    SUBWORD

.Lak_done:
    sub     x2, x21, #8
    ldr     w5, [x20, x2, lsl #2]
    rev     w5, w5
    eor     w0, w5, w0
    rev     w0, w0
    str     w0, [x20, x21, lsl #2]
    add     x21, x21, #1
    cmp     x21, #60
    b.lo    .Lak_loop

    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 使用已扩展轮密钥加密单个 16 字节分组。
// 为适配 ARM AESE 指令的密钥相加语义，首轮先异或轮密钥 0，再按零密钥轮与轮密钥
// 1..13 迭代 AESMC，最后使用轮密钥 13 并补异或轮密钥 14。
.globl  _aes256_encrypt_rk
.p2align 2
_aes256_encrypt_rk:
    ldr     q0, [x1]
    ldr     q1, [x0]
    eor     v0.16b, v0.16b, v1.16b
    movi    v2.16b, #0
    aese.16b v0, v2
    aesmc.16b v0, v0
    mov     x3, #1

.Ler_loop:
    ldr     q1, [x0, x3, lsl #4]
    aese.16b v0, v1
    aesmc.16b v0, v0
    add     x3, x3, #1
    cmp     x3, #13
    b.lo    .Ler_loop
    ldr     q1, [x0, #208]
    aese.16b v0, v1
    ldr     q1, [x0, #224]
    eor     v0.16b, v0.16b, v1.16b
    str     q0, [x2]
    ret

// 便捷接口：在栈上扩展 32 字节密钥并加密单个分组。
// 函数结束时清零 256 字节轮密钥缓冲区，避免密钥扩展结果留在栈上。
.globl  _aes256_encrypt_block
.p2align 2
_aes256_encrypt_block:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!
    stp     x21, x22, [sp, #16]
    sub     sp, sp, #256

    mov     x19, x1
    mov     x20, x2
    mov     x1, sp
    bl      _aes256_expand
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      _aes256_encrypt_rk
    mov     x0, sp
    mov     x1, #256
    bl      _secure_zero

    add     sp, sp, #256
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 实现 GCM 使用的常量时间 GF(2^128) 乘法，采用 128 次按位移位与无分支位掩码约减。
// 消除依赖 GHASH 子密钥 H 的条件分支，防止分支预测与时序侧信道泄漏。
.globl  _gf_mul
.p2align 2
_gf_mul:
    mov     x4, #0
    mov     x5, #0
    mov     x6, x2
    mov     x7, x3
    mov     w8, #128
    movz    x9, #0
    movk    x9, #0xe100, lsl #48

.Lgm_loop:
    asr     x10, x0, #63
    and     x11, x6, x10
    and     x12, x7, x10
    eor     x4, x4, x11
    eor     x5, x5, x12
    lsl     x0, x0, #1
    lsr     x10, x1, #63
    orr     x0, x0, x10
    lsl     x1, x1, #1
    and     x10, x7, #1
    neg     x10, x10
    lsr     x7, x7, #1
    lsr     x11, x6, #1
    lsl     x12, x6, #63
    orr     x7, x7, x12
    and     x12, x9, x10
    eor     x6, x11, x12
    subs    w8, w8, #1
    b.ne    .Lgm_loop
    mov     x0, x4
    mov     x1, x5
    ret

// 对一段数据执行 GHASH 更新：按 16 字节分块，不足一块时以零补齐。
// 每块先与当前 Y 异或，再与哈希子密钥 H 做 GF(2^128) 乘法并写回 Y。
.globl  _ghash_update
.p2align 2
_ghash_update:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    sub     sp, sp, #32

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4

.Lgh_loop:
    cbz     x23, .Lgh_done
    mov     x24, #16
    cmp     x23, x24
    csel    x24, x23, x24, lo
    stp     xzr, xzr, [sp]
    mov     x0, sp
    mov     x1, x22
    mov     x2, x24
    bl      _memcpy
    add     x22, x22, x24
    sub     x23, x23, x24
    mov     x0, sp
    bl      _be64_load
    mov     x25, x0
    add     x0, sp, #8
    bl      _be64_load
    mov     x26, x0
    mov     x0, x19
    bl      _be64_load
    eor     x0, x0, x25
    mov     x25, x0
    add     x0, x19, #8
    bl      _be64_load
    eor     x1, x0, x26
    mov     x0, x25
    mov     x2, x20
    mov     x3, x21
    bl      _gf_mul
    mov     x25, x0
    mov     x26, x1
    mov     x0, x19
    mov     x1, x25
    bl      _be64_store
    add     x0, x19, #8
    mov     x1, x26
    bl      _be64_store
    b       .Lgh_loop

.Lgh_done:
    stp     xzr, xzr, [sp]
    dmb     ishst
    add     sp, sp, #32
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// AES-256-GCM 加密接口：接收原始密钥、12 字节随机数、AAD、明文，输出密文和 16
// 字节标签。
// 先计算 H=E(0) 与 J0，使用从计数器 2 开始的 CTR 模式加密明文，随后对 AAD、
// 密文与长度块计算 GHASH 并与 E(J0) 异或生成标签。
.globl  _aes_gcm_encrypt_key
.p2align 2
_aes_gcm_encrypt_key:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #384

    mov     x19, x1
    mov     x20, x2
    mov     x21, x3
    mov     x22, x4
    mov     x23, x5
    mov     x24, x6
    mov     x25, x7
    lsr     x10, x21, #61
    cbnz    x10, .Lgce_bad_len
    movz    x10, #0xffe0
    movk    x10, #0xffff, lsl #16
    movk    x10, #0x000f, lsl #32
    cmp     x23, x10
    b.hi    .Lgce_bad_len
    mov     x1, sp
    bl      _aes256_expand
    stp     xzr, xzr, [sp, #256]
    mov     x0, sp
    add     x1, sp, #256
    add     x2, sp, #256
    bl      _aes256_encrypt_rk
    add     x0, sp, #272
    mov     x1, x19
    mov     x2, #12
    bl      _memcpy
    add     x0, sp, #284
    mov     w1, #1
    bl      _be32_store
    mov     x26, #2
    mov     x27, #0

// CTR 加密循环：构造计数器块并加密生成密钥流，逐字节异或明文写入密文缓冲区。
// 计数器递增基于 J0 低 32 位，支持任意长度明文的分块加密。

.Lgce_ctr:
    cmp     x27, x23
    b.hs    .Lgce_ghash
    add     x0, sp, #304
    add     x1, sp, #272
    mov     x2, #16
    bl      _memcpy
    add     x0, sp, #316
    mov     w1, w26
    bl      _be32_store
    mov     x0, sp
    add     x1, sp, #304
    add     x2, sp, #304
    bl      _aes256_encrypt_rk
    mov     x28, #16
    sub     x2, x23, x27
    cmp     x2, x28
    csel    x28, x2, x28, lo
    mov     x3, #0

.Lgce_xor:
    cmp     x3, x28
    b.hs    .Lgce_next
    add     x0, x22, x27
    add     x0, x0, x3
    ldrb    w4, [x0]
    add     x0, sp, #304
    ldrb    w5, [x0, x3]
    eor     w4, w4, w5
    add     x0, x24, x27
    add     x0, x0, x3
    strb    w4, [x0]
    add     x3, x3, #1
    b       .Lgce_xor

.Lgce_next:
    add     x27, x27, x28
    add     x26, x26, #1
    b       .Lgce_ctr

// 构造 GHASH 输入：依次吸收 AAD、密文以及包含两者比特长度的块。
// 最终把 AES(J0) 与 GHASH 结果异或并写入调用者标签缓冲区。

.Lgce_ghash:
    stp     xzr, xzr, [sp, #288]
    add     x0, sp, #256
    bl      _be64_load
    mov     x27, x0
    add     x0, sp, #264
    bl      _be64_load
    mov     x28, x0
    add     x0, sp, #288
    mov     x1, x27
    mov     x2, x28
    mov     x3, x20
    mov     x4, x21
    bl      _ghash_update
    add     x0, sp, #288
    mov     x1, x27
    mov     x2, x28
    mov     x3, x24
    mov     x4, x23
    bl      _ghash_update
    add     x0, sp, #320
    lsl     x1, x21, #3
    bl      _be64_store
    add     x0, sp, #328
    lsl     x1, x23, #3
    bl      _be64_store
    add     x0, sp, #288
    mov     x1, x27
    mov     x2, x28
    add     x3, sp, #320
    mov     x4, #16
    bl      _ghash_update
    mov     x0, sp
    add     x1, sp, #272
    add     x2, sp, #304
    bl      _aes256_encrypt_rk
    mov     x3, #0

.Lgce_tag:
    add     x0, sp, #304
    ldrb    w4, [x0, x3]
    add     x0, sp, #288
    ldrb    w5, [x0, x3]
    eor     w4, w4, w5
    strb    w4, [x25, x3]
    add     x3, x3, #1
    cmp     x3, #16
    b.lo    .Lgce_tag
    mov     x26, #0
    b       .Lgce_cleanup

.Lgce_bad_len:
    mov     x26, #-1

.Lgce_cleanup:
    mov     x0, sp
    mov     x1, #384
    bl      _secure_zero
    mov     x0, x26

    add     sp, sp, #384
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// AES-256-GCM 解密接口：接收密文与标签，验证通过后才写出明文。
// 验证阶段先对 AAD 和密文计算 GHASH，生成期望标签并与输入标签常量时间比较；
// 失败直接返回 -1 且不写明文。
.globl  _aes_gcm_decrypt_key
.p2align 2
_aes_gcm_decrypt_key:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #384

    mov     x19, x1
    mov     x20, x2
    mov     x21, x3
    mov     x22, x4
    mov     x23, x5
    mov     x24, x6
    mov     x25, x7
    lsr     x10, x21, #61
    cbnz    x10, .Lgcd_fail
    movz    x10, #0xffe0
    movk    x10, #0xffff, lsl #16
    movk    x10, #0x000f, lsl #32
    cmp     x23, x10
    b.hi    .Lgcd_fail
    mov     x1, sp
    bl      _aes256_expand
    stp     xzr, xzr, [sp, #256]
    mov     x0, sp
    add     x1, sp, #256
    add     x2, sp, #256
    bl      _aes256_encrypt_rk
    add     x0, sp, #272
    mov     x1, x19
    mov     x2, #12
    bl      _memcpy
    add     x0, sp, #284
    mov     w1, #1
    bl      _be32_store
    stp     xzr, xzr, [sp, #288]
    add     x0, sp, #256
    bl      _be64_load
    mov     x27, x0
    add     x0, sp, #264
    bl      _be64_load
    mov     x28, x0
    add     x0, sp, #288
    mov     x1, x27
    mov     x2, x28
    mov     x3, x20
    mov     x4, x21
    bl      _ghash_update
    add     x0, sp, #288
    mov     x1, x27
    mov     x2, x28
    mov     x3, x22
    mov     x4, x23
    bl      _ghash_update
    add     x0, sp, #320
    lsl     x1, x21, #3
    bl      _be64_store
    add     x0, sp, #328
    lsl     x1, x23, #3
    bl      _be64_store
    add     x0, sp, #288
    mov     x1, x27
    mov     x2, x28
    add     x3, sp, #320
    mov     x4, #16
    bl      _ghash_update
    mov     x0, sp
    add     x1, sp, #272
    add     x2, sp, #304
    bl      _aes256_encrypt_rk
    mov     x3, #0

// 计算期望标签并与调用者提供的标签比较。
// 只有标签完全匹配时才进入 CTR 解密阶段，否则直接失败并清零临时状态。

.Lgcd_tag:
    add     x0, sp, #304
    ldrb    w4, [x0, x3]
    add     x0, sp, #288
    ldrb    w5, [x0, x3]
    eor     w4, w4, w5
    strb    w4, [x0, x3]
    add     x3, x3, #1
    cmp     x3, #16
    b.lo    .Lgcd_tag
    add     x0, sp, #288
    mov     x1, x25
    mov     x2, #16
    bl      _ct_equal
    cbz     x0, .Lgcd_fail
    mov     x26, #2
    mov     x27, #0

// 标签验证通过后执行 CTR 流解密，把密文字节还原为明文。
// 函数结束前清零整个栈上临时区域，防止密钥流与明文残留。

.Lgcd_ctr:
    cmp     x27, x23
    b.hs    .Lgcd_ok
    add     x0, sp, #304
    add     x1, sp, #272
    mov     x2, #16
    bl      _memcpy
    add     x0, sp, #316
    mov     w1, w26
    bl      _be32_store
    mov     x0, sp
    add     x1, sp, #304
    add     x2, sp, #304
    bl      _aes256_encrypt_rk
    mov     x28, #16
    sub     x2, x23, x27
    cmp     x2, x28
    csel    x28, x2, x28, lo
    mov     x3, #0

.Lgcd_xor:
    cmp     x3, x28
    b.hs    .Lgcd_next
    add     x0, x22, x27
    add     x0, x0, x3
    ldrb    w4, [x0]
    add     x0, sp, #304
    ldrb    w5, [x0, x3]
    eor     w4, w4, w5
    add     x0, x24, x27
    add     x0, x0, x3
    strb    w4, [x0]
    add     x3, x3, #1
    b       .Lgcd_xor

.Lgcd_next:
    add     x27, x27, x28
    add     x26, x26, #1
    b       .Lgcd_ctr

.Lgcd_ok:
    mov     x26, #0
    b       .Lgcd_cleanup

.Lgcd_fail:
    mov     x26, #-1

.Lgcd_cleanup:
    mov     x0, sp
    mov     x1, #384
    bl      _secure_zero
    mov     x0, x26

    add     sp, sp, #384
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

.section __TEXT,__const
.p2align 3

.align 4

_aes_sbox: .byte 0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76
.byte 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0
.byte 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15
.byte 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75
.byte 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84
.byte 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf
.byte 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8
.byte 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2
.byte 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73
.byte 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb
.byte 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79
.byte 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08
.byte 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a
.byte 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e
.byte 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf
.byte 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16

.align 2

_aes_rcon: .byte 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40
