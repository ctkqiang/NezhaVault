// SM3 哈希、HMAC-SM3、PBKDF2-HMAC-SM3、键值摘要与随机数模块。
// 该模块完全使用 AArch64 汇编实现标准密码算法，为鉴权、密钥派生、存储摘要和审计链提供基础原语。

.include "nezha.inc"

.section __TEXT,__text

// 初始化 SM3 上下文：写入标准初始向量，清零累计字节数与缓冲区长度。
// 上下文布局由 nezha.inc 中的 SM3_H、SM3_TOTAL、SM3_BUF 与 SM3_BUFLEN 常量定义。
.globl _sm3_init
.p2align 2
_sm3_init:
    adrp x1, _sm3_iv@PAGE
    add x1, x1, _sm3_iv@PAGEOFF
    ldp w2, w3, [x1]
    stp w2, w3, [x0]
    ldp w2, w3, [x1, #8]
    stp w2, w3, [x0, #8]
    ldp w2, w3, [x1, #16]
    stp w2, w3, [x0, #16]
    ldp w2, w3, [x1, #24]
    stp w2, w3, [x0, #24]
    stp xzr, xzr, [x0, #32]
    str wzr, [x0, #104]
    ret

// 执行单块 64 字节压缩：先把消息字装入栈上 W 数组，再扩展至 68 个字。
// 随后执行 64 轮消息扩展与状态混合，最后把压缩结果异或回上下文中的 8 个状态字。
.globl _sm3_block
.p2align 2
_sm3_block:
    sub sp, sp, #384
    stp x19, x20, [sp, #288]
    stp x21, x22, [sp, #304]
    stp x23, x24, [sp, #320]
    stp x25, x26, [sp, #336]
    stp x27, x28, [sp, #352]
    mov x19, x0
    mov x20, x1
    mov x2, #0

// 将当前 64 字节块按大端顺序装入 W[0..15]。
// 每个 32 位字通过字节反转指令从字节序列还原为整数。
.Lblk_load:
    ldr w0, [x20, x2, lsl #2]
    rev w0, w0
    str w0, [sp, x2, lsl #2]
    add x2, x2, #1
    cmp x2, #16
    b.lo .Lblk_load

    add x2, sp, #64
    mov w3, #16

// 根据 SM3 规范扩展生成 W[16..67]。
// 使用 P1 置换、旋转和异或组合，为后续 64 轮压缩准备消息字。
.Lblk_exp:
    ldr w4, [x2, #-64]
    ldr w5, [x2, #-36]
    eor w4, w4, w5
    ldr w5, [x2, #-12]
    ror w5, w5, #17
    eor w4, w4, w5
    mov w7, w4
    ror w5, w7, #17
    ror w6, w7, #9
    eor w4, w7, w5
    eor w4, w4, w6
    ldr w6, [x2, #-52]
    ror w6, w6, #25
    eor w4, w4, w6
    ldr w5, [x2, #-24]
    eor w4, w4, w5
    str w4, [x2], #4
    add w3, w3, #1
    cmp w3, #68
    b.lo .Lblk_exp

    ldp w21, w22, [x19]
    ldp w23, w24, [x19, #8]
    ldp w25, w26, [x19, #16]
    ldp w27, w28, [x19, #24]
    movz w16, #0x4519
    movk w16, #0x79cc, lsl #16
    movz w17, #0x9d8a
    movk w17, #0x7a87, lsl #16
    mov x20, #0
    mov x2, sp
    add x3, sp, #16

// 执行 64 轮压缩主循环。
// 每轮计算 SS1、SS2、布尔函数 FF/GG、TT1/TT2，并依次更新八个状态字。
.Lblk_round:
    cmp x20, #16
    csel w11, w16, w17, lo
    neg w12, w20
    ror w11, w11, w12
    ror w12, w21, #20
    add w5, w12, w25
    add w5, w5, w11
    ror w5, w5, #25
    eor w6, w5, w12

    cmp x20, #16
    b.hs .Lblk_ff2
    eor w7, w21, w22
    eor w7, w7, w23
    b .Lblk_ffd

.Lblk_ff2:
    and w7, w21, w22
    and w0, w21, w23
    orr w7, w7, w0
    and w0, w22, w23
    orr w7, w7, w0

.Lblk_ffd:
    cmp x20, #16
    b.hs .Lblk_gg2
    eor w8, w25, w26
    eor w8, w8, w27
    b .Lblk_ggd

.Lblk_gg2:
    and w8, w25, w26
    bic w0, w27, w25
    orr w8, w8, w0

.Lblk_ggd:
    ldr w10, [x2]
    ldr w11, [x3]
    eor w9, w10, w11
    add w12, w7, w24
    add w12, w12, w6
    add w12, w12, w9
    add w13, w8, w28
    add w13, w13, w5
    add w13, w13, w10

    mov w24, w23
    ror w23, w22, #23
    mov w22, w21
    mov w21, w12
    mov w28, w27
    ror w27, w26, #13
    mov w26, w25
    ror w0, w13, #23
    ror w1, w13, #15
    eor w13, w13, w0
    eor w13, w13, w1
    mov w25, w13

    add x2, x2, #4
    add x3, x3, #4
    add x20, x20, #1
    cmp x20, #64
    b.lo .Lblk_round

    ldr w0, [x19]
    eor w21, w21, w0
    str w21, [x19]
    ldr w0, [x19, #4]
    eor w22, w22, w0
    str w22, [x19, #4]
    ldr w0, [x19, #8]
    eor w23, w23, w0
    str w23, [x19, #8]
    ldr w0, [x19, #12]
    eor w24, w24, w0
    str w24, [x19, #12]
    ldr w0, [x19, #16]
    eor w25, w25, w0
    str w25, [x19, #16]
    ldr w0, [x19, #20]
    eor w26, w26, w0
    str w26, [x19, #20]
    ldr w0, [x19, #24]
    eor w27, w27, w0
    str w27, [x19, #24]
    ldr w0, [x19, #28]
    eor w28, w28, w0
    str w28, [x19, #28]

    ldp x27, x28, [sp, #352]
    ldp x25, x26, [sp, #336]
    ldp x23, x24, [sp, #320]
    ldp x21, x22, [sp, #304]
    ldp x19, x20, [sp, #288]
    add sp, sp, #384
    ret

// 流式更新 SM3 上下文：累计总字节数并把输入数据填入缓冲区。
// 缓冲区满 64 字节时立即调用压缩函数；大块输入直接按 64 字节循环压缩。
.globl _sm3_update
.p2align 2
_sm3_update:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    str x23, [sp, #32]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    ldr x0, [x19, #32]
    add x0, x0, x21
    str x0, [x19, #32]
    ldr w22, [x19, #104]
    cbz w22, .Lup_blocks
    mov w23, #64
    sub w23, w23, w22
    cmp x21, x23
    b.hs .Lup_fillblk
    add x0, x19, #40
    add x0, x0, x22
    mov x1, x20
    mov x2, x21
    bl _memcpy
    add w22, w22, w21
    str w22, [x19, #104]
    b .Lup_ret

.Lup_fillblk:
    add x0, x19, #40
    add x0, x0, x22
    mov x1, x20
    mov x2, x23
    bl _memcpy
    add x20, x20, x23
    sub x21, x21, x23
    mov x0, x19
    add x1, x19, #40
    bl _sm3_block
    mov w22, #0
    str wzr, [x19, #104]

.Lup_blocks:
    cmp x21, #64
    b.lo .Lup_tail
    mov x0, x19
    mov x1, x20
    bl _sm3_block
    add x20, x20, #64
    sub x21, x21, #64
    b .Lup_blocks

.Lup_tail:
    cbz x21, .Lup_store
    add x0, x19, #40
    mov x1, x20
    mov x2, x21
    bl _memcpy
    mov w22, w21

.Lup_store:
    str w22, [x19, #104]

.Lup_ret:
    ldr x23, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// 完成 SM3 摘要：追加 0x80 与零填充，写入 64 位大端比特长度并压缩最后一块。
// 最后按大端输出 8 个状态字到 32 字节结果缓冲区，并安全清零整个上下文。
.globl _sm3_final
.p2align 2
_sm3_final:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    stp x21, x22, [sp, #16]
    mov x19, x1
    mov x20, x0
    ldr x21, [x20, #32]
    lsl x21, x21, #3
    ldr w22, [x20, #104]
    add x0, x20, #40
    add x0, x0, x22
    mov w1, #0x80
    strb w1, [x0]
    add w22, w22, #1
    cmp w22, #56
    b.ls .Lfin_pad
    add x0, x20, #40
    add x0, x0, x22
    mov x1, #64
    sub x1, x1, x22
    bl _secure_zero
    mov x0, x20
    add x1, x20, #40
    bl _sm3_block
    mov w22, #0

.Lfin_pad:
    add x0, x20, #40
    add x0, x0, x22
    mov x1, #56
    sub x1, x1, x22
    bl _secure_zero
    add x0, x20, #40
    add x0, x0, #56
    mov x1, x21
    bl _be64_store
    mov x0, x20
    add x1, x20, #40
    bl _sm3_block
    mov x2, #0

.Lfin_out:
    ldr w3, [x20, x2, lsl #2]
    rev w3, w3
    str w3, [x19, x2, lsl #2]
    add x2, x2, #1
    cmp x2, #8
    b.lo .Lfin_out
    mov x0, x20
    mov x1, #SM3_CTX_SIZE
    bl _secure_zero
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 一次性 SM3 摘要辅助函数。
// 在栈上分配上下文并依次执行 init、update、final，最后返回 32 字节摘要。
.globl _sm3_hash
.p2align 2
_sm3_hash:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    stp x21, x22, [sp, #16]
    sub sp, sp, #128
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x0, sp
    bl _sm3_init
    mov x0, sp
    mov x1, x20
    mov x2, x21
    bl _sm3_update
    mov x0, sp
    mov x1, x19
    bl _sm3_final
    add sp, sp, #128
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 计算 NezhaVault 约定的键值摘要 SM3(hex(key) || ":" || hex(value))。
// 函数分块把键和值的十六进制小写表示输入哈希，避免在栈上构造完整的长字符串。
.globl _sm3_kv_digest
.p2align 2
_sm3_kv_digest:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    sub sp, sp, #256
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    mov x0, sp
    bl _sm3_init
    mov x24, x20
    mov x25, x21

// 逐块把键名称字节编码为小写十六进制并送入 SM3 上下文。
// 每次最多处理 64 字节键数据，循环结束后写入分隔冒号。
.Lkv_key_loop:
    cbz x25, .Lkv_colon
    mov x26, #64
    cmp x25, x26
    csel x26, x25, x26, lo
    add x0, sp, #128
    mov x1, x24
    mov x2, x26
    bl _hex_encode
    mov x0, sp
    add x1, sp, #128
    lsl x2, x26, #1
    bl _sm3_update
    add x24, x24, x26
    sub x25, x25, x26
    b .Lkv_key_loop

.Lkv_colon:
    mov w0, #':'
    strb w0, [sp, #128]
    mov x0, sp
    add x1, sp, #128
    mov x2, #1
    bl _sm3_update
    mov x24, x22
    mov x25, x23

// 逐块把秘密值字节编码为小写十六进制并送入 SM3 上下文。
// 全部值数据处理完毕后调用 final 输出 32 字节摘要并清零临时十六进制缓冲。
.Lkv_val_loop:
    cbz x25, .Lkv_fin
    mov x26, #64
    cmp x25, x26
    csel x26, x25, x26, lo
    add x0, sp, #128
    mov x1, x24
    mov x2, x26
    bl _hex_encode
    mov x0, sp
    add x1, sp, #128
    lsl x2, x26, #1
    bl _sm3_update
    add x24, x24, x26
    sub x25, x25, x26
    b .Lkv_val_loop

.Lkv_fin:
    mov x0, sp
    mov x1, x19
    bl _sm3_final
    add x0, sp, #128
    mov x1, #128
    bl _secure_zero
    add sp, sp, #256
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 初始化 HMAC-SM3：若密钥长度超过 64 字节则先做 SM3 压缩，否则零填充到块长。
// 生成 ipad 与 opad 两个填充块，初始化内部哈希上下文并把 opad 保存到上下文偏移 128 处。
.globl _hmac_init
.p2align 2
_hmac_init:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    sub sp, sp, #128
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x0, sp
    mov x1, #64
    bl _secure_zero
    cmp x21, #64
    b.hi .Lhi_hashkey
    mov x0, sp
    mov x1, x20
    mov x2, x21
    bl _memcpy
    b .Lhi_pads

.Lhi_hashkey:
    mov x0, sp
    mov x1, x20
    mov x2, x21
    bl _sm3_hash

.Lhi_pads:
    mov x2, #0

.Lhi_padloop:
    ldrb w3, [sp, x2]
    mov w4, #0x36
    eor w4, w3, w4
    strb w4, [sp, x2]
    add x5, sp, #64
    mov w4, #0x5c
    eor w4, w3, w4
    strb w4, [x5, x2]
    add x2, x2, #1
    cmp x2, #64
    b.lo .Lhi_padloop
    mov x2, #0

.Lhi_oploop:
    add x5, sp, #64
    ldrb w3, [x5, x2]
    add x5, x19, #128
    strb w3, [x5, x2]
    add x2, x2, #1
    cmp x2, #64
    b.lo .Lhi_oploop
    mov x0, x19
    bl _sm3_init
    mov x0, x19
    mov x1, sp
    mov x2, #64
    bl _sm3_update
    mov x0, sp
    mov x1, #128
    bl _secure_zero
    add sp, sp, #128
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// HMAC 更新接口直接跳转到内部 SM3 上下文的 update 实现。
// 由于内部上下文位于结构体起始偏移 0，调用者只需传入 HMAC 上下文指针即可。
.globl _hmac_update
.p2align 2
_hmac_update:
    b _sm3_update

// 完成 HMAC-SM3：先输出内部摘要，再用 opad 构造外部哈希得到最终 32 字节 MAC。
// 结束时清零内部摘要缓冲区和整个 HMAC 上下文，避免密钥材料残留。
.globl _hmac_final
.p2align 2
_hmac_final:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    sub sp, sp, #160
    mov x19, x0
    mov x20, x1
    add x1, sp, #128
    mov x0, x19
    bl _sm3_final
    mov x0, sp
    bl _sm3_init
    mov x0, sp
    add x1, x19, #128
    mov x2, #64
    bl _sm3_update
    mov x0, sp
    add x1, sp, #128
    mov x2, #32
    bl _sm3_update
    mov x0, sp
    mov x1, x20
    bl _sm3_final
    add x0, sp, #128
    mov x1, #32
    bl _secure_zero
    mov x0, x19
    mov x1, #HMAC_CTX_SIZE
    bl _secure_zero
    add sp, sp, #160
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 一次性计算 HMAC-SM3。
// 在栈上分配 HMAC 上下文并依次执行 init、update、final，适用于连续内存输入。
.globl _hmac_hash
.p2align 2
_hmac_hash:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    sub sp, sp, #192
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    mov x0, sp
    mov x1, x20
    mov x2, x21
    bl _hmac_init
    mov x0, sp
    mov x1, x22
    mov x2, x23
    bl _hmac_update
    mov x0, sp
    mov x1, x19
    bl _hmac_final
    add sp, sp, #192
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 在栈上重新计算 HMAC 并使用常量时间比较函数校验调用者提供的 MAC。
// 无论匹配与否都会清零临时 MAC 缓冲区，防止密钥相关数据泄漏。
.globl _hmac_verify
.p2align 2
_hmac_verify:
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #80
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    add x0, sp, #48
    mov x1, x19
    mov x2, x20
    mov x3, x21
    mov x4, x22
    bl _hmac_hash
    add x0, sp, #48
    mov x1, x23
    mov x2, #32
    bl _ct_equal
    mov x24, x0
    add x0, sp, #48
    mov x1, #32
    bl _secure_zero
    mov x0, x24
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp, #0]
    add sp, sp, #80
    ldp x29, x30, [sp], #16
    ret

// 基于 HMAC-SM3 的 PBKDF2 密钥派生，输出 32 字节单块结果。
// 预先压缩 ipad 与 opad 模板块，每轮迭代只复制上下文并执行内部和外部摘要，显著降低迭代开销。
.globl _pbkdf2_sm3
.p2align 2
_pbkdf2_sm3:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    sub sp, sp, #544
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    mov x24, x5

    mov x0, sp
    mov x1, #64
    bl _secure_zero
    cmp x20, #64
    b.hi .Lpb_hashkey
    mov x0, sp
    mov x1, x19
    mov x2, x20
    bl _memcpy
    b .Lpb_mkbase

.Lpb_hashkey:
    mov x0, sp
    mov x1, x19
    mov x2, x20
    bl _sm3_hash

// 构造内部与外部基础上下文：分别压缩 ipad 与 opad 所在的完整块。
// 后续每轮只需复制这 128 字节基础上下文即可追加派生数据。
.Lpb_mkbase:

    mov x2, #0

.Lpb_ipad:
    ldrb w3, [sp, x2]
    mov w5, #0x36
    eor w4, w3, w5
    add x0, sp, #320
    strb w4, [x0, x2]
    add x2, x2, #1
    cmp x2, #64
    b.lo .Lpb_ipad
    add x0, sp, #64
    bl _sm3_init
    add x0, sp, #64
    add x1, sp, #320
    mov x2, #64
    bl _sm3_update
    mov x2, #0

.Lpb_opad:
    ldrb w3, [sp, x2]
    mov w5, #0x5c
    eor w4, w3, w5
    add x0, sp, #320
    strb w4, [x0, x2]
    add x2, x2, #1
    cmp x2, #64
    b.lo .Lpb_opad
    add x0, sp, #192
    bl _sm3_init
    add x0, sp, #192
    add x1, sp, #320
    mov x2, #64
    bl _sm3_update
    add x0, sp, #320
    mov x1, #64
    bl _secure_zero
    mov x0, sp
    mov x1, #64
    bl _secure_zero

    add x0, sp, #320
    add x1, sp, #64
    mov x2, #128
    bl _memcpy
    add x0, sp, #320
    mov x1, x21
    mov x2, x22
    bl _sm3_update
    add x0, sp, #512
    mov w1, #1
    bl _be32_store
    add x0, sp, #320
    add x1, sp, #512
    mov x2, #4
    bl _sm3_update
    add x0, sp, #320
    add x1, sp, #448
    bl _sm3_final
    add x0, sp, #320
    add x1, sp, #192
    mov x2, #128
    bl _memcpy
    add x0, sp, #320
    add x1, sp, #448
    mov x2, #32
    bl _sm3_update
    add x0, sp, #320
    add x1, sp, #448
    bl _sm3_final
    add x0, sp, #480
    add x1, sp, #448
    mov x2, #32
    bl _memcpy
    mov x25, #1
    cmp x25, x23
    b.hs .Lpb_out

// 迭代执行 PBKDF2 的 U_i = HMAC(P, U_{i-1})，并累加到 T 缓冲区。
// 内部与外部上下文分别基于预计算模板，每轮完成后把 U 与 T 逐字节异或。
.Lpb_loop:

    add x0, sp, #320
    add x1, sp, #64
    mov x2, #128
    bl _memcpy
    add x0, sp, #320
    add x1, sp, #448
    mov x2, #32
    bl _sm3_update
    add x0, sp, #320
    add x1, sp, #448
    bl _sm3_final

    add x0, sp, #320
    add x1, sp, #192
    mov x2, #128
    bl _memcpy
    add x0, sp, #320
    add x1, sp, #448
    mov x2, #32
    bl _sm3_update
    add x0, sp, #320
    add x1, sp, #448
    bl _sm3_final
    ldp x2, x3, [sp, #480]
    ldp x4, x5, [sp, #448]
    eor x2, x2, x4
    eor x3, x3, x5
    stp x2, x3, [sp, #480]
    ldp x2, x3, [sp, #496]
    ldp x4, x5, [sp, #464]
    eor x2, x2, x4
    eor x3, x3, x5
    stp x2, x3, [sp, #496]
    add x25, x25, #1
    cmp x25, x23
    b.lo .Lpb_loop

// 将最终派生的 32 字节结果复制到输出缓冲区，并清零整个栈帧中的临时密钥材料。
// 清零范围覆盖密钥块、基础上下文、工作上下文、U 与 T 缓冲区。
.Lpb_out:
    mov x0, x24
    add x1, sp, #480
    mov x2, #32
    bl _memcpy
    mov x0, sp
    mov x1, #544
    bl _secure_zero
    add sp, sp, #544
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 调用 getentropy 系统调用填充随机字节，单次最多请求 256 字节。
// 随机字节用于盐、pepper、DEK、能力密钥与各类 GCM/协议随机数。
.globl _rng_bytes
.p2align 2
_rng_bytes:
    stp x19, x20, [sp, #-32]!
    stp x21, x22, [sp, #16]
    mov x19, x0
    mov x20, x1

.Lrng_loop:
    cbz x20, .Lrng_ok
    mov x21, #256
    cmp x20, x21
    csel x21, x20, x21, lo
    mov x0, x19
    mov x1, x21
    SYS SYS_getentropy
    cmp x0, #0
    b.ne .Lrng_fail
    add x19, x19, x21
    sub x20, x20, x21
    b .Lrng_loop

.Lrng_ok:
    mov x0, #0
    b .Lrng_ret

.Lrng_fail:
    mov x0, #-1

.Lrng_ret:
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #32
    ret

.section __TEXT,__const

.align 4
_sm3_iv:
    .long 0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600
    .long 0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
