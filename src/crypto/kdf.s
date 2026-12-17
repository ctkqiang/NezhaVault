// kdf.s -- HMAC-SM3、PBKDF2 与随机字节封装。
//
// 提供消息认证、常量时间校验、口令派生以及 getentropy 随机数封装。

.include "sys.inc"
.include "nezha.inc"

.text

// 初始化 HMAC-SM3：若密钥长度超过 64 字节则先做 SM3 压缩，否则零填充到块长。
// 生成 ipad 与 opad 两个填充块，初始化内部哈希上下文并把 opad 保存到上下文偏移 128
// 处。
.globl  _hmac_init
.p2align 2
_hmac_init:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]
    sub     sp, sp, #128

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x0, sp
    mov     x1, #64
    bl      _secure_zero
    cmp     x21, #64
    b.hi    .Lhi_hashkey
    mov     x0, sp
    mov     x1, x20
    mov     x2, x21
    bl      _memcpy
    b       .Lhi_pads

.Lhi_hashkey:
    mov     x0, sp
    mov     x1, x20
    mov     x2, x21
    bl      _sm3_hash

.Lhi_pads:
    mov     x2, #0

.Lhi_padloop:
    ldrb    w3, [sp, x2]
    mov     w4, #0x36
    eor     w4, w3, w4
    strb    w4, [sp, x2]
    add     x5, sp, #64
    mov     w4, #0x5c
    eor     w4, w3, w4
    strb    w4, [x5, x2]
    add     x2, x2, #1
    cmp     x2, #64
    b.lo    .Lhi_padloop
    mov     x2, #0

.Lhi_oploop:
    add     x5, sp, #64
    ldrb    w3, [x5, x2]
    add     x5, x19, #128
    strb    w3, [x5, x2]
    add     x2, x2, #1
    cmp     x2, #64
    b.lo    .Lhi_oploop
    mov     x0, x19
    bl      _sm3_init
    mov     x0, x19
    mov     x1, sp
    mov     x2, #64
    bl      _sm3_update
    mov     x0, sp
    mov     x1, #128
    bl      _secure_zero

    add     sp, sp, #128
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// HMAC 更新接口直接跳转到内部 SM3 上下文的 update 实现。
// 由于内部上下文位于结构体起始偏移 0，调用者只需传入 HMAC 上下文指针即可。
.globl  _hmac_update
.p2align 2
_hmac_update:
    b       _sm3_update

// 完成 HMAC-SM3：先输出内部摘要，再用 opad 构造外部哈希得到最终 32 字节 MAC。
// 结束时清零内部摘要缓冲区和整个 HMAC 上下文，避免密钥材料残留。
.globl  _hmac_final
.p2align 2
_hmac_final:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!
    sub     sp, sp, #160

    mov     x19, x0
    mov     x20, x1
    add     x1, sp, #128
    mov     x0, x19
    bl      _sm3_final
    mov     x0, sp
    bl      _sm3_init
    mov     x0, sp
    add     x1, x19, #128
    mov     x2, #64
    bl      _sm3_update
    mov     x0, sp
    add     x1, sp, #128
    mov     x2, #32
    bl      _sm3_update
    mov     x0, sp
    mov     x1, x20
    bl      _sm3_final
    add     x0, sp, #128
    mov     x1, #32
    bl      _secure_zero
    mov     x0, x19
    mov     x1, #HMAC_CTX_SIZE
    bl      _secure_zero

    add     sp, sp, #160
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 一次性计算 HMAC-SM3。
// 在栈上分配 HMAC 上下文并依次执行 init、update、final，适用于连续内存输入。
.globl  _hmac_hash
.p2align 2
_hmac_hash:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    sub     sp, sp, #192

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x0, sp
    mov     x1, x20
    mov     x2, x21
    bl      _hmac_init
    mov     x0, sp
    mov     x1, x22
    mov     x2, x23
    bl      _hmac_update
    mov     x0, sp
    mov     x1, x19
    bl      _hmac_final

    add     sp, sp, #192
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 在栈上重新计算 HMAC 并使用常量时间比较函数校验调用者提供的 MAC。
// 无论匹配与否都会清零临时 MAC 缓冲区，防止密钥相关数据泄漏。
.globl  _hmac_verify
.p2align 2
_hmac_verify:
    stp     x29, x30, [sp, #-16]!
    sub     sp, sp, #80
    stp     x19, x20, [sp, #0]
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    add     x0, sp, #48
    mov     x1, x19
    mov     x2, x20
    mov     x3, x21
    mov     x4, x22
    bl      _hmac_hash
    add     x0, sp, #48
    mov     x1, x23
    mov     x2, #32
    bl      _ct_equal
    mov     x24, x0
    add     x0, sp, #48
    mov     x1, #32
    bl      _secure_zero
    mov     x0, x24

    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp, #0]
    add     sp, sp, #80
    ldp     x29, x30, [sp], #16
    ret

// 基于 HMAC-SM3 的 PBKDF2 密钥派生，输出 32 字节单块结果。
// 预先压缩 ipad 与 opad 模板块，每轮迭代只复制上下文并执行内部和外部摘要，
// 显著降低迭代开销。
.globl  _pbkdf2_sm3
.p2align 2
_pbkdf2_sm3:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #544

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    cbnz    x23, .Lpb_iter_ok
    mov     x0, x24
    mov     x1, #32
    bl      _secure_zero
    b       .Lpb_exit

.Lpb_iter_ok:

    mov     x0, sp
    mov     x1, #64
    bl      _secure_zero
    cmp     x20, #64
    b.hi    .Lpb_hashkey
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      _memcpy
    b       .Lpb_mkbase

.Lpb_hashkey:
    mov     x0, sp
    mov     x1, x19
    mov     x2, x20
    bl      _sm3_hash

// 构造内部与外部基础上下文：分别压缩 ipad 与 opad 所在的完整块。
// 后续每轮只需复制这 128 字节基础上下文即可追加派生数据。

.Lpb_mkbase:

    mov     x2, #0

.Lpb_ipad:
    ldrb    w3, [sp, x2]
    mov     w5, #0x36
    eor     w4, w3, w5
    add     x0, sp, #320
    strb    w4, [x0, x2]
    add     x2, x2, #1
    cmp     x2, #64
    b.lo    .Lpb_ipad
    add     x0, sp, #64
    bl      _sm3_init
    add     x0, sp, #64
    add     x1, sp, #320
    mov     x2, #64
    bl      _sm3_update
    mov     x2, #0

.Lpb_opad:
    ldrb    w3, [sp, x2]
    mov     w5, #0x5c
    eor     w4, w3, w5
    add     x0, sp, #320
    strb    w4, [x0, x2]
    add     x2, x2, #1
    cmp     x2, #64
    b.lo    .Lpb_opad
    add     x0, sp, #192
    bl      _sm3_init
    add     x0, sp, #192
    add     x1, sp, #320
    mov     x2, #64
    bl      _sm3_update
    add     x0, sp, #320
    mov     x1, #64
    bl      _secure_zero
    mov     x0, sp
    mov     x1, #64
    bl      _secure_zero

    add     x0, sp, #320
    add     x1, sp, #64
    mov     x2, #128
    bl      _memcpy
    add     x0, sp, #320
    mov     x1, x21
    mov     x2, x22
    bl      _sm3_update
    add     x0, sp, #512
    mov     w1, #1
    bl      _be32_store
    add     x0, sp, #320
    add     x1, sp, #512
    mov     x2, #4
    bl      _sm3_update
    add     x0, sp, #320
    add     x1, sp, #448
    bl      _sm3_final
    add     x0, sp, #320
    add     x1, sp, #192
    mov     x2, #128
    bl      _memcpy
    add     x0, sp, #320
    add     x1, sp, #448
    mov     x2, #32
    bl      _sm3_update
    add     x0, sp, #320
    add     x1, sp, #448
    bl      _sm3_final
    add     x0, sp, #480
    add     x1, sp, #448
    mov     x2, #32
    bl      _memcpy
    mov     x25, #1
    cmp     x25, x23
    b.hs    .Lpb_out

// 迭代执行 PBKDF2 的 U_i = HMAC(P, U_{i-1})，并累加到 T 缓冲区。
// 内部与外部上下文分别基于预计算模板，每轮完成后把 U 与 T 逐字节异或。

.Lpb_loop:

    add     x0, sp, #320
    add     x1, sp, #64
    mov     x2, #128
    bl      _memcpy
    add     x0, sp, #320
    add     x1, sp, #448
    mov     x2, #32
    bl      _sm3_update
    add     x0, sp, #320
    add     x1, sp, #448
    bl      _sm3_final

    add     x0, sp, #320
    add     x1, sp, #192
    mov     x2, #128
    bl      _memcpy
    add     x0, sp, #320
    add     x1, sp, #448
    mov     x2, #32
    bl      _sm3_update
    add     x0, sp, #320
    add     x1, sp, #448
    bl      _sm3_final
    ldp     x2, x3, [sp, #480]
    ldp     x4, x5, [sp, #448]
    eor     x2, x2, x4
    eor     x3, x3, x5
    stp     x2, x3, [sp, #480]
    ldp     x2, x3, [sp, #496]
    ldp     x4, x5, [sp, #464]
    eor     x2, x2, x4
    eor     x3, x3, x5
    stp     x2, x3, [sp, #496]
    add     x25, x25, #1
    cmp     x25, x23
    b.lo    .Lpb_loop

// 将最终派生的 32 字节结果复制到输出缓冲区，并清零整个栈帧中的临时密钥材料。
// 清零范围覆盖密钥块、基础上下文、工作上下文、U 与 T 缓冲区。

.Lpb_out:
    mov     x0, x24
    add     x1, sp, #480
    mov     x2, #32
    bl      _memcpy

.Lpb_exit:
    mov     x0, sp
    mov     x1, #544
    bl      _secure_zero

    add     sp, sp, #544
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 调用 getentropy 系统调用填充随机字节，单次最多请求 256 字节。
// 随机字节用于盐、pepper、DEK、能力密钥与各类 GCM/协议随机数。
.globl  _rng_bytes
.p2align 2
_rng_bytes:
    stp     x19, x20, [sp, #-32]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x20, x1

.Lrng_loop:
    cbz     x20, .Lrng_ok
    mov     x21, #256
    cmp     x20, x21
    csel    x21, x20, x21, lo
    mov     x0, x19
    mov     x1, x21
    SYS     SYS_getentropy
    cmp     x0, #0
    b.ne    .Lrng_fail
    add     x19, x19, x21
    sub     x20, x20, x21
    b       .Lrng_loop

.Lrng_ok:
    mov     x0, #0
    b       .Lrng_ret

.Lrng_fail:
    mov     x0, #-1

.Lrng_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #32
    ret
