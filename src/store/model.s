// model.s -- 秘密与能力内存模型。
//
// 提供数组地址计算、查找分配、状态快照备份恢复以及秘密与能力 AAD 构造函数。

.include "sys.inc"
.include "nezha.inc"

.text

// 根据秘密索引计算其在全局秘密数组中的起始地址。
// 步长使用固定大跨距常量，便于直接通过索引偏移访问版本数组。
.globl  _secret_ptr
.p2align 2
_secret_ptr:
    ldr     x1, =SEC_STRIDE
    mul     x0, x0, x1
    adrp    x1, _g_secrets@PAGE
    add     x1, x1, _g_secrets@PAGEOFF
    add     x0, x1, x0
    ret

// 根据秘密索引与版本号定位具体版本结构指针。
// 版本号从 1 开始，内部换算为数组中从 0 开始的第 version-1 个 8192 字节槽位。
.globl  _version_ptr
.p2align 2
_version_ptr:
    ldr     x2, =SEC_STRIDE
    mul     x0, x0, x2
    adrp    x2, _g_secrets@PAGE
    add     x2, x2, _g_secrets@PAGEOFF
    add     x0, x2, x0
    add     x0, x0, #SEC_VERS
    sub     x1, x1, #1
    lsl     x1, x1, #13
    add     x0, x0, x1
    ret

// 根据能力索引计算能力记录地址。
// 每个能力记录固定占用 256 字节，通过左移 8 位即可得到字节偏移。
.globl  _cap_ptr
.p2align 2
_cap_ptr:
    lsl     x0, x0, #8
    adrp    x1, _g_caps@PAGE
    add     x1, x1, _g_caps@PAGEOFF
    add     x0, x1, x0
    ret

// 线性扫描全部秘密槽，按名称长度与字节内容查找匹配项。
// 找到时返回数组索引，未找到返回 -1，供读写与状态转换处理器统一复用。
.globl  _find_secret
.p2align 2
_find_secret:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x20, x1
    mov     x21, #0

.Lfs_loop:
    cmp     x21, #MAX_SECRETS
    b.hs    .Lfs_none
    mov     x0, x21
    bl      _secret_ptr
    mov     x22, x0
    ldr     w1, [x22, SEC_USED]
    cbz     w1, .Lfs_next
    add     x0, x22, SEC_NAME
    bl      _strlen
    cmp     x0, x20
    b.ne    .Lfs_next
    add     x0, x22, SEC_NAME
    mov     x1, x19
    mov     x2, x20
    bl      _ct_equal
    cbnz    x0, .Lfs_found

.Lfs_next:
    add     x21, x21, #1
    b       .Lfs_loop

.Lfs_found:
    mov     x0, x21
    b       .Lfs_ret

.Lfs_none:
    mov     x0, #-1

.Lfs_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 按 16 字节能力编号扫描已使用的能力记录并返回索引。
// 比较使用常量时间字节比较，未找到时返回 -1。
.globl  _find_cap
.p2align 2
_find_cap:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-48]!
    stp     x21, x22, [sp, #16]

    mov     x19, x0
    mov     x21, #0

.Lfc_loop:
    cmp     x21, #MAX_CAPS
    b.hs    .Lfc_none
    mov     x0, x21
    bl      _cap_ptr
    mov     x22, x0
    ldr     w1, [x22, CAP_USED]
    cbz     w1, .Lfc_next
    mov     x0, x22
    mov     x1, x19
    mov     x2, #16
    bl      _ct_equal
    cbnz    x0, .Lfc_found

.Lfc_next:
    add     x21, x21, #1
    b       .Lfc_loop

.Lfc_found:
    mov     x0, x21
    b       .Lfc_ret

.Lfc_none:
    mov     x0, #-1

.Lfc_ret:
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #48
    ldp     x29, x30, [sp], #16
    ret

// 寻找第一个未使用的秘密槽并将其标记为已使用。
// 没有空槽时返回 -1，调用者据此返回容量上限错误。
.globl  _alloc_secret
.p2align 2
_alloc_secret:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    mov     x19, #0

.Las_loop:
    cmp     x19, #MAX_SECRETS
    b.hs    .Las_none
    mov     x0, x19
    bl      _secret_ptr
    ldr     w1, [x0, SEC_USED]
    cbz     w1, .Las_found
    add     x19, x19, #1
    b       .Las_loop

.Las_found:
    mov     x20, x0
    ldr     x1, =SEC_STRIDE
    bl      _secure_zero
    mov     x1, #1
    str     w1, [x20, SEC_USED]
    mov     x0, x19
    b       .Las_ret

.Las_none:
    mov     x0, #-1

.Las_ret:
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 寻找空闲能力槽并初始化占用标记。
// 调用者负责随后清零该记录并写入新的能力字段与包裹密钥。
.globl  _alloc_cap
.p2align 2
_alloc_cap:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    mov     x19, #0

.Lac_loop:
    cmp     x19, #MAX_CAPS
    b.hs    .Lac_none
    mov     x0, x19
    bl      _cap_ptr
    ldr     w1, [x0, CAP_USED]
    cbz     w1, .Lac_found
    add     x19, x19, #1
    b       .Lac_loop

.Lac_found:
    mov     x20, x0
    mov     x1, #CAP_STRIDE
    bl      _secure_zero
    mov     x1, #1
    str     w1, [x20, CAP_USED]
    mov     x0, x19
    b       .Lac_ret

.Lac_none:
    mov     x0, #-1

.Lac_ret:
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 清空内存中的全部秘密记录与能力记录。
// 初始化仓库以及加载存储文件前调用，避免旧数据残留。
.globl  _state_clear
.p2align 2
_state_clear:
    stp     x29, x30, [sp, #-16]!

    adrp    x0, _g_secrets@PAGE
    add     x0, x0, _g_secrets@PAGEOFF
    ldr     x1, =4202496
    bl      _secure_zero
    adrp    x0, _g_caps@PAGE
    add     x0, x0, _g_caps@PAGEOFF
    mov     x1, #32768
    bl      _secure_zero
    adrp    x0, _g_state_backup@PAGE
    add     x0, x0, _g_state_backup@PAGEOFF
    ldr     x1, =4235264
    bl      _secure_zero

    ldp     x29, x30, [sp], #16
    ret

// 把秘密数组与能力数组完整复制到备份区域，用于请求级事务快照。
// 若后续审计失败或存储暂存失败，可通过恢复快照回滚本次内存修改。
.globl  _state_backup
.p2align 2
_state_backup:
    stp     x29, x30, [sp, #-16]!

    adrp    x0, _g_state_backup@PAGE
    add     x0, x0, _g_state_backup@PAGEOFF
    adrp    x1, _g_secrets@PAGE
    add     x1, x1, _g_secrets@PAGEOFF
    ldr     x2, =4202496
    bl      _memcpy
    adrp    x0, _g_state_backup@PAGE
    add     x0, x0, _g_state_backup@PAGEOFF
    add     x0, x0, #4202496
    adrp    x1, _g_caps@PAGE
    add     x1, x1, _g_caps@PAGEOFF
    mov     x2, #32768
    bl      _memcpy

    ldp     x29, x30, [sp], #16
    ret

// 从备份区域恢复秘密与能力数组。
// 该函数只恢复内存状态，不处理临时文件删除与错误返回。
.globl  _state_restore
.p2align 2
_state_restore:
    stp     x29, x30, [sp, #-16]!

    adrp    x0, _g_secrets@PAGE
    add     x0, x0, _g_secrets@PAGEOFF
    adrp    x1, _g_state_backup@PAGE
    add     x1, x1, _g_state_backup@PAGEOFF
    ldr     x2, =4202496
    bl      _memcpy
    adrp    x0, _g_caps@PAGE
    add     x0, x0, _g_caps@PAGEOFF
    adrp    x1, _g_state_backup@PAGE
    add     x1, x1, _g_state_backup@PAGEOFF
    add     x1, x1, #4202496
    mov     x2, #32768
    bl      _memcpy

    ldp     x29, x30, [sp], #16
    ret

// 为秘密值或包裹 DEK 构造带上下文的 AAD 字节串。
// 格式为标签字节、名称字节、零分隔符、4 字节大端版本号和 8 字节大端创建时间，
// 返回总长度。
.globl  _build_aad_secret
.p2align 2
_build_aad_secret:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    mov     x25, x6
    mov     x0, x19
    mov     x1, x20
    mov     x2, x21
    bl      _memcpy
    add     x26, x19, x21
    mov     x0, x26
    mov     x1, x22
    mov     x2, x23
    bl      _memcpy
    add     x26, x26, x23
    strb    wzr, [x26]
    add     x26, x26, #1
    mov     x0, x26
    mov     w1, w24
    bl      _be32_store
    add     x26, x26, #4
    mov     x0, x26
    mov     x1, x25
    bl      _be64_store
    add     x26, x26, #8
    sub     x0, x26, x19

    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 为能力密钥包裹构造 AAD：固定标签前缀、16 字节能力编号与开发者标识字节依次拼接。
// 返回构造后的字节长度，供 AES-GCM 加解密能力密钥时绑定上下文。
.globl  _build_aad_cap
.p2align 2
_build_aad_cap:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x0, x19
    adrp    x1, _s_capwrap@PAGE
    add     x1, x1, _s_capwrap@PAGEOFF
    mov     x2, #LEN_CAPWRAP
    bl      _memcpy
    add     x23, x19, #LEN_CAPWRAP
    mov     x0, x23
    mov     x1, x20
    mov     x2, #16
    bl      _memcpy
    add     x23, x23, #16
    mov     x0, x23
    mov     x1, x21
    mov     x2, x22
    bl      _memcpy
    add     x23, x23, x22
    sub     x0, x23, x19

    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret
