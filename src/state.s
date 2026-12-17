// 秘密与能力内存模型、行缓冲构造以及 store.nezha 文本序列化模块。
// 该模块负责在固定容量数组中定位和分配记录，构造密码学 AAD，并把完整状态写入临时存储文件。

.include "nezha.inc"

.section __TEXT,__text

// 根据秘密索引计算其在全局秘密数组中的起始地址。
// 步长使用固定大跨距常量，便于直接通过索引偏移访问版本数组。
.globl _secret_ptr
.p2align 2
_secret_ptr:
    ldr x1, =SEC_STRIDE
    mul x0, x0, x1
    adrp x1, _g_secrets@PAGE
    add x1, x1, _g_secrets@PAGEOFF
    add x0, x1, x0
    ret

// 根据秘密索引与版本号定位具体版本结构指针。
// 版本号从 1 开始，内部换算为数组中从 0 开始的第 version-1 个 8192 字节槽位。
.globl _version_ptr
.p2align 2
_version_ptr:
    ldr x2, =SEC_STRIDE
    mul x0, x0, x2
    adrp x2, _g_secrets@PAGE
    add x2, x2, _g_secrets@PAGEOFF
    add x0, x2, x0
    add x0, x0, #SEC_VERS
    sub x1, x1, #1
    lsl x1, x1, #13
    add x0, x0, x1
    ret

// 根据能力索引计算能力记录地址。
// 每个能力记录固定占用 256 字节，通过左移 8 位即可得到字节偏移。
.globl _cap_ptr
.p2align 2
_cap_ptr:
    lsl x0, x0, #8
    adrp x1, _g_caps@PAGE
    add x1, x1, _g_caps@PAGEOFF
    add x0, x1, x0
    ret

// 线性扫描全部秘密槽，按名称长度与字节内容查找匹配项。
// 找到时返回数组索引，未找到返回 -1，供读写与状态转换处理器统一复用。
.globl _find_secret
.p2align 2
_find_secret:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    mov x19, x0
    mov x20, x1
    mov x21, #0

.Lfs_loop:
    cmp x21, #MAX_SECRETS
    b.hs .Lfs_none
    mov x0, x21
    bl _secret_ptr
    mov x22, x0
    ldr w1, [x22, SEC_USED]
    cbz w1, .Lfs_next
    add x0, x22, SEC_NAME
    bl _strlen
    cmp x0, x20
    b.ne .Lfs_next
    add x0, x22, SEC_NAME
    mov x1, x19
    mov x2, x20
    bl _ct_equal
    cbnz x0, .Lfs_found

.Lfs_next:
    add x21, x21, #1
    b .Lfs_loop

.Lfs_found:
    mov x0, x21
    b .Lfs_ret

.Lfs_none:
    mov x0, #-1

.Lfs_ret:
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// 按 16 字节能力编号扫描已使用的能力记录并返回索引。
// 比较使用常量时间字节比较，未找到时返回 -1。
.globl _find_cap
.p2align 2
_find_cap:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    mov x19, x0
    mov x21, #0

.Lfc_loop:
    cmp x21, #MAX_CAPS
    b.hs .Lfc_none
    mov x0, x21
    bl _cap_ptr
    mov x22, x0
    ldr w1, [x22, CAP_USED]
    cbz w1, .Lfc_next
    mov x0, x22
    mov x1, x19
    mov x2, #16
    bl _ct_equal
    cbnz x0, .Lfc_found

.Lfc_next:
    add x21, x21, #1
    b .Lfc_loop

.Lfc_found:
    mov x0, x21
    b .Lfc_ret

.Lfc_none:
    mov x0, #-1

.Lfc_ret:
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// 寻找第一个未使用的秘密槽并将其标记为已使用。
// 没有空槽时返回 -1，调用者据此返回容量上限错误。
.globl _alloc_secret
.p2align 2
_alloc_secret:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, #0

.Las_loop:
    cmp x19, #MAX_SECRETS
    b.hs .Las_none
    mov x0, x19
    bl _secret_ptr
    ldr w1, [x0, SEC_USED]
    cbz w1, .Las_found
    add x19, x19, #1
    b .Las_loop

.Las_found:
    mov x1, #1
    str w1, [x0, SEC_USED]
    mov x0, x19
    b .Las_ret

.Las_none:
    mov x0, #-1

.Las_ret:
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 寻找空闲能力槽并初始化占用标记。
// 调用者负责随后清零该记录并写入新的能力字段与包裹密钥。
.globl _alloc_cap
.p2align 2
_alloc_cap:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, #0

.Lac_loop:
    cmp x19, #MAX_CAPS
    b.hs .Lac_none
    mov x0, x19
    bl _cap_ptr
    ldr w1, [x0, CAP_USED]
    cbz w1, .Lac_found
    add x19, x19, #1
    b .Lac_loop

.Lac_found:
    mov x1, #1
    str w1, [x0, CAP_USED]
    mov x0, x19
    b .Lac_ret

.Lac_none:
    mov x0, #-1

.Lac_ret:
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 清空内存中的全部秘密记录与能力记录。
// 初始化仓库以及加载存储文件前调用，避免旧数据残留。
.globl _state_clear
.p2align 2
_state_clear:
    stp x29, x30, [sp, #-16]!
    adrp x0, _g_secrets@PAGE
    add x0, x0, _g_secrets@PAGEOFF
    ldr x1, =4202496
    bl _secure_zero
    adrp x0, _g_caps@PAGE
    add x0, x0, _g_caps@PAGEOFF
    mov x1, #32768
    bl _secure_zero
    ldp x29, x30, [sp], #16
    ret

// 把秘密数组与能力数组完整复制到备份区域，用于请求级事务快照。
// 若后续审计失败或存储暂存失败，可通过恢复快照回滚本次内存修改。
.globl _state_backup
.p2align 2
_state_backup:
    stp x29, x30, [sp, #-16]!
    adrp x0, _g_state_backup@PAGE
    add x0, x0, _g_state_backup@PAGEOFF
    adrp x1, _g_secrets@PAGE
    add x1, x1, _g_secrets@PAGEOFF
    ldr x2, =4202496
    bl _memcpy
    adrp x0, _g_state_backup@PAGE
    add x0, x0, _g_state_backup@PAGEOFF
    add x0, x0, #4202496
    adrp x1, _g_caps@PAGE
    add x1, x1, _g_caps@PAGEOFF
    mov x2, #32768
    bl _memcpy
    ldp x29, x30, [sp], #16
    ret

// 从备份区域恢复秘密与能力数组。
// 该函数只恢复内存状态，不处理临时文件删除与错误返回。
.globl _state_restore
.p2align 2
_state_restore:
    stp x29, x30, [sp, #-16]!
    adrp x0, _g_secrets@PAGE
    add x0, x0, _g_secrets@PAGEOFF
    adrp x1, _g_state_backup@PAGE
    add x1, x1, _g_state_backup@PAGEOFF
    ldr x2, =4202496
    bl _memcpy
    adrp x0, _g_caps@PAGE
    add x0, x0, _g_caps@PAGEOFF
    adrp x1, _g_state_backup@PAGE
    add x1, x1, _g_state_backup@PAGEOFF
    add x1, x1, #4202496
    mov x2, #32768
    bl _memcpy
    ldp x29, x30, [sp], #16
    ret

// 为秘密值或包裹 DEK 构造带上下文的 AAD 字节串。
// 格式为标签字节、名称字节、零分隔符、4 字节大端版本号和 8 字节大端创建时间，返回总长度。
.globl _build_aad_secret
.p2align 2
_build_aad_secret:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    mov x24, x5
    mov x25, x6
    mov x0, x19
    mov x1, x20
    mov x2, x21
    bl _memcpy
    add x26, x19, x21
    mov x0, x26
    mov x1, x22
    mov x2, x23
    bl _memcpy
    add x26, x26, x23
    strb wzr, [x26]
    add x26, x26, #1
    mov x0, x26
    mov w1, w24
    bl _be32_store
    add x26, x26, #4
    mov x0, x26
    mov x1, x25
    bl _be64_store
    add x26, x26, #8
    sub x0, x26, x19
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 为能力密钥包裹构造 AAD：固定标签前缀、16 字节能力编号与开发者标识字节依次拼接。
// 返回构造后的字节长度，供 AES-GCM 加解密能力密钥时绑定上下文。
.globl _build_aad_cap
.p2align 2
_build_aad_cap:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x0, x19
    adrp x1, _s_capwrap@PAGE
    add x1, x1, _s_capwrap@PAGEOFF
    mov x2, #LEN_CAPWRAP
    bl _memcpy
    add x23, x19, #LEN_CAPWRAP
    mov x0, x23
    mov x1, x20
    mov x2, #16
    bl _memcpy
    add x23, x23, #16
    mov x0, x23
    mov x1, x21
    mov x2, x22
    bl _memcpy
    add x23, x23, x22
    sub x0, x23, x19
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 重置全局行缓冲区长度计数器。
// 随后所有行追加函数都会从缓冲区起始位置开始构造下一行 key=value 文本。
.globl _line_reset
.p2align 2
_line_reset:
    adrp x0, _g_line_len@PAGE
    add x0, x0, _g_line_len@PAGEOFF
    str xzr, [x0]
    ret

// 把任意字节片段追加到全局行缓冲区并推进长度计数。
// 调用者保证单行长度不超过缓冲区容量；该函数不进行额外边界检查。
.globl _line_add
.p2align 2
_line_add:
    adrp x2, _g_line_len@PAGE
    add x2, x2, _g_line_len@PAGEOFF
    ldr x2, [x2]
    adrp x3, _g_linebuf@PAGE
    add x3, x3, _g_linebuf@PAGEOFF
    add x3, x3, x2
    mov x4, x1

.Lla_loop:
    cbz x4, .Lla_done
    ldrb w5, [x0], #1
    strb w5, [x3], #1
    sub x4, x4, #1
    b .Lla_loop

.Lla_done:
    add x2, x2, x1
    adrp x0, _g_line_len@PAGE
    add x0, x0, _g_line_len@PAGEOFF
    str x2, [x0]
    ret

// 向行缓冲区追加单个字节。
// 主要用于换行符、等号及其他单字节分隔符的序列化。
.globl _line_add_c
.p2align 2
_line_add_c:
    adrp x1, _g_line_len@PAGE
    add x1, x1, _g_line_len@PAGEOFF
    ldr x2, [x1]
    adrp x3, _g_linebuf@PAGE
    add x3, x3, _g_linebuf@PAGEOFF
    strb w0, [x3, x2]
    add x2, x2, #1
    str x2, [x1]
    ret

// 把 64 位无符号整数转换为十进制文本并追加到行缓冲区。
// 内部先定位当前行尾，调用十进制转换函数后更新总长度。
.globl _line_add_dec
.p2align 2
_line_add_dec:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, x0
    adrp x0, _g_line_len@PAGE
    add x0, x0, _g_line_len@PAGEOFF
    ldr x20, [x0]
    adrp x1, _g_linebuf@PAGE
    add x1, x1, _g_linebuf@PAGEOFF
    add x0, x1, x20
    mov x1, x19
    bl _u64_to_dec
    add x20, x20, x0
    adrp x1, _g_line_len@PAGE
    add x1, x1, _g_line_len@PAGEOFF
    str x20, [x1]
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 把二进制字节编码为小写十六进制并追加到行缓冲区。
// 长度计数按输入字节数的两倍增加。
.globl _line_add_hex
.p2align 2
_line_add_hex:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    stp x21, x22, [sp, #16]
    mov x19, x0
    mov x20, x1
    adrp x0, _g_line_len@PAGE
    add x0, x0, _g_line_len@PAGEOFF
    ldr x21, [x0]
    adrp x1, _g_linebuf@PAGE
    add x1, x1, _g_linebuf@PAGEOFF
    add x0, x1, x21
    mov x1, x19
    mov x2, x20
    bl _hex_encode
    lsl x20, x20, #1
    add x21, x21, x20
    adrp x0, _g_line_len@PAGE
    add x0, x0, _g_line_len@PAGEOFF
    str x21, [x0]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 把 32 位整数转换为 4 字节大端表示，再编码为 8 位十六进制追加到行缓冲区。
// 主要用于权限位等固定宽度数值字段的序列化。
.globl _line_add_hex32
.p2align 2
_line_add_hex32:
    stp x29, x30, [sp, #-16]!
    sub sp, sp, #16
    rev w2, w0
    str w2, [sp]
    add x0, sp, #4
    mov x1, sp
    mov x2, #4
    bl _hex_encode
    add x0, sp, #4
    mov x1, #8
    bl _line_add
    add sp, sp, #16
    ldp x29, x30, [sp], #16
    ret

// 向当前行追加换行符。
// 完成一行 key=value 记录后调用，随后可由行输出函数写入文件并更新摘要。
.globl _line_nl
.p2align 2
_line_nl:
    stp x29, x30, [sp, #-16]!
    mov w0, #'\n'
    bl _line_add_c
    ldp x29, x30, [sp], #16
    ret

// 把当前行缓冲区写入文件描述符，并在提供 HMAC 上下文时同步更新摘要。
// 写入成功后返回 0，写入失败返回负 errno；meta.mac 行通过传入空上下文跳过摘要更新。
.globl _line_emit
.p2align 2
_line_emit:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    mov x19, x0
    mov x20, x1
    adrp x0, _g_line_len@PAGE
    add x0, x0, _g_line_len@PAGEOFF
    ldr x21, [x0]
    mov x0, x19
    adrp x1, _g_linebuf@PAGE
    add x1, x1, _g_linebuf@PAGEOFF
    mov x2, x21
    bl _write_all
    cbnz x0, .Lle_ret
    cbz x20, .Lle_ok
    mov x0, x20
    adrp x1, _g_linebuf@PAGE
    add x1, x1, _g_linebuf@PAGEOFF
    mov x2, x21
    bl _hmac_update

.Lle_ok:
    mov x0, #0

.Lle_ret:
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// 把版本状态数值映射为文本字符串并返回指针与长度。
// 用于序列化状态字段以及构造协议响应内容。
.globl _state_str
.p2align 2
_state_str:
    cmp w0, #ST_ACTIVE
    b.eq .Lst_act
    cmp w0, #ST_DEPRECATED
    b.eq .Lst_dep
    cmp w0, #ST_REVOKED
    b.eq .Lst_rev
    adrp x0, _s_destroyed@PAGE
    add x0, x0, _s_destroyed@PAGEOFF
    mov x1, #LEN_DESTROYED
    ret

.Lst_act:
    adrp x0, _s_active@PAGE
    add x0, x0, _s_active@PAGEOFF
    mov x1, #LEN_ACTIVE
    ret

.Lst_dep:
    adrp x0, _s_deprecated@PAGE
    add x0, x0, _s_deprecated@PAGEOFF
    mov x1, #LEN_DEPRECATED
    ret

.Lst_rev:
    adrp x0, _s_revoked@PAGE
    add x0, x0, _s_revoked@PAGEOFF
    mov x1, #LEN_REVOKED
    ret

// 把能力类型数值映射为 dev 或 admin 文本。
// 返回的字符串指针与长度可直接交给行构造器或 TLV 输出函数。
.globl _kind_str
.p2align 2
_kind_str:
    cmp w0, #CAP_KIND_ADMIN
    b.eq .Lks_admin
    adrp x0, _s_dev@PAGE
    add x0, x0, _s_dev@PAGEOFF
    mov x1, #LEN_DEV
    ret

.Lks_admin:
    adrp x0, _s_admin@PAGE
    add x0, x0, _s_admin@PAGEOFF
    mov x1, #LEN_ADMIN
    ret

// 把能力状态数值映射为 active 或 revoked 文本。
// 该文本用于能力记录序列化与持久化恢复。
.globl _cap_state_str
.p2align 2
_cap_state_str:
    cmp w0, #CAP_ST_REVOKED
    b.eq .Lcs_rev
    adrp x0, _s_active@PAGE
    add x0, x0, _s_active@PAGEOFF
    mov x1, #LEN_ACTIVE
    ret

.Lcs_rev:
    adrp x0, _s_revoked@PAGE
    add x0, x0, _s_revoked@PAGEOFF
    mov x1, #LEN_REVOKED
    ret

// 构造秘密字段键前缀 secret.<name>.v<version><field>。
// 先重置行缓冲，再依次追加固定前缀、名称、版本号与字段名，供调用者继续追加值。
.globl _store_prefix_secret
.p2align 2
_store_prefix_secret:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, x0
    mov x20, x1
    mov w21, w2
    mov x22, x3
    mov x23, x4
    bl _line_reset
    adrp x1, s_c_secret@PAGE
    add x1, x1, s_c_secret@PAGEOFF
    mov x0, x1
    mov x1, #7
    bl _line_add
    mov x0, x19
    mov x1, x20
    bl _line_add
    adrp x1, s_c_dotv@PAGE
    add x1, x1, s_c_dotv@PAGEOFF
    mov x0, x1
    mov x1, #2
    bl _line_add
    mov x0, x21
    bl _line_add_dec
    mov x0, x22
    mov x1, x23
    bl _line_add
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 构造能力字段键前缀 cap.<cap_id><field>。
// 能力编号从记录结构体中直接读取 16 字节 ASCII 十六进制文本。
.globl _store_prefix_cap
.p2align 2
_store_prefix_cap:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    bl _line_reset
    adrp x1, s_c_cap@PAGE
    add x1, x1, s_c_cap@PAGEOFF
    mov x0, x1
    mov x1, #4
    bl _line_add
    add x0, x19, CAP_ID
    mov x1, #16
    bl _line_add
    mov x0, x20
    mov x1, x21
    bl _line_add
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret

// 把源路径与后缀拼接为新的以 NUL 结尾路径，并检查长度不超过 500 字节。
// 成功返回 0，长度超限返回 -1，用于生成临时存储与审计文件路径。
.globl _path_with_suffix
.p2align 2
_path_with_suffix:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x0, x20
    bl _strlen
    mov x23, x0
    cmp x23, #500
    b.hi .Lps_bad
    mov x0, x19
    mov x1, x20
    mov x2, x23
    bl _memcpy
    add x0, x19, x23
    mov x1, x21
    mov x2, x22
    bl _memcpy
    add x0, x19, x23
    add x0, x0, x22
    strb wzr, [x0]
    mov x0, #0
    b .Lps_ret

.Lps_bad:
    mov x0, #-1

.Lps_ret:
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 根据全局存储路径生成临时文件路径和审计日志路径。
// 临时路径追加 .tmp，审计路径追加 .audit，供序列化与审计模块直接使用。
.globl _build_store_paths
.p2align 2
_build_store_paths:
    stp x29, x30, [sp, #-16]!
    adrp x0, _g_tmp_path@PAGE
    add x0, x0, _g_tmp_path@PAGEOFF
    adrp x1, _g_store_path@PAGE
    add x1, x1, _g_store_path@PAGEOFF
    adrp x2, s_suffix_tmp@PAGE
    add x2, x2, s_suffix_tmp@PAGEOFF
    mov x3, #4
    bl _path_with_suffix
    adrp x0, _g_audit_path@PAGE
    add x0, x0, _g_audit_path@PAGEOFF
    adrp x1, _g_store_path@PAGE
    add x1, x1, _g_store_path@PAGEOFF
    adrp x2, s_suffix_audit@PAGE
    add x2, x2, s_suffix_audit@PAGEOFF
    mov x3, #6
    bl _path_with_suffix
    ldp x29, x30, [sp], #16
    ret

// 格式化并写出一个普通 key=value 文本行。
// 先拼接键、值与换行符，再调用行输出函数写入并更新全文件校验上下文。
_store_kv_raw:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    mov x24, x5
    bl _line_reset
    mov x0, x21
    mov x1, x22
    bl _line_add
    mov x0, x23
    mov x1, x24
    bl _line_add
    bl _line_nl
    mov x0, x19
    mov x1, x20
    bl _line_emit
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 格式化并写出一个十六进制值字段行。
// 把二进制字段编码为小写十六进制后追加，再写入文件并更新 HMAC。
_store_kv_hex:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    mov x24, x5
    bl _line_reset
    mov x0, x21
    mov x1, x22
    bl _line_add
    mov x0, x23
    mov x1, x24
    bl _line_add_hex
    bl _line_nl
    mov x0, x19
    mov x1, x20
    bl _line_emit
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 格式化并写出一个十进制数值字段行。
// 支持迭代次数与时间戳等整数配置字段的序列化。
_store_kv_dec:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4
    bl _line_reset
    mov x0, x21
    mov x1, x22
    bl _line_add
    mov x0, x23
    bl _line_add_dec
    bl _line_nl
    mov x0, x19
    mov x1, x20
    bl _line_emit
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

// 把当前内存状态完整序列化为临时 store.nezha.tmp 文件。
// 函数依次写头部、全部秘密版本、全部能力记录和最终 meta.mac 密封行，对临时文件执行 fsync 后关闭。
.globl _store_stage
.p2align 2
_store_stage:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-96]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    sub sp, sp, #224
    bl _build_store_paths
    adrp x0, _g_tmp_path@PAGE
    add x0, x0, _g_tmp_path@PAGEOFF
    mov x1, #(O_WRONLY|O_CREAT|O_TRUNC)
    mov x2, #0600
    SYS SYS_open
    cmp x0, #0
    b.lt .Lss_ret_early
    mov x19, x0
    mov x0, sp
    adrp x1, _g_k_meta@PAGE
    add x1, x1, _g_k_meta@PAGEOFF
    mov x2, #32
    bl _hmac_init

    mov x0, x19
    mov x1, sp
    adrp x2, _s_fmt@PAGE
    add x2, x2, _s_fmt@PAGEOFF
    mov x3, #LEN_FMT
    adrp x4, _s_zeros4@PAGE
    add x4, x4, _s_zeros4@PAGEOFF
    mov x5, #0
    bl _store_kv_raw
    cbnz x0, .Lss_fail

    mov x0, x19
    mov x1, sp
    adrp x2, s_k_vault@PAGE
    add x2, x2, s_k_vault@PAGEOFF
    mov x3, #6
    adrp x4, _g_vault_id@PAGE
    add x4, x4, _g_vault_id@PAGEOFF
    adrp x5, _g_vault_id_len@PAGE
    add x5, x5, _g_vault_id_len@PAGEOFF
    ldr x5, [x5]
    bl _store_kv_raw
    cbnz x0, .Lss_fail

    mov x0, x19
    mov x1, sp
    adrp x2, s_k_kdf@PAGE
    add x2, x2, s_k_kdf@PAGEOFF
    mov x3, #4
    adrp x4, s_v_kdf@PAGE
    add x4, x4, s_v_kdf@PAGEOFF
    mov x5, #15
    bl _store_kv_raw
    cbnz x0, .Lss_fail

    mov x0, x19
    mov x1, sp
    adrp x2, s_k_iter@PAGE
    add x2, x2, s_k_iter@PAGEOFF
    mov x3, #5
    adrp x4, _g_iterations@PAGE
    add x4, x4, _g_iterations@PAGEOFF
    ldr w4, [x4]
    bl _store_kv_dec
    cbnz x0, .Lss_fail

    mov x0, x19
    mov x1, sp
    adrp x2, s_k_salt@PAGE
    add x2, x2, s_k_salt@PAGEOFF
    mov x3, #5
    adrp x4, _g_salt@PAGE
    add x4, x4, _g_salt@PAGEOFF
    mov x5, #32
    bl _store_kv_hex
    cbnz x0, .Lss_fail

    mov x0, x19
    mov x1, sp
    adrp x2, s_k_verifier@PAGE
    add x2, x2, s_k_verifier@PAGEOFF
    mov x3, #9
    adrp x4, _g_verifier@PAGE
    add x4, x4, _g_verifier@PAGEOFF
    mov x5, #32
    bl _store_kv_hex
    cbnz x0, .Lss_fail

    mov x0, x19
    mov x1, sp
    adrp x2, s_k_masterfp@PAGE
    add x2, x2, s_k_masterfp@PAGEOFF
    mov x3, #10
    adrp x4, _g_master_fp@PAGE
    add x4, x4, _g_master_fp@PAGEOFF
    mov x5, #32
    bl _store_kv_hex
    cbnz x0, .Lss_fail

    mov x0, x19
    mov x1, sp
    adrp x2, s_k_pepnonce@PAGE
    add x2, x2, s_k_pepnonce@PAGEOFF
    mov x3, #13
    adrp x4, _g_pepper_nonce@PAGE
    add x4, x4, _g_pepper_nonce@PAGEOFF
    mov x5, #12
    bl _store_kv_hex
    cbnz x0, .Lss_fail

    mov x0, x19
    mov x1, sp
    adrp x2, s_k_pepct@PAGE
    add x2, x2, s_k_pepct@PAGEOFF
    mov x3, #10
    adrp x4, _g_pepper_ct@PAGE
    add x4, x4, _g_pepper_ct@PAGEOFF
    mov x5, #32
    bl _store_kv_hex
    cbnz x0, .Lss_fail

    mov x0, x19
    mov x1, sp
    adrp x2, s_k_peptag@PAGE
    add x2, x2, s_k_peptag@PAGEOFF
    mov x3, #11
    adrp x4, _g_pepper_tag@PAGE
    add x4, x4, _g_pepper_tag@PAGEOFF
    mov x5, #16
    bl _store_kv_hex
    cbnz x0, .Lss_fail

    mov x20, #0

// 遍历所有秘密槽与版本数组，逐字段写出状态、时间戳、末四位、摘要及密文信封。
// 被吊销或销毁的版本不写出密文与包裹密钥，只保留元数据与摘要。
.Lss_sec_loop:
    cmp x20, #MAX_SECRETS
    b.hs .Lss_caps
    mov x0, x20
    bl _secret_ptr
    mov x21, x0
    ldr w1, [x21, SEC_USED]
    cbz w1, .Lss_sec_next
    add x22, x21, SEC_NAME
    mov x0, x22
    bl _strlen
    mov x23, x0
    mov x24, #1

.Lss_ver_loop:
    ldr w0, [x21, SEC_VCOUNT]
    cmp w24, w0
    b.hi .Lss_sec_next
    mov x0, x20
    mov x1, x24
    bl _version_ptr
    mov x25, x0

    ldr w0, [x25, V_STATE]
    bl _state_str
    mov x26, x0
    mov x27, x1
    mov x0, x22
    mov x1, x23
    mov w2, w24
    adrp x3, s_f_state@PAGE
    add x3, x3, s_f_state@PAGEOFF
    mov x4, #7
    bl _store_prefix_secret
    mov x0, x26
    mov x1, x27
    bl _line_add
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x22
    mov x1, x23
    mov w2, w24
    adrp x3, s_f_created@PAGE
    add x3, x3, s_f_created@PAGEOFF
    mov x4, #9
    bl _store_prefix_secret
    ldr x0, [x25, V_CREATED]
    bl _line_add_dec
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x22
    mov x1, x23
    mov w2, w24
    adrp x3, s_f_changed@PAGE
    add x3, x3, s_f_changed@PAGEOFF
    mov x4, #9
    bl _store_prefix_secret
    ldr x0, [x25, V_CHANGED]
    bl _line_add_dec
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x22
    mov x1, x23
    mov w2, w24
    adrp x3, s_f_last4@PAGE
    add x3, x3, s_f_last4@PAGEOFF
    mov x4, #7
    bl _store_prefix_secret
    add x0, x25, V_LAST4
    mov x1, #4
    bl _line_add_hex
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x22
    mov x1, x23
    mov w2, w24
    adrp x3, s_f_sm3@PAGE
    add x3, x3, s_f_sm3@PAGEOFF
    mov x4, #5
    bl _store_prefix_secret
    add x0, x25, V_DIGEST
    mov x1, #32
    bl _line_add_hex
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x22
    mov x1, x23
    mov w2, w24
    adrp x3, s_f_value@PAGE
    add x3, x3, s_f_value@PAGEOFF
    mov x4, #7
    bl _store_prefix_secret
    ldr w0, [x25, V_STATE]
    cmp w0, #ST_ACTIVE
    b.eq .Lss_value_live
    cmp w0, #ST_DEPRECATED
    b.ne .Lss_value_empty

.Lss_value_live:
    ldrh w26, [x25, V_CTLEN]
    cbz w26, .Lss_value_empty
    add x0, x25, V_NONCE
    mov x1, #12
    bl _line_add_hex
    add x0, x25, V_CT
    mov x1, x26
    bl _line_add_hex
    add x0, x25, #4096
    add x0, x0, #76
    mov x1, #16
    bl _line_add_hex

.Lss_value_empty:
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x22
    mov x1, x23
    mov w2, w24
    adrp x3, s_f_wrapped@PAGE
    add x3, x3, s_f_wrapped@PAGEOFF
    mov x4, #9
    bl _store_prefix_secret
    ldr w0, [x25, V_STATE]
    cmp w0, #ST_ACTIVE
    b.eq .Lss_wrap_live
    cmp w0, #ST_DEPRECATED
    b.ne .Lss_wrap_empty

.Lss_wrap_live:
    ldrh w26, [x25, V_CTLEN]
    cbz w26, .Lss_wrap_empty
    add x0, x25, #4096
    add x0, x0, #92
    mov x1, #12
    bl _line_add_hex
    add x0, x25, #4096
    add x0, x0, #104
    mov x1, #32
    bl _line_add_hex
    add x0, x25, #4096
    add x0, x0, #136
    mov x1, #16
    bl _line_add_hex

.Lss_wrap_empty:
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    add x24, x24, #1
    b .Lss_ver_loop

.Lss_sec_next:
    add x20, x20, #1
    b .Lss_sec_loop

.Lss_caps:
    mov x20, #0

// 遍历所有能力槽，写出开发者、类型、状态、权限、前缀、有效期、指纹与包裹密钥。
// 已吊销能力不写出包裹密钥字段。
.Lss_cap_loop:
    cmp x20, #MAX_CAPS
    b.hs .Lss_meta
    mov x0, x20
    bl _cap_ptr
    mov x21, x0
    ldr w1, [x21, CAP_USED]
    cbz w1, .Lss_cap_next

    mov x0, x21
    adrp x1, s_f_dev@PAGE
    add x1, x1, s_f_dev@PAGEOFF
    mov x2, #5
    bl _store_prefix_cap
    add x0, x21, CAP_DEV
    bl _strlen
    mov x1, x0
    add x0, x21, CAP_DEV
    bl _line_add
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x21
    adrp x1, s_f_kind@PAGE
    add x1, x1, s_f_kind@PAGEOFF
    mov x2, #6
    bl _store_prefix_cap
    ldr w0, [x21, CAP_KIND]
    bl _kind_str
    bl _line_add
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x21
    adrp x1, s_f_state@PAGE
    add x1, x1, s_f_state@PAGEOFF
    mov x2, #7
    bl _store_prefix_cap
    ldr w0, [x21, CAP_STATE]
    bl _cap_state_str
    bl _line_add
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x21
    adrp x1, s_f_scopes@PAGE
    add x1, x1, s_f_scopes@PAGEOFF
    mov x2, #8
    bl _store_prefix_cap
    ldr w0, [x21, CAP_SCOPES]
    bl _line_add_hex32
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x21
    adrp x1, s_f_prefix@PAGE
    add x1, x1, s_f_prefix@PAGEOFF
    mov x2, #8
    bl _store_prefix_cap
    add x0, x21, CAP_PREFIX
    bl _strlen
    mov x1, x0
    add x0, x21, CAP_PREFIX
    bl _line_add_hex
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x21
    adrp x1, s_f_created@PAGE
    add x1, x1, s_f_created@PAGEOFF
    mov x2, #9
    bl _store_prefix_cap
    ldr x0, [x21, CAP_CREATED]
    bl _line_add_dec
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x21
    adrp x1, s_f_expires@PAGE
    add x1, x1, s_f_expires@PAGEOFF
    mov x2, #9
    bl _store_prefix_cap
    ldr x0, [x21, CAP_EXPIRES]
    bl _line_add_dec
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x21
    adrp x1, s_f_fp@PAGE
    add x1, x1, s_f_fp@PAGEOFF
    mov x2, #4
    bl _store_prefix_cap
    add x0, x21, CAP_FP
    mov x1, #32
    bl _line_add_hex
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

    mov x0, x21
    adrp x1, s_f_wrapped@PAGE
    add x1, x1, s_f_wrapped@PAGEOFF
    mov x2, #9
    bl _store_prefix_cap
    ldr w0, [x21, CAP_STATE]
    cmp w0, #CAP_ST_ACTIVE
    b.ne .Lss_cap_wrap_empty
    add x0, x21, CAP_WNONCE
    mov x1, #12
    bl _line_add_hex
    add x0, x21, CAP_WCT
    mov x1, #32
    bl _line_add_hex
    add x0, x21, CAP_WTAG
    mov x1, #16
    bl _line_add_hex

.Lss_cap_wrap_empty:
    bl _line_nl
    mov x0, x19
    mov x1, sp
    bl _line_emit
    cbnz x0, .Lss_fail

.Lss_cap_next:
    add x20, x20, #1
    b .Lss_cap_loop

// 使用元数据密钥对先前写出的全部内容计算 HMAC-SM3，并把它作为最后一行写入临时文件。
// 写入后执行 fsync 与 close，并把行缓冲区清零。
.Lss_meta:

    mov x0, sp
    add x1, sp, #192
    bl _hmac_final
    bl _line_reset
    adrp x0, s_k_metamac@PAGE
    add x0, x0, s_k_metamac@PAGEOFF
    mov x1, #9
    bl _line_add
    add x0, sp, #192
    mov x1, #32
    bl _line_add_hex
    bl _line_nl
    mov x0, x19
    mov x1, #0
    bl _line_emit
    cbnz x0, .Lss_fail
    mov x0, x19
    SYS SYS_fsync
    cmp x0, #0
    b.lt .Lss_fail_fd
    mov x0, x19
    SYS SYS_close
    mov x0, #0
    b .Lss_ret

.Lss_fail:
    mov x22, x0
    mov x0, x19
    SYS SYS_close
    mov x0, x22
    b .Lss_ret

.Lss_fail_fd:
    mov x22, x0
    mov x0, x19
    SYS SYS_close
    mov x0, x22

.Lss_ret:
    mov x22, x0
    adrp x0, _g_linebuf@PAGE
    add x0, x0, _g_linebuf@PAGEOFF
    mov x1, #16384
    bl _secure_zero
    mov x0, x22
    add sp, sp, #224
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #96
    ldp x29, x30, [sp], #16
    ret

.Lss_ret_early:
    b .Lss_ret

.section __TEXT,__const

s_c_secret: .ascii "secret."
s_c_dotv:   .ascii ".v"
s_c_cap:    .ascii "cap."
s_f_state:  .ascii ".state="
s_f_created:.ascii ".created="
s_f_changed:.ascii ".changed="
s_f_last4:  .ascii ".last4="
s_f_sm3:    .ascii ".sm3="
s_f_value:  .ascii ".value="
s_f_wrapped:.ascii ".wrapped="
s_f_dev:    .ascii ".dev="
s_f_kind:   .ascii ".kind="
s_f_scopes: .ascii ".scopes="
s_f_prefix: .ascii ".prefix="
s_f_expires:.ascii ".expires="
s_f_fp:     .ascii ".fp="
s_f_name_prefix: .ascii ".name_prefix="
s_nl:       .ascii "\n"
s_suffix_tmp:   .ascii ".tmp"
s_suffix_audit: .ascii ".audit"
s_k_vault:  .ascii "vault="
s_k_kdf:    .ascii "kdf="
s_k_iter:   .ascii "iter="
s_k_salt:   .ascii "salt="
s_k_verifier: .ascii "verifier="
s_k_masterfp: .ascii "master_fp="
s_k_pepnonce: .ascii "pepper_nonce="
s_k_pepct:  .ascii "pepper_ct="
s_k_peptag: .ascii "pepper_tag="
s_k_metamac:.ascii "meta.mac="
s_v_kdf:    .ascii "pbkdf2-hmac-sm3"
