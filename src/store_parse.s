// store.nezha 文本存储解析与完整性校验模块。
// 该模块把 key=value 文本行还原为内存秘密数组与能力数组，并校验最终 meta.mac 密封值是否覆盖全部前置内容。

.include "nezha.inc"

.section __TEXT,__text

// 比较字段指针和长度是否与指定字面量完全一致。
// 先比较长度再调用常量时间字节比较，返回 1 表示匹配。
.globl _field_eq
.p2align 2
_field_eq:
    cmp x1, x3
    b.ne .Lfeq_no
    mov x1, x2
    mov x2, x3
    b _ct_equal

.Lfeq_no:
    mov x0, #0
    ret

// 按期望字节数解码一个十六进制字段。
// 检查十六进制字符数必须等于期望字节数的两倍，并验证解码结果长度。
.globl _hex_field
.p2align 2
_hex_field:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, x3
    lsl x4, x3, #1
    cmp x2, x4
    b.ne .Lhf_bad
    mov x2, x4
    bl _hex_decode
    cmp x0, x19
    b.ne .Lhf_bad
    mov x0, #0
    b .Lhf_ret

.Lhf_bad:
    mov x0, #-1

.Lhf_ret:
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 解析一条 secret.<name>.v<version>.<field> 字段行。
// 函数先拆分名称与版本号，查找或分配秘密记录与版本槽，再按字段类型解析状态、时间戳、摘要、密文信封与包裹密钥。
_parse_secret_line:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-96]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    sub sp, sp, #80
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    add x23, x19, x20
    add x24, x19, #7
    mov x25, x24

.Lpsl_namedot:
    cmp x25, x23
    b.hs .Lpsl_bad
    ldrb w0, [x25]
    cmp w0, #'.'
    b.eq .Lpsl_namedot_found
    add x25, x25, #1
    b .Lpsl_namedot

.Lpsl_namedot_found:
    sub x26, x25, x24
    cmp x26, #1
    b.lo .Lpsl_bad
    cmp x26, #MAX_NAME
    b.hi .Lpsl_bad
    str x24, [sp, #0]
    str x26, [sp, #8]
    mov x0, x24
    mov x1, x26
    mov x2, #1
    mov x3, #MAX_NAME
    bl _valid_ident
    cbz x0, .Lpsl_bad
    add x25, x25, #1
    cmp x25, x23
    b.hs .Lpsl_bad
    ldrb w0, [x25]
    cmp w0, #'v'
    b.ne .Lpsl_bad
    add x25, x25, #1
    mov x27, x25

.Lpsl_vdig:
    cmp x25, x23
    b.hs .Lpsl_bad
    ldrb w0, [x25]
    sub w1, w0, #'0'
    cmp w1, #9
    b.hi .Lpsl_vend
    add x25, x25, #1
    b .Lpsl_vdig

.Lpsl_vend:
    cmp w0, #'.'
    b.ne .Lpsl_bad
    sub x28, x25, x27
    cmp x28, #1
    b.lo .Lpsl_bad
    cmp x28, #4
    b.hi .Lpsl_bad
    mov x0, x27
    mov x1, x28
    add x2, sp, #16
    bl _dec_to_u64
    cbnz x0, .Lpsl_bad
    ldr x0, [sp, #16]
    cmp x0, #1
    b.lo .Lpsl_bad
    cmp x0, #MAX_VERSIONS
    b.hi .Lpsl_bad
    str x0, [sp, #24]
    add x25, x25, #1
    cmp x25, x23
    b.hs .Lpsl_bad
    str x25, [sp, #32]
    sub x0, x23, x25
    str x0, [sp, #40]

    ldr x0, [sp, #0]
    ldr x1, [sp, #8]
    bl _find_secret
    cmp x0, #0
    b.ge .Lpsl_have_sec
    bl _alloc_secret
    cmp x0, #0
    b.lt .Lpsl_bad
    mov x24, x0
    mov x0, x24
    bl _secret_ptr
    mov x25, x0
    add x0, x25, SEC_NAME
    mov x1, #MAX_NAME
    bl _secure_zero
    add x0, x25, SEC_NAME
    ldr x1, [sp, #0]
    ldr x2, [sp, #8]
    bl _memcpy
    b .Lpsl_common

.Lpsl_have_sec:
    mov x24, x0

.Lpsl_common:
    str x24, [sp, #48]
    mov x0, x24
    ldr x1, [sp, #24]
    bl _version_ptr
    mov x25, x0
    mov x0, x24
    bl _secret_ptr
    mov x26, x0
    ldr w0, [x26, SEC_VCOUNT]
    ldr x1, [sp, #24]
    cmp x1, x0
    b.ls .Lpsl_vc_ok
    str w1, [x26, SEC_VCOUNT]

// 更新秘密记录的版本计数与版本号字段。
// 如果当前行版本号大于已记录版本数，则把版本计数提升到该版本号。
.Lpsl_vc_ok:
    ldr w0, [sp, #24]
    str w0, [x25, V_VERSION]

    ldr x0, [sp, #32]
    ldr x1, [sp, #40]
    adrp x2, s_ps_state@PAGE
    add x2, x2, s_ps_state@PAGEOFF
    mov x3, #5
    bl _field_eq
    cbz x0, .Lpsl_try_created
    mov x0, x21
    mov x1, x22
    adrp x2, _s_active@PAGE
    add x2, x2, _s_active@PAGEOFF
    mov x3, #LEN_ACTIVE
    bl _field_eq
    cbnz x0, .Lpsl_st_active
    mov x0, x21
    mov x1, x22
    adrp x2, _s_deprecated@PAGE
    add x2, x2, _s_deprecated@PAGEOFF
    mov x3, #LEN_DEPRECATED
    bl _field_eq
    cbnz x0, .Lpsl_st_dep
    mov x0, x21
    mov x1, x22
    adrp x2, _s_revoked@PAGE
    add x2, x2, _s_revoked@PAGEOFF
    mov x3, #LEN_REVOKED
    bl _field_eq
    cbnz x0, .Lpsl_st_rev
    mov x0, x21
    mov x1, x22
    adrp x2, _s_destroyed@PAGE
    add x2, x2, _s_destroyed@PAGEOFF
    mov x3, #LEN_DESTROYED
    bl _field_eq
    cbz x0, .Lpsl_bad
    mov w0, #ST_DESTROYED
    b .Lpsl_st_set

.Lpsl_st_active:
    mov w0, #ST_ACTIVE
    b .Lpsl_st_set

.Lpsl_st_dep:
    mov w0, #ST_DEPRECATED
    b .Lpsl_st_set

.Lpsl_st_rev:
    mov w0, #ST_REVOKED

.Lpsl_st_set:
    str w0, [x25, V_STATE]
    b .Lpsl_ok

// 字段分发阶段：依次匹配 state、created、changed、sm3 等元数据字段。
// 每个字段都会检查字段名长度和内容，并执行对应类型的解析与范围校验。
.Lpsl_try_created:
    ldr x0, [sp, #32]
    ldr x1, [sp, #40]
    adrp x2, s_ps_created@PAGE
    add x2, x2, s_ps_created@PAGEOFF
    mov x3, #7
    bl _field_eq
    cbz x0, .Lpsl_try_changed
    mov x0, x21
    mov x1, x22
    add x2, sp, #56
    bl _dec_to_u64
    cbnz x0, .Lpsl_bad
    ldr x0, [sp, #56]
    str x0, [x25, V_CREATED]
    b .Lpsl_ok

.Lpsl_try_changed:
    ldr x0, [sp, #32]
    ldr x1, [sp, #40]
    adrp x2, s_ps_changed@PAGE
    add x2, x2, s_ps_changed@PAGEOFF
    mov x3, #7
    bl _field_eq
    cbz x0, .Lpsl_try_sm3
    mov x0, x21
    mov x1, x22
    add x2, sp, #56
    bl _dec_to_u64
    cbnz x0, .Lpsl_bad
    ldr x0, [sp, #56]
    str x0, [x25, V_CHANGED]
    b .Lpsl_ok

.Lpsl_try_sm3:
    ldr x0, [sp, #32]
    ldr x1, [sp, #40]
    adrp x2, s_ps_sm3@PAGE
    add x2, x2, s_ps_sm3@PAGEOFF
    mov x3, #3
    bl _field_eq
    cbz x0, .Lpsl_try_last4
    add x0, x25, V_DIGEST
    mov x1, x21
    mov x2, x22
    mov x3, #32
    bl _hex_field
    cbnz x0, .Lpsl_bad
    b .Lpsl_ok

// 解析 last4 字段：解码 4 字节末四位标记。
// 短值使用文本 **** 的十六进制表示，长值保留真实末四位字节。
.Lpsl_try_last4:
    ldr x0, [sp, #32]
    ldr x1, [sp, #40]
    adrp x2, s_ps_last4@PAGE
    add x2, x2, s_ps_last4@PAGEOFF
    mov x3, #5
    bl _field_eq
    cbz x0, .Lpsl_try_value
    add x0, x25, V_LAST4
    mov x1, x21
    mov x2, x22
    mov x3, #4
    bl _hex_field
    cbnz x0, .Lpsl_bad
    b .Lpsl_ok

// 解析 value 密文信封：格式为随机数 12 字节、密文 ct_len 字节、标签 16 字节。
// 解析时需分别写入版本结构中的非连续字段：随机数、密文固定区与固定偏移的标签区。
.Lpsl_try_value:
    ldr x0, [sp, #32]
    ldr x1, [sp, #40]
    adrp x2, s_ps_value@PAGE
    add x2, x2, s_ps_value@PAGEOFF
    mov x3, #5
    bl _field_eq
    cbz x0, .Lpsl_try_wrapped
    cbz x22, .Lpsl_value_empty
    tst x22, #1
    b.ne .Lpsl_bad
    lsr x0, x22, #1
    cmp x0, #29
    b.lo .Lpsl_bad
    mov x1, #(12+MAX_VALUE+16)
    cmp x0, x1
    b.hi .Lpsl_bad
    sub x1, x0, #28
    strh w1, [x25, V_CTLEN]

    add x0, x25, V_NONCE
    mov x1, x21
    mov x2, #24
    bl _hex_decode
    cmp x0, #12
    b.ne .Lpsl_bad

    add x0, x25, V_CT
    add x1, x21, #24
    ldrh w2, [x25, V_CTLEN]
    lsl x2, x2, #1
    bl _hex_decode
    ldrh w1, [x25, V_CTLEN]
    cmp x0, x1
    b.ne .Lpsl_bad

    add x0, x25, #4096
    add x0, x0, #76
    lsr x1, x22, #1
    sub x1, x1, #16
    lsl x1, x1, #1
    add x1, x21, x1
    mov x2, #32
    bl _hex_decode
    cmp x0, #16
    b.ne .Lpsl_bad
    b .Lpsl_ok

.Lpsl_value_empty:
    strh wzr, [x25, V_CTLEN]
    b .Lpsl_ok

// 解析 wrapped 包裹密钥信封：12 字节随机数、32 字节包裹 DEK、16 字节标签。
// 该信封在版本结构中连续存放，可直接按 60 字节布局解码。
.Lpsl_try_wrapped:
    ldr x0, [sp, #32]
    ldr x1, [sp, #40]
    adrp x2, s_ps_wrapped@PAGE
    add x2, x2, s_ps_wrapped@PAGEOFF
    mov x3, #7
    bl _field_eq
    cbz x0, .Lpsl_bad
    add x0, x25, #4096
    add x0, x0, #92
    cbz x22, .Lpsl_wrapped_zero
    cmp x22, #120
    b.ne .Lpsl_bad
    mov x1, x21
    mov x2, #120
    bl _hex_decode
    cmp x0, #60
    b.ne .Lpsl_bad
    b .Lpsl_ok

.Lpsl_wrapped_zero:
    mov x1, #60
    bl _secure_zero
    b .Lpsl_ok

.Lpsl_ok:
    mov x0, #0
    b .Lpsl_ret

.Lpsl_bad:
    mov x0, #-1

.Lpsl_ret:
    add sp, sp, #80
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #96
    ldp x29, x30, [sp], #16
    ret

// 解析一条 cap.<cap_id>.<field> 能力字段行。
// 函数验证 16 位能力编号并查找或分配能力槽，然后解析开发者、类型、状态、权限、前缀、时间、指纹与包裹密钥。
_parse_cap_line:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-96]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    sub sp, sp, #48
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    cmp x20, #23
    b.lo .Lpcl_bad
    add x23, x19, #4
    mov x0, x23
    mov x1, #16
    bl _valid_capid
    cbz x0, .Lpcl_bad
    ldrb w0, [x19, #20]
    cmp w0, #'.'
    b.ne .Lpcl_bad
    add x24, x19, #21
    sub x25, x20, #21
    str x24, [sp, #0]
    str x25, [sp, #8]
    mov x0, x23
    bl _find_cap
    cmp x0, #0
    b.ge .Lpcl_have
    bl _alloc_cap
    cmp x0, #0
    b.lt .Lpcl_bad
    mov x26, x0
    mov x0, x26
    bl _cap_ptr
    mov x27, x0
    mov x0, x27
    mov x1, #CAP_SIZE
    bl _secure_zero
    mov w0, #1
    str w0, [x27, CAP_USED]
    mov x0, x27
    mov x1, x23
    mov x2, #16
    bl _memcpy
    b .Lpcl_common

.Lpcl_have:
    mov x26, x0
    mov x0, x26
    bl _cap_ptr
    mov x27, x0

.Lpcl_common:
    ldr x24, [sp, #0]
    ldr x25, [sp, #8]
    cmp x25, #3
    b.ne .Lpcl_try_kind
    mov x0, x24
    mov x1, x25
    adrp x2, s_ps_dev@PAGE
    add x2, x2, s_ps_dev@PAGEOFF
    mov x3, #3
    bl _field_eq
    cbz x0, .Lpcl_bad
    mov x0, x21
    mov x1, x22
    mov x2, #1
    mov x3, #31
    bl _valid_ident
    cbz x0, .Lpcl_bad
    add x0, x27, CAP_DEV
    mov x1, #32
    bl _secure_zero
    add x0, x27, CAP_DEV
    mov x1, x21
    mov x2, x22
    bl _memcpy
    b .Lpcl_ok

.Lpcl_try_kind:
    cmp x25, #4
    b.ne .Lpcl_try_state
    mov x0, x24
    mov x1, x25
    adrp x2, s_ps_kind@PAGE
    add x2, x2, s_ps_kind@PAGEOFF
    mov x3, #4
    bl _field_eq
    cbz x0, .Lpcl_bad
    mov x0, x21
    mov x1, x22
    adrp x2, _s_dev@PAGE
    add x2, x2, _s_dev@PAGEOFF
    mov x3, #LEN_DEV
    bl _field_eq
    cbnz x0, .Lpcl_kind_dev
    mov x0, x21
    mov x1, x22
    adrp x2, _s_admin@PAGE
    add x2, x2, _s_admin@PAGEOFF
    mov x3, #LEN_ADMIN
    bl _field_eq
    cbz x0, .Lpcl_bad
    mov w0, #CAP_KIND_ADMIN
    b .Lpcl_kind_set

.Lpcl_kind_dev:
    mov w0, #CAP_KIND_DEV

.Lpcl_kind_set:
    str w0, [x27, CAP_KIND]
    b .Lpcl_ok

.Lpcl_try_state:
    cmp x25, #5
    b.ne .Lpcl_try_scopes
    mov x0, x24
    mov x1, x25
    adrp x2, s_ps_state@PAGE
    add x2, x2, s_ps_state@PAGEOFF
    mov x3, #5
    bl _field_eq
    cbz x0, .Lpcl_bad
    mov x0, x21
    mov x1, x22
    adrp x2, _s_active@PAGE
    add x2, x2, _s_active@PAGEOFF
    mov x3, #LEN_ACTIVE
    bl _field_eq
    cbnz x0, .Lpcl_state_active
    mov x0, x21
    mov x1, x22
    adrp x2, _s_revoked@PAGE
    add x2, x2, _s_revoked@PAGEOFF
    mov x3, #LEN_REVOKED
    bl _field_eq
    cbz x0, .Lpcl_bad
    mov w0, #CAP_ST_REVOKED
    b .Lpcl_state_set

.Lpcl_state_active:
    mov w0, #CAP_ST_ACTIVE

.Lpcl_state_set:
    str w0, [x27, CAP_STATE]
    b .Lpcl_ok

.Lpcl_try_scopes:
    cmp x25, #6
    b.ne .Lpcl_try_created
    mov x0, x24
    mov x1, x25
    adrp x2, s_ps_scopes@PAGE
    add x2, x2, s_ps_scopes@PAGEOFF
    mov x3, #6
    bl _field_eq
    cbz x0, .Lpcl_try_prefix
    cmp x22, #8
    b.ne .Lpcl_bad
    add x0, sp, #16
    mov x1, x21
    mov x2, #8
    bl _hex_decode
    cmp x0, #4
    b.ne .Lpcl_bad
    add x0, sp, #16
    bl _be32_load
    str w0, [x27, CAP_SCOPES]
    b .Lpcl_ok

.Lpcl_try_prefix:
    ldr x0, [sp, #0]
    ldr x1, [sp, #8]
    adrp x2, s_ps_prefix@PAGE
    add x2, x2, s_ps_prefix@PAGEOFF
    mov x3, #6
    bl _field_eq
    cbz x0, .Lpcl_bad
    add x0, x27, CAP_PREFIX
    mov x1, #MAX_PREFIX
    bl _secure_zero
    cbz x22, .Lpcl_ok
    tst x22, #1
    b.ne .Lpcl_bad
    lsr x0, x22, #1
    cmp x0, #MAX_PREFIX
    b.hi .Lpcl_bad
    add x0, x27, CAP_PREFIX
    mov x1, x21
    mov x2, x22
    bl _hex_decode
    lsr x1, x22, #1
    cmp x0, x1
    b.ne .Lpcl_bad
    b .Lpcl_ok

.Lpcl_try_created:
    cmp x25, #7
    b.ne .Lpcl_try_fp
    ldr x0, [sp, #0]
    ldr x1, [sp, #8]
    adrp x2, s_ps_created@PAGE
    add x2, x2, s_ps_created@PAGEOFF
    mov x3, #7
    bl _field_eq
    cbz x0, .Lpcl_try_expires
    mov x0, x21
    mov x1, x22
    add x2, sp, #24
    bl _dec_to_u64
    cbnz x0, .Lpcl_bad
    ldr x0, [sp, #24]
    str x0, [x27, CAP_CREATED]
    b .Lpcl_ok

.Lpcl_try_expires:
    ldr x0, [sp, #0]
    ldr x1, [sp, #8]
    adrp x2, s_ps_expires@PAGE
    add x2, x2, s_ps_expires@PAGEOFF
    mov x3, #7
    bl _field_eq
    cbz x0, .Lpcl_try_wrapped
    mov x0, x21
    mov x1, x22
    add x2, sp, #24
    bl _dec_to_u64
    cbnz x0, .Lpcl_bad
    ldr x0, [sp, #24]
    str x0, [x27, CAP_EXPIRES]
    b .Lpcl_ok

.Lpcl_try_fp:
    cmp x25, #2
    b.ne .Lpcl_bad
    mov x0, x24
    mov x1, x25
    adrp x2, s_ps_fp@PAGE
    add x2, x2, s_ps_fp@PAGEOFF
    mov x3, #2
    bl _field_eq
    cbz x0, .Lpcl_bad
    add x0, x27, CAP_FP
    mov x1, x21
    mov x2, x22
    mov x3, #32
    bl _hex_field
    cbnz x0, .Lpcl_bad
    b .Lpcl_ok

.Lpcl_try_wrapped:
    ldr x0, [sp, #0]
    ldr x1, [sp, #8]
    adrp x2, s_ps_wrapped@PAGE
    add x2, x2, s_ps_wrapped@PAGEOFF
    mov x3, #7
    bl _field_eq
    cbz x0, .Lpcl_bad
    add x0, x27, CAP_WNONCE
    cbz x22, .Lpcl_wrap_zero
    cmp x22, #120
    b.ne .Lpcl_bad
    mov x1, x21
    mov x2, #120
    bl _hex_decode
    cmp x0, #60
    b.ne .Lpcl_bad
    b .Lpcl_ok

.Lpcl_wrap_zero:
    mov x1, #60
    bl _secure_zero
    b .Lpcl_ok

.Lpcl_ok:
    mov x0, #0
    b .Lpcl_ret

.Lpcl_bad:
    mov x0, #-1

.Lpcl_ret:
    add sp, sp, #48
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #96
    ldp x29, x30, [sp], #16
    ret

// 解析单行 key=value 并将其分发到头部字段、秘密行或能力行。
// 函数区分 format、vault、kdf、iter、salt、verifier、master_fp、pepper 字段与 meta.mac 密封行，并记录密封行在文件中的偏移。
.globl _parse_line
.p2align 2
_parse_line:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-80]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    mov x19, x0
    mov x20, x1
    mov x21, x2
    mov x22, x3
    mov x23, x4

    mov x0, x19
    mov x1, x20
    adrp x2, s_p_format@PAGE
    add x2, x2, s_p_format@PAGEOFF
    mov x3, #6
    bl _field_eq
    cbz x0, .Lpl_try_vault
    cmp x22, #13
    b.ne .Lpl_bad
    mov x0, x21
    adrp x1, _s_fmt@PAGE
    add x1, x1, _s_fmt@PAGEOFF
    add x1, x1, #7
    mov x2, #13
    bl _ct_equal
    cbz x0, .Lpl_bad
    b .Lpl_ok

.Lpl_try_vault:
    mov x0, x19
    mov x1, x20
    adrp x2, s_p_vault@PAGE
    add x2, x2, s_p_vault@PAGEOFF
    mov x3, #5
    bl _field_eq
    cbz x0, .Lpl_try_kdf
    mov x0, x21
    mov x1, x22
    mov x2, #1
    mov x3, #63
    bl _valid_ident
    cbz x0, .Lpl_bad
    adrp x0, _g_vault_id@PAGE
    add x0, x0, _g_vault_id@PAGEOFF
    mov x1, #64
    bl _secure_zero
    adrp x0, _g_vault_id@PAGE
    add x0, x0, _g_vault_id@PAGEOFF
    mov x1, x21
    mov x2, x22
    bl _memcpy
    adrp x0, _g_vault_id_len@PAGE
    add x0, x0, _g_vault_id_len@PAGEOFF
    str x22, [x0]
    b .Lpl_ok

.Lpl_try_kdf:
    mov x0, x19
    mov x1, x20
    adrp x2, s_p_kdf@PAGE
    add x2, x2, s_p_kdf@PAGEOFF
    mov x3, #3
    bl _field_eq
    cbz x0, .Lpl_try_iter
    cmp x22, #15
    b.ne .Lpl_bad
    mov x0, x21
    adrp x1, s_hdr_kdfval@PAGE
    add x1, x1, s_hdr_kdfval@PAGEOFF
    mov x2, #15
    bl _ct_equal
    cbz x0, .Lpl_bad
    b .Lpl_ok

.Lpl_try_iter:
    mov x0, x19
    mov x1, x20
    adrp x2, s_p_iter@PAGE
    add x2, x2, s_p_iter@PAGEOFF
    mov x3, #4
    bl _field_eq
    cbz x0, .Lpl_try_salt
    sub sp, sp, #16
    mov x0, x21
    mov x1, x22
    mov x2, sp
    bl _dec_to_u64
    ldr x1, [sp]
    add sp, sp, #16
    cbnz x0, .Lpl_bad
    cmp x1, #1
    b.lo .Lpl_bad
    ldr x2, =5000000
    cmp x1, x2
    b.hi .Lpl_bad
    adrp x0, _g_iterations@PAGE
    add x0, x0, _g_iterations@PAGEOFF
    str w1, [x0]
    b .Lpl_ok

.Lpl_try_salt:
    mov x0, x19
    mov x1, x20
    adrp x2, s_p_salt@PAGE
    add x2, x2, s_p_salt@PAGEOFF
    mov x3, #4
    bl _field_eq
    cbz x0, .Lpl_try_verifier
    adrp x0, _g_salt@PAGE
    add x0, x0, _g_salt@PAGEOFF
    mov x1, x21
    mov x2, x22
    mov x3, #32
    bl _hex_field
    cbnz x0, .Lpl_bad
    b .Lpl_ok

.Lpl_try_verifier:
    mov x0, x19
    mov x1, x20
    adrp x2, s_p_verifier@PAGE
    add x2, x2, s_p_verifier@PAGEOFF
    mov x3, #8
    bl _field_eq
    cbz x0, .Lpl_try_masterfp
    adrp x0, _g_verifier@PAGE
    add x0, x0, _g_verifier@PAGEOFF
    mov x1, x21
    mov x2, x22
    mov x3, #32
    bl _hex_field
    cbnz x0, .Lpl_bad
    b .Lpl_ok

.Lpl_try_masterfp:
    mov x0, x19
    mov x1, x20
    adrp x2, s_p_masterfp@PAGE
    add x2, x2, s_p_masterfp@PAGEOFF
    mov x3, #9
    bl _field_eq
    cbz x0, .Lpl_try_pepnonce
    adrp x0, _g_master_fp@PAGE
    add x0, x0, _g_master_fp@PAGEOFF
    mov x1, x21
    mov x2, x22
    mov x3, #32
    bl _hex_field
    cbnz x0, .Lpl_bad
    b .Lpl_ok

.Lpl_try_pepnonce:
    mov x0, x19
    mov x1, x20
    adrp x2, s_p_pepnonce@PAGE
    add x2, x2, s_p_pepnonce@PAGEOFF
    mov x3, #12
    bl _field_eq
    cbz x0, .Lpl_try_pepct
    adrp x0, _g_pepper_nonce@PAGE
    add x0, x0, _g_pepper_nonce@PAGEOFF
    mov x1, x21
    mov x2, x22
    mov x3, #12
    bl _hex_field
    cbnz x0, .Lpl_bad
    b .Lpl_ok

.Lpl_try_pepct:
    mov x0, x19
    mov x1, x20
    adrp x2, s_p_pepct@PAGE
    add x2, x2, s_p_pepct@PAGEOFF
    mov x3, #9
    bl _field_eq
    cbz x0, .Lpl_try_peptag
    adrp x0, _g_pepper_ct@PAGE
    add x0, x0, _g_pepper_ct@PAGEOFF
    mov x1, x21
    mov x2, x22
    mov x3, #32
    bl _hex_field
    cbnz x0, .Lpl_bad
    b .Lpl_ok

.Lpl_try_peptag:
    mov x0, x19
    mov x1, x20
    adrp x2, s_p_peptag@PAGE
    add x2, x2, s_p_peptag@PAGEOFF
    mov x3, #10
    bl _field_eq
    cbz x0, .Lpl_try_metamac
    adrp x0, _g_pepper_tag@PAGE
    add x0, x0, _g_pepper_tag@PAGEOFF
    mov x1, x21
    mov x2, x22
    mov x3, #16
    bl _hex_field
    cbnz x0, .Lpl_bad
    b .Lpl_ok

.Lpl_try_metamac:
    mov x0, x19
    mov x1, x20
    adrp x2, s_p_metamac@PAGE
    add x2, x2, s_p_metamac@PAGEOFF
    mov x3, #8
    bl _field_eq
    cbz x0, .Lpl_try_secret
    adrp x0, _g_meta_mac_val@PAGE
    add x0, x0, _g_meta_mac_val@PAGEOFF
    mov x1, x21
    mov x2, x22
    mov x3, #32
    bl _hex_field
    cbnz x0, .Lpl_bad
    adrp x0, _g_meta_line_off@PAGE
    add x0, x0, _g_meta_line_off@PAGEOFF
    str x23, [x0]
    b .Lpl_ok

.Lpl_try_secret:
    cmp x20, #7
    b.lo .Lpl_try_cap
    mov x0, x19
    adrp x1, s_p_secret@PAGE
    add x1, x1, s_p_secret@PAGEOFF
    mov x2, #7
    bl _str_eq_n
    cbz x0, .Lpl_try_cap
    mov x0, x19
    mov x1, x20
    mov x2, x21
    mov x3, x22
    bl _parse_secret_line
    b .Lpl_ret

.Lpl_try_cap:
    cmp x20, #4
    b.lo .Lpl_bad
    mov x0, x19
    adrp x1, s_p_cap@PAGE
    add x1, x1, s_p_cap@PAGEOFF
    mov x2, #4
    bl _str_eq_n
    cbz x0, .Lpl_bad
    mov x0, x19
    mov x1, x20
    mov x2, x21
    mov x3, x22
    bl _parse_cap_line
    b .Lpl_ret

.Lpl_ok:
    mov x0, #0
    b .Lpl_ret

.Lpl_bad:
    mov x0, #-1

.Lpl_ret:
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #80
    ldp x29, x30, [sp], #16
    ret

// 按行扫描完整 store 缓冲区并重建内存状态。
// 函数校验每行 split 结果与字段格式，记录 meta.mac 行偏移，调用状态归一化，并在缺少必要头部字段时返回失败。
.globl _store_parse
.p2align 2
_store_parse:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-96]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    mov x26, x0
    mov x19, x0
    add x20, x0, x1
    adrp x0, _g_meta_line_off@PAGE
    add x0, x0, _g_meta_line_off@PAGEOFF
    str xzr, [x0]
    adrp x0, _g_vault_id_len@PAGE
    add x0, x0, _g_vault_id_len@PAGEOFF
    str xzr, [x0]
    adrp x0, _g_iterations@PAGE
    add x0, x0, _g_iterations@PAGEOFF
    str wzr, [x0]
    bl _state_clear

.Lstp_loop:
    cmp x19, x20
    b.hs .Lstp_done
    mov x21, x19

.Lstp_scan:
    cmp x19, x20
    b.hs .Lstp_bad
    ldrb w0, [x19]
    cmp w0, #'\n'
    b.eq .Lstp_nl
    add x19, x19, #1
    b .Lstp_scan

.Lstp_nl:
    mov x22, x19
    add x19, x19, #1
    sub x23, x22, x21
    cbz x23, .Lstp_bad
    mov x24, x21

.Lstp_eq:
    cmp x24, x22
    b.hs .Lstp_bad
    ldrb w0, [x24]
    cmp w0, #'='
    b.eq .Lstp_eq_found
    add x24, x24, #1
    b .Lstp_eq

.Lstp_eq_found:
    mov x25, x24
    sub x25, x25, x21
    add x27, x24, #1
    sub x28, x22, x27
    sub x4, x21, x26
    mov x0, x21
    mov x1, x25
    mov x2, x27
    mov x3, x28
    bl _parse_line
    cbnz x0, .Lstp_bad
    b .Lstp_loop

.Lstp_done:
    adrp x0, _g_meta_line_off@PAGE
    add x0, x0, _g_meta_line_off@PAGEOFF
    ldr x0, [x0]
    cbz x0, .Lstp_bad
    adrp x0, _g_vault_id_len@PAGE
    add x0, x0, _g_vault_id_len@PAGEOFF
    ldr x0, [x0]
    cbz x0, .Lstp_bad
    adrp x0, _g_iterations@PAGE
    add x0, x0, _g_iterations@PAGEOFF
    ldr w0, [x0]
    cbz w0, .Lstp_bad
    bl _state_normalize
    mov x0, #0
    b .Lstp_ret

.Lstp_bad:
    mov x0, #-1

.Lstp_ret:
    ldp x27, x28, [sp, #64]
    ldp x25, x26, [sp, #48]
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #96
    ldp x29, x30, [sp], #16
    ret

// 验证 store.nezha 的最终密封行。
// 要求 meta.mac 行恰好占文件末尾 74 字节，并使用 K_meta 对密封行之前的全部内容执行 HMAC-SM3 校验。
.globl _store_verify_mac
.p2align 2
_store_verify_mac:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-32]!
    mov x19, x0
    mov x20, x1
    adrp x0, _g_meta_line_off@PAGE
    add x0, x0, _g_meta_line_off@PAGEOFF
    ldr x2, [x0]
    cbz x2, .Lsvm_bad
    cmp x2, x20
    b.hs .Lsvm_bad
    sub x3, x20, x2
    cmp x3, #74
    b.ne .Lsvm_bad
    adrp x0, _g_k_meta@PAGE
    add x0, x0, _g_k_meta@PAGEOFF
    mov x1, #32
    mov x3, x2
    mov x2, x19
    adrp x4, _g_meta_mac_val@PAGE
    add x4, x4, _g_meta_mac_val@PAGEOFF
    bl _hmac_verify
    cmp x0, #1
    b.ne .Lsvm_bad
    mov x0, #0
    b .Lsvm_ret

.Lsvm_bad:
    mov x0, #-1

.Lsvm_ret:
    ldp x19, x20, [sp], #32
    ldp x29, x30, [sp], #16
    ret

// 根据版本状态重新计算每个秘密的活跃版本号。
// 加载存储后版本状态来自文本解析，归一化步骤保证默认读取逻辑能够找到唯一活跃版本。
.globl _state_normalize
.p2align 2
_state_normalize:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-64]!
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    mov x19, #0

.Lsn_sec_loop:
    cmp x19, #MAX_SECRETS
    b.hs .Lsn_done
    mov x0, x19
    bl _secret_ptr
    mov x20, x0
    ldr w1, [x20, SEC_USED]
    cbz w1, .Lsn_sec_next
    str wzr, [x20, SEC_ACTIVE]
    mov x21, #1

.Lsn_ver_loop:
    ldr w0, [x20, SEC_VCOUNT]
    cmp w21, w0
    b.hi .Lsn_sec_next
    mov x0, x19
    mov x1, x21
    bl _version_ptr
    mov x22, x0
    ldr w0, [x22, V_STATE]
    cmp w0, #ST_ACTIVE
    b.ne .Lsn_ver_next
    str w21, [x20, SEC_ACTIVE]

.Lsn_ver_next:
    add x21, x21, #1
    b .Lsn_ver_loop

.Lsn_sec_next:
    add x19, x19, #1
    b .Lsn_sec_loop

.Lsn_done:
    ldp x23, x24, [sp, #32]
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #64
    ldp x29, x30, [sp], #16
    ret

.section __TEXT,__const

s_ps_state:    .ascii "state"
s_ps_created:  .ascii "created"
s_ps_changed:  .ascii "changed"
s_ps_last4:    .ascii "last4"
s_ps_sm3:      .ascii "sm3"
s_ps_value:    .ascii "value"
s_ps_wrapped:  .ascii "wrapped"
s_ps_dev:      .ascii "dev"
s_ps_kind:     .ascii "kind"
s_ps_scopes:   .ascii "scopes"
s_ps_prefix:   .ascii "prefix"
s_ps_expires:  .ascii "expires"
s_ps_fp:       .ascii "fp"
s_p_format:    .ascii "format"
s_p_vault:     .ascii "vault"
s_p_kdf:       .ascii "kdf"
s_p_iter:      .ascii "iter"
s_p_salt:      .ascii "salt"
s_p_verifier:  .ascii "verifier"
s_p_masterfp:  .ascii "master_fp"
s_p_pepnonce:  .ascii "pepper_nonce"
s_p_pepct:     .ascii "pepper_ct"
s_p_peptag:    .ascii "pepper_tag"
s_p_metamac:   .ascii "meta.mac"
s_p_secret:    .ascii "secret."
s_p_cap:       .ascii "cap."
s_hdr_kdfval:  .ascii "pbkdf2-hmac-sm3"

.section __TEXT,__text

// 以只读方式打开 store.nezha 并通过 lseek 与 mmap 映射到内存。
// 成功时返回映射指针与文件大小，失败时返回负 errno，供服务启动阶段解析与校验。
.globl _store_map_file
.p2align 2
_store_map_file:
    stp x29, x30, [sp, #-16]!
    stp x19, x20, [sp, #-48]!
    stp x21, x22, [sp, #16]
    adrp x0, _g_store_path@PAGE
    add x0, x0, _g_store_path@PAGEOFF
    mov x1, #O_RDONLY
    mov x2, #0
    SYS SYS_open
    cmp x0, #0
    b.lt .Lsmf_ret
    mov x19, x0
    mov x0, x19
    mov x1, #0
    mov x2, #2
    SYS SYS_lseek
    cmp x0, #0
    b.le .Lsmf_bad
    mov x20, x0
    mov x0, #0
    mov x1, x20
    mov x2, #PROT_READ
    mov x3, #MAP_PRIVATE
    mov x4, x19
    mov x5, #0
    SYS SYS_mmap
    cmp x0, #0
    b.lt .Lsmf_bad
    mov x21, x0
    mov x0, x19
    SYS SYS_close
    mov x0, x21
    mov x1, x20
    b .Lsmf_ret

.Lsmf_bad:
    mov x20, x0
    mov x0, x19
    SYS SYS_close
    mov x0, x20

.Lsmf_ret:
    ldp x21, x22, [sp, #16]
    ldp x19, x20, [sp], #48
    ldp x29, x30, [sp], #16
    ret
