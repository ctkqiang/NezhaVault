// parse_fields.s -- 存储字段行解析。
//
// 解析 secret.<name>.v<version>.<field> 与 cap.<id>.<field> 行，
// 按字段类型还原版本和能力结构。

.include "sys.inc"
.include "nezha.inc"

.text

// 比较字段指针和长度是否与指定字面量完全一致。
// 先比较长度再调用常量时间字节比较，返回 1 表示匹配。
.globl  _field_eq
.p2align 2
_field_eq:
    cmp     x1, x3
    b.ne    .Lfeq_no
    mov     x1, x2
    mov     x2, x3
    b       _ct_equal

.Lfeq_no:
    mov     x0, #0
    ret

// 按期望字节数解码一个十六进制字段。
// 检查十六进制字符数必须等于期望字节数的两倍，并验证解码结果长度。
.globl  _hex_field
.p2align 2
_hex_field:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    mov     x19, x3
    lsl     x4, x3, #1
    cmp     x2, x4
    b.ne    .Lhf_bad
    mov     x2, x4
    bl      _hex_decode
    cmp     x0, x19
    b.ne    .Lhf_bad
    mov     x0, #0
    b       .Lhf_ret

.Lhf_bad:
    mov     x0, #-1

.Lhf_ret:
    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 解析一条 secret.<name>.v<version>.<field> 字段行。
// 函数先拆分名称与版本号，查找或分配秘密记录与版本槽，再按字段类型解析状态、
// 时间戳、摘要、密文信封与包裹密钥。
.globl  _parse_secret_line
.p2align 2
_parse_secret_line:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #80

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    add     x23, x19, x20
    add     x24, x19, #7
    mov     x25, x24

.Lpsl_namedot:
    cmp     x25, x23
    b.hs    .Lpsl_bad
    ldrb    w0, [x25]
    cmp     w0, #'.'
    b.eq    .Lpsl_namedot_found
    add     x25, x25, #1
    b       .Lpsl_namedot

.Lpsl_namedot_found:
    sub     x26, x25, x24
    cmp     x26, #1
    b.lo    .Lpsl_bad
    cmp     x26, #MAX_NAME
    b.hi    .Lpsl_bad
    str     x24, [sp, #0]
    str     x26, [sp, #8]
    mov     x0, x24
    mov     x1, x26
    mov     x2, #1
    mov     x3, #MAX_NAME
    bl      _valid_ident
    cbz     x0, .Lpsl_bad
    add     x25, x25, #1
    cmp     x25, x23
    b.hs    .Lpsl_bad
    ldrb    w0, [x25]
    cmp     w0, #'v'
    b.ne    .Lpsl_bad
    add     x25, x25, #1
    mov     x27, x25

.Lpsl_vdig:
    cmp     x25, x23
    b.hs    .Lpsl_bad
    ldrb    w0, [x25]
    sub     w1, w0, #'0'
    cmp     w1, #9
    b.hi    .Lpsl_vend
    add     x25, x25, #1
    b       .Lpsl_vdig

.Lpsl_vend:
    cmp     w0, #'.'
    b.ne    .Lpsl_bad
    sub     x28, x25, x27
    cmp     x28, #1
    b.lo    .Lpsl_bad
    cmp     x28, #4
    b.hi    .Lpsl_bad
    mov     x0, x27
    mov     x1, x28
    add     x2, sp, #16
    bl      _dec_to_u64
    cbnz    x0, .Lpsl_bad
    ldr     x0, [sp, #16]
    cmp     x0, #1
    b.lo    .Lpsl_bad
    cmp     x0, #MAX_VERSIONS
    b.hi    .Lpsl_bad
    str     x0, [sp, #24]
    add     x25, x25, #1
    cmp     x25, x23
    b.hs    .Lpsl_bad
    str     x25, [sp, #32]
    sub     x0, x23, x25
    str     x0, [sp, #40]

    ldr     x0, [sp, #0]
    ldr     x1, [sp, #8]
    bl      _find_secret
    cmp     x0, #0
    b.ge    .Lpsl_have_sec
    bl      _alloc_secret
    cmp     x0, #0
    b.lt    .Lpsl_bad
    mov     x24, x0
    mov     x0, x24
    bl      _secret_ptr
    mov     x25, x0
    add     x0, x25, SEC_NAME
    mov     x1, #68
    bl      _secure_zero
    add     x0, x25, SEC_NAME
    ldr     x1, [sp, #0]
    ldr     x2, [sp, #8]
    bl      _memcpy
    b       .Lpsl_common

.Lpsl_have_sec:
    mov     x24, x0

.Lpsl_common:
    str     x24, [sp, #48]
    mov     x0, x24
    ldr     x1, [sp, #24]
    bl      _version_ptr
    mov     x25, x0
    mov     x0, x24
    bl      _secret_ptr
    mov     x26, x0
    ldr     w0, [x26, SEC_VCOUNT]
    ldr     x1, [sp, #24]
    cmp     x1, x0
    b.ls    .Lpsl_vc_ok
    str     w1, [x26, SEC_VCOUNT]

// 更新秘密记录的版本计数与版本号字段。
// 如果当前行版本号大于已记录版本数，则把版本计数提升到该版本号。

.Lpsl_vc_ok:
    ldr     w0, [sp, #24]
    str     w0, [x25, V_VERSION]

    ldr     x0, [sp, #32]
    ldr     x1, [sp, #40]
    adrp    x2, s_ps_state@PAGE
    add     x2, x2, s_ps_state@PAGEOFF
    mov     x3, #5
    bl      _field_eq
    cbz     x0, .Lpsl_try_created
    mov     x0, x21
    mov     x1, x22
    adrp    x2, _s_active@PAGE
    add     x2, x2, _s_active@PAGEOFF
    mov     x3, #LEN_ACTIVE
    bl      _field_eq
    cbnz    x0, .Lpsl_st_active
    mov     x0, x21
    mov     x1, x22
    adrp    x2, _s_deprecated@PAGE
    add     x2, x2, _s_deprecated@PAGEOFF
    mov     x3, #LEN_DEPRECATED
    bl      _field_eq
    cbnz    x0, .Lpsl_st_dep
    mov     x0, x21
    mov     x1, x22
    adrp    x2, _s_revoked@PAGE
    add     x2, x2, _s_revoked@PAGEOFF
    mov     x3, #LEN_REVOKED
    bl      _field_eq
    cbnz    x0, .Lpsl_st_rev
    mov     x0, x21
    mov     x1, x22
    adrp    x2, _s_destroyed@PAGE
    add     x2, x2, _s_destroyed@PAGEOFF
    mov     x3, #LEN_DESTROYED
    bl      _field_eq
    cbz     x0, .Lpsl_bad
    mov     w0, #ST_DESTROYED
    b       .Lpsl_st_set

.Lpsl_st_active:
    mov     w0, #ST_ACTIVE
    b       .Lpsl_st_set

.Lpsl_st_dep:
    mov     w0, #ST_DEPRECATED
    b       .Lpsl_st_set

.Lpsl_st_rev:
    mov     w0, #ST_REVOKED

.Lpsl_st_set:
    str     w0, [x25, V_STATE]
    b       .Lpsl_ok

// 字段分发阶段：依次匹配 state、created、changed、sm3 等元数据字段。
// 每个字段都会检查字段名长度和内容，并执行对应类型的解析与范围校验。

.Lpsl_try_created:
    ldr     x0, [sp, #32]
    ldr     x1, [sp, #40]
    adrp    x2, s_ps_created@PAGE
    add     x2, x2, s_ps_created@PAGEOFF
    mov     x3, #7
    bl      _field_eq
    cbz     x0, .Lpsl_try_changed
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #56
    bl      _dec_to_u64
    cbnz    x0, .Lpsl_bad
    ldr     x0, [sp, #56]
    str     x0, [x25, V_CREATED]
    b       .Lpsl_ok

.Lpsl_try_changed:
    ldr     x0, [sp, #32]
    ldr     x1, [sp, #40]
    adrp    x2, s_ps_changed@PAGE
    add     x2, x2, s_ps_changed@PAGEOFF
    mov     x3, #7
    bl      _field_eq
    cbz     x0, .Lpsl_try_sm3
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #56
    bl      _dec_to_u64
    cbnz    x0, .Lpsl_bad
    ldr     x0, [sp, #56]
    str     x0, [x25, V_CHANGED]
    b       .Lpsl_ok

.Lpsl_try_sm3:
    ldr     x0, [sp, #32]
    ldr     x1, [sp, #40]
    adrp    x2, s_ps_sm3@PAGE
    add     x2, x2, s_ps_sm3@PAGEOFF
    mov     x3, #3
    bl      _field_eq
    cbz     x0, .Lpsl_try_last4
    add     x0, x25, V_DIGEST
    mov     x1, x21
    mov     x2, x22
    mov     x3, #32
    bl      _hex_field
    cbnz    x0, .Lpsl_bad
    b       .Lpsl_ok

// 解析 last4 字段：解码 4 字节末四位标记。
// 短值使用文本 **** 的十六进制表示，长值保留真实末四位字节。

.Lpsl_try_last4:
    ldr     x0, [sp, #32]
    ldr     x1, [sp, #40]
    adrp    x2, s_ps_last4@PAGE
    add     x2, x2, s_ps_last4@PAGEOFF
    mov     x3, #5
    bl      _field_eq
    cbz     x0, .Lpsl_try_value
    add     x0, x25, V_LAST4
    mov     x1, x21
    mov     x2, x22
    mov     x3, #4
    bl      _hex_field
    cbnz    x0, .Lpsl_bad
    b       .Lpsl_ok

// 解析 value 密文信封：格式为随机数 12 字节、密文 ct_len 字节、标签 16 字节。
// 解析时需分别写入版本结构中的非连续字段：随机数、密文固定区与固定偏移的标签区。

.Lpsl_try_value:
    ldr     x0, [sp, #32]
    ldr     x1, [sp, #40]
    adrp    x2, s_ps_value@PAGE
    add     x2, x2, s_ps_value@PAGEOFF
    mov     x3, #5
    bl      _field_eq
    cbz     x0, .Lpsl_try_wrapped
    cbz     x22, .Lpsl_value_empty
    tst     x22, #1
    b.ne    .Lpsl_bad
    lsr     x0, x22, #1
    cmp     x0, #29
    b.lo    .Lpsl_bad
    mov     x1, #(12+MAX_VALUE+16)
    cmp     x0, x1
    b.hi    .Lpsl_bad
    sub     x1, x0, #28
    strh    w1, [x25, V_CTLEN]

    add     x0, x25, V_NONCE
    mov     x1, x21
    mov     x2, #24
    bl      _hex_decode
    cmp     x0, #12
    b.ne    .Lpsl_bad

    add     x0, x25, V_CT
    add     x1, x21, #24
    ldrh    w2, [x25, V_CTLEN]
    lsl     x2, x2, #1
    bl      _hex_decode
    ldrh    w1, [x25, V_CTLEN]
    cmp     x0, x1
    b.ne    .Lpsl_bad

    add     x0, x25, #4096
    add     x0, x0, #76
    lsr     x1, x22, #1
    sub     x1, x1, #16
    lsl     x1, x1, #1
    add     x1, x21, x1
    mov     x2, #32
    bl      _hex_decode
    cmp     x0, #16
    b.ne    .Lpsl_bad
    b       .Lpsl_ok

.Lpsl_value_empty:
    strh    wzr, [x25, V_CTLEN]
    add     x0, x25, V_NONCE
    mov     x1, #(12 + MAX_VALUE + 16)
    bl      _secure_zero
    b       .Lpsl_ok

// 解析 wrapped 包裹密钥信封：12 字节随机数、32 字节包裹 DEK、16 字节标签。
// 该信封在版本结构中连续存放，可直接按 60 字节布局解码。

.Lpsl_try_wrapped:
    ldr     x0, [sp, #32]
    ldr     x1, [sp, #40]
    adrp    x2, s_ps_wrapped@PAGE
    add     x2, x2, s_ps_wrapped@PAGEOFF
    mov     x3, #7
    bl      _field_eq
    cbz     x0, .Lpsl_bad
    add     x0, x25, #4096
    add     x0, x0, #92
    cbz     x22, .Lpsl_wrapped_zero
    cmp     x22, #120
    b.ne    .Lpsl_bad
    mov     x1, x21
    mov     x2, #120
    bl      _hex_decode
    cmp     x0, #60
    b.ne    .Lpsl_bad
    b       .Lpsl_ok

.Lpsl_wrapped_zero:
    mov     x1, #60
    bl      _secure_zero
    b       .Lpsl_ok

.Lpsl_ok:
    mov     x0, #0
    b       .Lpsl_ret

.Lpsl_bad:
    mov     x0, #-1

.Lpsl_ret:
    add     sp, sp, #80
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret

// 解析一条 cap.<cap_id>.<field> 能力字段行。
// 函数验证 16 位能力编号并查找或分配能力槽，然后解析开发者、类型、状态、权限、
// 前缀、时间、指纹与包裹密钥。
.globl  _parse_cap_line
.p2align 2
_parse_cap_line:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #48

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    cmp     x20, #23
    b.lo    .Lpcl_bad
    add     x23, x19, #4
    mov     x0, x23
    mov     x1, #16
    bl      _valid_capid
    cbz     x0, .Lpcl_bad
    ldrb    w0, [x19, #20]
    cmp     w0, #'.'
    b.ne    .Lpcl_bad
    add     x24, x19, #21
    sub     x25, x20, #21
    str     x24, [sp, #0]
    str     x25, [sp, #8]
    mov     x0, x23
    bl      _find_cap
    cmp     x0, #0
    b.ge    .Lpcl_have
    bl      _alloc_cap
    cmp     x0, #0
    b.lt    .Lpcl_bad
    mov     x26, x0
    mov     x0, x26
    bl      _cap_ptr
    mov     x27, x0
    mov     x0, x27
    mov     x1, #CAP_SIZE
    bl      _secure_zero
    mov     w0, #1
    str     w0, [x27, CAP_USED]
    mov     x0, x27
    mov     x1, x23
    mov     x2, #16
    bl      _memcpy
    b       .Lpcl_common

.Lpcl_have:
    mov     x26, x0
    mov     x0, x26
    bl      _cap_ptr
    mov     x27, x0

.Lpcl_common:
    ldr     x24, [sp, #0]
    ldr     x25, [sp, #8]
    cmp     x25, #3
    b.ne    .Lpcl_try_kind
    mov     x0, x24
    mov     x1, x25
    adrp    x2, s_ps_dev@PAGE
    add     x2, x2, s_ps_dev@PAGEOFF
    mov     x3, #3
    bl      _field_eq
    cbz     x0, .Lpcl_bad
    mov     x0, x21
    mov     x1, x22
    mov     x2, #1
    mov     x3, #31
    bl      _valid_ident
    cbz     x0, .Lpcl_bad
    add     x0, x27, CAP_DEV
    mov     x1, #32
    bl      _secure_zero
    add     x0, x27, CAP_DEV
    mov     x1, x21
    mov     x2, x22
    bl      _memcpy
    b       .Lpcl_ok

.Lpcl_try_kind:
    cmp     x25, #4
    b.ne    .Lpcl_try_state
    mov     x0, x24
    mov     x1, x25
    adrp    x2, s_ps_kind@PAGE
    add     x2, x2, s_ps_kind@PAGEOFF
    mov     x3, #4
    bl      _field_eq
    cbz     x0, .Lpcl_bad
    mov     x0, x21
    mov     x1, x22
    adrp    x2, _s_dev@PAGE
    add     x2, x2, _s_dev@PAGEOFF
    mov     x3, #LEN_DEV
    bl      _field_eq
    cbnz    x0, .Lpcl_kind_dev
    mov     x0, x21
    mov     x1, x22
    adrp    x2, _s_admin@PAGE
    add     x2, x2, _s_admin@PAGEOFF
    mov     x3, #LEN_ADMIN
    bl      _field_eq
    cbz     x0, .Lpcl_bad
    mov     w0, #CAP_KIND_ADMIN
    b       .Lpcl_kind_set

.Lpcl_kind_dev:
    mov     w0, #CAP_KIND_DEV

.Lpcl_kind_set:
    str     w0, [x27, CAP_KIND]
    b       .Lpcl_ok

.Lpcl_try_state:
    cmp     x25, #5
    b.ne    .Lpcl_try_scopes
    mov     x0, x24
    mov     x1, x25
    adrp    x2, s_ps_state@PAGE
    add     x2, x2, s_ps_state@PAGEOFF
    mov     x3, #5
    bl      _field_eq
    cbz     x0, .Lpcl_bad
    mov     x0, x21
    mov     x1, x22
    adrp    x2, _s_active@PAGE
    add     x2, x2, _s_active@PAGEOFF
    mov     x3, #LEN_ACTIVE
    bl      _field_eq
    cbnz    x0, .Lpcl_state_active
    mov     x0, x21
    mov     x1, x22
    adrp    x2, _s_revoked@PAGE
    add     x2, x2, _s_revoked@PAGEOFF
    mov     x3, #LEN_REVOKED
    bl      _field_eq
    cbz     x0, .Lpcl_bad
    mov     w0, #CAP_ST_REVOKED
    b       .Lpcl_state_set

.Lpcl_state_active:
    mov     w0, #CAP_ST_ACTIVE

.Lpcl_state_set:
    str     w0, [x27, CAP_STATE]
    b       .Lpcl_ok

.Lpcl_try_scopes:
    cmp     x25, #6
    b.ne    .Lpcl_try_created
    mov     x0, x24
    mov     x1, x25
    adrp    x2, s_ps_scopes@PAGE
    add     x2, x2, s_ps_scopes@PAGEOFF
    mov     x3, #6
    bl      _field_eq
    cbz     x0, .Lpcl_try_prefix
    cmp     x22, #8
    b.ne    .Lpcl_bad
    add     x0, sp, #16
    mov     x1, x21
    mov     x2, #8
    bl      _hex_decode
    cmp     x0, #4
    b.ne    .Lpcl_bad
    add     x0, sp, #16
    bl      _be32_load
    cbz     w0, .Lpcl_bad
    mov     w1, #SCOPE_ALL
    bic     w2, w0, w1
    cbnz    w2, .Lpcl_bad
    str     w0, [x27, CAP_SCOPES]
    b       .Lpcl_ok

.Lpcl_try_prefix:
    ldr     x0, [sp, #0]
    ldr     x1, [sp, #8]
    adrp    x2, s_ps_prefix@PAGE
    add     x2, x2, s_ps_prefix@PAGEOFF
    mov     x3, #6
    bl      _field_eq
    cbz     x0, .Lpcl_bad
    add     x0, x27, CAP_PREFIX
    mov     x1, #72
    bl      _secure_zero
    cbz     x22, .Lpcl_ok
    tst     x22, #1
    b.ne    .Lpcl_bad
    lsr     x0, x22, #1
    cmp     x0, #MAX_PREFIX
    b.hi    .Lpcl_bad
    add     x0, x27, CAP_PREFIX
    mov     x1, x21
    mov     x2, x22
    bl      _hex_decode
    lsr     x1, x22, #1
    cmp     x0, x1
    b.ne    .Lpcl_bad
    add     x0, x27, CAP_PREFIX
    lsr     x1, x22, #1
    mov     x2, #1
    mov     x3, #MAX_PREFIX
    bl      _valid_ident
    cbz     x0, .Lpcl_bad
    b       .Lpcl_ok

.Lpcl_try_created:
    cmp     x25, #7
    b.ne    .Lpcl_try_fp
    ldr     x0, [sp, #0]
    ldr     x1, [sp, #8]
    adrp    x2, s_ps_created@PAGE
    add     x2, x2, s_ps_created@PAGEOFF
    mov     x3, #7
    bl      _field_eq
    cbz     x0, .Lpcl_try_expires
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #24
    bl      _dec_to_u64
    cbnz    x0, .Lpcl_bad
    ldr     x0, [sp, #24]
    str     x0, [x27, CAP_CREATED]
    b       .Lpcl_ok

.Lpcl_try_expires:
    ldr     x0, [sp, #0]
    ldr     x1, [sp, #8]
    adrp    x2, s_ps_expires@PAGE
    add     x2, x2, s_ps_expires@PAGEOFF
    mov     x3, #7
    bl      _field_eq
    cbz     x0, .Lpcl_try_wrapped
    mov     x0, x21
    mov     x1, x22
    add     x2, sp, #24
    bl      _dec_to_u64
    cbnz    x0, .Lpcl_bad
    ldr     x0, [sp, #24]
    str     x0, [x27, CAP_EXPIRES]
    b       .Lpcl_ok

.Lpcl_try_fp:
    cmp     x25, #2
    b.ne    .Lpcl_bad
    mov     x0, x24
    mov     x1, x25
    adrp    x2, s_ps_fp@PAGE
    add     x2, x2, s_ps_fp@PAGEOFF
    mov     x3, #2
    bl      _field_eq
    cbz     x0, .Lpcl_bad
    add     x0, x27, CAP_FP
    mov     x1, x21
    mov     x2, x22
    mov     x3, #32
    bl      _hex_field
    cbnz    x0, .Lpcl_bad
    b       .Lpcl_ok

.Lpcl_try_wrapped:
    ldr     x0, [sp, #0]
    ldr     x1, [sp, #8]
    adrp    x2, s_ps_wrapped@PAGE
    add     x2, x2, s_ps_wrapped@PAGEOFF
    mov     x3, #7
    bl      _field_eq
    cbz     x0, .Lpcl_bad
    add     x0, x27, CAP_WNONCE
    cbz     x22, .Lpcl_wrap_zero
    cmp     x22, #120
    b.ne    .Lpcl_bad
    mov     x1, x21
    mov     x2, #120
    bl      _hex_decode
    cmp     x0, #60
    b.ne    .Lpcl_bad
    b       .Lpcl_ok

.Lpcl_wrap_zero:
    mov     x1, #60
    bl      _secure_zero
    b       .Lpcl_ok

.Lpcl_ok:
    mov     x0, #0
    b       .Lpcl_ret

.Lpcl_bad:
    mov     x0, #-1

.Lpcl_ret:
    add     sp, sp, #48
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret

// 秘密版本与能力字段解析使用的字段名字符串。
// 这些常量与 store.nezha 文本字段名称保持一致。

.section __TEXT,__const
.p2align 3

s_ps_state:   .ascii "state"
s_ps_created: .ascii "created"
s_ps_changed: .ascii "changed"
s_ps_last4:   .ascii "last4"
s_ps_sm3:     .ascii "sm3"
s_ps_value:   .ascii "value"
s_ps_wrapped: .ascii "wrapped"
s_ps_dev:     .ascii "dev"
s_ps_kind:    .ascii "kind"
s_ps_scopes:  .ascii "scopes"
s_ps_prefix:  .ascii "prefix"
s_ps_expires: .ascii "expires"
s_ps_fp:      .ascii "fp"
