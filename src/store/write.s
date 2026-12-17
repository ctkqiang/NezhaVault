// write.s -- store.nezha 文本序列化与暂存写入。
//
// 把头部、秘密版本、能力记录与 meta.mac 密封行写入临时文件，并执行 fsync
// 与缓冲区清零。

.include "sys.inc"
.include "nezha.inc"

.text

// 格式化并写出一个普通 key=value 文本行。
// 先拼接键、值与换行符，再调用行输出函数写入并更新全文件校验上下文。
.p2align 2
_store_kv_raw:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    bl      _line_reset
    mov     x0, x21
    mov     x1, x22
    bl      _line_add
    mov     x0, x23
    mov     x1, x24
    bl      _line_add
    bl      _line_nl
    mov     x0, x19
    mov     x1, x20
    bl      _line_emit

    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 格式化并写出一个十六进制值字段行。
// 把二进制字段编码为小写十六进制后追加，再写入文件并更新 HMAC。
.p2align 2
_store_kv_hex:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    mov     x24, x5
    bl      _line_reset
    mov     x0, x21
    mov     x1, x22
    bl      _line_add
    mov     x0, x23
    mov     x1, x24
    bl      _line_add_hex
    bl      _line_nl
    mov     x0, x19
    mov     x1, x20
    bl      _line_emit

    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 格式化并写出一个十进制数值字段行。
// 支持迭代次数与时间戳等整数配置字段的序列化。
.p2align 2
_store_kv_dec:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    mov     x21, x2
    mov     x22, x3
    mov     x23, x4
    bl      _line_reset
    mov     x0, x21
    mov     x1, x22
    bl      _line_add
    mov     x0, x23
    bl      _line_add_dec
    bl      _line_nl
    mov     x0, x19
    mov     x1, x20
    bl      _line_emit

    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 把当前内存状态完整序列化为临时 store.nezha.tmp 文件。
// 函数依次写头部、全部秘密版本、全部能力记录和最终 meta.mac 密封行，对临时文件执行
// fsync 后关闭。
.globl  _store_stage
.p2align 2
_store_stage:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #224

    bl      _build_store_paths
    cbnz    x0, .Lss_ret_early
    adrp    x0, _g_tmp_path@PAGE
    add     x0, x0, _g_tmp_path@PAGEOFF
    mov     x1, #(O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW)
    mov     x2, #0600
    SYS     SYS_open
    cmp     x0, #0
    b.lt    .Lss_ret_early
    mov     x19, x0
    mov     x0, x19
    mov     x1, #0600
    SYS     SYS_fchmod
    cmp     x0, #0
    b.lt    .Lss_fail
    mov     x0, sp
    adrp    x1, _g_k_meta@PAGE
    add     x1, x1, _g_k_meta@PAGEOFF
    mov     x2, #32
    bl      _hmac_init

    mov     x0, x19
    mov     x1, sp
    adrp    x2, _s_fmt@PAGE
    add     x2, x2, _s_fmt@PAGEOFF
    mov     x3, #LEN_FMT
    adrp    x4, _s_zeros4@PAGE
    add     x4, x4, _s_zeros4@PAGEOFF
    mov     x5, #0
    bl      _store_kv_raw
    cbnz    x0, .Lss_fail

    mov     x0, x19
    mov     x1, sp
    adrp    x2, s_k_vault@PAGE
    add     x2, x2, s_k_vault@PAGEOFF
    mov     x3, #6
    adrp    x4, _g_vault_id@PAGE
    add     x4, x4, _g_vault_id@PAGEOFF
    adrp    x5, _g_vault_id_len@PAGE
    add     x5, x5, _g_vault_id_len@PAGEOFF
    ldr     x5, [x5]
    bl      _store_kv_raw
    cbnz    x0, .Lss_fail

    mov     x0, x19
    mov     x1, sp
    adrp    x2, s_k_kdf@PAGE
    add     x2, x2, s_k_kdf@PAGEOFF
    mov     x3, #4
    adrp    x4, s_v_kdf@PAGE
    add     x4, x4, s_v_kdf@PAGEOFF
    mov     x5, #15
    bl      _store_kv_raw
    cbnz    x0, .Lss_fail

    mov     x0, x19
    mov     x1, sp
    adrp    x2, s_k_iter@PAGE
    add     x2, x2, s_k_iter@PAGEOFF
    mov     x3, #5
    adrp    x4, _g_iterations@PAGE
    add     x4, x4, _g_iterations@PAGEOFF
    ldr     w4, [x4]
    bl      _store_kv_dec
    cbnz    x0, .Lss_fail

    mov     x0, x19
    mov     x1, sp
    adrp    x2, s_k_salt@PAGE
    add     x2, x2, s_k_salt@PAGEOFF
    mov     x3, #5
    adrp    x4, _g_salt@PAGE
    add     x4, x4, _g_salt@PAGEOFF
    mov     x5, #32
    bl      _store_kv_hex
    cbnz    x0, .Lss_fail

    mov     x0, x19
    mov     x1, sp
    adrp    x2, s_k_verifier@PAGE
    add     x2, x2, s_k_verifier@PAGEOFF
    mov     x3, #9
    adrp    x4, _g_verifier@PAGE
    add     x4, x4, _g_verifier@PAGEOFF
    mov     x5, #32
    bl      _store_kv_hex
    cbnz    x0, .Lss_fail

    mov     x0, x19
    mov     x1, sp
    adrp    x2, s_k_masterfp@PAGE
    add     x2, x2, s_k_masterfp@PAGEOFF
    mov     x3, #10
    adrp    x4, _g_master_fp@PAGE
    add     x4, x4, _g_master_fp@PAGEOFF
    mov     x5, #32
    bl      _store_kv_hex
    cbnz    x0, .Lss_fail

    mov     x0, x19
    mov     x1, sp
    adrp    x2, s_k_pepnonce@PAGE
    add     x2, x2, s_k_pepnonce@PAGEOFF
    mov     x3, #13
    adrp    x4, _g_pepper_nonce@PAGE
    add     x4, x4, _g_pepper_nonce@PAGEOFF
    mov     x5, #12
    bl      _store_kv_hex
    cbnz    x0, .Lss_fail

    mov     x0, x19
    mov     x1, sp
    adrp    x2, s_k_pepct@PAGE
    add     x2, x2, s_k_pepct@PAGEOFF
    mov     x3, #10
    adrp    x4, _g_pepper_ct@PAGE
    add     x4, x4, _g_pepper_ct@PAGEOFF
    mov     x5, #32
    bl      _store_kv_hex
    cbnz    x0, .Lss_fail

    mov     x0, x19
    mov     x1, sp
    adrp    x2, s_k_peptag@PAGE
    add     x2, x2, s_k_peptag@PAGEOFF
    mov     x3, #11
    adrp    x4, _g_pepper_tag@PAGE
    add     x4, x4, _g_pepper_tag@PAGEOFF
    mov     x5, #16
    bl      _store_kv_hex
    cbnz    x0, .Lss_fail

    mov     x20, #0

// 遍历所有秘密槽与版本数组，逐字段写出状态、时间戳、末四位、摘要及密文信封。
// 被吊销或销毁的版本不写出密文与包裹密钥，只保留元数据与摘要。

.Lss_sec_loop:
    cmp     x20, #MAX_SECRETS
    b.hs    .Lss_caps
    mov     x0, x20
    bl      _secret_ptr
    mov     x21, x0
    ldr     w1, [x21, SEC_USED]
    cbz     w1, .Lss_sec_next
    add     x22, x21, SEC_NAME
    mov     x0, x22
    bl      _strlen
    mov     x23, x0
    mov     x24, #1

.Lss_ver_loop:
    ldr     w0, [x21, SEC_VCOUNT]
    cmp     w0, #MAX_VERSIONS
    b.hi    .Lss_bad_state
    cmp     w24, w0
    b.hi    .Lss_sec_next
    mov     x0, x20
    mov     x1, x24
    bl      _version_ptr
    mov     x25, x0

    ldr     w0, [x25, V_STATE]
    bl      _state_str
    mov     x26, x0
    mov     x27, x1
    mov     x0, x22
    mov     x1, x23
    mov     w2, w24
    adrp    x3, s_f_state@PAGE
    add     x3, x3, s_f_state@PAGEOFF
    mov     x4, #7
    bl      _store_prefix_secret
    mov     x0, x26
    mov     x1, x27
    bl      _line_add
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x22
    mov     x1, x23
    mov     w2, w24
    adrp    x3, s_f_created@PAGE
    add     x3, x3, s_f_created@PAGEOFF
    mov     x4, #9
    bl      _store_prefix_secret
    ldr     x0, [x25, V_CREATED]
    bl      _line_add_dec
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x22
    mov     x1, x23
    mov     w2, w24
    adrp    x3, s_f_changed@PAGE
    add     x3, x3, s_f_changed@PAGEOFF
    mov     x4, #9
    bl      _store_prefix_secret
    ldr     x0, [x25, V_CHANGED]
    bl      _line_add_dec
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x22
    mov     x1, x23
    mov     w2, w24
    adrp    x3, s_f_last4@PAGE
    add     x3, x3, s_f_last4@PAGEOFF
    mov     x4, #7
    bl      _store_prefix_secret
    add     x0, x25, V_LAST4
    mov     x1, #4
    bl      _line_add_hex
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x22
    mov     x1, x23
    mov     w2, w24
    adrp    x3, s_f_sm3@PAGE
    add     x3, x3, s_f_sm3@PAGEOFF
    mov     x4, #5
    bl      _store_prefix_secret
    add     x0, x25, V_DIGEST
    mov     x1, #32
    bl      _line_add_hex
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x22
    mov     x1, x23
    mov     w2, w24
    adrp    x3, s_f_value@PAGE
    add     x3, x3, s_f_value@PAGEOFF
    mov     x4, #7
    bl      _store_prefix_secret
    ldr     w0, [x25, V_STATE]
    cmp     w0, #ST_ACTIVE
    b.eq    .Lss_value_live
    cmp     w0, #ST_DEPRECATED
    b.ne    .Lss_value_empty

.Lss_value_live:
    ldrh    w26, [x25, V_CTLEN]
    cbz     w26, .Lss_value_empty
    cmp     w26, #MAX_VALUE
    b.hi    .Lss_bad_state
    add     x0, x25, V_NONCE
    mov     x1, #12
    bl      _line_add_hex
    add     x0, x25, V_CT
    mov     x1, x26
    bl      _line_add_hex
    add     x0, x25, #4096
    add     x0, x0, #76
    mov     x1, #16
    bl      _line_add_hex

.Lss_value_empty:
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x22
    mov     x1, x23
    mov     w2, w24
    adrp    x3, s_f_wrapped@PAGE
    add     x3, x3, s_f_wrapped@PAGEOFF
    mov     x4, #9
    bl      _store_prefix_secret
    ldr     w0, [x25, V_STATE]
    cmp     w0, #ST_ACTIVE
    b.eq    .Lss_wrap_live
    cmp     w0, #ST_DEPRECATED
    b.ne    .Lss_wrap_empty

.Lss_wrap_live:
    ldrh    w26, [x25, V_CTLEN]
    cbz     w26, .Lss_wrap_empty
    add     x0, x25, #4096
    add     x0, x0, #92
    mov     x1, #12
    bl      _line_add_hex
    add     x0, x25, #4096
    add     x0, x0, #104
    mov     x1, #32
    bl      _line_add_hex
    add     x0, x25, #4096
    add     x0, x0, #136
    mov     x1, #16
    bl      _line_add_hex

.Lss_wrap_empty:
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    add     x24, x24, #1
    b       .Lss_ver_loop

.Lss_sec_next:
    add     x20, x20, #1
    b       .Lss_sec_loop

.Lss_caps:
    mov     x20, #0

// 遍历所有能力槽，写出开发者、类型、状态、权限、前缀、有效期、指纹与包裹密钥。
// 已吊销能力不写出包裹密钥字段。

.Lss_cap_loop:
    cmp     x20, #MAX_CAPS
    b.hs    .Lss_meta
    mov     x0, x20
    bl      _cap_ptr
    mov     x21, x0
    ldr     w1, [x21, CAP_USED]
    cbz     w1, .Lss_cap_next

    mov     x0, x21
    adrp    x1, s_f_dev@PAGE
    add     x1, x1, s_f_dev@PAGEOFF
    mov     x2, #5
    bl      _store_prefix_cap
    add     x0, x21, CAP_DEV
    bl      _strlen
    mov     x1, x0
    add     x0, x21, CAP_DEV
    bl      _line_add
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x21
    adrp    x1, s_f_kind@PAGE
    add     x1, x1, s_f_kind@PAGEOFF
    mov     x2, #6
    bl      _store_prefix_cap
    ldr     w0, [x21, CAP_KIND]
    bl      _kind_str
    bl      _line_add
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x21
    adrp    x1, s_f_state@PAGE
    add     x1, x1, s_f_state@PAGEOFF
    mov     x2, #7
    bl      _store_prefix_cap
    ldr     w0, [x21, CAP_STATE]
    bl      _cap_state_str
    bl      _line_add
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x21
    adrp    x1, s_f_scopes@PAGE
    add     x1, x1, s_f_scopes@PAGEOFF
    mov     x2, #8
    bl      _store_prefix_cap
    ldr     w0, [x21, CAP_SCOPES]
    bl      _line_add_hex32
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x21
    adrp    x1, s_f_prefix@PAGE
    add     x1, x1, s_f_prefix@PAGEOFF
    mov     x2, #8
    bl      _store_prefix_cap
    add     x0, x21, CAP_PREFIX
    bl      _strlen
    mov     x1, x0
    add     x0, x21, CAP_PREFIX
    bl      _line_add_hex
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x21
    adrp    x1, s_f_created@PAGE
    add     x1, x1, s_f_created@PAGEOFF
    mov     x2, #9
    bl      _store_prefix_cap
    ldr     x0, [x21, CAP_CREATED]
    bl      _line_add_dec
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x21
    adrp    x1, s_f_expires@PAGE
    add     x1, x1, s_f_expires@PAGEOFF
    mov     x2, #9
    bl      _store_prefix_cap
    ldr     x0, [x21, CAP_EXPIRES]
    bl      _line_add_dec
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x21
    adrp    x1, s_f_fp@PAGE
    add     x1, x1, s_f_fp@PAGEOFF
    mov     x2, #4
    bl      _store_prefix_cap
    add     x0, x21, CAP_FP
    mov     x1, #32
    bl      _line_add_hex
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

    mov     x0, x21
    adrp    x1, s_f_wrapped@PAGE
    add     x1, x1, s_f_wrapped@PAGEOFF
    mov     x2, #9
    bl      _store_prefix_cap
    ldr     w0, [x21, CAP_STATE]
    cmp     w0, #CAP_ST_ACTIVE
    b.ne    .Lss_cap_wrap_empty
    add     x0, x21, CAP_WNONCE
    mov     x1, #12
    bl      _line_add_hex
    add     x0, x21, CAP_WCT
    mov     x1, #32
    bl      _line_add_hex
    add     x0, x21, CAP_WTAG
    mov     x1, #16
    bl      _line_add_hex

.Lss_cap_wrap_empty:
    bl      _line_nl
    mov     x0, x19
    mov     x1, sp
    bl      _line_emit
    cbnz    x0, .Lss_fail

.Lss_cap_next:
    add     x20, x20, #1
    b       .Lss_cap_loop

// 使用元数据密钥对先前写出的全部内容计算 HMAC-SM3，并把它作为最后一行写入临时文件。
// 写入后执行 fsync 与 close，并把行缓冲区清零。

.Lss_meta:

    mov     x0, sp
    add     x1, sp, #192
    bl      _hmac_final
    bl      _line_reset
    adrp    x0, s_k_metamac@PAGE
    add     x0, x0, s_k_metamac@PAGEOFF
    mov     x1, #9
    bl      _line_add
    add     x0, sp, #192
    mov     x1, #32
    bl      _line_add_hex
    bl      _line_nl
    mov     x0, x19
    mov     x1, #0
    bl      _line_emit
    cbnz    x0, .Lss_fail
.Lss_fsync_retry:
    mov     x0, x19
    SYS     SYS_fsync
    cmp     x0, #-EINTR
    b.eq    .Lss_fsync_retry
    cmp     x0, #0
    b.lt    .Lss_fail_fd
    mov     x0, x19
    SYS     SYS_close
    cmp     x0, #0
    b.lt    .Lss_fail_unlink
    mov     x0, #0
    b       .Lss_ret

.Lss_bad_state:
    mov     x0, #-EINVAL

.Lss_fail:
.Lss_fail_fd:
    mov     x22, x0
    mov     x0, x19
    SYS     SYS_close
    mov     x0, x22

.Lss_fail_unlink:
    mov     x22, x0
    adrp    x0, _g_tmp_path@PAGE
    add     x0, x0, _g_tmp_path@PAGEOFF
    SYS     SYS_unlink
    mov     x0, x22

.Lss_ret:
    mov     x22, x0
    mov     x0, sp
    mov     x1, #224
    bl      _secure_zero
    adrp    x0, _g_linebuf@PAGE
    add     x0, x0, _g_linebuf@PAGEOFF
    mov     x1, #16384
    bl      _secure_zero
    mov     x0, x22

    add     sp, sp, #224
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret

.Lss_ret_early:
    b       .Lss_ret

// 存储序列化使用的字段名、头部键名与默认 KDF 文本常量。
// 这些常量只由存储写入模块引用，和写出的文本格式一一对应。

.section __TEXT,__const
.p2align 3

s_f_state:       .ascii ".state="
s_f_created:     .ascii ".created="
s_f_changed:     .ascii ".changed="
s_f_last4:       .ascii ".last4="
s_f_sm3:         .ascii ".sm3="
s_f_value:       .ascii ".value="
s_f_wrapped:     .ascii ".wrapped="
s_f_dev:         .ascii ".dev="
s_f_kind:        .ascii ".kind="
s_f_scopes:      .ascii ".scopes="
s_f_prefix:      .ascii ".prefix="
s_f_expires:     .ascii ".expires="
s_f_fp:          .ascii ".fp="
s_f_name_prefix: .ascii ".name_prefix="
s_nl:            .ascii "\n"
s_k_vault:       .ascii "vault="
s_k_kdf:         .ascii "kdf="
s_k_iter:        .ascii "iter="
s_k_salt:        .ascii "salt="
s_k_verifier:    .ascii "verifier="
s_k_masterfp:    .ascii "master_fp="
s_k_pepnonce:    .ascii "pepper_nonce="
s_k_pepct:       .ascii "pepper_ct="
s_k_peptag:      .ascii "pepper_tag="
s_k_metamac:     .ascii "meta.mac="
s_v_kdf:         .ascii "pbkdf2-hmac-sm3"
