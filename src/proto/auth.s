// auth.s -- 审计主体构造、权限映射与能力认证。
//
// 负责 canonical 请求的 HMAC-SM3 校验、能力解包与指纹检查、时间窗验证和重放检测。

.include "sys.inc"
.include "nezha.inc"

.text

// 根据认证块构造审计主体字符串。
// 认证类型 0 输出 anon，管理员输出 admin:<principal>，开发者输出 dev:<principal>:
// <key_id>；空或畸形认证块输出 anon 并返回错误标记。
.globl  _build_who
.p2align 2
_build_who:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]

    mov     x19, x0
    mov     x20, x1
    adrp    x0, _g_who_len@PAGE
    add     x0, x0, _g_who_len@PAGEOFF
    str     xzr, [x0]
    adrp    x23, _g_who@PAGE
    add     x23, x23, _g_who@PAGEOFF
    cbz     x20, .Lbw_anon
    cmp     x20, #AUTH_HDR
    b.lo    .Lbw_anon_bad
    ldrb    w21, [x19, A_TYPE]
    add     x0, x19, #A_PLEN
    bl      _be16_load
    mov     x22, x0
    add     x0, x19, #A_IDLEN
    bl      _be16_load
    mov     x24, x0
    add     x1, x22, x24
    add     x1, x1, #AUTH_HDR
    cmp     x1, x20
    b.ne    .Lbw_anon_bad
    cmp     x22, #64
    b.hi    .Lbw_anon_bad
    cmp     x24, #32
    b.hi    .Lbw_anon_bad
    cmp     w21, #1
    b.eq    .Lbw_admin
    cmp     w21, #2
    b.eq    .Lbw_dev
    b       .Lbw_anon_bad

.Lbw_admin:
    mov     x0, x23
    adrp    x1, s_w_admin@PAGE
    add     x1, x1, s_w_admin@PAGEOFF
    mov     x2, #6
    bl      _memcpy
    add     x0, x23, #6
    add     x1, x19, #AUTH_HDR
    mov     x2, x22
    bl      _memcpy
    add     x23, x22, #6
    adrp    x0, _g_who_len@PAGE
    add     x0, x0, _g_who_len@PAGEOFF
    str     x23, [x0]
    mov     x0, #0
    b       .Lbw_ret

.Lbw_dev:
    mov     x0, x23
    adrp    x1, s_w_dev@PAGE
    add     x1, x1, s_w_dev@PAGEOFF
    mov     x2, #4
    bl      _memcpy
    add     x0, x23, #4
    add     x1, x19, #AUTH_HDR
    mov     x2, x22
    bl      _memcpy
    add     x0, x23, #4
    add     x0, x0, x22
    mov     w1, #':'
    strb    w1, [x0]
    add     x0, x0, #1
    add     x1, x19, #AUTH_HDR
    add     x1, x1, x22
    mov     x2, x24
    bl      _memcpy
    add     x23, x22, #4
    add     x23, x23, #1
    add     x23, x23, x24
    adrp    x0, _g_who_len@PAGE
    add     x0, x0, _g_who_len@PAGEOFF
    str     x23, [x0]
    mov     x0, #0
    b       .Lbw_ret

.Lbw_anon_bad:
    mov     x24, #-1
    b       .Lbw_anon_copy

.Lbw_anon:
    mov     x24, #0

.Lbw_anon_copy:
    adrp    x23, _g_who@PAGE
    add     x23, x23, _g_who@PAGEOFF
    mov     x0, x23
    adrp    x1, s_w_anon@PAGE
    add     x1, x1, s_w_anon@PAGEOFF
    mov     x2, #4
    bl      _memcpy
    adrp    x0, _g_who_len@PAGE
    add     x0, x0, _g_who_len@PAGEOFF
    mov     x1, #4
    str     x1, [x0]
    mov     x0, x24

.Lbw_ret:
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 把操作码映射为执行该操作所需的能力权限位。
// 未知操作码返回 0，由请求调度器转换为不支持操作错误。
.globl  _op_required_scope
.p2align 2
_op_required_scope:
    cmp     w0, #OP_SECRET_PUT
    b.ne    1f
    mov     w0, #SCOPE_WRITE
    ret
1:  cmp w0, #OP_SECRET_GET
    b.ne    2f
    mov     w0, #SCOPE_READ
    ret
2:  cmp w0, #OP_SECRET_INSPECT
    b.ne    3f
    mov     w0, #SCOPE_INSPECT
    ret
3:  cmp w0, #OP_SECRET_LIST
    b.ne    4f
    mov     w0, #SCOPE_LIST
    ret
4:  cmp w0, #OP_SECRET_DEPRECATE
    b.ne    5f
    mov     w0, #SCOPE_DEPRECATE
    ret
5:  cmp w0, #OP_SECRET_ACTIVATE
    b.ne    6f
    mov     w0, #SCOPE_ACTIVATE
    ret
6:  cmp w0, #OP_SECRET_REVOKE
    b.ne    7f
    mov     w0, #SCOPE_REVOKE
    ret
7:  cmp w0, #OP_SECRET_DESTROY
    b.ne    8f
    mov     w0, #SCOPE_DESTROY
    ret
8:  cmp w0, #OP_CAP_ISSUE
    b.ne    9f
    mov     w0, #SCOPE_CAP_MANAGE
    ret
9:  cmp w0, #OP_CAP_LIST
    b.ne    10f
    mov     w0, #SCOPE_CAP_MANAGE
    ret
10: cmp w0, #OP_CAP_REVOKE
    b.ne    11f
    mov     w0, #SCOPE_CAP_MANAGE
    ret
11: cmp w0, #OP_CAP_ROTATE
    b.ne    12f
    mov     w0, #SCOPE_CAP_MANAGE
    ret
12: cmp w0, #OP_CAP_INSPECT
    b.ne    13f
    mov     w0, #SCOPE_CAP_MANAGE
    ret
13: cmp w0, #OP_AUDIT_VERIFY
    b.ne    14f
    mov     w0, #SCOPE_AUDIT_READ
    ret
14: cmp w0, #OP_AUDIT_TAIL
    b.ne    15f
    mov     w0, #SCOPE_AUDIT_READ
    ret
15: cmp w0, #OP_AUDIT_HEAD
    b.ne    16f
    mov     w0, #SCOPE_AUDIT_READ
    ret
16: cmp w0, #OP_SHUTDOWN
    b.ne    17f
    mov     w0, #SCOPE_CAP_MANAGE
    ret
17: mov w0, #0
    ret

// 验证请求认证块并设置当前已认证能力索引。
// 流程包括认证块结构检查、能力查找、类型与主体匹配、吊销和过期判断、时间戳窗口、
// 使用 K_wrap 解包能力密钥并校验指纹、HMAC-SM3
// 规范请求摘要验证以及随机数重放缓存检查。
.globl  _auth_verify
.p2align 2
_auth_verify:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]
    sub     sp, sp, #544
    str     x0, [sp, #480]
    str     x1, [sp, #488]
    str     x2, [sp, #496]
    str     x3, [sp, #504]
    str     x4, [sp, #520]

    mov     x26, #E_AUTH
    cmp     x4, #AUTH_HDR
    b.lo    .Lav_exit
    mov     x19, x3
    ldrb    w0, [x19, A_SCHEME]
    cmp     w0, #1
    b.ne    .Lav_exit
    ldrh    w0, [x19, A_RSV]
    cbnz    w0, .Lav_exit
    ldrb    w0, [x19, A_TYPE]
    mov     x21, x0
    cmp     w0, #1
    b.eq    .Lav_type_ok
    cmp     w0, #2
    b.ne    .Lav_exit

.Lav_type_ok:
    add     x0, x19, #A_PLEN
    bl      _be16_load
    mov     x22, x0
    add     x0, x19, #A_IDLEN
    bl      _be16_load
    mov     x23, x0
    add     x0, x22, x23
    add     x0, x0, #AUTH_HDR
    ldr     x1, [sp, #520]
    cmp     x0, x1
    b.ne    .Lav_exit
    cmp     x22, #64
    b.hi    .Lav_exit
    cmp     x23, #16
    b.ne    .Lav_exit
    add     x24, x19, #AUTH_HDR
    add     x25, x24, x22
    mov     x0, x25
    bl      _find_cap
    cmp     x0, #0
    b.lt    .Lav_exit
    mov     x20, x0
    mov     x0, x20
    bl      _cap_ptr
    mov     x19, x0
    ldr     w0, [x19, CAP_KIND]
    cmp     x21, #1
    b.ne    .Lav_kind_dev
    cmp     w0, #CAP_KIND_ADMIN
    b.ne    .Lav_exit
    b       .Lav_kind_ok

.Lav_kind_dev:
    cmp     w0, #CAP_KIND_DEV
    b.ne    .Lav_exit

.Lav_kind_ok:
    add     x0, x19, CAP_DEV
    bl      _strlen
    mov     x27, x0
    cmp     x27, x22
    b.ne    .Lav_exit
    add     x0, x19, CAP_DEV
    mov     x1, x24
    mov     x2, x22
    bl      _ct_equal
    cbz     x0, .Lav_exit
    ldr     w0, [x19, CAP_STATE]
    cmp     w0, #CAP_ST_REVOKED
    b.eq    .Lav_cap_revoked
    cmp     w0, #CAP_ST_ACTIVE
    b.ne    .Lav_exit
    b       .Lav_st_ok

.Lav_cap_revoked:
    mov     x26, #E_CAP_REVOKED
    b       .Lav_exit

// 先解包能力密钥并验证指纹与 HMAC-SM3 请求签名，再检查能力有效期与时间戳窗口，
// 避免未认证调用方借助 timestamp=0 枚举活跃能力编号与主体。

.Lav_st_ok:
    add     x0, sp, #0
    add     x1, x19, #CAP_ID
    add     x2, x19, #CAP_DEV
    mov     x3, x27
    bl      _build_aad_cap
    mov     x28, x0
    adrp    x0, _g_k_wrap@PAGE
    add     x0, x0, _g_k_wrap@PAGEOFF
    add     x1, x19, #CAP_WNONCE
    mov     x2, sp
    mov     x3, x28
    add     x4, x19, #CAP_WCT
    mov     x5, #32
    add     x6, sp, #128
    add     x7, x19, #CAP_WTAG
    bl      _aes_gcm_decrypt_key
    cbnz    x0, .Lav_exit

// 校验解包得到的能力密钥指纹是否与存储记录中的 SM3 指纹一致。
// 指纹不匹配说明包裹密钥或能力记录损坏，直接按认证失败处理。
    add     x0, sp, #192
    adrp    x1, _s_capfp@PAGE
    add     x1, x1, _s_capfp@PAGEOFF
    mov     x2, #LEN_CAPFP
    bl      _memcpy
    add     x0, sp, #207
    add     x1, sp, #128
    mov     x2, #32
    bl      _memcpy
    add     x0, sp, #160
    add     x1, sp, #192
    mov     x2, #47
    bl      _sm3_hash
    add     x0, sp, #160
    add     x1, x19, #CAP_FP
    mov     x2, #32
    bl      _ct_equal
    cbz     x0, .Lav_fail_zero

// 对请求头、认证前缀、主体、能力编号与请求体计算 HMAC-SM3。
// 使用解包后的 32 字节能力密钥进行增量摘要，并与认证块中的 MAC 字段常量时间比较。
    add     x0, sp, #256
    add     x1, sp, #128
    mov     x2, #32
    bl      _hmac_init
    add     x0, sp, #256
    ldr     x1, [sp, #480]
    mov     x2, #48
    bl      _hmac_update
    add     x0, sp, #256
    ldr     x1, [sp, #504]
    mov     x2, #8
    bl      _hmac_update
    add     x0, sp, #256
    mov     x1, x24
    mov     x2, x22
    bl      _hmac_update
    add     x0, sp, #256
    mov     x1, x25
    mov     x2, x23
    bl      _hmac_update
    add     x0, sp, #256
    ldr     x1, [sp, #488]
    ldr     x2, [sp, #496]
    bl      _hmac_update
    add     x0, sp, #256
    add     x1, sp, #448
    bl      _hmac_final
    add     x0, sp, #448
    ldr     x1, [sp, #504]
    add     x1, x1, #A_MAC
    mov     x2, #32
    bl      _ct_equal
    cbz     x0, .Lav_fail_zero

    // HMAC 验证通过后，检查能力有效期与 ±300 秒时间戳窗口。
    bl      _now_sec
    str     x0, [sp, #512]
    ldr     x1, [x19, CAP_EXPIRES]
    cbz     x1, .Lav_exp_ok
    cmp     x0, x1
    b.ls    .Lav_exp_ok
    mov     x26, #E_EXPIRED
    b       .Lav_exit

.Lav_exp_ok:
    ldr     x0, [sp, #480]
    add     x0, x0, #RH_TS
    bl      _be64_load
    mov     x1, x0
    ldr     x2, [sp, #512]
    sub     x3, x2, x1
    cmp     x3, #0
    b.ge    .Lav_ts_abs
    neg     x3, x3

.Lav_ts_abs:
    cmp     x3, #300
    b.ls    .Lav_ts_ok
    mov     x26, #E_EXPIRED
    b       .Lav_exit

.Lav_ts_ok:
    mov     x28, #0

// 扫描进程内重放缓存，检查当前能力编号与请求随机数是否已出现过。
// 未命中时写入环形缓存槽并推进索引，命中则返回 E_REPLAY 拒绝重放请求。

.Lav_replay_loop:
    cmp     x28, #REPLAY_SLOTS
    b.hs    .Lav_replay_add
    lsl     x1, x28, #5
    adrp    x2, _g_replay@PAGE
    add     x2, x2, _g_replay@PAGEOFF
    add     x27, x2, x1
    mov     x0, x27
    mov     x1, x25
    mov     x2, #16
    bl      _ct_equal
    cbz     x0, .Lav_replay_next
    add     x0, x27, #16
    ldr     x1, [sp, #480]
    add     x1, x1, #RH_NONCE
    mov     x2, #16
    bl      _ct_equal
    cbnz    x0, .Lav_replay_hit

.Lav_replay_next:
    add     x28, x28, #1
    b       .Lav_replay_loop

.Lav_replay_add:
    adrp    x0, _g_replay_idx@PAGE
    add     x0, x0, _g_replay_idx@PAGEOFF
    ldr     x1, [x0]
    add     x2, x1, #1
    str     x2, [x0]
    and     x1, x1, #(REPLAY_SLOTS-1)
    lsl     x1, x1, #5
    adrp    x2, _g_replay@PAGE
    add     x2, x2, _g_replay@PAGEOFF
    add     x27, x2, x1
    mov     x0, x27
    mov     x1, x25
    mov     x2, #16
    bl      _memcpy
    add     x0, x27, #16
    ldr     x1, [sp, #480]
    add     x1, x1, #RH_NONCE
    mov     x2, #16
    bl      _memcpy
    adrp    x0, _g_auth_cap_idx@PAGE
    add     x0, x0, _g_auth_cap_idx@PAGEOFF
    str     w20, [x0]
    mov     x26, #0
    b       .Lav_exit

.Lav_replay_hit:
    mov     x26, #E_REPLAY
    b       .Lav_exit

.Lav_fail_zero:
    mov     x26, #E_AUTH

.Lav_exit:
    mov     x0, sp
    mov     x1, #544
    bl      _secure_zero
    mov     x0, x26

    add     sp, sp, #544
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 审计主体字符串使用的前缀常量。
// 分别对应管理员、开发者与匿名请求主体。

.section __TEXT,__const
.p2align 3

s_w_admin: .ascii "admin:"
s_w_dev:   .ascii "dev:"
s_w_anon:  .ascii "anon"
