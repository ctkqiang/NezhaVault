// 本模块集中定义密码学标签、存储字段状态字符串与协议套件文本。
// 所有字符串均为只读常量，由密钥派生、AAD 构造与存储序列化模块引用。

.include "sys.inc"
.include "nezha.inc"

.section __TEXT,__const

.globl _s_verify
_s_verify:      .ascii "nezha-verify-v1"
.globl _s_master
_s_master:      .ascii "nezha-master-v1"
.globl _s_wrap
_s_wrap:        .ascii "nezha-wrap-v1"
.globl _s_audit
_s_audit:       .ascii "nezha-audit-v1"
.globl _s_meta
_s_meta:        .ascii "nezha-meta-v1"
.globl _s_masterfp
_s_masterfp:    .ascii "nezha-master-fp-v1"
.globl _s_pepper
_s_pepper:      .ascii "nezha-pepper-v1"
.globl _s_capwrap
_s_capwrap:     .ascii "nezha-cap-wrap-v1"
.globl _s_capfp
_s_capfp:       .ascii "nezha-cap-fp-v1"
.globl _s_secaad
_s_secaad:      .ascii "nezha-sec-v1"
.globl _s_suite
_s_suite:       .ascii "SM3/AES-256-GCM/HMAC-SM3/PBKDF2-SM3"
.globl _s_fmt
_s_fmt:         .ascii "format=nezha-store/1"

// 版本状态与能力类型、管理标识相关的固定字符串常量。
// 这些字符串同时用于协议响应和 store.nezha 文本序列化。
.globl _s_active
_s_active:      .ascii "active"
.globl _s_deprecated
_s_deprecated:  .ascii "deprecated"
.globl _s_revoked
_s_revoked:     .ascii "revoked"
.globl _s_destroyed
_s_destroyed:   .ascii "destroyed"
.globl _s_dev
_s_dev:         .ascii "dev"
.globl _s_admin
_s_admin:       .ascii "admin"
.globl _s_zeros4
_s_zeros4:      .ascii "****"
.globl _s_proto_v1
_s_proto_v1:    .ascii "1"
