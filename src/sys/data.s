// data.s -- 密码学标签、状态字符串与协议文本常量。
//
// 字符串位于只读数据段并通过全局符号导出，供密钥派生、AAD
// 构造与存储序列化模块共享。

.include "sys.inc"
.include "nezha.inc"

.globl  _s_verify
.globl  _s_master
.globl  _s_wrap
.globl  _s_audit
.globl  _s_meta
.globl  _s_store2
.globl  _s_masterfp
.globl  _s_pepper
.globl  _s_capwrap
.globl  _s_capfp
.globl  _s_secaad
.globl  _s_suite
.globl  _s_fmt
.globl  _s_active
.globl  _s_deprecated
.globl  _s_revoked
.globl  _s_destroyed
.globl  _s_dev
.globl  _s_admin
.globl  _s_zeros4
.globl  _s_proto_v1

.section __TEXT,__const
.p2align 3

_s_verify:     .ascii "nezha-verify-v1"
_s_master:     .ascii "nezha-master-v1"
_s_wrap:       .ascii "nezha-wrap-v1"
_s_audit:      .ascii "nezha-audit-v1"
_s_meta:       .ascii "nezha-meta-v1"
_s_store2:     .ascii "nezha-store-v2"
_s_masterfp:   .ascii "nezha-master-fp-v1"
_s_pepper:     .ascii "nezha-pepper-v1"
_s_capwrap:    .ascii "nezha-cap-wrap-v1"
_s_capfp:      .ascii "nezha-cap-fp-v1"
_s_secaad:     .ascii "nezha-sec-v1"
_s_suite:      .ascii "SM3/AES-256-GCM/HMAC-SM3/PBKDF2-SM3"
_s_fmt:        .ascii "format=nezha-store/1"

// 版本状态与能力类型、管理标识相关的固定字符串常量。
// 这些字符串同时用于协议响应和 store.nezha 文本序列化。
_s_active:     .ascii "active"
_s_deprecated: .ascii "deprecated"
_s_revoked:    .ascii "revoked"
_s_destroyed:  .ascii "destroyed"
_s_dev:        .ascii "dev"
_s_admin:      .ascii "admin"
_s_zeros4:     .ascii "****"
_s_proto_v1:   .ascii "1"
