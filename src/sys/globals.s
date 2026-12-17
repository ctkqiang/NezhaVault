// 本模块分配进程级全局状态。
// 数据段保存文件描述符、配置项、协议暂存状态与审计上下文，BSS 段保存大块状态数组与连接表。

.include "sys.inc"
.include "nezha.inc"

.section __DATA,__data

.globl _g_pass_fd
_g_pass_fd:     .long -1
.globl _g_audit_fd
_g_audit_fd:    .long -1
.globl _g_listen_fd
_g_listen_fd:   .long -1
.globl _g_iterations
_g_iterations:  .long 100000
.globl _g_pass_len
_g_pass_len:    .quad 0
.globl _g_vault_id_len
_g_vault_id_len:.quad 0
.globl _g_line_len
_g_line_len:    .quad 0
.globl _g_resp_len
_g_resp_len:    .quad 0
.globl _g_audit_seq
_g_audit_seq:   .quad 0
.globl _g_replay_idx
_g_replay_idx:  .quad 0
.globl _g_who_len
_g_who_len:     .quad 0
.globl _g_audit_name_len
_g_audit_name_len:
                .quad 0
.globl _g_audit_version
_g_audit_version:
                .long 0
.globl _g_audit_op
_g_audit_op:    .long 0
.globl _g_audit_dec
_g_audit_dec:   .long 0
.globl _g_audit_reason
_g_audit_reason:.long 0
.globl _g_cur_reqid
_g_cur_reqid:   .quad 0
.globl _g_status
_g_status:      .long 0
.globl _g_tlv_err
_g_tlv_err:     .long 0

// 请求调度与审计暂存使用的标志变量集合。
// 包含请求标志、暂存标志、当前认证能力索引、状态码与响应 TLV 溢出标记等。
.globl _g_req_flags
_g_req_flags:   .long 0
.globl _g_stage_flag
_g_stage_flag:  .long 0
.globl _g_auth_cap_idx
_g_auth_cap_idx:.long -1
.globl _g_final_version
_g_final_version:
                .long 0
.globl _g_shutdown
_g_shutdown:    .long 0
.globl _g_degraded
_g_degraded:    .long 0
.globl _g_audit_fd_ok
_g_audit_fd_ok: .long 0

.section __DATA,__bss

// 以下为 BSS 全局缓冲区：路径、行缓冲、仓库标识、盐与各类派生密钥。
// 全局密钥在解锁阶段写入，并在退出、致命错误或初始化完成后按需清零。
.globl _g_store_path
_g_store_path:  .space 512
.globl _g_tmp_path
_g_tmp_path:    .space 512
.globl _g_audit_path
_g_audit_path:  .space 512
.globl _g_socket_path
_g_socket_path: .space 512
.globl _g_linebuf
_g_linebuf:     .space 16384
.globl _g_vault_id
_g_vault_id:    .space 64

// 盐、口令派生密钥、主密钥、包裹密钥、审计密钥与元数据完整性密钥。
// 所有密钥在派生完成后立即清除口令、盐混合输入和主密钥副本。
.globl _g_salt
_g_salt:        .space 32
.globl _g_k_pw
_g_k_pw:        .space 32
.globl _g_k_master
_g_k_master:    .space 32
.globl _g_k_wrap
_g_k_wrap:      .space 32
.globl _g_k_audit
_g_k_audit:     .space 32
.globl _g_k_meta
_g_k_meta:      .space 32
.globl _g_pepper
_g_pepper:      .space 32
.globl _g_verifier
_g_verifier:    .space 32
.globl _g_master_fp
_g_master_fp:   .space 32
.globl _g_pepper_nonce
_g_pepper_nonce:.space 12
.globl _g_pepper_ct
_g_pepper_ct:   .space 32
.globl _g_pepper_tag
_g_pepper_tag:  .space 16

// 口令输入缓冲区、请求暂存结构、响应体构造缓冲与明文临时缓冲。
// 明文缓冲区在使用结束后立即调用安全清零函数擦除。
.globl _g_passphrase
_g_passphrase:  .space 256

// 审计主体、目标名称、审计链头、重放缓存与 poll 文件描述符数组。
// 事件循环与审计模块在请求处理过程中共享并更新这些缓冲区。
.globl _g_req
_g_req:         .space 160
.globl _g_resp_body
_g_resp_body:   .space 8192
.globl _g_secret_tmp
_g_secret_tmp:  .space 4096
.globl _g_who
_g_who:         .space 160
.globl _g_audit_name
_g_audit_name:  .space 72
.globl _g_audit_head
_g_audit_head:  .space 32
.globl _g_replay
_g_replay:      .space 32768
.globl _g_pollfds
_g_pollfds:     .space 32776

// 秘密记录数组、能力记录数组、状态快照数组以及 4096 个连接槽。
// 状态快照用于在审计或提交失败时恢复内存模型。
.globl _g_secrets
_g_secrets:     .space 4202496
.globl _g_caps
_g_caps:        .space 32768
.globl _g_state_backup
_g_state_backup:.space 4235264
.globl _g_conns
_g_conns:       .space 67371008
.globl _g_scratch_hex
_g_scratch_hex: .space 9216

.section __DATA,__data

// 存储解析阶段记录的 meta.mac 行偏移与解码后的密封标签值。
// 用于验证密封行是否恰好位于文件末尾并校验 HMAC-SM3。
.globl _g_meta_line_off
_g_meta_line_off: .quad 0
.globl _g_meta_mac_val
_g_meta_mac_val: .space 32
