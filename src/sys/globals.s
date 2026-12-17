// globals.s -- 进程级全局状态分配。
//
// 数据段保存文件描述符、配置项、协议暂存状态与审计上下文，BSS
// 段保存状态数组和连接表。

.include "sys.inc"
.include "nezha.inc"

.globl  _g_pass_fd
.globl  _g_audit_fd
.globl  _g_listen_fd
.globl  _g_iterations
.globl  _g_pass_len
.globl  _g_vault_id_len
.globl  _g_line_len
.globl  _g_line_err
.globl  _g_resp_len
.globl  _g_audit_seq
.globl  _g_replay_idx
.globl  _g_who_len
.globl  _g_audit_name_len
.globl  _g_audit_version
.globl  _g_audit_op
.globl  _g_audit_dec
.globl  _g_audit_reason
.globl  _g_cur_reqid
.globl  _g_status
.globl  _g_tlv_err
.globl  _g_req_flags
.globl  _g_stage_flag
.globl  _g_auth_cap_idx
.globl  _g_final_version
.globl  _g_shutdown
.globl  _g_degraded
.globl  _g_audit_fd_ok
.globl  _g_store_path
.globl  _g_tmp_path
.globl  _g_audit_path
.globl  _g_socket_path
.globl  _g_linebuf
.globl  _g_vault_id
.globl  _g_salt
.globl  _g_k_pw
.globl  _g_k_master
.globl  _g_k_wrap
.globl  _g_k_audit
.globl  _g_k_meta
.globl  _g_k_store
.globl  _g_stage_buf
.globl  _g_stage_len
.globl  _g_stage_cap
.globl  _g_pepper
.globl  _g_verifier
.globl  _g_master_fp
.globl  _g_pepper_nonce
.globl  _g_pepper_ct
.globl  _g_pepper_tag
.globl  _g_passphrase
.globl  _g_req
.globl  _g_resp_body
.globl  _g_secret_tmp
.globl  _g_who
.globl  _g_audit_name
.globl  _g_audit_head
.globl  _g_replay
.globl  _g_pollfds
.globl  _g_secrets
.globl  _g_caps
.globl  _g_state_backup
.globl  _g_conns
.globl  _g_scratch_hex
.globl  _g_meta_line_off
.globl  _g_meta_mac_val

.section __DATA,__data
.p2align 3

_g_pass_fd:        .long -1
_g_audit_fd:       .long -1
_g_listen_fd:      .long -1
_g_iterations:     .long 100000
_g_pass_len:       .quad 0
_g_vault_id_len:   .quad 0
_g_line_len:       .quad 0
_g_line_err:       .long 0
.p2align 3
_g_stage_buf:      .quad 0
_g_stage_len:      .quad 0
_g_stage_cap:      .quad 0
_g_resp_len:       .quad 0
_g_audit_seq:      .quad 0
_g_replay_idx:     .quad 0
_g_who_len:        .quad 0
_g_audit_name_len: .quad 0
_g_audit_version:  .long 0
_g_audit_op:       .long 0
_g_audit_dec:      .long 0
_g_audit_reason:   .long 0
_g_cur_reqid:      .quad 0
_g_status:         .long 0
_g_tlv_err:        .long 0

// 请求调度与审计暂存使用的标志变量集合。
// 包含请求标志、暂存标志、当前认证能力索引、状态码与响应 TLV 溢出标记等。
_g_req_flags:      .long 0
_g_stage_flag:     .long 0
_g_auth_cap_idx:   .long -1
_g_final_version:  .long 0
_g_shutdown:       .long 0
_g_degraded:       .long 0
_g_audit_fd_ok:    .long 0

.section __DATA,__bss
.p2align 4

// 以下为 BSS 全局缓冲区：路径、行缓冲、仓库标识、盐与各类派生密钥。
// 全局密钥在解锁阶段写入，并在退出、致命错误或初始化完成后按需清零。
_g_store_path:   .space 512
_g_tmp_path:     .space 512
_g_audit_path:   .space 512
_g_socket_path:  .space 512
_g_linebuf:      .space 16384
_g_vault_id:     .space 64

// 盐、口令派生密钥、主密钥、包裹密钥、审计密钥与元数据完整性密钥。
// 所有密钥在派生完成后立即清除口令、盐混合输入和主密钥副本。
_g_salt:         .space 32
_g_k_pw:         .space 32
_g_k_master:     .space 32
_g_k_wrap:       .space 32
_g_k_audit:      .space 32
_g_k_meta:       .space 32
_g_k_store:      .space 32
_g_pepper:       .space 32
_g_verifier:     .space 32
_g_master_fp:    .space 32
_g_pepper_nonce: .space 12
.p2align 4
_g_pepper_ct:    .space 32
_g_pepper_tag:   .space 16
.p2align 4

// 口令输入缓冲区、请求暂存结构、响应体构造缓冲与明文临时缓冲。
// 明文缓冲区在使用结束后立即调用安全清零函数擦除。
_g_passphrase:   .space 256

// 审计主体、目标名称、审计链头、重放缓存与 poll 文件描述符数组。
// 事件循环与审计模块在请求处理过程中共享并更新这些缓冲区。
_g_req:          .space 160
_g_resp_body:    .space 8192
_g_secret_tmp:   .space 4096
_g_who:          .space 160
_g_audit_name:   .space 72
_g_audit_head:   .space 32
_g_replay:       .space 32768
_g_pollfds:      .space 32776

// 秘密记录数组、能力记录数组、状态快照数组以及 4096 个连接槽。
// 状态快照用于在审计或提交失败时恢复内存模型。
_g_secrets:      .space 4202496
_g_caps:         .space 32768
_g_state_backup: .space 4235264
_g_conns:        .space 67371008
_g_scratch_hex:  .space 9216

.section __DATA,__data
.p2align 3

// 存储解析阶段记录的 meta.mac 行偏移与解码后的密封标签值。
// 用于验证密封行是否恰好位于文件末尾并校验 HMAC-SM3。
_g_meta_line_off: .quad 0
_g_meta_mac_val:  .space 32
