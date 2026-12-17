// reactor.s -- Unix 域套接字服务端与单进程 poll 事件循环。
//
// 负责监听套接字初始化、连接槽管理、请求帧累积、请求分派、响应写回与缓冲区清零。

.include "sys.inc"
.include "nezha.inc"

.text

// 初始化 AF_UNIX 流式套接字并开始监听。
// 函数检查目标路径是否为旧套接字并安全删除，创建套接字、绑定路径、设置 0600 权限、
// 监听并切换为非阻塞模式，最后输出监听路径提示。
.globl  _socket_setup
.p2align 2
_socket_setup:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    sub     sp, sp, #320

    adrp    x0, _g_socket_path@PAGE
    add     x0, x0, _g_socket_path@PAGEOFF
    mov     x1, sp
    SYS     SYS_lstat64
    cmp     x0, #0
    b.ne    .Lss_no_existing
    ldrh    w0, [sp, #4]
    mov     w1, #0xf000
    and     w0, w0, w1
    mov     w1, #0xc000
    cmp     w0, w1
    b.ne    .Lss_bad_file
    adrp    x0, _g_socket_path@PAGE
    add     x0, x0, _g_socket_path@PAGEOFF
    SYS     SYS_unlink

.Lss_no_existing:
    adrp    x0, _g_socket_path@PAGE
    add     x0, x0, _g_socket_path@PAGEOFF
    bl      _strlen
    cbz     x0, .Lss_fail
    cmp     x0, #103
    b.hi    .Lss_fail
    mov     x19, x0
    mov     x0, #AF_UNIX
    mov     x1, #SOCK_STREAM
    mov     x2, #0
    SYS     SYS_socket
    cmp     x0, #0
    b.lt    .Lss_fail
    mov     x20, x0

    add     x21, sp, #160
    mov     x0, x21
    mov     x1, #128
    bl      _secure_zero
    add     x1, x19, #3
    strb    w1, [x21]
    mov     w0, #AF_UNIX
    strb    w0, [x21, #1]
    add     x0, x21, #2
    adrp    x1, _g_socket_path@PAGE
    add     x1, x1, _g_socket_path@PAGEOFF
    mov     x2, x19
    bl      _memcpy
    add     x1, x21, #2
    strb    wzr, [x1, x19]
    mov     x0, #0177
    SYS     SYS_umask
    mov     x22, x0
    mov     x0, x20
    mov     x1, x21
    add     x2, x19, #3
    SYS     SYS_bind
    mov     x23, x0
    mov     x0, x22
    SYS     SYS_umask
    cmp     x23, #0
    b.lt    .Lss_close_fail
    adrp    x0, _g_socket_path@PAGE
    add     x0, x0, _g_socket_path@PAGEOFF
    mov     x1, #0600
    SYS     SYS_chmod
    cmp     x0, #0
    b.lt    .Lss_unlink_close_fail
    mov     x0, x20
    mov     x1, #128
    SYS     SYS_listen
    cmp     x0, #0
    b.lt    .Lss_unlink_close_fail
    mov     x0, x20
    mov     x1, #F_GETFL
    mov     x2, #0
    SYS     SYS_fcntl
    cmp     x0, #0
    b.lt    .Lss_unlink_close_fail
    orr     x2, x0, #O_NONBLOCK
    mov     x0, x20
    mov     x1, #F_SETFL
    SYS     SYS_fcntl
    cmp     x0, #0
    b.lt    .Lss_unlink_close_fail
    adrp    x0, _g_listen_fd@PAGE
    add     x0, x0, _g_listen_fd@PAGEOFF
    str     w20, [x0]
    bl      _line_reset
    adrp    x0, s_listening@PAGE
    add     x0, x0, s_listening@PAGEOFF
    mov     x1, #10
    bl      _line_add
    adrp    x0, _g_socket_path@PAGE
    add     x0, x0, _g_socket_path@PAGEOFF
    mov     x1, x19
    bl      _line_add
    bl      _line_nl
    mov     x0, #1
    mov     x1, #0
    bl      _line_emit
    mov     x0, #0
    b       .Lss_ret

.Lss_unlink_close_fail:
    adrp    x0, _g_socket_path@PAGE
    add     x0, x0, _g_socket_path@PAGEOFF
    SYS     SYS_unlink

.Lss_close_fail:
    mov     x0, x20
    SYS     SYS_close

.Lss_fail:
    mov     x0, #-1
    b       .Lss_ret

.Lss_bad_file:
    mov     x0, #-1

.Lss_ret:
    add     sp, sp, #320
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 关闭连接描述符并安全清零整个连接槽结构。
// 清零范围覆盖读写缓冲区、累计长度、标志位与描述符，使槽位恢复空闲状态。
_conn_close:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-32]!

    mov     x19, x0
    ldr     w0, [x19, C_FD]
    cmp     w0, #0
    b.lt    .Lcc_zero
    SYS     SYS_close

.Lcc_zero:
    mov     x0, x19
    mov     x1, #CONN_STRIDE
    bl      _secure_zero

    ldp     x19, x20, [sp], #32
    ldp     x29, x30, [sp], #16
    ret

// 尝试从当前连接读取缓冲区中解析一个完整请求帧。
// 函数检查 48 字节请求头中的魔数、协议版本、长度边界并等待完整帧；
// 完整时调用请求调度器，随后安全清零已消费请求字节并移动可能存在的流水线剩余数据。
_conn_try_process:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-80]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]

    mov     x19, x0
    mov     x20, x1
    ldr     x21, [x19, C_RACC]
    cmp     x21, #REQ_HDR
    b.lo    .Lctp_ret
    add     x22, x19, #C_READBUF
    mov     x0, x22
    bl      _be32_load
    movz    w1, #0x5631
    movk    w1, #0x4e5a, lsl #16
    cmp     w0, w1
    b.ne    .Lctp_bad_hdr
    ldrb    w0, [x22, RH_PROTO]
    cmp     w0, #1
    b.ne    .Lctp_bad_hdr
    add     x0, x22, #RH_BODYLEN
    bl      _be32_load
    mov     x23, x0
    mov     x1, #(MAX_FRAME-REQ_HDR)
    cmp     x23, x1
    b.hi    .Lctp_bad_hdr
    add     x0, x22, #RH_AUTHLEN
    bl      _be32_load
    mov     x24, x0
    cmp     x24, #MAX_AUTH
    b.hi    .Lctp_bad_hdr
    add     x0, x23, x24
    add     x0, x0, #REQ_HDR
    cmp     x0, #MAX_FRAME
    b.hi    .Lctp_bad_hdr
    mov     x25, x0
    cmp     x21, x25
    b.lo    .Lctp_ret

    mov     x0, x20
    bl      _process_request

    sub     x26, x21, x25
    cbz     x26, .Lctp_no_left
    mov     x0, x22
    mov     x1, x25
    bl      _secure_zero
    mov     x0, x22
    add     x1, x22, x25
    mov     x2, x26
    bl      _memmove
    add     x0, x22, x26
    sub     x1, x21, x26
    bl      _secure_zero
    str     x26, [x19, C_RACC]
    b       .Lctp_ret

.Lctp_no_left:
    mov     x0, x22
    mov     x1, x21
    bl      _secure_zero
    str     xzr, [x19, C_RACC]
    b       .Lctp_ret

// 遇到非法魔数、协议版本或长度字段时仍调用请求调度器生成协议错误响应。
// 随后清零当前读取缓冲并设置关闭连接标志，避免继续解析不可信字节流。

.Lctp_bad_hdr:
    mov     x0, x20
    bl      _process_request
    mov     x0, x22
    mov     x1, x21
    bl      _secure_zero
    str     xzr, [x19, C_RACC]
    ldr     w0, [x19, C_FLAGS]
    orr     w0, w0, #C_FLAG_CLOSE
    str     w0, [x19, C_FLAGS]

.Lctp_ret:
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #80
    ldp     x29, x30, [sp], #16
    ret

// 循环接受所有待处理的新客户端连接。
// 每个新连接设置 SO_NOSIGPIPE、非阻塞模式并查找空闲连接槽；
// 槽位满时立即关闭新描述符。
_accept_clients:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-64]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    sub     sp, sp, #16

    mov     w0, #1
    str     w0, [sp]

.Lac_loop:
    adrp    x0, _g_listen_fd@PAGE
    add     x0, x0, _g_listen_fd@PAGEOFF
    ldr     w0, [x0]
    mov     x1, #0
    mov     x2, #0
    SYS     SYS_accept
    cmp     x0, #0
    b.lt    .Lac_done
    mov     x19, x0
    mov     x0, x19
    mov     x1, #SOL_SOCKET
    mov     x2, #SO_NOSIGPIPE
    mov     x3, sp
    mov     x4, #4
    SYS     SYS_setsockopt
    cmp     x0, #0
    b.lt    .Lac_full
    mov     x0, x19
    mov     x1, #F_GETFL
    mov     x2, #0
    SYS     SYS_fcntl
    cmp     x0, #0
    b.lt    .Lac_full
    orr     x2, x0, #O_NONBLOCK
    mov     x0, x19
    mov     x1, #F_SETFL
    SYS     SYS_fcntl
    cmp     x0, #0
    b.lt    .Lac_full
    mov     x20, #0

.Lac_find:
    cmp     x20, #MAX_CONNS
    b.hs    .Lac_full
    ldr     x1, =CONN_STRIDE
    mul     x21, x20, x1
    adrp    x1, _g_conns@PAGE
    add     x1, x1, _g_conns@PAGEOFF
    add     x21, x1, x21
    ldr     w0, [x21, C_STATE]
    cbz     w0, .Lac_found
    add     x20, x20, #1
    b       .Lac_find

.Lac_found:
    mov     x0, x21
    mov     x1, #CONN_STRIDE
    bl      _secure_zero
    str     w19, [x21, C_FD]
    mov     w0, #C_READ
    str     w0, [x21, C_STATE]
    b       .Lac_loop

.Lac_full:
    mov     x0, x19
    SYS     SYS_close
    b       .Lac_loop

.Lac_done:
    add     sp, sp, #16
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #64
    ldp     x29, x30, [sp], #16
    ret

// 主事件循环：根据连接状态重建 poll 集合，处理读写事件并维护服务生命周期。
// 每轮先处理已有连接的读写事件，再处理监听套接字的接入事件，避免新连接打乱本轮
// poll索引映射。
.globl  _serve_loop
.p2align 2
_serve_loop:
    stp     x29, x30, [sp, #-16]!
    stp     x19, x20, [sp, #-96]!
    stp     x21, x22, [sp, #16]
    stp     x23, x24, [sp, #32]
    stp     x25, x26, [sp, #48]
    stp     x27, x28, [sp, #64]

    mov     x24, #0

.Lsl_loop:

    adrp    x25, _g_pollfds@PAGE
    add     x25, x25, _g_pollfds@PAGEOFF
    adrp    x0, _g_listen_fd@PAGE
    add     x0, x0, _g_listen_fd@PAGEOFF
    ldr     w0, [x0]
    str     w0, [x25]
    mov     w0, #POLLIN
    strh    w0, [x25, #4]
    strh    wzr, [x25, #6]
    mov     x22, #1
    mov     x20, #0

// 根据连接槽当前状态构造 pollfd 数组。
// 监听套接字固定监听 POLLIN，读取态连接监听 POLLIN，写入态连接监听 POLLOUT。

.Lsl_build:
    cmp     x20, #MAX_CONNS
    b.hs    .Lsl_poll
    ldr     x1, =CONN_STRIDE
    mul     x23, x20, x1
    adrp    x1, _g_conns@PAGE
    add     x1, x1, _g_conns@PAGEOFF
    add     x23, x1, x23
    ldr     w0, [x23, C_STATE]
    cbz     w0, .Lsl_build_next
    lsl     x1, x22, #3
    add     x1, x25, x1
    ldr     w2, [x23, C_FD]
    str     w2, [x1]
    cmp     w0, #C_READ
    b.ne    .Lsl_build_write
    mov     w2, #POLLIN
    b       .Lsl_build_ev

.Lsl_build_write:
    mov     w2, #POLLOUT

.Lsl_build_ev:
    strh    w2, [x1, #4]
    strh    wzr, [x1, #6]
    add     x22, x22, #1

.Lsl_build_next:
    add     x20, x20, #1
    b       .Lsl_build

// 调用 poll 等待任一文件描述符就绪，超时设置为无限等待。
// 被信号中断时返回 EINTR，循环重新构造 poll 集合并继续运行。

.Lsl_poll:
    mov     x0, x25
    mov     x1, x22
    mov     x2, #-1
    SYS     SYS_poll
    cmp     x0, #0
    b.lt    .Lsl_poll_err

.Lsl_clients:
    mov     x21, #1
    mov     x20, #0

.Lsl_conn_loop:
    cmp     x20, #MAX_CONNS
    b.hs    .Lsl_after_conns
    ldr     x1, =CONN_STRIDE
    mul     x23, x20, x1
    adrp    x1, _g_conns@PAGE
    add     x1, x1, _g_conns@PAGEOFF
    add     x19, x1, x23
    ldr     w0, [x19, C_STATE]
    cbz     w0, .Lsl_conn_next
    lsl     x1, x21, #3
    add     x1, x25, x1
    ldrh    w26, [x1, #6]
    add     x21, x21, #1
    cmp     w0, #C_READ
    b.ne    .Lsl_conn_write

    mov     w2, #(POLLIN|POLLHUP|POLLERR|POLLNVAL)
    and     w1, w26, w2
    cbz     w1, .Lsl_conn_next
    tst     w26, #POLLNVAL
    b.ne    .Lsl_conn_close
    ldr     x27, [x19, C_RACC]
    mov     x2, #MAX_FRAME
    sub     x2, x2, x27
    ldr     w0, [x19, C_FD]
    add     x1, x19, #C_READBUF
    add     x1, x1, x27
    SYS     SYS_read
    cmp     x0, #0
    b.gt    .Lsl_read_ok
    b.eq    .Lsl_conn_close
    cmp     x0, #-EAGAIN
    b.eq    .Lsl_conn_next
    cmp     x0, #-EINTR
    b.eq    .Lsl_conn_next
    b       .Lsl_conn_close

.Lsl_read_ok:
    add     x27, x27, x0
    str     x27, [x19, C_RACC]
    mov     x0, x19
    mov     x1, x20
    bl      _conn_try_process
    b       .Lsl_conn_next

// 处理已就绪连接的响应写事件。
// 把写缓冲区中尚未发送的字节写入套接字，遇到 EAGAIN 或 EINTR 暂时跳过，
// 其他错误则关闭连接。

.Lsl_conn_write:
    mov     w2, #(POLLOUT|POLLERR|POLLHUP|POLLNVAL)
    and     w1, w26, w2
    cbz     w1, .Lsl_conn_next
    tst     w26, #POLLNVAL
    b.ne    .Lsl_conn_close
    ldr     x27, [x19, C_WLEN]
    ldr     x28, [x19, C_WSENT]
    sub     x2, x27, x28
    cmp     x2, #0
    b.le    .Lsl_write_done
    ldr     w0, [x19, C_FD]
    add     x1, x19, #C_READBUF
    add     x1, x1, #MAX_FRAME
    add     x1, x1, x28
    SYS     SYS_write
    cmp     x0, #0
    b.gt    .Lsl_write_ok
    cmp     x0, #-EAGAIN
    b.eq    .Lsl_conn_next
    cmp     x0, #-EINTR
    b.eq    .Lsl_conn_next
    b       .Lsl_conn_close

.Lsl_write_ok:
    add     x28, x28, x0
    str     x28, [x19, C_WSENT]
    ldr     x27, [x19, C_WLEN]
    cmp     x28, x27
    b.lo    .Lsl_conn_next

// 响应写完后安全清零写缓冲区并根据连接标志决定关闭、停止服务或恢复读取。
// 恢复读取前还会尝试处理此前流水线留在读缓冲中的下一帧数据。

.Lsl_write_done:
    add     x0, x19, #C_READBUF
    add     x0, x0, #MAX_FRAME
    ldr     x1, [x19, C_WLEN]
    bl      _secure_zero
    ldr     w0, [x19, C_FLAGS]
    tst     w0, #C_FLAG_SHUTDOWN
    b.ne    .Lsl_stop
    tst     w0, #C_FLAG_CLOSE
    b.ne    .Lsl_conn_close
    mov     w0, #C_READ
    str     w0, [x19, C_STATE]
    str     xzr, [x19, C_WLEN]
    str     xzr, [x19, C_WSENT]
    mov     x0, x19
    mov     x1, x20
    bl      _conn_try_process
    b       .Lsl_conn_next

.Lsl_conn_close:
    mov     x0, x19
    bl      _conn_close

.Lsl_conn_next:
    add     x20, x20, #1
    b       .Lsl_conn_loop

.Lsl_after_conns:
    ldrh    w0, [x25, #6]
    mov     w2, #(POLLIN|POLLERR|POLLHUP)
    and     w1, w0, w2
    cbz     w1, .Lsl_loop
    bl      _accept_clients
    b       .Lsl_loop

.Lsl_stop:
    mov     x20, #0

.Lsl_stop_loop:
    cmp     x20, #MAX_CONNS
    b.hs    .Lsl_done
    ldr     x1, =CONN_STRIDE
    mul     x23, x20, x1
    adrp    x1, _g_conns@PAGE
    add     x1, x1, _g_conns@PAGEOFF
    add     x0, x1, x23
    ldr     w1, [x0, C_STATE]
    cbz     w1, .Lsl_stop_next
    bl      _conn_close

.Lsl_stop_next:
    add     x20, x20, #1
    b       .Lsl_stop_loop

.Lsl_poll_err:
    cmp     x0, #-EINTR
    b.eq    .Lsl_loop

.Lsl_done:
    ldp     x27, x28, [sp, #64]
    ldp     x25, x26, [sp, #48]
    ldp     x23, x24, [sp, #32]
    ldp     x21, x22, [sp, #16]
    ldp     x19, x20, [sp], #96
    ldp     x29, x30, [sp], #16
    ret

.section __TEXT,__const
.p2align 3

s_listening: .ascii "listening="
