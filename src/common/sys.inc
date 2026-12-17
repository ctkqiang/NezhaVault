// sys.inc -- Darwin AArch64 系统调用、打开标志、套接字与 errno 常量。
//
// 所有数值直接对应 Darwin 26.0 SDK 头文件，供唯一依赖系统调用接口的汇编核心使用。
// SYS 宏在系统调用返回后检查进位标志，并把正 errno 转为负值写入 x0。

// 系统调用封装宏：把调用号写入 x16 后执行 svc 指令。
// 返回成功时保持 x0 原值，失败时按 Darwin ABI 读取进位标志并把正 errno 取负写入 x0。

.macro SYS n
    mov     x16, #\n
    svc     #0x80
    b.cc    1f
    neg     x0, x0
1:
.endm

// 以下为 Darwin AArch64 系统调用号集合。
// 核心只通过该表发起进程、文件、套接字、时间与随机数等底层请求。
.equ SYS_exit,          1
.equ SYS_read,          3
.equ SYS_write,         4
.equ SYS_open,          5
.equ SYS_close,         6
.equ SYS_unlink,        10
.equ SYS_chmod,         15
.equ SYS_getpid,        20
.equ SYS_getuid,        24
.equ SYS_recvfrom,      29
.equ SYS_accept,        30
.equ SYS_sigaction,     46
.equ SYS_umask,         60
.equ SYS_fcntl,         92
.equ SYS_munmap,        73
.equ SYS_fsync,         95
.equ SYS_socket,        97
.equ SYS_bind,          104
.equ SYS_setsockopt,    105
.equ SYS_listen,        106
.equ SYS_gettimeofday,  116
.equ SYS_getsockopt,    118
.equ SYS_fchmod,        124
.equ SYS_rename,        128
.equ SYS_sendto,        133
.equ SYS_stat,          188
.equ SYS_fstat,         189
.equ SYS_mmap,          197
.equ SYS_lseek,         199
.equ SYS_ftruncate,     201
.equ SYS_mlock,         203
.equ SYS_poll,          230
.equ SYS_stat64,        338
.equ SYS_fstat64,       339
.equ SYS_lstat64,       340
.equ SYS_getentropy,    500

// 文件打开标志、非阻塞控制标志与 Unix 域套接字相关常量。
// 这些数值直接对应 Darwin 头文件定义，供网络与存储模块使用。
.equ O_RDONLY,          0
.equ O_WRONLY,          1
.equ O_RDWR,            2
.equ O_APPEND,          0x0008
.equ O_NOFOLLOW,        0x0100
.equ O_CREAT,           0x0200
.equ O_TRUNC,           0x0400
.equ O_EXCL,            0x0800
.equ O_NONBLOCK,        0x0004
.equ F_GETFL,           3
.equ F_SETFL,           4
.equ F_FULLFSYNC,       51

.equ AF_UNIX,           1
.equ SOCK_STREAM,       1
.equ SOL_SOCKET,        0xffff
.equ SO_NOSIGPIPE,      0x1022
.equ SOL_LOCAL,         0
.equ LOCAL_PEERCRED,    1

// 内存映射权限、poll 事件位与常用 errno 数值。
// 用于无锁内存映射读取、异步事件轮询和系统调用错误判断。
.equ PROT_READ,         1
.equ PROT_WRITE,        2
.equ MAP_PRIVATE,       2
.equ MAP_ANON,          0x1000

.equ POLLIN,            0x0001
.equ POLLOUT,           0x0004
.equ POLLERR,           0x0008
.equ POLLHUP,           0x0010
.equ POLLNVAL,          0x0020

.equ EAGAIN,            35
.equ EINTR,             4
.equ EIO,               5
.equ ENOENT,            2
.equ EEXIST,            17
.equ EINVAL,            22
.equ EPIPE,             32
