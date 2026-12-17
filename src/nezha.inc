// 系统调用封装宏：把调用号写入 x16 后执行 svc 指令。
// 返回成功时保持 x0 原值，失败时按 Darwin ABI 读取进位标志并把正 errno 取负写入 x0。

.macro SYS n
    mov x16, #\n
    svc #0x80
    b.cc 1f
    neg x0, x0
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
.equ SYS_getentropy,    500

// 文件打开标志、非阻塞控制标志与 Unix 域套接字相关常量。
// 这些数值直接对应 Darwin 头文件定义，供网络与存储模块使用。
.equ O_RDONLY,          0
.equ O_WRONLY,          1
.equ O_RDWR,            2
.equ O_APPEND,          0x0008
.equ O_CREAT,           0x0200
.equ O_TRUNC,           0x0400
.equ O_EXCL,            0x0800
.equ O_NONBLOCK,        0x0004
.equ F_SETFL,           4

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

.equ EAGAIN,            35
.equ EINTR,             4
.equ ENOENT,            2
.equ EEXIST,            17
.equ EINVAL,            22

// 核心编译期容量与协议上限。
// 包括秘密数量、版本数、值长度、能力数量、连接数、帧大小、认证窗口与重放缓存大小。
.equ MAX_SECRETS,       64
.equ MAX_VERSIONS,      8
.equ MAX_VALUE,         4096
.equ MAX_NAME,          64
.equ MAX_CAPS,          128
.equ MAX_DEV,           32
.equ MAX_PREFIX,        64
.equ MAX_CONNS,         4096
.equ MAX_FRAME,         8192
.equ MAX_AUTH,          160
.equ MAX_PASS,          128
.equ MAX_AUDIT_TAIL,    32
.equ REPLAY_SLOTS,      1024
.equ REPLAY_STRIDE,     32

// 请求帧、响应帧与认证块的固定头部尺寸及魔数。
// 所有多字节协议字段均按大端序解释。
.equ REQ_HDR,           48
.equ RESP_HDR,          32
.equ AUTH_HDR,          40
.equ REQ_MAGIC,         0x4E5A5631
.equ RESP_MAGIC,        0x4E5A5231
.equ AUDIT_MAGIC,       0x4E5A414C

// 请求头字段偏移：魔数、协议版本、操作码、标志、长度、请求编号、时间戳与随机数。
// 各字段按固定偏移读取，供解析器、鉴权与处理器共享。
.equ RH_MAGIC,          0
.equ RH_PROTO,          4
.equ RH_OP,             5
.equ RH_FLAGS,          6
.equ RH_BODYLEN,        8
.equ RH_AUTHLEN,        12
.equ RH_REQID,          16
.equ RH_TS,             24
.equ RH_NONCE,          32

// 响应头字段偏移：魔数、协议版本、状态码、标志、长度、请求编号与审计序号。
// 响应构造逻辑使用这些偏移写入头部，客户端按相同布局解析。
.equ RS_MAGIC,          0
.equ RS_PROTO,          4
.equ RS_STATUS,         5
.equ RS_FLAGS,          6
.equ RS_BODYLEN,        8
.equ RS_RESV,           12
.equ RS_REQID,          16
.equ RS_AUDITSEQ,       24

// 认证块字段偏移：认证类型、签名算法、主体长度、能力编号长度、保留字段与 MAC。
// 随后紧跟主体字节与能力编号字节。
.equ A_TYPE,            0
.equ A_SCHEME,          1
.equ A_PLEN,            2
.equ A_IDLEN,           4
.equ A_RSV,             6
.equ A_MAC,             8
.equ A_BODY,            40

// 内存秘密记录布局与单版本步长偏移。
// 每个秘密记录保存名称、版本计数、活跃版本及若干版本密文结构。
.equ SEC_NAME,          0
.equ SEC_VCOUNT,        64
.equ SEC_ACTIVE,        68
.equ SEC_USED,          72
.equ SEC_VERS,          128
.equ SEC_STRIDE,        65664

// 单个秘密版本的字段偏移与结构大小。
// 包含版本号、状态、时间戳、末四位、摘要、GCM 随机数、密文、认证标签及被包裹的 DEK。
.equ VER_STRIDE,        8192
.equ V_VERSION,         0
.equ V_STATE,           4
.equ V_CREATED,         8
.equ V_CHANGED,         16
.equ V_LAST4,           24
.equ V_DIGEST,          28
.equ V_CTLEN,           60
.equ V_NONCE,           64
.equ V_CT,              76
.equ V_TAG,             4172
.equ V_WNONCE,          4188
.equ V_WCT,             4200
.equ V_WTAG,            4232
.equ V_SIZE,            4248

// 版本状态枚举：活跃、已弃用、已吊销与已销毁。
// 状态值同时写入 store.nezha 文本字段并参与权限判断。
.equ ST_ACTIVE,         1
.equ ST_DEPRECATED,     2
.equ ST_REVOKED,        3
.equ ST_DESTROYED,      4

// 内存能力记录布局：标识、开发者标识、权限位、类型、时间、状态、前缀、指纹及包裹密钥。
// 固定 256 字节步长便于按索引快速定位能力记录。
.equ CAP_STRIDE,        256
.equ CAP_ID,            0
.equ CAP_DEV,           16
.equ CAP_SCOPES,        48
.equ CAP_KIND,          52
.equ CAP_CREATED,       56
.equ CAP_EXPIRES,       64
.equ CAP_STATE,         72
.equ CAP_USED,          76
.equ CAP_PREFIX,        80
.equ CAP_FP,            144
.equ CAP_WNONCE,        176
.equ CAP_WCT,           188
.equ CAP_WTAG,          220
.equ CAP_SIZE,          236

// 能力状态与能力类型枚举值。
// 鉴权和授权阶段会据此区分管理员能力与开发者能力。
.equ CAP_ST_ACTIVE,     1
.equ CAP_ST_REVOKED,    2
.equ CAP_KIND_DEV,      1
.equ CAP_KIND_ADMIN,    2

// 连接槽布局：描述符、读写状态、累计读取字节、响应长度与已发送字节、标志及读写缓冲区。
// 每个槽包含独立的 8KB 读缓冲与 8KB 写缓冲，关闭时整体清零。
.equ CONN_STRIDE,       16448
.equ C_FD,              0
.equ C_STATE,           4
.equ C_RACC,            8
.equ C_WLEN,            16
.equ C_WSENT,           24
.equ C_PEERUID,         32
.equ C_FLAGS,           36
.equ C_READBUF,         64
.equ C_WRITEBUF,        8256

// 连接状态值与连接标志位：关闭后、读取请求中、写响应中，以及关闭标记与关闭服务标记。
// 事件循环依据状态决定监听 POLLIN 或 POLLOUT。
.equ C_FREE,            0
.equ C_READ,            1
.equ C_WRITE,           2
.equ C_FLAG_CLOSE,      1
.equ C_FLAG_SHUTDOWN,   2

// SM3 上下文与 HMAC 上下文的字段偏移。
// SM3 上下文保存 8 个字状态、总字节数、64 字节缓冲与缓冲长度；HMAC 保存内部上下文与 opad。
.equ SM3_H,             0
.equ SM3_TOTAL,         32
.equ SM3_BUF,           40
.equ SM3_BUFLEN,        104
.equ SM3_CTX_SIZE,      128
.equ HMAC_INNER,        0
.equ HMAC_OPAD,         128
.equ HMAC_CTX_SIZE,     192

// 审计记录固定头布局偏移，共 136 字节。
// 头部之后依次存放目标名称字节与操作主体字符串，整体构成哈希链的规范字节序列。
.equ AUD_MAGIC,         0
.equ AUD_VER,           4
.equ AUD_OP,            5
.equ AUD_DEC,           6
.equ AUD_REASON,        7
.equ AUD_SEQ,           8
.equ AUD_TS,            16
.equ AUD_REQID,         24
.equ AUD_VERNUM,        32
.equ AUD_NAMELEN,       36
.equ AUD_WHOLEN,        38
.equ AUD_PREV,          40
.equ AUD_ENTRY,         72
.equ AUD_MAC,           104
.equ AUD_HDR,           136

// 协议操作码定义：握手、秘密读写与状态操作、能力管理、审计查询以及服务关闭。
// 操作码与文档中的数值一一对应，未知操作码返回不支持错误。
.equ OP_HELLO,          0x01
.equ OP_SECRET_PUT,     0x10
.equ OP_SECRET_GET,     0x11
.equ OP_SECRET_INSPECT, 0x12
.equ OP_SECRET_LIST,    0x13
.equ OP_SECRET_DEPRECATE, 0x14
.equ OP_SECRET_ACTIVATE,  0x15
.equ OP_SECRET_REVOKE,    0x16
.equ OP_SECRET_DESTROY,   0x17
.equ OP_CAP_ISSUE,      0x20
.equ OP_CAP_LIST,       0x21
.equ OP_CAP_REVOKE,     0x22
.equ OP_CAP_ROTATE,     0x23
.equ OP_CAP_INSPECT,    0x24
.equ OP_AUDIT_VERIFY,   0x30
.equ OP_AUDIT_TAIL,     0x31
.equ OP_AUDIT_HEAD,     0x32
.equ OP_SHUTDOWN,       0x7f

// 请求头标志位：显式版本选择、比较并交换写以及销毁全部版本标记。
// 各处理器根据操作码校验允许出现的标志位。
.equ FLAG_EXPLICIT_VERSION, 0x0001
.equ FLAG_CAS,          0x0002
.equ FLAG_DESTROY_ALL,  0x0004

// 响应状态码集合，覆盖协议、认证、权限、状态机、容量与内部错误。
// 状态码写入响应头并作为拒绝审计记录的原因字段。
.equ E_OK,              0
.equ E_PROTO,           1
.equ E_AUTH,            2
.equ E_SCOPE,           3
.equ E_NOT_FOUND,       4
.equ E_VERSION_CONFLICT, 5
.equ E_EXPLICIT_REQUIRED, 6
.equ E_DEPRECATED_FORBIDDEN, 7
.equ E_REVOKED,         8
.equ E_DESTROYED,       9
.equ E_INVALID_ARG,     10
.equ E_AUDIT_FAIL,      11
.equ E_INTERNAL,        12
.equ E_REPLAY,          13
.equ E_EXPIRED,         14
.equ E_FRAME_TOO_LARGE, 15
.equ E_UNSUPPORTED,     16
.equ E_STORE_FAIL,      17
.equ E_CAP_REVOKED,     18
.equ E_LIMIT,           19
.equ E_STATE,           20

// 能力权限位定义，按读、检查、列举、写入、状态转换、弃用读取、能力管理与审计读取划分。
// 授权阶段通过按位与检查能力是否具备执行该操作所需的权限。
.equ SCOPE_READ,           0x0001
.equ SCOPE_INSPECT,        0x0002
.equ SCOPE_LIST,           0x0004
.equ SCOPE_WRITE,          0x0008
.equ SCOPE_DEPRECATE,      0x0010
.equ SCOPE_ACTIVATE,       0x0020
.equ SCOPE_REVOKE,         0x0040
.equ SCOPE_DESTROY,        0x0080
.equ SCOPE_DEPRECATED_OK,  0x0100
.equ SCOPE_CAP_MANAGE,     0x0200
.equ SCOPE_AUDIT_READ,     0x0400
.equ SCOPE_ALL,            0x07ff

// TLV 标签定义，覆盖名称、值、版本、状态、时间戳、能力字段、审计字段与错误原因。
// 请求解析器与响应构造器使用同一套标签常量保持协议一致。
.equ TAG_NAME,          0x0001
.equ TAG_VALUE,         0x0002
.equ TAG_VERSION,       0x0003
.equ TAG_STATE,         0x0004
.equ TAG_LAST4,         0x0005
.equ TAG_DIGEST,        0x0006
.equ TAG_TIMESTAMP,     0x0007
.equ TAG_DEV_ID,        0x0008
.equ TAG_SCOPES,        0x0009
.equ TAG_EXPIRES,       0x000a
.equ TAG_CAP_SECRET,    0x000b
.equ TAG_CAP_ID,        0x000c
.equ TAG_MSG,           0x000d
.equ TAG_COUNT,         0x000e
.equ TAG_RECORD,        0x000f
.equ TAG_AUDIT_SEQ,     0x0010
.equ TAG_AUDIT_HASH,    0x0011
.equ TAG_NAME_PREFIX,   0x0012
.equ TAG_PROTO_VER,     0x0013
.equ TAG_VAULT_ID,      0x0014
.equ TAG_SUITE,         0x0015
.equ TAG_MAX_FRAME,     0x0016
.equ TAG_MAX_VALUE,     0x0017
.equ TAG_ITERATIONS,    0x0018
.equ TAG_CAP_KIND,      0x0019
.equ TAG_CREATED,       0x001a
.equ TAG_CHANGED,       0x001b
.equ TAG_ACTIVE_VERSION, 0x001c
.equ TAG_OPCODE,        0x001d
.equ TAG_DECISION,      0x001e
.equ TAG_REASON,        0x001f
.equ TAG_WHO,           0x0020
.equ TAG_FP,            0x0021
.equ TAG_CAP_STATE,     0x0022

// 解码后的请求暂存结构字段偏移。
// 存放指向当前连接读取缓冲区的各字段指针与长度，以及解析出的版本、权限、过期时间和计数。
.equ R_NAME,            0
.equ R_NAME_LEN,        8
.equ R_VALUE,           16
.equ R_VALUE_LEN,       24
.equ R_VERSION,         32
.equ R_VERSION_PRESENT, 36
.equ R_DEV,             40
.equ R_DEV_LEN,         48
.equ R_SCOPES,          56
.equ R_SCOPES_PRESENT,  60
.equ R_EXPIRES,         64
.equ R_EXPIRES_PRESENT, 72
.equ R_PREFIX,          80
.equ R_PREFIX_LEN,      88
.equ R_PREFIX_PRESENT,  96
.equ R_CAPID,           104
.equ R_CAPID_LEN,       112
.equ R_AUDIT_FROM,      120
.equ R_AUDIT_FROM_PRES, 128
.equ R_COUNT,           136
.equ R_COUNT_PRES,      140
.equ R_SIZE,            160

.equ LEN_VERIFY,        15
.equ LEN_MASTER,        15
.equ LEN_WRAP,          13
.equ LEN_AUDIT,         14
.equ LEN_META,          13
.equ LEN_MASTERFP,      18
.equ LEN_PEPPER,        15
.equ LEN_CAPWRAP,       17
.equ LEN_CAPFP,         15
.equ LEN_SECAAD,        12
.equ LEN_SUITE,         35
.equ LEN_FMT,           20
.equ LEN_ACTIVE,        6
.equ LEN_DEPRECATED,    10
.equ LEN_REVOKED,       7
.equ LEN_DESTROYED,     9
.equ LEN_DEV,           3
.equ LEN_ADMIN,         5
