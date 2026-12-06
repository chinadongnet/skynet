/*
 * skynet_proto.h - 驱动与用户态服务之间的协议定义。
 *
 * 这份头文件同时被内核驱动和用户态代码编译，Rust 侧的对应定义在
 * crates/skynet-proto/src/lib.rs。两边的结构体大小和字段偏移由
 * crates/skynet-proto 的 layout 测试逐项比对，修改任何结构体时必须同时
 * 修改两边并递增 SKYNET_PROTOCOL_VERSION。
 *
 * 约定：
 *   - 所有结构体按自然对齐排布，不含隐式填充，大小是 8 的倍数。
 *   - IP 地址统一用 16 字节数组，网络字节序；IPv4 只占前 4 字节。
 *   - 端口为主机字节序。
 *   - 时间戳为 FILETIME（自 1601-01-01 起的 100ns 计数，UTC）。
 */
#pragma once

#define SKYNET_PROTOCOL_VERSION     2
#define SKYNET_DRIVER_VERSION       0x00010000  /* 主版本.次版本，各 16 位 */

#define SKYNET_DEVICE_NAME          L"\\Device\\Skynet"
#define SKYNET_SYMLINK_NAME         L"\\DosDevices\\Skynet"
#define SKYNET_WIN32_DEVICE_PATH    L"\\\\.\\Skynet"

/* ------------------------------------------------------------------ */
/* IOCTL                                                               */
/* ------------------------------------------------------------------ */

#define SKYNET_DEVICE_TYPE          0x8A51

#define SKYNET_CTL(fn) \
    CTL_CODE(SKYNET_DEVICE_TYPE, 0x800 + (fn), METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)

/* 输出 SKYNET_VERSION_INFO。服务启动时用它确认协议版本一致。 */
#define IOCTL_SKYNET_GET_VERSION    SKYNET_CTL(0)
/* 输入 SKYNET_CONFIG。 */
#define IOCTL_SKYNET_SET_CONFIG     SKYNET_CTL(1)
/* 反向调用：服务预先投递若干个，驱动有事件时把事件打包写入输出缓冲并完成。
 * 输出缓冲不得小于 SKYNET_MIN_EVENT_BUFFER。 */
#define IOCTL_SKYNET_GET_EVENTS     SKYNET_CTL(2)
/* 输入 SKYNET_VERDICT，对一个挂起中的连接给出决定。 */
#define IOCTL_SKYNET_SET_VERDICT    SKYNET_CTL(3)
/* 输出 SKYNET_STATS。 */
#define IOCTL_SKYNET_GET_STATS      SKYNET_CTL(4)
/* 无输入输出。清空驱动内的决定缓存（规则变化后调用）。 */
#define IOCTL_SKYNET_FLUSH_CACHE    SKYNET_CTL(5)
/* 输入 SKYNET_REDIRECT_CONFIG，后面紧跟 app_count 个升序排列的 UINT64 程序哈希。 */
#define IOCTL_SKYNET_SET_REDIRECT   SKYNET_CTL(6)
/* 输入 SKYNET_REDIRECT_QUERY，输出 SKYNET_REDIRECT_CONTEXT：代理接到一条连接后，
 * 问驱动它原本要去哪里。查不到（不是被重定向来的连接）返回 STATUS_NOT_FOUND。
 * 每条记录只能取一次。 */
#define IOCTL_SKYNET_QUERY_REDIRECT SKYNET_CTL(7)

#define SKYNET_MAX_EVENT_SIZE       8192
#define SKYNET_MIN_EVENT_BUFFER     SKYNET_MAX_EVENT_SIZE
#define SKYNET_MAX_DATA_CHUNK       4096    /* 单个 FLOW_DATA 事件携带的最大字节数 */
#define SKYNET_MAX_APP_PATH_BYTES   2040    /* 事件里程序路径的最大字节数（UTF-16） */
#define SKYNET_MAX_REDIRECT_PORTS   16
#define SKYNET_MAX_REDIRECT_APPS    1024

/* ------------------------------------------------------------------ */
/* 公共枚举                                                            */
/* ------------------------------------------------------------------ */

#define SKYNET_MODE_MONITOR         0   /* 只上报，不改变任何连接的结果 */
#define SKYNET_MODE_BLOCK           1   /* 未知连接挂起，等待服务决定 */

#define SKYNET_OFFLINE_ALLOW        0   /* 服务不在线或无法挂起时放行 */
#define SKYNET_OFFLINE_DENY         1   /* 服务不在线或无法挂起时拒绝 */

#define SKYNET_CFG_REPORT_LOOPBACK  0x00000001  /* 上报本机回环连接 */
#define SKYNET_CFG_CAPTURE_DNS      0x00000002  /* 上报 UDP 53 的应答报文 */
#define SKYNET_CFG_BLOCK_QUIC       0x00000004  /* 对处于解密范围内的程序封锁 UDP 443 */

#define SKYNET_DIR_OUT              0
#define SKYNET_DIR_IN               1

#define SKYNET_FAMILY_V4            4
#define SKYNET_FAMILY_V6            6

#define SKYNET_VERDICT_ALLOW        1
#define SKYNET_VERDICT_BLOCK        2

/* SKYNET_VERDICT.cache_scope：这个决定在驱动里缓存到什么粒度 */
#define SKYNET_CACHE_NONE           0   /* 不缓存，仅对这一次连接生效 */
#define SKYNET_CACHE_EXACT          1   /* 程序 + 方向 + 协议 + 远端地址 + 远端端口 */
#define SKYNET_CACHE_APP_ADDR       2   /* 程序 + 方向 + 远端地址 */
#define SKYNET_CACHE_APP            3   /* 程序 + 方向 */

/* SKYNET_EVENT_CONNECT.action：驱动对这次连接做了什么 */
#define SKYNET_ACTION_OBSERVED          0   /* 监控模式，未干预 */
#define SKYNET_ACTION_PENDING           1   /* 已挂起，request_id 有效，等待决定 */
#define SKYNET_ACTION_ALLOWED_CACHE     2   /* 命中缓存，放行 */
#define SKYNET_ACTION_BLOCKED_CACHE     3   /* 命中缓存，拒绝 */
#define SKYNET_ACTION_ALLOWED_FALLBACK  4   /* 无法挂起，按离线策略放行 */
#define SKYNET_ACTION_BLOCKED_FALLBACK  5   /* 无法挂起，按离线策略拒绝 */
#define SKYNET_ACTION_BLOCKED_QUIC      6   /* 因 SKYNET_CFG_BLOCK_QUIC 被拒绝 */

/* SKYNET_EVENT_PEND_RESOLVED.reason */
#define SKYNET_RESOLVE_TIMEOUT      1   /* 超时，按拒绝处理 */
#define SKYNET_RESOLVE_DISCONNECT   2   /* 服务断开，按离线策略处理 */
#define SKYNET_RESOLVE_MODE         3   /* 切回了监控模式，放行 */

/* SKYNET_REDIRECT_CONFIG.scope */
#define SKYNET_REDIRECT_ALL_EXCEPT  0   /* 所有程序都重定向，列表内的除外 */
#define SKYNET_REDIRECT_ONLY        1   /* 只重定向列表内的程序 */

/* ------------------------------------------------------------------ */
/* 事件                                                                */
/* ------------------------------------------------------------------ */

/* SKYNET_EVENT_HEADER.type，注释里是对应的结构体 */
#define SKYNET_EVT_CONNECT              1   /* SKYNET_EVENT_CONNECT */
#define SKYNET_EVT_FLOW_ESTABLISHED     2   /* SKYNET_EVENT_FLOW */
#define SKYNET_EVT_FLOW_STATS           3   /* SKYNET_EVENT_FLOW_STATS，周期性 */
#define SKYNET_EVT_FLOW_CLOSED          4   /* SKYNET_EVENT_FLOW_STATS，流结束时的最终值 */
#define SKYNET_EVT_FLOW_DATA            5   /* SKYNET_EVENT_FLOW_DATA */
#define SKYNET_EVT_PEND_RESOLVED        6   /* SKYNET_EVENT_PEND_RESOLVED */
#define SKYNET_EVT_LOST                 7   /* SKYNET_EVENT_LOST */

/* SKYNET_EVENT_HEADER.flags，仅用于 CONNECT 和 FLOW_ESTABLISHED */
#define SKYNET_EVF_REDIRECTED       0x0001  /* 这条连接已被重定向到本机代理 */
#define SKYNET_EVF_ORIG_DEST_VALID  0x0002  /* orig_remote_* 字段有效 */
#define SKYNET_EVF_LOOPBACK         0x0004  /* 回环连接 */

/* SKYNET_EVENT_FLOW_DATA.kind */
#define SKYNET_DATA_STREAM_HEAD     1   /* TCP 出站方向开头的若干字节（用于取 TLS SNI） */
#define SKYNET_DATA_DNS_RESPONSE    2   /* 一个完整的 DNS 应答报文 */

typedef struct _SKYNET_ENDPOINTS {
    UINT8   local_addr[16];
    UINT8   remote_addr[16];
    UINT16  local_port;
    UINT16  remote_port;
    UINT8   family;         /* SKYNET_FAMILY_* */
    UINT8   protocol;       /* IPPROTO_* */
    UINT8   direction;      /* SKYNET_DIR_* */
    UINT8   reserved;
} SKYNET_ENDPOINTS;
C_ASSERT(sizeof(SKYNET_ENDPOINTS) == 40);

typedef struct _SKYNET_EVENT_HEADER {
    UINT32  size;           /* 含本头在内的事件总长度，已向上取整到 8 的倍数 */
    UINT16  type;           /* SKYNET_EVT_* */
    UINT16  flags;          /* SKYNET_EVF_* */
    UINT64  timestamp;
} SKYNET_EVENT_HEADER;
C_ASSERT(sizeof(SKYNET_EVENT_HEADER) == 16);

/* 后面紧跟 app_path_bytes 字节的 UTF-16 程序路径（NT 设备路径，不含结尾 0）。 */
typedef struct _SKYNET_EVENT_CONNECT {
    SKYNET_EVENT_HEADER header;
    UINT64  request_id;     /* action 为 PENDING 时非 0，用于 IOCTL_SKYNET_SET_VERDICT */
    UINT64  process_id;
    UINT64  app_hash;       /* SkynetHashAppId(程序路径) */
    SKYNET_ENDPOINTS endpoints;
    UINT8   orig_remote_addr[16];   /* 重定向前的原始目的地址 */
    UINT16  orig_remote_port;
    UINT8   action;         /* SKYNET_ACTION_* */
    UINT8   reserved;
    UINT16  app_path_bytes;
    UINT16  reserved2;
} SKYNET_EVENT_CONNECT;
C_ASSERT(sizeof(SKYNET_EVENT_CONNECT) == 104);

/* 后面紧跟 app_path_bytes 字节的 UTF-16 程序路径。 */
typedef struct _SKYNET_EVENT_FLOW {
    SKYNET_EVENT_HEADER header;
    UINT64  flow_id;
    UINT64  process_id;
    UINT64  app_hash;
    SKYNET_ENDPOINTS endpoints;
    UINT16  app_path_bytes;
    UINT16  reserved[3];
} SKYNET_EVENT_FLOW;
C_ASSERT(sizeof(SKYNET_EVENT_FLOW) == 88);

typedef struct _SKYNET_EVENT_FLOW_STATS {
    SKYNET_EVENT_HEADER header;
    UINT64  flow_id;
    UINT64  bytes_out;
    UINT64  bytes_in;
    UINT64  packets_out;
    UINT64  packets_in;
} SKYNET_EVENT_FLOW_STATS;
C_ASSERT(sizeof(SKYNET_EVENT_FLOW_STATS) == 56);

/* 后面紧跟 data_bytes 字节的数据。 */
typedef struct _SKYNET_EVENT_FLOW_DATA {
    SKYNET_EVENT_HEADER header;
    UINT64  flow_id;
    UINT32  offset;         /* 这段数据在该方向字节流里的偏移；数据报恒为 0 */
    UINT16  data_bytes;
    UINT8   direction;      /* SKYNET_DIR_* */
    UINT8   kind;           /* SKYNET_DATA_* */
} SKYNET_EVENT_FLOW_DATA;
C_ASSERT(sizeof(SKYNET_EVENT_FLOW_DATA) == 32);

typedef struct _SKYNET_EVENT_PEND_RESOLVED {
    SKYNET_EVENT_HEADER header;
    UINT64  request_id;
    UINT8   verdict;        /* SKYNET_VERDICT_* */
    UINT8   reason;         /* SKYNET_RESOLVE_* */
    UINT8   reserved[6];
} SKYNET_EVENT_PEND_RESOLVED;
C_ASSERT(sizeof(SKYNET_EVENT_PEND_RESOLVED) == 32);

typedef struct _SKYNET_EVENT_LOST {
    SKYNET_EVENT_HEADER header;
    UINT64  lost_count;     /* 自上一个 LOST 事件以来因队列满被丢弃的事件数 */
} SKYNET_EVENT_LOST;
C_ASSERT(sizeof(SKYNET_EVENT_LOST) == 24);

/* ------------------------------------------------------------------ */
/* IOCTL 负载                                                          */
/* ------------------------------------------------------------------ */

typedef struct _SKYNET_VERSION_INFO {
    UINT32  protocol_version;
    UINT32  driver_version;
    UINT32  reserved[2];
} SKYNET_VERSION_INFO;
C_ASSERT(sizeof(SKYNET_VERSION_INFO) == 16);

typedef struct _SKYNET_CONFIG {
    UINT32  size;               /* sizeof(SKYNET_CONFIG) */
    UINT32  mode;               /* SKYNET_MODE_* */
    UINT32  pend_timeout_ms;    /* 挂起超时，驱动会限制在 1000..300000 */
    UINT32  offline_policy;     /* SKYNET_OFFLINE_* */
    UINT32  flags;              /* SKYNET_CFG_* */
    UINT32  stream_head_bytes;  /* 每条 TCP 流上报的出站首部字节数，0 表示不上报，上限 16384 */
    UINT32  stats_interval_ms;  /* 活动流的统计上报间隔，0 表示只在流结束时上报 */
    UINT32  reserved;
} SKYNET_CONFIG;
C_ASSERT(sizeof(SKYNET_CONFIG) == 32);

typedef struct _SKYNET_VERDICT {
    UINT64  request_id;
    UINT8   verdict;            /* SKYNET_VERDICT_* */
    UINT8   cache_scope;        /* SKYNET_CACHE_* */
    UINT16  reserved;
    UINT32  cache_ttl_ms;       /* 缓存有效期，0 表示一直有效直到 FLUSH_CACHE */
} SKYNET_VERDICT;
C_ASSERT(sizeof(SKYNET_VERDICT) == 16);

typedef struct _SKYNET_STATS {
    UINT64  events_queued;
    UINT64  events_dropped;
    UINT64  connects_seen;
    UINT64  pends_started;
    UINT64  pends_timed_out;
    UINT64  pends_failed;       /* 想挂起但失败、改走离线策略的次数 */
    UINT64  cache_hits;
    UINT64  flows_total;
    UINT64  flows_active;
    UINT64  redirects;
    UINT64  pending_now;
    UINT64  reserved;
} SKYNET_STATS;
C_ASSERT(sizeof(SKYNET_STATS) == 96);

/* 后面紧跟 app_count 个 UINT64 程序哈希，必须升序且不重复。 */
typedef struct _SKYNET_REDIRECT_CONFIG {
    UINT32  size;               /* sizeof(SKYNET_REDIRECT_CONFIG) + app_count * 8 */
    UINT32  enabled;
    UINT32  proxy_pid;          /* 代理进程，它自己的连接不会被重定向 */
    UINT16  proxy_port_v4;      /* 代理在 127.0.0.1 上的监听端口 */
    UINT16  proxy_port_v6;      /* 代理在 ::1 上的监听端口，0 表示不重定向 IPv6 */
    UINT32  scope;              /* SKYNET_REDIRECT_* */
    UINT16  port_count;
    UINT16  app_count;
    UINT16  ports[SKYNET_MAX_REDIRECT_PORTS];   /* 需要重定向的远端端口 */
} SKYNET_REDIRECT_CONFIG;
C_ASSERT(sizeof(SKYNET_REDIRECT_CONFIG) == 56);

/* 被重定向的连接的来历。驱动在这条连接经过授权层时记下来（按客户端一侧的端口），
 * 代理接到连接后用 IOCTL_SKYNET_QUERY_REDIRECT 取回。
 *
 * 没有用 WFP 自带的"重定向上下文"（FWPS_CONNECT_REQUEST0.localRedirectContext）：
 * 那块内存要由驱动分配、交给 WFP，直到客户端关闭套接字才释放，驱动卸载时可能还在，
 * Driver Verifier 会把它算作驱动泄漏的内存（0xC4/0x62）。 */
#define SKYNET_REDIRECT_MAGIC   0x43524B53  /* 'SKRC' */

typedef struct _SKYNET_REDIRECT_QUERY {
    UINT8   family;             /* SKYNET_FAMILY_*：代理是在 127.0.0.1 还是 ::1 上接到的 */
    UINT8   reserved;
    UINT16  local_port;         /* 连接在客户端一侧的端口（代理看到的对端端口） */
    UINT32  reserved2;
} SKYNET_REDIRECT_QUERY;
C_ASSERT(sizeof(SKYNET_REDIRECT_QUERY) == 8);

typedef struct _SKYNET_REDIRECT_CONTEXT {
    UINT32  magic;
    UINT8   family;             /* SKYNET_FAMILY_* */
    UINT8   reserved;
    UINT16  remote_port;        /* 原始目的端口 */
    UINT8   remote_addr[16];    /* 原始目的地址 */
    UINT64  process_id;         /* 发起连接的进程 */
    UINT32  scope_id;           /* IPv6 作用域 */
    UINT32  reserved2;
} SKYNET_REDIRECT_CONTEXT;
C_ASSERT(sizeof(SKYNET_REDIRECT_CONTEXT) == 40);

/* ------------------------------------------------------------------ */
/* 程序哈希                                                            */
/* ------------------------------------------------------------------ */

/* 对程序路径（UTF-16）做 FNV-1a 64 位哈希。ASCII 大写字母先折叠成小写，
 * 每个码元按低字节、高字节的顺序参与运算，遇到 0 结束。 */
FORCEINLINE
UINT64
SkynetHashAppId(
    _In_reads_bytes_(byte_length) const WCHAR* path,
    _In_ SIZE_T byte_length
    )
{
    UINT64 hash = 0xcbf29ce484222325ULL;
    SIZE_T count = byte_length / sizeof(WCHAR);
    SIZE_T i;

    for (i = 0; i < count; i++) {
        WCHAR c = path[i];
        if (c == 0) {
            break;
        }
        if (c >= L'A' && c <= L'Z') {
            c = (WCHAR)(c + (L'a' - L'A'));
        }
        hash ^= (UINT8)(c & 0xFF);
        hash *= 0x100000001b3ULL;
        hash ^= (UINT8)(c >> 8);
        hash *= 0x100000001b3ULL;
    }
    return hash;
}
