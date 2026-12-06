/*
 * skynet.h - 驱动内部公共头文件。
 *
 * 模块划分：
 *   driver.c    DriverEntry、卸载、定时器
 *   device.c    控制设备、IOCTL 分发、服务连接与断开
 *   events.c    事件队列与反向调用
 *   cache.c     决定缓存
 *   pend.c      挂起中的连接、超时、重注入
 *   auth.c      ALE 授权层 classify（出站 connect、入站 recv/accept）
 *   flow.c      流建立、字节计数、流首部与 DNS 应答采集
 *   redirect.c  连接重定向到本机代理
 *   wfp.c       callout、子层、过滤器的注册与注销
 */
#pragma once

#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>

#pragma warning(push)
#pragma warning(disable:4201)   /* 无名结构体/联合体 */
#include <ndis.h>
#include <fwpsk.h>
#pragma warning(pop)

#include <fwpmk.h>
#include <ws2ipdef.h>
#include <in6addr.h>

#include "..\include\skynet_proto.h"

/* ------------------------------------------------------------------ */
/* 常量                                                                */
/* ------------------------------------------------------------------ */

#define SK_TAG_EVENT        'vEkS'
#define SK_TAG_PEND         'nPkS'
#define SK_TAG_CACHE        'aCkS'
#define SK_TAG_FLOW         'lFkS'
#define SK_TAG_REDIRECT     'dRkS'
#define SK_TAG_INJECT       'nIkS'

#define SK_EVENT_QUEUE_MAX_BYTES    (8 * 1024 * 1024)
#define SK_MAX_PENDING              4096
#define SK_MAX_CACHE_ENTRIES        8192
#define SK_CACHE_BUCKETS            64
#define SK_DECISION_TTL_MS          10000   /* 已决定的出站连接等待重新授权的最长时间 */
#define SK_TIMER_PERIOD_MS          1000

#define SK_MIN_PEND_TIMEOUT_MS      1000
#define SK_MAX_PEND_TIMEOUT_MS      300000
#define SK_MAX_STREAM_HEAD_BYTES    16384

#define SK_MS(ms)   ((UINT64)(ms) * 10000ULL)   /* 毫秒转 100ns */

typedef enum _SK_CALLOUT_INDEX {
    SkCalloutAuthConnectV4 = 0,
    SkCalloutAuthConnectV6,
    SkCalloutRecvAcceptV4,
    SkCalloutRecvAcceptV6,
    SkCalloutFlowV4,
    SkCalloutFlowV6,
    SkCalloutStreamV4,
    SkCalloutStreamV6,
    SkCalloutDatagramV4,
    SkCalloutDatagramV6,
    SkCalloutRedirectV4,
    SkCalloutRedirectV6,
    SkCalloutDnsV4,
    SkCalloutDnsV6,
    SkCalloutCount
} SK_CALLOUT_INDEX;

/* ------------------------------------------------------------------ */
/* 全局状态                                                            */
/* ------------------------------------------------------------------ */

typedef struct _SK_GLOBALS {
    WDFDEVICE       Device;
    PDEVICE_OBJECT  DeviceObject;
    WDFQUEUE        EventQueue;         /* 存放服务投递的 GET_EVENTS 请求 */
    WDFTIMER        Timer;

    volatile LONG   Stopping;           /* 驱动正在卸载 */
    volatile LONG   ServiceConnected;   /* 服务持有设备句柄 */

    /* 来自 SKYNET_CONFIG，单个 32 位读写本身是原子的 */
    volatile LONG   Mode;
    volatile LONG   PendTimeoutMs;
    volatile LONG   OfflinePolicy;
    volatile LONG   Flags;
    volatile LONG   StreamHeadBytes;
    volatile LONG   StatsIntervalMs;

    HANDLE          EngineHandle;
    HANDLE          InjectionHandle;
    HANDLE          RedirectHandle;
    UINT32          CalloutIds[SkCalloutCount];

    SKYNET_STATS    Stats;
} SK_GLOBALS;

extern SK_GLOBALS g;

#define SK_STAT_INC(field)  InterlockedIncrement64((volatile LONG64*)&g.Stats.field)
#define SK_STAT_DEC(field)  InterlockedDecrement64((volatile LONG64*)&g.Stats.field)

FORCEINLINE UINT64 SkNow(VOID)
{
    return KeQueryInterruptTime();
}

FORCEINLINE UINT8 SkOfflineVerdict(VOID)
{
    return (g.OfflinePolicy == SKYNET_OFFLINE_DENY) ? SKYNET_VERDICT_BLOCK : SKYNET_VERDICT_ALLOW;
}

/* ------------------------------------------------------------------ */
/* 各层字段索引                                                        */
/* ------------------------------------------------------------------ */

#define SK_NO_FIELD 0xFF

typedef struct _SK_LAYER_FIELDS {
    UINT8   Family;             /* SKYNET_FAMILY_* */
    UINT8   Direction;          /* 固定方向；流建立层为 SK_NO_FIELD，要读 DirectionField */
    UINT8   LocalAddr;
    UINT8   LocalPort;
    UINT8   RemoteAddr;
    UINT8   RemotePort;
    UINT8   Protocol;
    UINT8   Flags;
    UINT8   AppId;
    UINT8   DirectionField;
    UINT8   InterfaceIndex;
    UINT8   SubInterfaceIndex;
} SK_LAYER_FIELDS;

/* 一次连接或一条流的公共信息，由 SkFillConnInfo 从 classify 参数里取出。 */
typedef struct _SK_CONN_INFO {
    SKYNET_ENDPOINTS    Ep;
    UINT64              ProcessId;
    UINT64              AppHash;
    const WCHAR*        AppPath;        /* 指向 classify 参数内部，只在 classify 期间有效 */
    UINT16              AppPathBytes;
    UINT16              EventFlags;     /* SKYNET_EVF_* */
    UINT32              ConditionFlags; /* FWP_CONDITION_FLAG_* */
    UINT8               OrigRemoteAddr[16];
    UINT16              OrigRemotePort;
    UINT32              OrigScopeId;    /* 原始目的地址是 IPv6 时的作用域 */
} SK_CONN_INFO;

const SK_LAYER_FIELDS* SkLayerFields(_In_ UINT16 LayerId);

VOID SkFillConnInfo(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _In_ const SK_LAYER_FIELDS* Fields,
    _Out_ SK_CONN_INFO* Info);

/* ------------------------------------------------------------------ */
/* events.c                                                            */
/* ------------------------------------------------------------------ */

VOID  SkEventInit(VOID);
/* 返回指向事件头的指针，事件体已清零、头已填好；队列满或服务不在线时返回 NULL。 */
PVOID SkEventAlloc(_In_ UINT16 Type, _In_ UINT16 Flags, _In_ UINT32 Size);
VOID  SkEventDiscard(_In_ PVOID Event);
/* 只入队，不触发投递。可以在持有其他自旋锁时调用。 */
VOID  SkEventQueue(_In_ PVOID Event);
/* 把队列里的事件写进服务投递的请求并完成它们。不得在持有自旋锁时调用。 */
VOID  SkEventDispatch(VOID);
VOID  SkEventPublish(_In_ PVOID Event);
VOID  SkEventPurge(VOID);

/* ------------------------------------------------------------------ */
/* cache.c                                                             */
/* ------------------------------------------------------------------ */

VOID  SkCacheInit(VOID);
VOID  SkCacheInsert(
    _In_ UINT64 AppHash,
    _In_ const SKYNET_ENDPOINTS* Ep,
    _In_ UINT8 Scope,
    _In_ UINT8 Verdict,
    _In_ UINT32 TtlMs);
/* 返回 SKYNET_VERDICT_*，没有命中返回 0。 */
UINT8 SkCacheLookup(_In_ UINT64 AppHash, _In_ const SKYNET_ENDPOINTS* Ep);
VOID  SkCacheFlush(VOID);
VOID  SkCacheTick(_In_ UINT64 Now);

/* ------------------------------------------------------------------ */
/* pend.c                                                              */
/* ------------------------------------------------------------------ */

VOID     SkPendInit(VOID);
/* 挂起当前 classify 对应的连接并上报 PENDING 事件。失败时调用方按离线策略处理。 */
NTSTATUS SkPendStart(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _In_opt_ NET_BUFFER_LIST* Nbl,
    _In_ const SK_LAYER_FIELDS* Fields,
    _In_ const SK_CONN_INFO* Info);
NTSTATUS SkPendSetVerdict(_In_ const SKYNET_VERDICT* Verdict);
/* 重新授权时取回先前对这条出站连接做出的决定。 */
BOOLEAN  SkPendConsumeDecision(
    _In_ UINT16 LayerId,
    _In_ const SKYNET_ENDPOINTS* Ep,
    _Out_ UINT8* Verdict);
VOID     SkPendTick(_In_ UINT64 Now);
VOID     SkPendResolveAll(_In_ UINT8 Verdict, _In_ UINT8 Reason);
VOID     SkPendShutdown(VOID);

/* ------------------------------------------------------------------ */
/* auth.c / flow.c / redirect.c                                        */
/* ------------------------------------------------------------------ */

/* 构造一个 CONNECT 事件，失败返回 NULL。 */
PVOID SkBuildConnectEvent(_In_ const SK_CONN_INFO* Info, _In_ UINT8 Action, _In_ UINT64 RequestId);
/* 用于缓存和规则匹配的端点：重定向过的连接换回原始目的地址。 */
VOID  SkEffectiveEndpoints(_In_ const SK_CONN_INFO* Info, _Out_ SKYNET_ENDPOINTS* Ep);

VOID NTAPI SkAuthClassify(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ void* LayerData,
    _In_opt_ const void* ClassifyContext,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut);

VOID  SkFlowInit(VOID);
VOID  SkFlowTick(_In_ UINT64 Now);
VOID  SkFlowDrain(VOID);

VOID NTAPI SkFlowEstablishedClassify(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ void* LayerData,
    _In_opt_ const void* ClassifyContext,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut);

VOID NTAPI SkStreamClassify(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ void* LayerData,
    _In_opt_ const void* ClassifyContext,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut);

VOID NTAPI SkDatagramClassify(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ void* LayerData,
    _In_opt_ const void* ClassifyContext,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut);

VOID NTAPI SkDnsClassify(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ void* LayerData,
    _In_opt_ const void* ClassifyContext,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut);

VOID NTAPI SkFlowDelete(_In_ UINT16 LayerId, _In_ UINT32 CalloutId, _In_ UINT64 FlowContext);

VOID     SkRedirectInit(VOID);
NTSTATUS SkRedirectConfigure(_In_reads_bytes_(Length) const SKYNET_REDIRECT_CONFIG* Config, _In_ size_t Length);
VOID     SkRedirectDisable(VOID);
VOID     SkRedirectCleanup(VOID);
/* 这个进程是不是代理本身。 */
BOOLEAN  SkRedirectIsProxyPid(_In_ UINT64 ProcessId);
/* 这条出站连接的目的地是不是本机代理的监听端口（即已被重定向的连接）。 */
BOOLEAN  SkRedirectIsProxyLeg(_In_ const SKYNET_ENDPOINTS* Ep);
/* 这个程序是否在解密范围内。 */
BOOLEAN  SkRedirectAppInScope(_In_ UINT64 AppHash);
/* 授权层看到一条去往代理的连接时调用：记下它的原始目的地址和发起进程，等代理来取。
 * Info 里没有原始目的地址（有人直接连了代理端口）时，删掉这个端口上的旧记录。 */
VOID     SkRedirectRemember(_In_ const SK_CONN_INFO* Info);
/* 代理查询一条连接的来历；查到后记录随即删除。 */
NTSTATUS SkRedirectQuery(_In_ const SKYNET_REDIRECT_QUERY* Query, _Out_ SKYNET_REDIRECT_CONTEXT* Context);
/* 丢掉所有还没被取走的记录。 */
VOID     SkRedirectForgetAll(VOID);

VOID NTAPI SkRedirectClassify(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ void* LayerData,
    _In_opt_ const void* ClassifyContext,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut);

/* ------------------------------------------------------------------ */
/* wfp.c / device.c                                                    */
/* ------------------------------------------------------------------ */

NTSTATUS SkWfpStart(_In_ PDEVICE_OBJECT DeviceObject);
VOID     SkWfpStop(VOID);

NTSTATUS SkDeviceCreate(_In_ WDFDRIVER Driver);
VOID     SkApplyDefaultConfig(VOID);
