/*
 * redirect.c - 把出站 TCP 连接重定向到本机的 TLS 解密代理。
 *
 * 在 ALE_CONNECT_REDIRECT 层把目的地址改成 127.0.0.1 / ::1 上的代理端口。
 * 改过的连接随后经过授权层（auth.c），那里能同时看到客户端一侧的端口和原始目的地址，
 * 记进本文件里的一张表；代理接到连接后用 IOCTL_SKYNET_QUERY_REDIRECT 按端口取回。
 *
 * 这张表是驱动自己的静态内存。WFP 自带的重定向上下文（localRedirectContext）要求驱动
 * 分配一块内存交给 WFP，WFP 到客户端关闭套接字时才释放它——驱动卸载时只要还有一条
 * 被重定向过的连接没关，这块内存就还在，Driver Verifier 会按"驱动卸载时有内存没释放"
 * 让系统蓝屏（0xC4，参数 1 为 0x62）。所以不用它。
 *
 * 是否重定向由服务下发的配置决定：
 *   - 总开关；服务断开时自动关闭，避免连接被导向一个不存在的代理
 *   - 远端端口在端口列表内
 *   - 程序在范围内（"全部，列表除外"或"仅列表内"）
 *   - 不是代理进程自己，也不是回环连接
 */
#include "skynet.h"

typedef struct _SK_REDIRECT_STATE {
    BOOLEAN     Enabled;
    UINT32      ProxyPid;
    UINT16      ProxyPortV4;
    UINT16      ProxyPortV6;
    UINT32      Scope;
    UINT16      PortCount;
    UINT16      Ports[SKYNET_MAX_REDIRECT_PORTS];
    UINT32      AppCount;
    UINT64*     Apps;           /* 升序，可二分查找 */
} SK_REDIRECT_STATE;

static EX_SPIN_LOCK         SkRedirectLock;
static SK_REDIRECT_STATE    SkRedirect;

/* 被重定向的连接的来历，等代理来取。按客户端端口分组，每组 SK_ORIGIN_WAYS 个位置；
 * 组满了挤掉最旧的一条（被挤掉的连接代理查不到来历，会直接关掉）。
 * 正常情况下一条记录只存在几毫秒（从授权到代理接受连接），留下来不走的是那些
 * 没连成的连接（被拒绝、被拦截），到期后位置自动让出来。 */
#define SK_ORIGIN_SETS      512     /* 必须是 2 的幂 */
#define SK_ORIGIN_WAYS      4
#define SK_ORIGIN_SLACK_MS  30000   /* 在挂起超时之外再多留的时间 */

typedef struct _SK_ORIGIN {
    UINT64  Expires;            /* 中断时间；0 表示空位 */
    UINT64  ProcessId;
    UINT8   RemoteAddr[16];
    UINT32  ScopeId;
    UINT16  RemotePort;
    UINT16  LocalPort;
    UINT8   Family;
} SK_ORIGIN;

C_ASSERT((SK_ORIGIN_SETS & (SK_ORIGIN_SETS - 1)) == 0);

static KSPIN_LOCK           SkOriginLock;
static SK_ORIGIN            SkOrigins[SK_ORIGIN_SETS][SK_ORIGIN_WAYS];

/* 热路径上的快速判断用，避免每个连接都去拿锁。 */
static volatile LONG        SkRedirectEnabled;
static volatile LONG        SkRedirectProxyPid;
static volatile LONG        SkRedirectPortV4;
static volatile LONG        SkRedirectPortV6;

VOID SkRedirectInit(VOID)
{
    SkRedirectLock = 0;
    RtlZeroMemory(&SkRedirect, sizeof(SkRedirect));
    KeInitializeSpinLock(&SkOriginLock);
    RtlZeroMemory(SkOrigins, sizeof(SkOrigins));
    SkRedirectEnabled = 0;
    SkRedirectProxyPid = 0;
    SkRedirectPortV4 = 0;
    SkRedirectPortV6 = 0;
}

/* 调用方必须持有 SkRedirectLock。 */
static BOOLEAN SkRedirectAppListedLocked(_In_ UINT64 AppHash)
{
    UINT32 low = 0;
    UINT32 high = SkRedirect.AppCount;

    while (low < high) {
        UINT32 mid = low + (high - low) / 2;
        UINT64 value = SkRedirect.Apps[mid];
        if (value == AppHash) {
            return TRUE;
        }
        if (value < AppHash) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    return FALSE;
}

/* 调用方必须持有 SkRedirectLock。 */
static BOOLEAN SkRedirectAppInScopeLocked(_In_ UINT64 AppHash)
{
    BOOLEAN listed = SkRedirectAppListedLocked(AppHash);
    return (SkRedirect.Scope == SKYNET_REDIRECT_ONLY) ? listed : !listed;
}

NTSTATUS SkRedirectConfigure(
    _In_reads_bytes_(Length) const SKYNET_REDIRECT_CONFIG* Config,
    _In_ size_t Length)
{
    const UINT64* hashes;
    UINT64* apps = NULL;
    UINT64* old;
    KIRQL irql;
    UINT32 i;

    if (Length < sizeof(*Config) ||
        Config->size > Length ||
        Config->port_count > SKYNET_MAX_REDIRECT_PORTS ||
        Config->app_count > SKYNET_MAX_REDIRECT_APPS ||
        Config->size != sizeof(*Config) + (size_t)Config->app_count * sizeof(UINT64) ||
        Config->scope > SKYNET_REDIRECT_ONLY) {
        return STATUS_INVALID_PARAMETER;
    }

    if (Config->enabled && (Config->proxy_pid == 0 || Config->proxy_port_v4 == 0)) {
        return STATUS_INVALID_PARAMETER;
    }

    hashes = (const UINT64*)(Config + 1);
    for (i = 1; i < Config->app_count; i++) {
        if (hashes[i - 1] >= hashes[i]) {
            return STATUS_INVALID_PARAMETER;    /* 必须严格升序 */
        }
    }

    if (Config->app_count != 0) {
        apps = (UINT64*)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, (SIZE_T)Config->app_count * sizeof(UINT64), SK_TAG_REDIRECT);
        if (apps == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        RtlCopyMemory(apps, hashes, (SIZE_T)Config->app_count * sizeof(UINT64));
    }

    irql = ExAcquireSpinLockExclusive(&SkRedirectLock);

    old = SkRedirect.Apps;
    SkRedirect.Enabled = (Config->enabled != 0);
    SkRedirect.ProxyPid = Config->proxy_pid;
    SkRedirect.ProxyPortV4 = Config->proxy_port_v4;
    SkRedirect.ProxyPortV6 = Config->proxy_port_v6;
    SkRedirect.Scope = Config->scope;
    SkRedirect.PortCount = Config->port_count;
    RtlCopyMemory(SkRedirect.Ports, Config->ports, sizeof(SkRedirect.Ports));
    SkRedirect.AppCount = Config->app_count;
    SkRedirect.Apps = apps;

    InterlockedExchange(&SkRedirectProxyPid, (LONG)Config->proxy_pid);
    InterlockedExchange(&SkRedirectPortV4, Config->proxy_port_v4);
    InterlockedExchange(&SkRedirectPortV6, Config->proxy_port_v6);
    InterlockedExchange(&SkRedirectEnabled, Config->enabled != 0);

    ExReleaseSpinLockExclusive(&SkRedirectLock, irql);

    if (old != NULL) {
        ExFreePoolWithTag(old, SK_TAG_REDIRECT);
    }
    return STATUS_SUCCESS;
}

VOID SkRedirectDisable(VOID)
{
    KIRQL irql = ExAcquireSpinLockExclusive(&SkRedirectLock);
    SkRedirect.Enabled = FALSE;
    InterlockedExchange(&SkRedirectEnabled, 0);
    ExReleaseSpinLockExclusive(&SkRedirectLock, irql);
}

VOID SkRedirectCleanup(VOID)
{
    UINT64* old;
    KIRQL irql = ExAcquireSpinLockExclusive(&SkRedirectLock);

    old = SkRedirect.Apps;
    RtlZeroMemory(&SkRedirect, sizeof(SkRedirect));
    InterlockedExchange(&SkRedirectEnabled, 0);

    ExReleaseSpinLockExclusive(&SkRedirectLock, irql);

    if (old != NULL) {
        ExFreePoolWithTag(old, SK_TAG_REDIRECT);
    }

    SkRedirectForgetAll();
}

VOID SkRedirectForgetAll(VOID)
{
    KLOCK_QUEUE_HANDLE lock;

    KeAcquireInStackQueuedSpinLock(&SkOriginLock, &lock);
    RtlZeroMemory(SkOrigins, sizeof(SkOrigins));
    KeReleaseInStackQueuedSpinLock(&lock);
}

VOID SkRedirectRemember(_In_ const SK_CONN_INFO* Info)
{
    SK_ORIGIN* set = SkOrigins[Info->Ep.local_port & (SK_ORIGIN_SETS - 1)];
    SK_ORIGIN* slot = NULL;
    BOOLEAN known = (Info->EventFlags & SKYNET_EVF_ORIG_DEST_VALID) != 0;
    UINT64 now = SkNow();
    KLOCK_QUEUE_HANDLE lock;
    ULONG i;

    KeAcquireInStackQueuedSpinLock(&SkOriginLock, &lock);

    /* 同一个端口上的旧记录（上一条用过这个端口、又没被代理取走的连接）一定要换掉。 */
    for (i = 0; i < SK_ORIGIN_WAYS; i++) {
        if (set[i].Expires != 0 &&
            set[i].LocalPort == Info->Ep.local_port &&
            set[i].Family == Info->Ep.family) {
            slot = &set[i];
            break;
        }
    }

    if (!known) {
        /* 有人直接连了代理的端口：不能让它捡到别人留下的记录。 */
        if (slot != NULL) {
            slot->Expires = 0;
        }
        KeReleaseInStackQueuedSpinLock(&lock);
        return;
    }

    if (slot == NULL) {
        for (i = 0; i < SK_ORIGIN_WAYS; i++) {
            if (set[i].Expires <= now) {
                slot = &set[i];     /* 空位或者已经过期 */
                break;
            }
            if (slot == NULL || set[i].Expires < slot->Expires) {
                slot = &set[i];     /* 都还有效：挑最旧的 */
            }
        }
    }

    /* 阻止模式下连接可能先被挂起，等用户回答之后才真正连到代理。 */
    slot->Expires = now + SK_MS((ULONG)g.PendTimeoutMs + SK_ORIGIN_SLACK_MS);
    slot->ProcessId = Info->ProcessId;
    RtlCopyMemory(slot->RemoteAddr, Info->OrigRemoteAddr, sizeof(slot->RemoteAddr));
    slot->ScopeId = Info->OrigScopeId;
    slot->RemotePort = Info->OrigRemotePort;
    slot->LocalPort = Info->Ep.local_port;
    slot->Family = Info->Ep.family;

    KeReleaseInStackQueuedSpinLock(&lock);
}

NTSTATUS SkRedirectQuery(_In_ const SKYNET_REDIRECT_QUERY* Query, _Out_ SKYNET_REDIRECT_CONTEXT* Context)
{
    SK_ORIGIN* set = SkOrigins[Query->local_port & (SK_ORIGIN_SETS - 1)];
    BOOLEAN found = FALSE;
    UINT64 now = SkNow();
    KLOCK_QUEUE_HANDLE lock;
    ULONG i;

    RtlZeroMemory(Context, sizeof(*Context));

    if (Query->family != SKYNET_FAMILY_V4 && Query->family != SKYNET_FAMILY_V6) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireInStackQueuedSpinLock(&SkOriginLock, &lock);

    for (i = 0; i < SK_ORIGIN_WAYS; i++) {
        SK_ORIGIN* slot = &set[i];

        if (slot->Expires == 0 ||
            slot->LocalPort != Query->local_port ||
            slot->Family != Query->family) {
            continue;
        }
        if (slot->Expires > now) {
            Context->magic = SKYNET_REDIRECT_MAGIC;
            Context->family = slot->Family;
            Context->remote_port = slot->RemotePort;
            RtlCopyMemory(Context->remote_addr, slot->RemoteAddr, sizeof(Context->remote_addr));
            Context->process_id = slot->ProcessId;
            Context->scope_id = slot->ScopeId;
            found = TRUE;
        }
        slot->Expires = 0;      /* 一条记录只对应一条连接 */
        break;
    }

    KeReleaseInStackQueuedSpinLock(&lock);

    return found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

BOOLEAN SkRedirectIsProxyPid(_In_ UINT64 ProcessId)
{
    return SkRedirectEnabled && ProcessId != 0 && ProcessId == (UINT64)(ULONG)SkRedirectProxyPid;
}

BOOLEAN SkRedirectIsProxyLeg(_In_ const SKYNET_ENDPOINTS* Ep)
{
    static const UINT8 loopbackV6[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

    if (!SkRedirectEnabled || Ep->protocol != IPPROTO_TCP) {
        return FALSE;
    }

    if (Ep->family == SKYNET_FAMILY_V4) {
        return Ep->remote_addr[0] == 127 &&
               Ep->remote_port != 0 &&
               Ep->remote_port == (UINT16)SkRedirectPortV4;
    }

    return Ep->remote_port != 0 &&
           Ep->remote_port == (UINT16)SkRedirectPortV6 &&
           RtlEqualMemory(Ep->remote_addr, loopbackV6, sizeof(loopbackV6));
}

BOOLEAN SkRedirectAppInScope(_In_ UINT64 AppHash)
{
    BOOLEAN inScope = FALSE;
    KIRQL irql;

    if (!SkRedirectEnabled) {
        return FALSE;
    }

    irql = ExAcquireSpinLockShared(&SkRedirectLock);
    if (SkRedirect.Enabled) {
        inScope = SkRedirectAppInScopeLocked(AppHash);
    }
    ExReleaseSpinLockShared(&SkRedirectLock, irql);

    return inScope;
}

/* 判断这条连接是否要重定向；要的话返回代理的端口和进程号。 */
static BOOLEAN SkRedirectMatch(
    _In_ UINT64 AppHash,
    _In_ UINT16 RemotePort,
    _In_ UINT64 ProcessId,
    _In_ UINT8 Family,
    _Out_ UINT16* ProxyPort,
    _Out_ UINT32* ProxyPid)
{
    BOOLEAN match = FALSE;
    KIRQL irql;
    UINT16 i;

    *ProxyPort = 0;
    *ProxyPid = 0;

    irql = ExAcquireSpinLockShared(&SkRedirectLock);

    if (SkRedirect.Enabled && ProcessId != SkRedirect.ProxyPid) {
        UINT16 port = (Family == SKYNET_FAMILY_V6) ? SkRedirect.ProxyPortV6 : SkRedirect.ProxyPortV4;

        if (port != 0) {
            for (i = 0; i < SkRedirect.PortCount; i++) {
                if (SkRedirect.Ports[i] == RemotePort) {
                    match = SkRedirectAppInScopeLocked(AppHash);
                    break;
                }
            }
        }
        if (match) {
            *ProxyPort = port;
            *ProxyPid = SkRedirect.ProxyPid;
        }
    }

    ExReleaseSpinLockShared(&SkRedirectLock, irql);
    return match;
}

VOID NTAPI SkRedirectClassify(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ void* LayerData,
    _In_opt_ const void* ClassifyContext,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut)
{
    const SK_LAYER_FIELDS* fields;
    SK_CONN_INFO info;
    FWPS_CONNECT_REQUEST0* request;
    PVOID writable = NULL;
    UINT64 classifyHandle = 0;
    UINT16 proxyPort;
    UINT32 proxyPid;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(LayerData);
    UNREFERENCED_PARAMETER(FlowContext);

    if (!(ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        return;
    }
    ClassifyOut->actionType = FWP_ACTION_CONTINUE;

    if (g.Stopping || !SkRedirectEnabled || ClassifyContext == NULL || g.RedirectHandle == NULL) {
        return;
    }

    fields = SkLayerFields(InFixedValues->layerId);
    if (fields == NULL) {
        return;
    }

    SkFillConnInfo(InFixedValues, InMetaValues, fields, &info);

    if (info.Ep.protocol != IPPROTO_TCP) {
        return;
    }
    /* 回环连接不解密；重新授权针对的是已经建立的连接，不能再改目的地址。 */
    if (info.ConditionFlags & (FWP_CONDITION_FLAG_IS_LOOPBACK | FWP_CONDITION_FLAG_IS_REAUTHORIZE)) {
        return;
    }

    if (!SkRedirectMatch(
            info.AppHash, info.Ep.remote_port, info.ProcessId, fields->Family, &proxyPort, &proxyPid)) {
        return;
    }

    /* 已经被我们重定向过的连接不再处理，防止循环。 */
    if (FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_REDIRECT_RECORD_HANDLE)) {
        FWPS_CONNECTION_REDIRECT_STATE state = FwpsQueryConnectionRedirectState0(
            InMetaValues->redirectRecords, g.RedirectHandle, NULL);
        if (state == FWPS_CONNECTION_REDIRECTED_BY_SELF ||
            state == FWPS_CONNECTION_PREVIOUSLY_REDIRECTED_BY_SELF) {
            return;
        }
    }

    status = FwpsAcquireClassifyHandle0((void*)ClassifyContext, 0, &classifyHandle);
    if (!NT_SUCCESS(status)) {
        return;
    }

    /* 取得可写指针之后就必须走完"提交修改"这一步。 */
    status = FwpsAcquireWritableLayerDataPointer0(
        classifyHandle, Filter->filterId, 0, &writable, ClassifyOut);
    if (!NT_SUCCESS(status)) {
        FwpsReleaseClassifyHandle0(classifyHandle);
        return;
    }

    request = (FWPS_CONNECT_REQUEST0*)writable;

    if (fields->Family == SKYNET_FAMILY_V4) {
        SOCKADDR_IN* sin = (SOCKADDR_IN*)&request->remoteAddressAndPort;

        sin->sin_addr.S_un.S_un_b.s_b1 = 127;
        sin->sin_addr.S_un.S_un_b.s_b2 = 0;
        sin->sin_addr.S_un.S_un_b.s_b3 = 0;
        sin->sin_addr.S_un.S_un_b.s_b4 = 1;
        sin->sin_port = RtlUshortByteSwap(proxyPort);
    } else {
        SOCKADDR_IN6* sin6 = (SOCKADDR_IN6*)&request->remoteAddressAndPort;

        RtlZeroMemory(&sin6->sin6_addr, sizeof(sin6->sin6_addr));
        sin6->sin6_addr.u.Byte[15] = 1;
        sin6->sin6_scope_id = 0;
        sin6->sin6_port = RtlUshortByteSwap(proxyPort);
    }

    /* 不附带重定向上下文（原因见文件开头）：原始目的地址由授权层记下来。 */
    request->localRedirectTargetPID = proxyPid;
    request->localRedirectHandle = g.RedirectHandle;
    request->localRedirectContext = NULL;
    request->localRedirectContextSize = 0;

    FwpsApplyModifiedLayerData0(
        classifyHandle, writable, FWPS_CLASSIFY_FLAG_REAUTHORIZE_IF_MODIFIED_BY_OTHERS);
    FwpsReleaseClassifyHandle0(classifyHandle);

    ClassifyOut->actionType = FWP_ACTION_PERMIT;
    if (Filter->flags & FWPS_FILTER_FLAG_CLEAR_ACTION_RIGHT) {
        ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }

    SK_STAT_INC(redirects);
}
