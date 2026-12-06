/*
 * pend.c - 挂起中的连接。
 *
 * 阻止模式下，没有现成决定的连接在授权层被挂起（FwpsPendOperation0），
 * 等服务通过 IOCTL_SKYNET_SET_VERDICT 给出决定，或者超时后按拒绝处理。
 *
 * 三种情形的处理方式不同（做法与 WDK 的 WFP inspect 示例一致）：
 *
 *   出站 TCP      授权时还没有包。FwpsCompleteOperation0 之后 WFP 会重新授权，
 *                 重新授权的 classify 里再返回决定，所以决定要先记在 Decided 链表里。
 *   出站非 TCP    授权由第一个包触发。包被引用并吸收，放行时克隆后重新注入发送路径。
 *   入站          授权由收到的包触发（TCP 是 SYN）。包被引用并吸收，放行时克隆后
 *                 重新注入接收路径；重注入的包再次到达授权层时按注入状态直接放行。
 *
 * 受 IPsec 保护的入站包重注入前需要重建 IP 头，这里不处理，直接返回失败，
 * 由调用方按离线策略决定。
 */
#include "skynet.h"

typedef struct _SK_PEND {
    LIST_ENTRY          Link;
    UINT64              RequestId;
    UINT64              Deadline;           /* 中断时间 */
    UINT64              AppHash;
    SKYNET_ENDPOINTS    Ep;                 /* classify 看到的五元组，用于重新授权时匹配 */
    SKYNET_ENDPOINTS    CacheEp;            /* 生效端点（重定向连接为原始目的），用于缓存 */
    HANDLE              CompletionContext;
    UINT16              LayerId;
    UINT8               Verdict;

    /* 被扣住的包（出站 TCP 没有） */
    NET_BUFFER_LIST*    Nbl;
    COMPARTMENT_ID      CompartmentId;

    /* 出站重注入需要的参数 */
    UINT64              EndpointHandle;
    SCOPE_ID            RemoteScopeId;
    WSACMSGHDR*         ControlData;
    ULONG               ControlDataLength;

    /* 入站重注入需要的参数 */
    IF_INDEX            InterfaceIndex;
    IF_INDEX            SubInterfaceIndex;
    ULONG               IpHeaderSize;
    ULONG               TransportHeaderSize;
    ULONG               NblOffset;
} SK_PEND;

/* 重注入完成之前必须保持有效的东西。 */
typedef struct _SK_INJECT_CTX {
    NET_BUFFER_LIST*    OriginalNbl;
    WSACMSGHDR*         ControlData;
    UINT8               RemoteAddr[16];
} SK_INJECT_CTX;

typedef struct _SK_SEND_PARAMS {
    UINT64              EndpointHandle;
    SCOPE_ID            RemoteScopeId;
    ULONG               ControlDataLength;
    COMPARTMENT_ID      CompartmentId;
    ADDRESS_FAMILY      Family;
} SK_SEND_PARAMS;

static KSPIN_LOCK       SkPendLock;
static LIST_ENTRY       SkPendWaiting;      /* 等待服务决定 */
static LIST_ENTRY       SkPendDecided;      /* 出站连接已有决定，等待重新授权取走 */
static ULONG            SkPendWaitingCount;
static volatile LONG64  SkPendNextId;

static ADDRESS_FAMILY SkAddressFamily(_In_ UINT8 Family)
{
    return (Family == SKYNET_FAMILY_V6) ? AF_INET6 : AF_INET;
}

static VOID SkInjectCtxFree(_In_ SK_INJECT_CTX* Ctx)
{
    if (Ctx->OriginalNbl != NULL) {
        FwpsDereferenceNetBufferList0(Ctx->OriginalNbl, FALSE);
    }
    if (Ctx->ControlData != NULL) {
        ExFreePoolWithTag(Ctx->ControlData, SK_TAG_PEND);
    }
    ExFreePoolWithTag(Ctx, SK_TAG_INJECT);
}

static VOID NTAPI SkInjectComplete(
    _Inout_ void* Context,
    _Inout_ NET_BUFFER_LIST* NetBufferList,
    _In_ BOOLEAN DispatchLevel)
{
    UNREFERENCED_PARAMETER(DispatchLevel);

    FwpsFreeCloneNetBufferList0(NetBufferList, 0);
    SkInjectCtxFree((SK_INJECT_CTX*)Context);
}

static VOID SkPendFree(_In_ SK_PEND* Entry)
{
    if (Entry->Nbl != NULL) {
        FwpsDereferenceNetBufferList0(Entry->Nbl, FALSE);
    }
    if (Entry->ControlData != NULL) {
        ExFreePoolWithTag(Entry->ControlData, SK_TAG_PEND);
    }
    ExFreePoolWithTag(Entry, SK_TAG_PEND);
}

/* 克隆被扣住的出站包并注入发送路径。无论成败都接管 Ctx。 */
static VOID SkInjectOutbound(_In_ SK_INJECT_CTX* Ctx, _In_ const SK_SEND_PARAMS* Params)
{
    NET_BUFFER_LIST* clone = NULL;
    FWPS_TRANSPORT_SEND_PARAMS0 sendArgs;
    NTSTATUS status;

    status = FwpsAllocateCloneNetBufferList0(Ctx->OriginalNbl, NULL, NULL, 0, &clone);
    if (!NT_SUCCESS(status)) {
        SkInjectCtxFree(Ctx);
        return;
    }

    RtlZeroMemory(&sendArgs, sizeof(sendArgs));
    sendArgs.remoteAddress = Ctx->RemoteAddr;
    sendArgs.remoteScopeId = Params->RemoteScopeId;
    sendArgs.controlData = Ctx->ControlData;
    sendArgs.controlDataLength = Params->ControlDataLength;

    status = FwpsInjectTransportSendAsync0(
        g.InjectionHandle,
        NULL,
        Params->EndpointHandle,
        0,
        &sendArgs,
        Params->Family,
        Params->CompartmentId,
        clone,
        SkInjectComplete,
        Ctx);
    if (!NT_SUCCESS(status)) {
        FwpsFreeCloneNetBufferList0(clone, 0);
        SkInjectCtxFree(Ctx);
    }
}

/* 完成一个入站挂起并放行：克隆被扣住的包，注入接收路径。 */
static VOID SkInjectInbound(_In_ SK_PEND* Entry, _In_ HANDLE CompletionContext)
{
    SK_INJECT_CTX* ctx;
    NET_BUFFER* nb;
    NET_BUFFER_LIST* clone = NULL;
    ULONG transportHeaderSize;
    ULONG retreat;
    NTSTATUS status;

    /* 静态分析看不出所有权的去向：注入成功后 ctx 由 SkInjectComplete 释放，
     * 其余路径都在本函数里释放。 */
#pragma warning(suppress: 6014)
    ctx = (SK_INJECT_CTX*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*ctx), SK_TAG_INJECT);
    if (ctx == NULL) {
        FwpsCompleteOperation0(CompletionContext, NULL);
        return;
    }

    nb = NET_BUFFER_LIST_FIRST_NB(Entry->Nbl);

    /* 协议栈可能已经把偏移回退到了传输层头，这种情况下不能重复回退。 */
    transportHeaderSize = Entry->TransportHeaderSize;
    if (NET_BUFFER_DATA_OFFSET(nb) != Entry->NblOffset) {
        transportHeaderSize = 0;
    }
    retreat = Entry->IpHeaderSize + transportHeaderSize;

    /* 克隆会继承原包的偏移，所以先把偏移退到 IP 头，克隆完再恢复。 */
    if (NdisRetreatNetBufferDataStart(nb, retreat, 0, NULL) != NDIS_STATUS_SUCCESS) {
        ExFreePoolWithTag(ctx, SK_TAG_INJECT);
        FwpsCompleteOperation0(CompletionContext, NULL);
        return;
    }

    status = FwpsAllocateCloneNetBufferList0(Entry->Nbl, NULL, NULL, 0, &clone);
    NdisAdvanceNetBufferDataStart(nb, retreat, FALSE, NULL);

    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(ctx, SK_TAG_INJECT);
        FwpsCompleteOperation0(CompletionContext, NULL);
        return;
    }

    ctx->OriginalNbl = Entry->Nbl;
    Entry->Nbl = NULL;

    FwpsCompleteOperation0(CompletionContext, clone);

    status = FwpsInjectTransportReceiveAsync0(
        g.InjectionHandle,
        NULL,
        NULL,
        0,
        SkAddressFamily(Entry->Ep.family),
        Entry->CompartmentId,
        Entry->InterfaceIndex,
        Entry->SubInterfaceIndex,
        clone,
        SkInjectComplete,
        ctx);
    if (!NT_SUCCESS(status)) {
        FwpsFreeCloneNetBufferList0(clone, 0);
        SkInjectCtxFree(ctx);
    }
}

/* 对一个已经从 Waiting 链表摘下的挂起项执行决定。调用后 Entry 不再可用。 */
static VOID SkPendResolve(_In_ SK_PEND* Entry, _In_ UINT8 Verdict)
{
    HANDLE completion = Entry->CompletionContext;
    BOOLEAN permit = (Verdict == SKYNET_VERDICT_ALLOW);

    Entry->CompletionContext = NULL;
    SK_STAT_DEC(pending_now);

    if (Entry->Ep.direction == SKYNET_DIR_OUT) {
        SK_INJECT_CTX* inject = NULL;
        SK_SEND_PARAMS params;
        KLOCK_QUEUE_HANDLE lock;

        RtlZeroMemory(&params, sizeof(params));

        if (Entry->Nbl != NULL) {
            if (permit) {
                /* 所有权交给 SkInjectOutbound：注入成功由 SkInjectComplete 释放，失败时它自己释放。 */
#pragma warning(suppress: 6014)
                inject = (SK_INJECT_CTX*)ExAllocatePool2(
                    POOL_FLAG_NON_PAGED, sizeof(*inject), SK_TAG_INJECT);
            }
            if (inject != NULL) {
                /* 包和控制数据的所有权转给注入上下文。 */
                inject->OriginalNbl = Entry->Nbl;
                inject->ControlData = Entry->ControlData;
                RtlCopyMemory(inject->RemoteAddr, Entry->Ep.remote_addr, sizeof(inject->RemoteAddr));

                params.EndpointHandle = Entry->EndpointHandle;
                params.RemoteScopeId = Entry->RemoteScopeId;
                params.ControlDataLength = Entry->ControlDataLength;
                params.CompartmentId = Entry->CompartmentId;
                params.Family = SkAddressFamily(Entry->Ep.family);
            } else {
                /* 拒绝，或者放行但分配失败：包直接丢掉，由应用自己重发。 */
                FwpsDereferenceNetBufferList0(Entry->Nbl, FALSE);
                if (Entry->ControlData != NULL) {
                    ExFreePoolWithTag(Entry->ControlData, SK_TAG_PEND);
                }
            }
            Entry->Nbl = NULL;
            Entry->ControlData = NULL;
        }

        /* 先把决定登记好，再完成挂起：完成之后重新授权随时可能发生。 */
        Entry->Verdict = Verdict;
        Entry->Deadline = SkNow() + SK_MS(SK_DECISION_TTL_MS);

        KeAcquireInStackQueuedSpinLock(&SkPendLock, &lock);
        InsertTailList(&SkPendDecided, &Entry->Link);
        KeReleaseInStackQueuedSpinLock(&lock);
        /* 从这里开始 Entry 可能已被重新授权的 classify 取走并释放，不能再碰。 */

        FwpsCompleteOperation0(completion, NULL);

        if (inject != NULL) {
            SkInjectOutbound(inject, &params);
        }
    } else {
        if (permit) {
            SkInjectInbound(Entry, completion);
        } else {
            FwpsCompleteOperation0(completion, NULL);
        }
        SkPendFree(Entry);
    }
}

VOID SkPendInit(VOID)
{
    KeInitializeSpinLock(&SkPendLock);
    InitializeListHead(&SkPendWaiting);
    InitializeListHead(&SkPendDecided);
    SkPendWaitingCount = 0;
    SkPendNextId = 0;
}

NTSTATUS SkPendStart(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _In_opt_ NET_BUFFER_LIST* Nbl,
    _In_ const SK_LAYER_FIELDS* Fields,
    _In_ const SK_CONN_INFO* Info)
{
    SK_PEND* entry;
    PVOID event;
    KLOCK_QUEUE_HANDLE lock;
    NTSTATUS status;
    BOOLEAN outbound = (Info->Ep.direction == SKYNET_DIR_OUT);
    BOOLEAN hold;
    BOOLEAN full;

    if (!FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_COMPLETION_HANDLE)) {
        return STATUS_NOT_SUPPORTED;
    }

    /* 出站 TCP 靠重新授权生效，不需要扣包；其余情况有包就必须扣住。 */
    hold = (Nbl != NULL) && !(outbound && Info->Ep.protocol == IPPROTO_TCP);

    if (!outbound && Nbl == NULL) {
        return STATUS_NOT_SUPPORTED;
    }

    if (hold) {
        if (!FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_COMPARTMENT_ID)) {
            return STATUS_NOT_SUPPORTED;
        }
        if (outbound) {
            if (!FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_TRANSPORT_ENDPOINT_HANDLE)) {
                return STATUS_NOT_SUPPORTED;
            }
        } else {
            FWPS_PACKET_LIST_INFORMATION0 packetInfo;

            if (Fields->InterfaceIndex == SK_NO_FIELD || Fields->SubInterfaceIndex == SK_NO_FIELD) {
                return STATUS_NOT_SUPPORTED;
            }
            if (!FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_IP_HEADER_SIZE) ||
                !FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_TRANSPORT_HEADER_SIZE)) {
                return STATUS_NOT_SUPPORTED;
            }

            RtlZeroMemory(&packetInfo, sizeof(packetInfo));
            status = FwpsGetPacketListSecurityInformation0(
                Nbl,
                FWPS_PACKET_LIST_INFORMATION_QUERY_IPSEC | FWPS_PACKET_LIST_INFORMATION_QUERY_INBOUND,
                &packetInfo);
            if (!NT_SUCCESS(status) || packetInfo.ipsecInformation.inbound.isSecure) {
                return STATUS_NOT_SUPPORTED;
            }
        }
    }

    KeAcquireInStackQueuedSpinLock(&SkPendLock, &lock);
    full = (SkPendWaitingCount >= SK_MAX_PENDING);
    KeReleaseInStackQueuedSpinLock(&lock);
    if (full) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* 挂起成功后 entry 进入 SkPendWaiting 链表，由了结它的一方（决定、超时、卸载）释放；
     * 之前的失败路径都在本函数里释放。静态分析跟不到链表里去。 */
#pragma warning(suppress: 6014)
    entry = (SK_PEND*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*entry), SK_TAG_PEND);
    if (entry == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    entry->RequestId = (UINT64)InterlockedIncrement64(&SkPendNextId);
    entry->AppHash = Info->AppHash;
    entry->Ep = Info->Ep;
    SkEffectiveEndpoints(Info, &entry->CacheEp);
    entry->LayerId = InFixedValues->layerId;

    if (hold) {
        entry->CompartmentId = (COMPARTMENT_ID)InMetaValues->compartmentId;

        if (outbound) {
            entry->EndpointHandle = InMetaValues->transportEndpointHandle;
            if (FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_REMOTE_SCOPE_ID)) {
                entry->RemoteScopeId = InMetaValues->remoteScopeId;
            }
            if (FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_TRANSPORT_CONTROL_DATA) &&
                InMetaValues->controlData != NULL &&
                InMetaValues->controlDataLength > 0) {
                /* 和 entry 同生共死：SkPendFree 释放，或者随包一起转给注入上下文。 */
#pragma warning(suppress: 6014)
                entry->ControlData = (WSACMSGHDR*)ExAllocatePool2(
                    POOL_FLAG_NON_PAGED, InMetaValues->controlDataLength, SK_TAG_PEND);
                if (entry->ControlData == NULL) {
                    ExFreePoolWithTag(entry, SK_TAG_PEND);
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
                RtlCopyMemory(entry->ControlData, InMetaValues->controlData, InMetaValues->controlDataLength);
                entry->ControlDataLength = InMetaValues->controlDataLength;
            }
        } else {
            entry->InterfaceIndex =
                InFixedValues->incomingValue[Fields->InterfaceIndex].value.uint32;
            entry->SubInterfaceIndex =
                InFixedValues->incomingValue[Fields->SubInterfaceIndex].value.uint32;
            entry->IpHeaderSize = InMetaValues->ipHeaderSize;
            entry->TransportHeaderSize = InMetaValues->transportHeaderSize;
            entry->NblOffset = NET_BUFFER_DATA_OFFSET(NET_BUFFER_LIST_FIRST_NB(Nbl));
        }
    }

    /* 事件先准备好：挂起成功之后就不能再失败了，否则没人会来给决定。 */
    event = SkBuildConnectEvent(Info, SKYNET_ACTION_PENDING, entry->RequestId);
    if (event == NULL) {
        SkPendFree(entry);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    status = FwpsPendOperation0(InMetaValues->completionHandle, &entry->CompletionContext);
    if (!NT_SUCCESS(status)) {
        SkEventDiscard(event);
        SkPendFree(entry);
        return status;
    }

    if (hold) {
        FwpsReferenceNetBufferList0(Nbl, TRUE);
        entry->Nbl = Nbl;
    }

    entry->Deadline = SkNow() + SK_MS((ULONG)g.PendTimeoutMs);

    KeAcquireInStackQueuedSpinLock(&SkPendLock, &lock);
    InsertTailList(&SkPendWaiting, &entry->Link);
    SkPendWaitingCount++;
    KeReleaseInStackQueuedSpinLock(&lock);

    SK_STAT_INC(pends_started);
    SK_STAT_INC(pending_now);

    SkEventPublish(event);

    return STATUS_SUCCESS;
}

NTSTATUS SkPendSetVerdict(_In_ const SKYNET_VERDICT* Verdict)
{
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY* it;
    SK_PEND* found = NULL;

    if (Verdict->verdict != SKYNET_VERDICT_ALLOW && Verdict->verdict != SKYNET_VERDICT_BLOCK) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Verdict->cache_scope > SKYNET_CACHE_APP) {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireInStackQueuedSpinLock(&SkPendLock, &lock);
    for (it = SkPendWaiting.Flink; it != &SkPendWaiting; it = it->Flink) {
        SK_PEND* entry = CONTAINING_RECORD(it, SK_PEND, Link);
        if (entry->RequestId == Verdict->request_id) {
            RemoveEntryList(&entry->Link);
            SkPendWaitingCount--;
            found = entry;
            break;
        }
    }
    KeReleaseInStackQueuedSpinLock(&lock);

    if (found == NULL) {
        /* 已经超时或者被断开处理掉了。 */
        return STATUS_NOT_FOUND;
    }

    if (Verdict->cache_scope != SKYNET_CACHE_NONE) {
        SkCacheInsert(
            found->AppHash,
            &found->CacheEp,
            Verdict->cache_scope,
            Verdict->verdict,
            Verdict->cache_ttl_ms);
    }

    SkPendResolve(found, Verdict->verdict);
    return STATUS_SUCCESS;
}

BOOLEAN SkPendConsumeDecision(
    _In_ UINT16 LayerId,
    _In_ const SKYNET_ENDPOINTS* Ep,
    _Out_ UINT8* Verdict)
{
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY* it;
    SK_PEND* found = NULL;

    *Verdict = 0;

    KeAcquireInStackQueuedSpinLock(&SkPendLock, &lock);
    for (it = SkPendDecided.Flink; it != &SkPendDecided; it = it->Flink) {
        SK_PEND* entry = CONTAINING_RECORD(it, SK_PEND, Link);
        if (entry->LayerId == LayerId && RtlEqualMemory(&entry->Ep, Ep, sizeof(*Ep))) {
            RemoveEntryList(&entry->Link);
            found = entry;
            break;
        }
    }
    KeReleaseInStackQueuedSpinLock(&lock);

    if (found == NULL) {
        return FALSE;
    }

    *Verdict = found->Verdict;
    SkPendFree(found);
    return TRUE;
}

VOID SkPendTick(_In_ UINT64 Now)
{
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY expired;
    LIST_ENTRY stale;
    LIST_ENTRY* it;

    InitializeListHead(&expired);
    InitializeListHead(&stale);

    KeAcquireInStackQueuedSpinLock(&SkPendLock, &lock);

    it = SkPendWaiting.Flink;
    while (it != &SkPendWaiting) {
        SK_PEND* entry = CONTAINING_RECORD(it, SK_PEND, Link);
        it = it->Flink;
        if (entry->Deadline <= Now) {
            RemoveEntryList(&entry->Link);
            SkPendWaitingCount--;
            InsertTailList(&expired, &entry->Link);
        }
    }

    it = SkPendDecided.Flink;
    while (it != &SkPendDecided) {
        SK_PEND* entry = CONTAINING_RECORD(it, SK_PEND, Link);
        it = it->Flink;
        if (entry->Deadline <= Now) {
            RemoveEntryList(&entry->Link);
            InsertTailList(&stale, &entry->Link);
        }
    }

    KeReleaseInStackQueuedSpinLock(&lock);

    /* 超时按拒绝处理，并告诉服务这个请求已经不需要决定了。 */
    while (!IsListEmpty(&expired)) {
        SK_PEND* entry = CONTAINING_RECORD(RemoveHeadList(&expired), SK_PEND, Link);
        SKYNET_EVENT_PEND_RESOLVED* event;

        SK_STAT_INC(pends_timed_out);

        event = (SKYNET_EVENT_PEND_RESOLVED*)SkEventAlloc(
            SKYNET_EVT_PEND_RESOLVED, 0, sizeof(*event));
        if (event != NULL) {
            event->request_id = entry->RequestId;
            event->verdict = SKYNET_VERDICT_BLOCK;
            event->reason = SKYNET_RESOLVE_TIMEOUT;
            SkEventQueue(event);
        }

        SkPendResolve(entry, SKYNET_VERDICT_BLOCK);
    }

    while (!IsListEmpty(&stale)) {
        SK_PEND* entry = CONTAINING_RECORD(RemoveHeadList(&stale), SK_PEND, Link);
        SkPendFree(entry);
    }

    SkEventDispatch();
}

/* 一次了结所有还在等决定的连接。Reason 不为 0 时逐个通知服务（服务还连着、
 * 而且需要知道这些询问已经结束的场合）；为 0 时不通知（服务已经断开或驱动在卸载）。 */
VOID SkPendResolveAll(_In_ UINT8 Verdict, _In_ UINT8 Reason)
{
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY all;

    InitializeListHead(&all);

    KeAcquireInStackQueuedSpinLock(&SkPendLock, &lock);
    while (!IsListEmpty(&SkPendWaiting)) {
        InsertTailList(&all, RemoveHeadList(&SkPendWaiting));
    }
    SkPendWaitingCount = 0;
    KeReleaseInStackQueuedSpinLock(&lock);

    while (!IsListEmpty(&all)) {
        SK_PEND* entry = CONTAINING_RECORD(RemoveHeadList(&all), SK_PEND, Link);

        if (Reason != 0) {
            SKYNET_EVENT_PEND_RESOLVED* event = (SKYNET_EVENT_PEND_RESOLVED*)SkEventAlloc(
                SKYNET_EVT_PEND_RESOLVED, 0, sizeof(*event));
            if (event != NULL) {
                event->request_id = entry->RequestId;
                event->verdict = Verdict;
                event->reason = Reason;
                SkEventQueue(event);
            }
        }

        SkPendResolve(entry, Verdict);
    }

    if (Reason != 0) {
        SkEventDispatch();
    }
}

VOID SkPendShutdown(VOID)
{
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY stale;

    SkPendResolveAll(SkOfflineVerdict(), 0);

    InitializeListHead(&stale);

    KeAcquireInStackQueuedSpinLock(&SkPendLock, &lock);
    while (!IsListEmpty(&SkPendDecided)) {
        InsertTailList(&stale, RemoveHeadList(&SkPendDecided));
    }
    KeReleaseInStackQueuedSpinLock(&lock);

    while (!IsListEmpty(&stale)) {
        SK_PEND* entry = CONTAINING_RECORD(RemoveHeadList(&stale), SK_PEND, Link);
        SkPendFree(entry);
    }
}
