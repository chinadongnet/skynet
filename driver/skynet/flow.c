/*
 * flow.c - 流的跟踪和统计。
 *
 * ALE_FLOW_ESTABLISHED 层为每条流分配一个上下文并关联到数据层
 * （TCP 关联到 STREAM，其余协议关联到 DATAGRAM_DATA）。数据层的 callout 只在
 * 有上下文的流上被调用，在那里累计收发字节数，并按配置采集 TCP 出站方向开头的
 * 若干字节（服务从中解析 TLS SNI）。
 *
 * 来自 53 端口的 UDP 应答（服务从中解析域名和地址的对应关系）由另一个 callout
 * SkDnsClassify 采集，它不依赖流上下文：系统的 DNS 客户端会长时间复用同一个套接字，
 * 这条流如果建立在驱动加载之前，就没有上下文，靠上下文的话会一直看不到应答。
 *
 * 流结束时 WFP 调用 SkFlowDelete，在那里上报最终统计并释放上下文。
 * 这些 callout 都只观察，不改变流量。
 */
#include "skynet.h"

typedef struct _SK_FLOW {
    LIST_ENTRY      Link;
    UINT64          FlowId;
    UINT16          DataLayerId;        /* 上下文关联到的层，解除关联时要用 */
    UINT32          DataCalloutId;
    UINT8           Protocol;
    UINT8           Direction;
    UINT16          RemotePort;
    BOOLEAN         Unlinked;           /* 已被 SkFlowDrain 从链表摘下 */

    volatile LONG64 BytesOut;
    volatile LONG64 BytesIn;
    volatile LONG64 PacketsOut;
    volatile LONG64 PacketsIn;

    volatile LONG   HeadRemaining;      /* 还要采集多少出站首部字节 */

    UINT64          ReportedBytes;      /* 上次上报时的 BytesOut + BytesIn */
    UINT64          ReportedTime;
} SK_FLOW;

/* STATUS_OBJECT_NAME_EXISTS 也满足 NT_SUCCESS，但 WFP 仍持有原来的上下文。
 * 只有明确关联成功，新分配的对象才会收到 SkFlowDelete。 */
#define SK_FLOW_ASSOCIATED(status) ((status) == STATUS_SUCCESS)
C_ASSERT(SK_FLOW_ASSOCIATED(STATUS_SUCCESS));
C_ASSERT(!SK_FLOW_ASSOCIATED(STATUS_OBJECT_NAME_EXISTS));
C_ASSERT(!SK_FLOW_ASSOCIATED(STATUS_INVALID_PARAMETER));

static KSPIN_LOCK   SkFlowLock;
static LIST_ENTRY   SkFlowList;

VOID SkFlowInit(VOID)
{
    KeInitializeSpinLock(&SkFlowLock);
    InitializeListHead(&SkFlowList);
}

static VOID SkFlowFillStats(_In_ const SK_FLOW* Flow, _Out_ SKYNET_EVENT_FLOW_STATS* Event)
{
    Event->flow_id = Flow->FlowId;
    Event->bytes_out = (UINT64)Flow->BytesOut;
    Event->bytes_in = (UINT64)Flow->BytesIn;
    Event->packets_out = (UINT64)Flow->PacketsOut;
    Event->packets_in = (UINT64)Flow->PacketsIn;
}

VOID NTAPI SkFlowEstablishedClassify(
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
    SK_FLOW* flow;
    SKYNET_EVENT_FLOW* event;
    KLOCK_QUEUE_HANDLE lock;
    NTSTATUS status;
    BOOLEAN v6;

    UNREFERENCED_PARAMETER(LayerData);
    UNREFERENCED_PARAMETER(ClassifyContext);
    UNREFERENCED_PARAMETER(Filter);
    UNREFERENCED_PARAMETER(FlowContext);

    if (ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE) {
        ClassifyOut->actionType = FWP_ACTION_CONTINUE;
    }

    if (g.Stopping) {
        return;
    }
    if (!FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_FLOW_HANDLE)) {
        return;
    }

    fields = SkLayerFields(InFixedValues->layerId);
    if (fields == NULL) {
        return;
    }

    SkFillConnInfo(InFixedValues, InMetaValues, fields, &info);

    /* 代理的上游连接不单独统计，流量记在被重定向的那一段上。 */
    if (SkRedirectIsProxyPid(info.ProcessId)) {
        return;
    }

    if (info.Ep.direction == SKYNET_DIR_OUT && SkRedirectIsProxyLeg(&info.Ep)) {
        info.EventFlags |= SKYNET_EVF_REDIRECTED;
    } else if (info.ConditionFlags & FWP_CONDITION_FLAG_IS_LOOPBACK) {
        if (!(g.Flags & SKYNET_CFG_REPORT_LOOPBACK)) {
            return;
        }
        info.EventFlags |= SKYNET_EVF_LOOPBACK;
    }

    flow = (SK_FLOW*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*flow), SK_TAG_FLOW);
    if (flow == NULL) {
        return;
    }

    v6 = (fields->Family == SKYNET_FAMILY_V6);

    flow->FlowId = InMetaValues->flowHandle;
    flow->Protocol = info.Ep.protocol;
    flow->Direction = info.Ep.direction;
    flow->RemotePort = info.Ep.remote_port;
    flow->ReportedTime = SkNow();

    if (info.Ep.protocol == IPPROTO_TCP) {
        flow->DataLayerId = v6 ? FWPS_LAYER_STREAM_V6 : FWPS_LAYER_STREAM_V4;
        flow->DataCalloutId = g.CalloutIds[v6 ? SkCalloutStreamV6 : SkCalloutStreamV4];
        if (info.Ep.direction == SKYNET_DIR_OUT) {
            flow->HeadRemaining = g.StreamHeadBytes;
        }
    } else {
        flow->DataLayerId = v6 ? FWPS_LAYER_DATAGRAM_DATA_V6 : FWPS_LAYER_DATAGRAM_DATA_V4;
        flow->DataCalloutId = g.CalloutIds[v6 ? SkCalloutDatagramV6 : SkCalloutDatagramV4];
    }

    status = FwpsFlowAssociateContext0(
        flow->FlowId, flow->DataLayerId, flow->DataCalloutId, (UINT64)(ULONG_PTR)flow);
    if (!SK_FLOW_ASSOCIATED(status)) {
        ExFreePoolWithTag(flow, SK_TAG_FLOW);
        return;
    }

    /* 流在这次 classify 返回之前不会被销毁，所以关联之后再入链表是安全的。
     * 卸载过程中新入链表的流由 SkWfpStop 的重试循环再次清理。 */
    KeAcquireInStackQueuedSpinLock(&SkFlowLock, &lock);
    InsertTailList(&SkFlowList, &flow->Link);
    KeReleaseInStackQueuedSpinLock(&lock);

    SK_STAT_INC(flows_total);
    SK_STAT_INC(flows_active);

    event = (SKYNET_EVENT_FLOW*)SkEventAlloc(
        SKYNET_EVT_FLOW_ESTABLISHED,
        info.EventFlags,
        sizeof(SKYNET_EVENT_FLOW) + info.AppPathBytes);
    if (event != NULL) {
        event->flow_id = InMetaValues->flowHandle;
        event->process_id = info.ProcessId;
        event->app_hash = info.AppHash;
        event->endpoints = info.Ep;
        event->app_path_bytes = info.AppPathBytes;
        if (info.AppPathBytes != 0) {
            RtlCopyMemory(event + 1, info.AppPath, info.AppPathBytes);
        }
        SkEventPublish(event);
    }
}

VOID NTAPI SkStreamClassify(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ void* LayerData,
    _In_opt_ const void* ClassifyContext,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut)
{
    SK_FLOW* flow = (SK_FLOW*)(ULONG_PTR)FlowContext;
    const FWPS_STREAM_CALLOUT_IO_PACKET0* packet = (const FWPS_STREAM_CALLOUT_IO_PACKET0*)LayerData;
    const FWPS_STREAM_DATA0* data;
    SIZE_T length;

    UNREFERENCED_PARAMETER(InFixedValues);
    UNREFERENCED_PARAMETER(InMetaValues);
    UNREFERENCED_PARAMETER(ClassifyContext);
    UNREFERENCED_PARAMETER(Filter);

    if (ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE) {
        ClassifyOut->actionType = FWP_ACTION_CONTINUE;
    }

    if (flow == NULL || packet == NULL || packet->streamData == NULL) {
        return;
    }

    data = packet->streamData;
    length = data->dataLength;
    if (length == 0) {
        return;
    }

    if (data->flags & FWPS_STREAM_FLAG_SEND) {
        LONG64 offset = InterlockedExchangeAdd64(&flow->BytesOut, (LONG64)length);
        LONG remaining = flow->HeadRemaining;

        InterlockedIncrement64(&flow->PacketsOut);

        /* 同一条流同一方向的 classify 是串行的，HeadRemaining 不需要额外同步。 */
        if (remaining > 0) {
            SIZE_T wanted = min(length, (SIZE_T)remaining);
            SIZE_T chunk = min(wanted, SKYNET_MAX_DATA_CHUNK);
            SKYNET_EVENT_FLOW_DATA* event;

            event = (SKYNET_EVENT_FLOW_DATA*)SkEventAlloc(
                SKYNET_EVT_FLOW_DATA, 0, (UINT32)(sizeof(SKYNET_EVENT_FLOW_DATA) + chunk));
            if (event != NULL) {
                SIZE_T copied = 0;

                FwpsCopyStreamDataToBuffer0(data, event + 1, chunk, &copied);

                event->flow_id = flow->FlowId;
                event->offset = (UINT32)offset;
                event->data_bytes = (UINT16)copied;
                event->direction = SKYNET_DIR_OUT;
                event->kind = SKYNET_DATA_STREAM_HEAD;
                SkEventPublish(event);
            }

            /* 一次只能从这段数据的开头拷贝。如果没能拷完想要的部分，后面的字节
             * 就接不上了，直接停止采集。 */
            if (event == NULL || chunk < wanted) {
                flow->HeadRemaining = 0;
            } else {
                flow->HeadRemaining = remaining - (LONG)chunk;
            }
        }
    } else if (data->flags & FWPS_STREAM_FLAG_RECEIVE) {
        InterlockedExchangeAdd64(&flow->BytesIn, (LONG64)length);
        InterlockedIncrement64(&flow->PacketsIn);
    }
}

VOID NTAPI SkDatagramClassify(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ void* LayerData,
    _In_opt_ const void* ClassifyContext,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut)
{
    SK_FLOW* flow = (SK_FLOW*)(ULONG_PTR)FlowContext;
    NET_BUFFER_LIST* nbl = (NET_BUFFER_LIST*)LayerData;
    NET_BUFFER* nb;
    BOOLEAN inbound;
    UINT8 directionField;
    UINT64 bytes = 0;
    UINT64 packets = 0;

    UNREFERENCED_PARAMETER(InMetaValues);
    UNREFERENCED_PARAMETER(ClassifyContext);
    UNREFERENCED_PARAMETER(Filter);

    if (ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE) {
        ClassifyOut->actionType = FWP_ACTION_CONTINUE;
    }

    if (flow == NULL || nbl == NULL) {
        return;
    }

    directionField = (InFixedValues->layerId == FWPS_LAYER_DATAGRAM_DATA_V6)
        ? FWPS_FIELD_DATAGRAM_DATA_V6_DIRECTION
        : FWPS_FIELD_DATAGRAM_DATA_V4_DIRECTION;
    inbound = (InFixedValues->incomingValue[directionField].value.uint32 == FWP_DIRECTION_INBOUND);

    for (nb = NET_BUFFER_LIST_FIRST_NB(nbl); nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
        ULONG length = NET_BUFFER_DATA_LENGTH(nb);

        /* 出站时数据偏移在 UDP 头上，统计只算载荷。 */
        if (!inbound && flow->Protocol == IPPROTO_UDP && length >= 8) {
            length -= 8;
        }
        bytes += length;
        packets++;
    }

    if (inbound) {
        InterlockedExchangeAdd64(&flow->BytesIn, (LONG64)bytes);
        InterlockedExchangeAdd64(&flow->PacketsIn, (LONG64)packets);
    } else {
        InterlockedExchangeAdd64(&flow->BytesOut, (LONG64)bytes);
        InterlockedExchangeAdd64(&flow->PacketsOut, (LONG64)packets);
    }

}

/* DNS 应答：原样交给服务解析。过滤器只把来自 53 端口的入站 UDP 数据报送到这里。 */
VOID NTAPI SkDnsClassify(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_opt_ void* LayerData,
    _In_opt_ const void* ClassifyContext,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT64 FlowContext,
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut)
{
    NET_BUFFER_LIST* nbl = (NET_BUFFER_LIST*)LayerData;
    NET_BUFFER* nb;
    ULONG length;
    SKYNET_EVENT_FLOW_DATA* event;
    PVOID storage;
    PVOID source;

    UNREFERENCED_PARAMETER(InFixedValues);
    UNREFERENCED_PARAMETER(ClassifyContext);
    UNREFERENCED_PARAMETER(Filter);
    UNREFERENCED_PARAMETER(FlowContext);

    if (ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE) {
        ClassifyOut->actionType = FWP_ACTION_CONTINUE;
    }

    if (g.Stopping || nbl == NULL || !(g.Flags & SKYNET_CFG_CAPTURE_DNS)) {
        return;
    }

    nb = NET_BUFFER_LIST_FIRST_NB(nbl);
    length = (nb != NULL) ? NET_BUFFER_DATA_LENGTH(nb) : 0;
    if (length < 12 || length > SKYNET_MAX_DATA_CHUNK) {
        return;
    }

    event = (SKYNET_EVENT_FLOW_DATA*)SkEventAlloc(
        SKYNET_EVT_FLOW_DATA, 0, (UINT32)(sizeof(SKYNET_EVENT_FLOW_DATA) + length));
    if (event == NULL) {
        return;
    }

    storage = event + 1;
    source = NdisGetDataBuffer(nb, length, storage, 1, 0);
    if (source == NULL) {
        SkEventDiscard(event);
        return;
    }
    /* 数据连续时返回的是包内指针，需要自己拷；不连续时已经拷进 storage。 */
    if (source != storage) {
        RtlCopyMemory(storage, source, length);
    }

    /* 流的编号只是附带信息：服务解析应答时用不到它。 */
    event->flow_id = FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_FLOW_HANDLE)
        ? InMetaValues->flowHandle : 0;
    event->offset = 0;
    event->data_bytes = (UINT16)length;
    event->direction = SKYNET_DIR_IN;
    event->kind = SKYNET_DATA_DNS_RESPONSE;
    SkEventPublish(event);
}

VOID NTAPI SkFlowDelete(_In_ UINT16 LayerId, _In_ UINT32 CalloutId, _In_ UINT64 FlowContext)
{
    SK_FLOW* flow = (SK_FLOW*)(ULONG_PTR)FlowContext;
    SKYNET_EVENT_FLOW_STATS* event;
    KLOCK_QUEUE_HANDLE lock;

    UNREFERENCED_PARAMETER(LayerId);
    UNREFERENCED_PARAMETER(CalloutId);

    if (flow == NULL) {
        return;
    }

    KeAcquireInStackQueuedSpinLock(&SkFlowLock, &lock);
    if (!flow->Unlinked) {
        RemoveEntryList(&flow->Link);
    }
    KeReleaseInStackQueuedSpinLock(&lock);

    event = (SKYNET_EVENT_FLOW_STATS*)SkEventAlloc(SKYNET_EVT_FLOW_CLOSED, 0, sizeof(*event));
    if (event != NULL) {
        SkFlowFillStats(flow, event);
        SkEventPublish(event);
    }

    ExFreePoolWithTag(flow, SK_TAG_FLOW);
    SK_STAT_DEC(flows_active);
}

VOID SkFlowTick(_In_ UINT64 Now)
{
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY* it;
    ULONG intervalMs = (ULONG)g.StatsIntervalMs;

    if (intervalMs == 0 || !g.ServiceConnected) {
        return;
    }

    KeAcquireInStackQueuedSpinLock(&SkFlowLock, &lock);

    for (it = SkFlowList.Flink; it != &SkFlowList; it = it->Flink) {
        SK_FLOW* flow = CONTAINING_RECORD(it, SK_FLOW, Link);
        UINT64 total = (UINT64)flow->BytesOut + (UINT64)flow->BytesIn;
        SKYNET_EVENT_FLOW_STATS* event;

        if (total == flow->ReportedBytes || Now - flow->ReportedTime < SK_MS(intervalMs)) {
            continue;
        }

        event = (SKYNET_EVENT_FLOW_STATS*)SkEventAlloc(SKYNET_EVT_FLOW_STATS, 0, sizeof(*event));
        if (event == NULL) {
            break;      /* 队列满了，下一轮再报 */
        }

        SkFlowFillStats(flow, event);
        SkEventQueue(event);

        flow->ReportedBytes = total;
        flow->ReportedTime = Now;
    }

    KeReleaseInStackQueuedSpinLock(&lock);

    SkEventDispatch();
}

VOID SkFlowDrain(VOID)
{
    for (;;) {
        KLOCK_QUEUE_HANDLE lock;
        SK_FLOW* flow;
        UINT64 flowId;
        UINT16 layerId;
        UINT32 calloutId;

        KeAcquireInStackQueuedSpinLock(&SkFlowLock, &lock);
        if (IsListEmpty(&SkFlowList)) {
            KeReleaseInStackQueuedSpinLock(&lock);
            break;
        }

        flow = CONTAINING_RECORD(RemoveHeadList(&SkFlowList), SK_FLOW, Link);
        flow->Unlinked = TRUE;

        /* 解锁之后流可能被 SkFlowDelete 释放，需要的字段先取出来。 */
        flowId = flow->FlowId;
        layerId = flow->DataLayerId;
        calloutId = flow->DataCalloutId;
        KeReleaseInStackQueuedSpinLock(&lock);

        /* STATUS_SUCCESS 同步回调，STATUS_PENDING 异步回调。流也可能刚刚自行结束。
         * 上下文仍由 SkFlowDelete 唯一释放，不能在此按返回值重复释放。 */
        (VOID)FwpsFlowRemoveContext0(flowId, layerId, calloutId);
    }
}
