/*
 * auth.c - ALE 授权层的 classify。
 *
 * 出站连接（ALE_AUTH_CONNECT）和入站连接（ALE_AUTH_RECV_ACCEPT）共用同一个函数，
 * 方向由层决定。
 *
 * 监控模式下只上报事件，返回 FWP_ACTION_CONTINUE，不影响任何连接。
 * 阻止模式下的判定顺序：
 *   1. 自己重注入的包：放行。
 *   2. 代理进程自己的连接：不干预。
 *   3. 重新授权：如果是先前挂起过的出站连接，返回当时的决定；否则不干预。
 *   4. 服务不在线：按离线策略。
 *   5. 决定缓存命中：按缓存。
 *   6. 挂起，等服务决定；挂不了就按离线策略。
 */
#include "skynet.h"

VOID SkFillConnInfo(
    _In_ const FWPS_INCOMING_VALUES0* InFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _In_ const SK_LAYER_FIELDS* Fields,
    _Out_ SK_CONN_INFO* Info)
{
    const FWPS_INCOMING_VALUE0* v = InFixedValues->incomingValue;

    RtlZeroMemory(Info, sizeof(*Info));

    Info->Ep.family = Fields->Family;
    Info->Ep.protocol = v[Fields->Protocol].value.uint8;
    Info->Ep.local_port = v[Fields->LocalPort].value.uint16;
    Info->Ep.remote_port = v[Fields->RemotePort].value.uint16;

    if (Fields->Direction != SK_NO_FIELD) {
        Info->Ep.direction = Fields->Direction;
    } else {
        Info->Ep.direction =
            (v[Fields->DirectionField].value.uint32 == FWP_DIRECTION_INBOUND)
                ? SKYNET_DIR_IN : SKYNET_DIR_OUT;
    }

    if (Fields->Family == SKYNET_FAMILY_V4) {
        /* WFP 给出的 IPv4 地址是主机字节序，协议里统一用网络字节序。 */
        UINT32 local = RtlUlongByteSwap(v[Fields->LocalAddr].value.uint32);
        UINT32 remote = RtlUlongByteSwap(v[Fields->RemoteAddr].value.uint32);
        RtlCopyMemory(Info->Ep.local_addr, &local, sizeof(local));
        RtlCopyMemory(Info->Ep.remote_addr, &remote, sizeof(remote));
    } else {
        RtlCopyMemory(Info->Ep.local_addr, v[Fields->LocalAddr].value.byteArray16->byteArray16, 16);
        RtlCopyMemory(Info->Ep.remote_addr, v[Fields->RemoteAddr].value.byteArray16->byteArray16, 16);
    }

    Info->ConditionFlags = v[Fields->Flags].value.uint32;

    if (FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) {
        Info->ProcessId = InMetaValues->processId;
    }

    if (v[Fields->AppId].value.type == FWP_BYTE_BLOB_TYPE) {
        const FWP_BYTE_BLOB* blob = v[Fields->AppId].value.byteBlob;

        if (blob != NULL && blob->data != NULL && blob->size >= sizeof(WCHAR)) {
            const WCHAR* path = (const WCHAR*)blob->data;
            UINT32 bytes = blob->size & ~1u;

            /* 去掉结尾的 0。 */
            while (bytes >= sizeof(WCHAR) && path[bytes / sizeof(WCHAR) - 1] == 0) {
                bytes -= sizeof(WCHAR);
            }

            /* 哈希按完整路径计算；事件里的路径超长时截断。 */
            Info->AppHash = SkynetHashAppId(path, bytes);
            Info->AppPath = path;
            Info->AppPathBytes = (UINT16)min(bytes, SKYNET_MAX_APP_PATH_BYTES);
        }
    }
}

VOID SkEffectiveEndpoints(_In_ const SK_CONN_INFO* Info, _Out_ SKYNET_ENDPOINTS* Ep)
{
    *Ep = Info->Ep;
    if (Info->EventFlags & SKYNET_EVF_ORIG_DEST_VALID) {
        RtlCopyMemory(Ep->remote_addr, Info->OrigRemoteAddr, sizeof(Ep->remote_addr));
        Ep->remote_port = Info->OrigRemotePort;
    }
}

PVOID SkBuildConnectEvent(_In_ const SK_CONN_INFO* Info, _In_ UINT8 Action, _In_ UINT64 RequestId)
{
    SKYNET_EVENT_CONNECT* event;

    event = (SKYNET_EVENT_CONNECT*)SkEventAlloc(
        SKYNET_EVT_CONNECT,
        Info->EventFlags,
        sizeof(SKYNET_EVENT_CONNECT) + Info->AppPathBytes);
    if (event == NULL) {
        return NULL;
    }

    event->request_id = RequestId;
    event->process_id = Info->ProcessId;
    event->app_hash = Info->AppHash;
    event->endpoints = Info->Ep;
    RtlCopyMemory(event->orig_remote_addr, Info->OrigRemoteAddr, sizeof(event->orig_remote_addr));
    event->orig_remote_port = Info->OrigRemotePort;
    event->action = Action;
    event->app_path_bytes = Info->AppPathBytes;
    if (Info->AppPathBytes != 0) {
        RtlCopyMemory(event + 1, Info->AppPath, Info->AppPathBytes);
    }

    return event;
}

/* 被重定向的连接在授权层看到的目的地址是本机代理，原始目的地址在元数据里。 */
static VOID SkFillOriginalDestination(
    _In_ const FWPS_INCOMING_METADATA_VALUES0* InMetaValues,
    _Inout_ SK_CONN_INFO* Info)
{
    const SOCKADDR* address;

    if (!FWPS_IS_METADATA_FIELD_PRESENT(InMetaValues, FWPS_METADATA_FIELD_ORIGINAL_DESTINATION) ||
        InMetaValues->originalDestination == NULL) {
        return;
    }

    address = (const SOCKADDR*)InMetaValues->originalDestination;

    if (address->sa_family == AF_INET) {
        const SOCKADDR_IN* sin = (const SOCKADDR_IN*)address;
        RtlCopyMemory(Info->OrigRemoteAddr, &sin->sin_addr, sizeof(sin->sin_addr));
        Info->OrigRemotePort = RtlUshortByteSwap(sin->sin_port);
        Info->EventFlags |= SKYNET_EVF_ORIG_DEST_VALID;
    } else if (address->sa_family == AF_INET6) {
        const SOCKADDR_IN6* sin6 = (const SOCKADDR_IN6*)address;
        RtlCopyMemory(Info->OrigRemoteAddr, &sin6->sin6_addr, sizeof(sin6->sin6_addr));
        Info->OrigRemotePort = RtlUshortByteSwap(sin6->sin6_port);
        Info->OrigScopeId = sin6->sin6_scope_id;
        Info->EventFlags |= SKYNET_EVF_ORIG_DEST_VALID;
    }
}

static VOID SkApplyVerdict(
    _Inout_ FWPS_CLASSIFY_OUT0* ClassifyOut,
    _In_ const FWPS_FILTER2* Filter,
    _In_ UINT8 Verdict)
{
    if (Verdict == SKYNET_VERDICT_BLOCK) {
        ClassifyOut->actionType = FWP_ACTION_BLOCK;
        ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    } else {
        ClassifyOut->actionType = FWP_ACTION_PERMIT;
        if (Filter->flags & FWPS_FILTER_FLAG_CLEAR_ACTION_RIGHT) {
            ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        }
    }
}

static VOID SkReportConnect(_In_ const SK_CONN_INFO* Info, _In_ UINT8 Action)
{
    PVOID event = SkBuildConnectEvent(Info, Action, 0);
    if (event != NULL) {
        SkEventPublish(event);
    }
}

VOID NTAPI SkAuthClassify(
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
    SKYNET_ENDPOINTS effective;
    BOOLEAN canWrite;
    BOOLEAN outbound;
    UINT8 verdict;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(ClassifyContext);
    UNREFERENCED_PARAMETER(FlowContext);

    canWrite = (ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0;
    if (canWrite) {
        ClassifyOut->actionType = FWP_ACTION_CONTINUE;
    }

    if (g.Stopping) {
        return;
    }

    fields = SkLayerFields(InFixedValues->layerId);
    if (fields == NULL) {
        return;
    }
    outbound = (fields->Direction == SKYNET_DIR_OUT);

    /* 我们自己重注入的包已经判定过，直接放行。 */
    if (LayerData != NULL && g.InjectionHandle != NULL) {
        FWPS_PACKET_INJECTION_STATE state = FwpsQueryPacketInjectionState0(
            g.InjectionHandle, (const NET_BUFFER_LIST*)LayerData, NULL);
        if (state == FWPS_PACKET_INJECTED_BY_SELF ||
            state == FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF) {
            if (canWrite) {
                SkApplyVerdict(ClassifyOut, Filter, SKYNET_VERDICT_ALLOW);
            }
            return;
        }
    }

    SkFillConnInfo(InFixedValues, InMetaValues, fields, &info);

    /* 代理替别的程序发起的上游连接：对应的判定已经在被重定向的那一段上做过。 */
    if (SkRedirectIsProxyPid(info.ProcessId)) {
        return;
    }

    if (outbound && SkRedirectIsProxyLeg(&info.Ep)) {
        info.EventFlags |= SKYNET_EVF_REDIRECTED;
        SkFillOriginalDestination(InMetaValues, &info);
        /* 代理接到这条连接后会来问它原本要去哪里。重新授权时连接早已登记过。 */
        if (!(info.ConditionFlags & FWP_CONDITION_FLAG_IS_REAUTHORIZE)) {
            SkRedirectRemember(&info);
        }
    } else if (info.ConditionFlags & FWP_CONDITION_FLAG_IS_LOOPBACK) {
        if (!(g.Flags & SKYNET_CFG_REPORT_LOOPBACK)) {
            return;
        }
        info.EventFlags |= SKYNET_EVF_LOOPBACK;
    }

    if (info.ConditionFlags & FWP_CONDITION_FLAG_IS_REAUTHORIZE) {
        /* 只有先前被我们挂起过的出站连接才需要在这里给出结果；
         * 其他原因触发的重新授权（例如策略变化）针对的是已经放行过的连接。 */
        if (canWrite && SkPendConsumeDecision(InFixedValues->layerId, &info.Ep, &verdict)) {
            SkApplyVerdict(ClassifyOut, Filter, verdict);
        }
        return;
    }

    SK_STAT_INC(connects_seen);

    /* 让处于解密范围内的程序从 QUIC 回退到 TCP。 */
    if (canWrite &&
        outbound &&
        info.Ep.protocol == IPPROTO_UDP &&
        info.Ep.remote_port == 443 &&
        (g.Flags & SKYNET_CFG_BLOCK_QUIC) &&
        SkRedirectAppInScope(info.AppHash)) {
        SkApplyVerdict(ClassifyOut, Filter, SKYNET_VERDICT_BLOCK);
        SkReportConnect(&info, SKYNET_ACTION_BLOCKED_QUIC);
        return;
    }

    if (g.Mode != SKYNET_MODE_BLOCK || !canWrite) {
        SkReportConnect(&info, SKYNET_ACTION_OBSERVED);
        return;
    }

    if (!g.ServiceConnected) {
        SkApplyVerdict(ClassifyOut, Filter, SkOfflineVerdict());
        return;
    }

    SkEffectiveEndpoints(&info, &effective);
    verdict = SkCacheLookup(info.AppHash, &effective);
    if (verdict != 0) {
        SK_STAT_INC(cache_hits);
        SkApplyVerdict(ClassifyOut, Filter, verdict);
        SkReportConnect(
            &info,
            (verdict == SKYNET_VERDICT_ALLOW)
                ? SKYNET_ACTION_ALLOWED_CACHE : SKYNET_ACTION_BLOCKED_CACHE);
        return;
    }

    status = SkPendStart(InFixedValues, InMetaValues, (NET_BUFFER_LIST*)LayerData, fields, &info);
    if (NT_SUCCESS(status)) {
        /* 挂起期间这次 classify 以"拒绝并吸收"结束，真正的结果在完成挂起时给出。 */
        ClassifyOut->actionType = FWP_ACTION_BLOCK;
        ClassifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        ClassifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
        return;
    }

    SK_STAT_INC(pends_failed);
    verdict = SkOfflineVerdict();
    SkApplyVerdict(ClassifyOut, Filter, verdict);
    SkReportConnect(
        &info,
        (verdict == SKYNET_VERDICT_ALLOW)
            ? SKYNET_ACTION_ALLOWED_FALLBACK : SKYNET_ACTION_BLOCKED_FALLBACK);
}
