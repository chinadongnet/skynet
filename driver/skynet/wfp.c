/*
 * wfp.c - 向 WFP 注册和注销 callout、子层、过滤器。
 *
 * 所有管理对象（子层、callout、过滤器）都加在一个动态会话里：
 * 关闭引擎句柄时它们自动消失，驱动异常退出也不会在系统里留下过滤器。
 */
#include "skynet.h"

#define INITGUID
#include <guiddef.h>
#include "guids.h"

/* ------------------------------------------------------------------ */
/* 各层字段索引表                                                      */
/* ------------------------------------------------------------------ */

static const SK_LAYER_FIELDS SkFieldsAuthConnectV4 = {
    SKYNET_FAMILY_V4, SKYNET_DIR_OUT,
    FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS,
    FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT,
    FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS,
    FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT,
    FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL,
    FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS,
    FWPS_FIELD_ALE_AUTH_CONNECT_V4_ALE_APP_ID,
    SK_NO_FIELD, SK_NO_FIELD, SK_NO_FIELD
};

static const SK_LAYER_FIELDS SkFieldsAuthConnectV6 = {
    SKYNET_FAMILY_V6, SKYNET_DIR_OUT,
    FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_ADDRESS,
    FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT,
    FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS,
    FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT,
    FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL,
    FWPS_FIELD_ALE_AUTH_CONNECT_V6_FLAGS,
    FWPS_FIELD_ALE_AUTH_CONNECT_V6_ALE_APP_ID,
    SK_NO_FIELD, SK_NO_FIELD, SK_NO_FIELD
};

static const SK_LAYER_FIELDS SkFieldsRecvAcceptV4 = {
    SKYNET_FAMILY_V4, SKYNET_DIR_IN,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_ADDRESS,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_PROTOCOL,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_FLAGS,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_ALE_APP_ID,
    SK_NO_FIELD,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_INTERFACE_INDEX,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_SUB_INTERFACE_INDEX
};

static const SK_LAYER_FIELDS SkFieldsRecvAcceptV6 = {
    SKYNET_FAMILY_V6, SKYNET_DIR_IN,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_ADDRESS,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_PORT,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_ADDRESS,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_PORT,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_PROTOCOL,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_FLAGS,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_ALE_APP_ID,
    SK_NO_FIELD,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_INTERFACE_INDEX,
    FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_SUB_INTERFACE_INDEX
};

static const SK_LAYER_FIELDS SkFieldsFlowV4 = {
    SKYNET_FAMILY_V4, SK_NO_FIELD,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_ADDRESS,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_PORT,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_PROTOCOL,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_FLAGS,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_ALE_APP_ID,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_DIRECTION,
    SK_NO_FIELD, SK_NO_FIELD
};

static const SK_LAYER_FIELDS SkFieldsFlowV6 = {
    SKYNET_FAMILY_V6, SK_NO_FIELD,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_ADDRESS,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_LOCAL_PORT,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_ADDRESS,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_REMOTE_PORT,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_IP_PROTOCOL,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_FLAGS,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_ALE_APP_ID,
    FWPS_FIELD_ALE_FLOW_ESTABLISHED_V6_DIRECTION,
    SK_NO_FIELD, SK_NO_FIELD
};

static const SK_LAYER_FIELDS SkFieldsRedirectV4 = {
    SKYNET_FAMILY_V4, SKYNET_DIR_OUT,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_LOCAL_ADDRESS,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_LOCAL_PORT,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_ADDRESS,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_REMOTE_PORT,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_IP_PROTOCOL,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_FLAGS,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V4_ALE_APP_ID,
    SK_NO_FIELD, SK_NO_FIELD, SK_NO_FIELD
};

static const SK_LAYER_FIELDS SkFieldsRedirectV6 = {
    SKYNET_FAMILY_V6, SKYNET_DIR_OUT,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_LOCAL_ADDRESS,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_LOCAL_PORT,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_ADDRESS,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_REMOTE_PORT,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_IP_PROTOCOL,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_FLAGS,
    FWPS_FIELD_ALE_CONNECT_REDIRECT_V6_ALE_APP_ID,
    SK_NO_FIELD, SK_NO_FIELD, SK_NO_FIELD
};

const SK_LAYER_FIELDS* SkLayerFields(_In_ UINT16 LayerId)
{
    switch (LayerId) {
    case FWPS_LAYER_ALE_AUTH_CONNECT_V4:        return &SkFieldsAuthConnectV4;
    case FWPS_LAYER_ALE_AUTH_CONNECT_V6:        return &SkFieldsAuthConnectV6;
    case FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4:    return &SkFieldsRecvAcceptV4;
    case FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V6:    return &SkFieldsRecvAcceptV6;
    case FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4:    return &SkFieldsFlowV4;
    case FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6:    return &SkFieldsFlowV6;
    case FWPS_LAYER_ALE_CONNECT_REDIRECT_V4:    return &SkFieldsRedirectV4;
    case FWPS_LAYER_ALE_CONNECT_REDIRECT_V6:    return &SkFieldsRedirectV6;
    default:                                    return NULL;
    }
}

/* ------------------------------------------------------------------ */
/* callout 定义表                                                      */
/* ------------------------------------------------------------------ */

typedef struct _SK_CALLOUT_DEF {
    const GUID*                 CalloutKey;
    const GUID*                 LayerKey;
    FWPS_CALLOUT_CLASSIFY_FN2   ClassifyFn;
    FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0 FlowDeleteFn;
    UINT32                      CalloutFlags;   /* FWP_CALLOUT_FLAG_* */
    FWP_ACTION_TYPE             FilterAction;
    UINT8                       Match;          /* SK_MATCH_*：过滤器匹配哪些流量 */
    wchar_t*                    Name;
} SK_CALLOUT_DEF;

#define SK_MATCH_ALL        0   /* 该层的全部流量 */
#define SK_MATCH_TCP        1   /* 只匹配 TCP */
#define SK_MATCH_DNS_REPLY  2   /* 只匹配来自 53 端口的入站 UDP 数据报 */

static const SK_CALLOUT_DEF SkCalloutDefs[SkCalloutCount] = {
    /* SkCalloutAuthConnectV4 */
    { &SKYNET_CALLOUT_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
      SkAuthClassify, NULL, 0, FWP_ACTION_CALLOUT_UNKNOWN, SK_MATCH_ALL,
      L"Skynet outbound authorization (IPv4)" },
    /* SkCalloutAuthConnectV6 */
    { &SKYNET_CALLOUT_AUTH_CONNECT_V6, &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
      SkAuthClassify, NULL, 0, FWP_ACTION_CALLOUT_UNKNOWN, SK_MATCH_ALL,
      L"Skynet outbound authorization (IPv6)" },
    /* SkCalloutRecvAcceptV4 */
    { &SKYNET_CALLOUT_RECV_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
      SkAuthClassify, NULL, 0, FWP_ACTION_CALLOUT_UNKNOWN, SK_MATCH_ALL,
      L"Skynet inbound authorization (IPv4)" },
    /* SkCalloutRecvAcceptV6 */
    { &SKYNET_CALLOUT_RECV_ACCEPT_V6, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
      SkAuthClassify, NULL, 0, FWP_ACTION_CALLOUT_UNKNOWN, SK_MATCH_ALL,
      L"Skynet inbound authorization (IPv6)" },
    /* SkCalloutFlowV4 */
    { &SKYNET_CALLOUT_FLOW_V4, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4,
      SkFlowEstablishedClassify, NULL, 0, FWP_ACTION_CALLOUT_INSPECTION, SK_MATCH_ALL,
      L"Skynet flow tracking (IPv4)" },
    /* SkCalloutFlowV6 */
    { &SKYNET_CALLOUT_FLOW_V6, &FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
      SkFlowEstablishedClassify, NULL, 0, FWP_ACTION_CALLOUT_INSPECTION, SK_MATCH_ALL,
      L"Skynet flow tracking (IPv6)" },
    /* SkCalloutStreamV4 */
    { &SKYNET_CALLOUT_STREAM_V4, &FWPM_LAYER_STREAM_V4,
      SkStreamClassify, SkFlowDelete, FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW,
      FWP_ACTION_CALLOUT_INSPECTION, SK_MATCH_ALL,
      L"Skynet TCP accounting (IPv4)" },
    /* SkCalloutStreamV6 */
    { &SKYNET_CALLOUT_STREAM_V6, &FWPM_LAYER_STREAM_V6,
      SkStreamClassify, SkFlowDelete, FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW,
      FWP_ACTION_CALLOUT_INSPECTION, SK_MATCH_ALL,
      L"Skynet TCP accounting (IPv6)" },
    /* SkCalloutDatagramV4 */
    { &SKYNET_CALLOUT_DATAGRAM_V4, &FWPM_LAYER_DATAGRAM_DATA_V4,
      SkDatagramClassify, SkFlowDelete, FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW,
      FWP_ACTION_CALLOUT_INSPECTION, SK_MATCH_ALL,
      L"Skynet datagram accounting (IPv4)" },
    /* SkCalloutDatagramV6 */
    { &SKYNET_CALLOUT_DATAGRAM_V6, &FWPM_LAYER_DATAGRAM_DATA_V6,
      SkDatagramClassify, SkFlowDelete, FWP_CALLOUT_FLAG_CONDITIONAL_ON_FLOW,
      FWP_ACTION_CALLOUT_INSPECTION, SK_MATCH_ALL,
      L"Skynet datagram accounting (IPv6)" },
    /* SkCalloutRedirectV4 */
    { &SKYNET_CALLOUT_REDIRECT_V4, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
      SkRedirectClassify, NULL, 0, FWP_ACTION_CALLOUT_UNKNOWN, SK_MATCH_TCP,
      L"Skynet proxy redirect (IPv4)" },
    /* SkCalloutRedirectV6 */
    { &SKYNET_CALLOUT_REDIRECT_V6, &FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
      SkRedirectClassify, NULL, 0, FWP_ACTION_CALLOUT_UNKNOWN, SK_MATCH_TCP,
      L"Skynet proxy redirect (IPv6)" },
    /* SkCalloutDnsV4 */
    { &SKYNET_CALLOUT_DNS_V4, &FWPM_LAYER_DATAGRAM_DATA_V4,
      SkDnsClassify, NULL, 0, FWP_ACTION_CALLOUT_INSPECTION, SK_MATCH_DNS_REPLY,
      L"Skynet DNS answers (IPv4)" },
    /* SkCalloutDnsV6 */
    { &SKYNET_CALLOUT_DNS_V6, &FWPM_LAYER_DATAGRAM_DATA_V6,
      SkDnsClassify, NULL, 0, FWP_ACTION_CALLOUT_INSPECTION, SK_MATCH_DNS_REPLY,
      L"Skynet DNS answers (IPv6)" },
};

static NTSTATUS NTAPI SkNotify(
    _In_ FWPS_CALLOUT_NOTIFY_TYPE NotifyType,
    _In_ const GUID* FilterKey,
    _Inout_ FWPS_FILTER2* Filter)
{
    UNREFERENCED_PARAMETER(NotifyType);
    UNREFERENCED_PARAMETER(FilterKey);
    UNREFERENCED_PARAMETER(Filter);
    return STATUS_SUCCESS;
}

/* 在过滤引擎里注册一个 callout 的处理函数。 */
static NTSTATUS SkRegisterCallout(_In_ PDEVICE_OBJECT DeviceObject, _In_ SK_CALLOUT_INDEX Index)
{
    const SK_CALLOUT_DEF* def = &SkCalloutDefs[Index];
    FWPS_CALLOUT2 callout;

    RtlZeroMemory(&callout, sizeof(callout));
    callout.calloutKey = *def->CalloutKey;
    callout.flags = def->CalloutFlags;
    callout.classifyFn = def->ClassifyFn;
    callout.notifyFn = SkNotify;
    callout.flowDeleteFn = def->FlowDeleteFn;

    return FwpsCalloutRegister2(DeviceObject, &callout, &g.CalloutIds[Index]);
}

/* 在管理层添加 callout 对象和一条把流量送给它的过滤器（匹配范围见 SK_MATCH_*）。 */
static NTSTATUS SkAddCalloutAndFilter(_In_ SK_CALLOUT_INDEX Index)
{
    const SK_CALLOUT_DEF* def = &SkCalloutDefs[Index];
    FWPM_CALLOUT0 callout;
    FWPM_FILTER0 filter;
    FWPM_FILTER_CONDITION0 conditions[3];
    NTSTATUS status;

    RtlZeroMemory(&callout, sizeof(callout));
    callout.calloutKey = *def->CalloutKey;
    callout.displayData.name = def->Name;
    callout.displayData.description = def->Name;
    callout.applicableLayer = *def->LayerKey;

    status = FwpmCalloutAdd0(g.EngineHandle, &callout, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    RtlZeroMemory(&filter, sizeof(filter));
    filter.layerKey = *def->LayerKey;
    filter.subLayerKey = SKYNET_SUBLAYER_KEY;
    filter.displayData.name = def->Name;
    filter.displayData.description = def->Name;
    filter.weight.type = FWP_EMPTY;     /* 由 WFP 自动分配权重 */
    filter.action.type = def->FilterAction;
    filter.action.calloutKey = *def->CalloutKey;

    RtlZeroMemory(conditions, sizeof(conditions));

    if (def->Match == SK_MATCH_TCP) {
        conditions[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        conditions[0].matchType = FWP_MATCH_EQUAL;
        conditions[0].conditionValue.type = FWP_UINT8;
        conditions[0].conditionValue.uint8 = IPPROTO_TCP;

        filter.numFilterConditions = 1;
        filter.filterCondition = conditions;
    } else if (def->Match == SK_MATCH_DNS_REPLY) {
        conditions[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        conditions[0].matchType = FWP_MATCH_EQUAL;
        conditions[0].conditionValue.type = FWP_UINT8;
        conditions[0].conditionValue.uint8 = IPPROTO_UDP;

        conditions[1].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
        conditions[1].matchType = FWP_MATCH_EQUAL;
        conditions[1].conditionValue.type = FWP_UINT16;
        conditions[1].conditionValue.uint16 = 53;

        conditions[2].fieldKey = FWPM_CONDITION_DIRECTION;
        conditions[2].matchType = FWP_MATCH_EQUAL;
        conditions[2].conditionValue.type = FWP_UINT32;
        conditions[2].conditionValue.uint32 = FWP_DIRECTION_INBOUND;

        filter.numFilterConditions = 3;
        filter.filterCondition = conditions;
    }

    return FwpmFilterAdd0(g.EngineHandle, &filter, NULL, NULL);
}

NTSTATUS SkWfpStart(_In_ PDEVICE_OBJECT DeviceObject)
{
    FWPM_SESSION0 session;
    FWPM_SUBLAYER0 subLayer;
    NTSTATUS status;
    BOOLEAN inTransaction = FALSE;
    ULONG i;

    status = FwpsInjectionHandleCreate0(AF_UNSPEC, FWPS_INJECTION_TYPE_TRANSPORT, &g.InjectionHandle);
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }

    status = FwpsRedirectHandleCreate0(&SKYNET_PROVIDER_KEY, 0, &g.RedirectHandle);
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }

    /* 先注册处理函数，再添加引用它们的过滤器，避免过滤器生效时找不到 callout。 */
    for (i = 0; i < SkCalloutCount; i++) {
        status = SkRegisterCallout(DeviceObject, (SK_CALLOUT_INDEX)i);
        if (!NT_SUCCESS(status)) {
            goto Fail;
        }
    }

    RtlZeroMemory(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;

    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g.EngineHandle);
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }

    status = FwpmTransactionBegin0(g.EngineHandle, 0);
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }
    inTransaction = TRUE;

    RtlZeroMemory(&subLayer, sizeof(subLayer));
    subLayer.subLayerKey = SKYNET_SUBLAYER_KEY;
    subLayer.displayData.name = L"Skynet";
    subLayer.displayData.description = L"Skynet application firewall";
    subLayer.weight = 0x8000;

    status = FwpmSubLayerAdd0(g.EngineHandle, &subLayer, NULL);
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }

    for (i = 0; i < SkCalloutCount; i++) {
        status = SkAddCalloutAndFilter((SK_CALLOUT_INDEX)i);
        if (!NT_SUCCESS(status)) {
            goto Fail;
        }
    }

    status = FwpmTransactionCommit0(g.EngineHandle);
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }

    return STATUS_SUCCESS;

Fail:
    if (inTransaction) {
        FwpmTransactionAbort0(g.EngineHandle);
    }
    SkWfpStop();
    return status;
}

VOID SkWfpStop(VOID)
{
    LARGE_INTEGER delay;
    ULONG i;

    /* 关闭动态会话：子层、callout 对象和过滤器随之删除，不再有新的 classify。 */
    if (g.EngineHandle != NULL) {
        FwpmEngineClose0(g.EngineHandle);
        g.EngineHandle = NULL;
    }

    /* 注销处理函数。还有流上下文或 classify 在进行时会返回 STATUS_DEVICE_BUSY，
     * 清掉流上下文后重试。 */
    delay.QuadPart = -(LONGLONG)SK_MS(50);
    for (;;) {
        BOOLEAN busy = FALSE;

        SkFlowDrain();

        for (i = 0; i < SkCalloutCount; i++) {
            NTSTATUS status;

            if (g.CalloutIds[i] == 0) {
                continue;
            }
            status = FwpsCalloutUnregisterById0(g.CalloutIds[i]);
            if (status == STATUS_DEVICE_BUSY) {
                busy = TRUE;
            } else {
                g.CalloutIds[i] = 0;
            }
        }

        if (!busy) {
            break;
        }
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }

    if (g.RedirectHandle != NULL) {
        FwpsRedirectHandleDestroy0(g.RedirectHandle);
        g.RedirectHandle = NULL;
    }

    if (g.InjectionHandle != NULL) {
        FwpsInjectionHandleDestroy0(g.InjectionHandle);
        g.InjectionHandle = NULL;
    }
}
