/*
 * device.c - 控制设备和 IOCTL 分发。
 *
 * 设备只允许 SYSTEM 和管理员打开，并且是独占的：同一时刻只有一个服务实例。
 * 服务打开设备即视为"在线"，关闭句柄（包括进程崩溃）即视为"离线"：
 * 离线时关闭重定向、按离线策略处理所有挂起的连接、清空缓存和事件队列。
 */
#include "skynet.h"

static EVT_WDF_DEVICE_FILE_CREATE           SkEvtFileCreate;
static EVT_WDF_FILE_CLEANUP                 SkEvtFileCleanup;
static EVT_WDF_IO_QUEUE_IO_DEVICE_CONTROL   SkEvtIoDeviceControl;

VOID SkApplyDefaultConfig(VOID)
{
    InterlockedExchange(&g.Mode, SKYNET_MODE_MONITOR);
    InterlockedExchange(&g.PendTimeoutMs, 30000);
    InterlockedExchange(&g.OfflinePolicy, SKYNET_OFFLINE_ALLOW);
    InterlockedExchange(&g.Flags, SKYNET_CFG_CAPTURE_DNS);
    InterlockedExchange(&g.StreamHeadBytes, 4096);
    InterlockedExchange(&g.StatsIntervalMs, 5000);
}

static NTSTATUS SkApplyConfig(_In_ const SKYNET_CONFIG* Config)
{
    LONG previousMode;
    ULONG timeout;
    ULONG head;

    if (Config->size != sizeof(*Config) ||
        Config->mode > SKYNET_MODE_BLOCK ||
        Config->offline_policy > SKYNET_OFFLINE_DENY) {
        return STATUS_INVALID_PARAMETER;
    }

    timeout = Config->pend_timeout_ms;
    if (timeout < SK_MIN_PEND_TIMEOUT_MS) {
        timeout = SK_MIN_PEND_TIMEOUT_MS;
    } else if (timeout > SK_MAX_PEND_TIMEOUT_MS) {
        timeout = SK_MAX_PEND_TIMEOUT_MS;
    }

    head = min(Config->stream_head_bytes, SK_MAX_STREAM_HEAD_BYTES);

    InterlockedExchange(&g.PendTimeoutMs, (LONG)timeout);
    InterlockedExchange(&g.OfflinePolicy, (LONG)Config->offline_policy);
    InterlockedExchange(&g.Flags, (LONG)Config->flags);
    InterlockedExchange(&g.StreamHeadBytes, (LONG)head);
    InterlockedExchange(&g.StatsIntervalMs, (LONG)Config->stats_interval_ms);
    previousMode = InterlockedExchange(&g.Mode, (LONG)Config->mode);

    /* 从阻止模式切回监控模式：还在等决定的连接全部放行，缓存作废。 */
    if (previousMode == SKYNET_MODE_BLOCK && Config->mode == SKYNET_MODE_MONITOR) {
        SkPendResolveAll(SKYNET_VERDICT_ALLOW, SKYNET_RESOLVE_MODE);
        SkCacheFlush();
    }

    return STATUS_SUCCESS;
}

static VOID SkEvtFileCreate(_In_ WDFDEVICE Device, _In_ WDFREQUEST Request, _In_ WDFFILEOBJECT FileObject)
{
    UNREFERENCED_PARAMETER(Device);
    UNREFERENCED_PARAMETER(FileObject);

    /* 上一个服务实例可能留下了没来得及取走的事件。 */
    SkEventPurge();
    InterlockedExchange(&g.ServiceConnected, 1);

    WdfRequestComplete(Request, STATUS_SUCCESS);
}

static VOID SkEvtFileCleanup(_In_ WDFFILEOBJECT FileObject)
{
    UNREFERENCED_PARAMETER(FileObject);

    InterlockedExchange(&g.ServiceConnected, 0);

    SkRedirectDisable();
    SkRedirectForgetAll();
    SkPendResolveAll(SkOfflineVerdict(), 0);
    SkCacheFlush();
    SkEventPurge();
}

static VOID SkEvtIoDeviceControl(
    _In_ WDFQUEUE Queue,
    _In_ WDFREQUEST Request,
    _In_ size_t OutputBufferLength,
    _In_ size_t InputBufferLength,
    _In_ ULONG IoControlCode)
{
    NTSTATUS status;
    size_t information = 0;
    PVOID buffer = NULL;
    size_t length = 0;

    UNREFERENCED_PARAMETER(Queue);
    UNREFERENCED_PARAMETER(InputBufferLength);

    switch (IoControlCode) {

    case IOCTL_SKYNET_GET_VERSION:
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(SKYNET_VERSION_INFO), &buffer, NULL);
        if (NT_SUCCESS(status)) {
            SKYNET_VERSION_INFO* info = (SKYNET_VERSION_INFO*)buffer;
            RtlZeroMemory(info, sizeof(*info));
            info->protocol_version = SKYNET_PROTOCOL_VERSION;
            info->driver_version = SKYNET_DRIVER_VERSION;
            information = sizeof(*info);
        }
        break;

    case IOCTL_SKYNET_SET_CONFIG:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(SKYNET_CONFIG), &buffer, NULL);
        if (NT_SUCCESS(status)) {
            status = SkApplyConfig((const SKYNET_CONFIG*)buffer);
        }
        break;

    case IOCTL_SKYNET_GET_EVENTS:
        if (OutputBufferLength < SKYNET_MIN_EVENT_BUFFER) {
            status = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        /* 请求停在手动队列里，等有事件时由 SkEventDispatch 完成。 */
        status = WdfRequestForwardToIoQueue(Request, g.EventQueue);
        if (NT_SUCCESS(status)) {
            SkEventDispatch();
            return;
        }
        break;

    case IOCTL_SKYNET_SET_VERDICT:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(SKYNET_VERDICT), &buffer, NULL);
        if (NT_SUCCESS(status)) {
            status = SkPendSetVerdict((const SKYNET_VERDICT*)buffer);
        }
        break;

    case IOCTL_SKYNET_GET_STATS:
        status = WdfRequestRetrieveOutputBuffer(Request, sizeof(SKYNET_STATS), &buffer, NULL);
        if (NT_SUCCESS(status)) {
            /* 各计数器独立更新，这里拿到的是一个近似的快照。 */
            RtlCopyMemory(buffer, &g.Stats, sizeof(SKYNET_STATS));
            information = sizeof(SKYNET_STATS);
        }
        break;

    case IOCTL_SKYNET_FLUSH_CACHE:
        SkCacheFlush();
        status = STATUS_SUCCESS;
        break;

    case IOCTL_SKYNET_SET_REDIRECT:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(SKYNET_REDIRECT_CONFIG), &buffer, &length);
        if (NT_SUCCESS(status)) {
            status = SkRedirectConfigure((const SKYNET_REDIRECT_CONFIG*)buffer, length);
        }
        break;

    case IOCTL_SKYNET_QUERY_REDIRECT:
        status = WdfRequestRetrieveInputBuffer(Request, sizeof(SKYNET_REDIRECT_QUERY), &buffer, NULL);
        if (NT_SUCCESS(status)) {
            /* 缓冲方式的 IOCTL 输入和输出共用一块内存，先把输入拷出来。 */
            SKYNET_REDIRECT_QUERY query = *(const SKYNET_REDIRECT_QUERY*)buffer;

            status = WdfRequestRetrieveOutputBuffer(Request, sizeof(SKYNET_REDIRECT_CONTEXT), &buffer, NULL);
            if (NT_SUCCESS(status)) {
                status = SkRedirectQuery(&query, (SKYNET_REDIRECT_CONTEXT*)buffer);
                if (NT_SUCCESS(status)) {
                    information = sizeof(SKYNET_REDIRECT_CONTEXT);
                }
            }
        }
        break;

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    WdfRequestCompleteWithInformation(Request, status, information);
}

NTSTATUS SkDeviceCreate(_In_ WDFDRIVER Driver)
{
    DECLARE_CONST_UNICODE_STRING(deviceName, SKYNET_DEVICE_NAME);
    DECLARE_CONST_UNICODE_STRING(symlinkName, SKYNET_SYMLINK_NAME);

    PWDFDEVICE_INIT init;
    WDF_FILEOBJECT_CONFIG fileConfig;
    WDF_IO_QUEUE_CONFIG queueConfig;
    WDF_OBJECT_ATTRIBUTES attributes;
    WDFDEVICE device;
    WDFQUEUE queue;
    NTSTATUS status;

    /* 只有 SYSTEM 和管理员可以打开设备。 */
    init = WdfControlDeviceInitAllocate(Driver, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
    if (init == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WdfDeviceInitSetDeviceType(init, SKYNET_DEVICE_TYPE);
    WdfDeviceInitSetCharacteristics(init, FILE_DEVICE_SECURE_OPEN, FALSE);
    WdfDeviceInitSetExclusive(init, TRUE);

    status = WdfDeviceInitAssignName(init, &deviceName);
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(init);
        return status;
    }

    WDF_FILEOBJECT_CONFIG_INIT(&fileConfig, SkEvtFileCreate, WDF_NO_EVENT_CALLBACK, SkEvtFileCleanup);
    WdfDeviceInitSetFileObjectConfig(init, &fileConfig, WDF_NO_OBJECT_ATTRIBUTES);

    status = WdfDeviceCreate(&init, WDF_NO_OBJECT_ATTRIBUTES, &device);
    if (!NT_SUCCESS(status)) {
        WdfDeviceInitFree(init);
        return status;
    }

    status = WdfDeviceCreateSymbolicLink(device, &symlinkName);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(device);
        return status;
    }

    /* 默认队列并行分发 IOCTL，回调运行在 PASSIVE_LEVEL。 */
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queueConfig, WdfIoQueueDispatchParallel);
    queueConfig.EvtIoDeviceControl = SkEvtIoDeviceControl;

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ExecutionLevel = WdfExecutionLevelPassive;

    status = WdfIoQueueCreate(device, &queueConfig, &attributes, &queue);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(device);
        return status;
    }

    /* 手动队列，存放等待事件的 GET_EVENTS 请求。句柄关闭时框架会自动取消其中的请求。 */
    WDF_IO_QUEUE_CONFIG_INIT(&queueConfig, WdfIoQueueDispatchManual);

    status = WdfIoQueueCreate(device, &queueConfig, WDF_NO_OBJECT_ATTRIBUTES, &g.EventQueue);
    if (!NT_SUCCESS(status)) {
        WdfObjectDelete(device);
        return status;
    }

    g.Device = device;
    g.DeviceObject = WdfDeviceWdmGetDeviceObject(device);

    WdfControlFinishInitializing(device);

    return STATUS_SUCCESS;
}
