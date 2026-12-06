/*
 * driver.c - 驱动入口、卸载和周期定时器。
 *
 * 这是一个非 PnP 的 KMDF 驱动：只有一个控制设备，通过服务控制管理器加载和卸载。
 */
#include "skynet.h"

SK_GLOBALS g;

DRIVER_INITIALIZE               DriverEntry;
static EVT_WDF_DRIVER_UNLOAD    SkEvtDriverUnload;
static EVT_WDF_TIMER            SkEvtTimer;

static VOID SkEvtTimer(_In_ WDFTIMER Timer)
{
    UINT64 now = SkNow();

    if (g.Stopping) {
        return;
    }

    SkPendTick(now);
    SkCacheTick(now);
    SkFlowTick(now);

    /* 单次定时器，做完一轮再约下一轮。卸载时可能恰好在这里又约上一次：
     * 那一次回调看到 Stopping 后直接返回，不再续约；定时器随设备一起删除。 */
    if (!g.Stopping) {
        WdfTimerStart(Timer, WDF_REL_TIMEOUT_IN_MS(SK_TIMER_PERIOD_MS));
    }
}

static NTSTATUS SkTimerCreate(VOID)
{
    WDF_TIMER_CONFIG config;
    WDF_OBJECT_ATTRIBUTES attributes;
    NTSTATUS status;

    /* 定时器回调里要完成挂起、重注入，放在 PASSIVE_LEVEL 执行。
     * KMDF 不支持"周期性的 PASSIVE_LEVEL 定时器"（WdfTimerCreate 返回
     * STATUS_NOT_SUPPORTED），所以用单次定时器，由回调自己续约。 */
    WDF_TIMER_CONFIG_INIT(&config, SkEvtTimer);
    config.AutomaticSerialization = FALSE;

    WDF_OBJECT_ATTRIBUTES_INIT(&attributes);
    attributes.ParentObject = g.Device;
    attributes.ExecutionLevel = WdfExecutionLevelPassive;

    status = WdfTimerCreate(&config, &attributes, &g.Timer);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WdfTimerStart(g.Timer, WDF_REL_TIMEOUT_IN_MS(SK_TIMER_PERIOD_MS));
    return STATUS_SUCCESS;
}

/* DriverEntry 中途失败和正常卸载共用的清理。 */
static VOID SkTeardown(VOID)
{
    /* 先处理还在等决定的连接：这时 callout 仍在，出站连接的重新授权能拿到结果。 */
    InterlockedExchange(&g.ServiceConnected, 0);
    SkRedirectDisable();
    SkPendResolveAll(SkOfflineVerdict(), 0);

    InterlockedExchange(&g.Stopping, 1);

    if (g.Timer != NULL) {
        WdfTimerStop(g.Timer, TRUE);
    }

    SkWfpStop();

    SkPendShutdown();
    SkRedirectCleanup();
    SkCacheFlush();
    SkEventPurge();
}

static VOID SkEvtDriverUnload(_In_ WDFDRIVER Driver)
{
    UNREFERENCED_PARAMETER(Driver);
    SkTeardown();
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    WDF_DRIVER_CONFIG config;
    WDFDRIVER driver;
    NTSTATUS status;

    RtlZeroMemory(&g, sizeof(g));

    SkEventInit();
    SkCacheInit();
    SkPendInit();
    SkFlowInit();
    SkRedirectInit();
    SkApplyDefaultConfig();

    WDF_DRIVER_CONFIG_INIT(&config, WDF_NO_EVENT_CALLBACK);
    config.DriverInitFlags |= WdfDriverInitNonPnpDriver;
    config.EvtDriverUnload = SkEvtDriverUnload;

    status = WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &config, &driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = SkDeviceCreate(driver);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = SkWfpStart(g.DeviceObject);
    if (!NT_SUCCESS(status)) {
        /* SkWfpStart 失败时已经自行回滚。 */
        return status;
    }

    status = SkTimerCreate();
    if (!NT_SUCCESS(status)) {
        SkTeardown();
        return status;
    }

    return STATUS_SUCCESS;
}
