/*
 * events.c - 事件队列与反向调用。
 *
 * 驱动产生的事件先进入一个有容量上限的链表。服务预先投递若干个
 * IOCTL_SKYNET_GET_EVENTS 请求，它们停在 g.EventQueue（手动队列）里；
 * 有事件时取出一个请求，把尽可能多的事件拷进它的输出缓冲然后完成。
 *
 * 队列满或分配失败时新事件被丢弃并计数，下一次投递时先写一个 LOST 事件告诉服务丢了多少。
 */
#include "skynet.h"

typedef struct _SK_EVENT_ENTRY {
    LIST_ENTRY  Link;
    UINT32      Size;       /* 事件长度，已对齐到 8 */
    UINT32      Reserved;
    /* 事件内容紧随其后 */
} SK_EVENT_ENTRY;

C_ASSERT((sizeof(SK_EVENT_ENTRY) % 8) == 0);

static KSPIN_LOCK   SkEventLock;
static LIST_ENTRY   SkEventList;
static SIZE_T       SkEventBytes;
static UINT64       SkEventsLost;

VOID SkEventInit(VOID)
{
    KeInitializeSpinLock(&SkEventLock);
    InitializeListHead(&SkEventList);
    SkEventBytes = 0;
    SkEventsLost = 0;
}

/* 丢事件时不能再依赖一次分配。把数量留给下一次投递的 LOST 头。 */
static VOID SkRecordEventLoss(VOID)
{
    KLOCK_QUEUE_HANDLE lock;
    KeAcquireInStackQueuedSpinLock(&SkEventLock, &lock);
    SkEventsLost++;
    KeReleaseInStackQueuedSpinLock(&lock);
    SK_STAT_INC(events_dropped);
}

PVOID SkEventAlloc(_In_ UINT16 Type, _In_ UINT16 Flags, _In_ UINT32 Size)
{
    SK_EVENT_ENTRY* entry;
    SKYNET_EVENT_HEADER* header;
    LARGE_INTEGER now;
    UINT32 aligned = (Size + 7) & ~7u;

    if (aligned < sizeof(SKYNET_EVENT_HEADER) || aligned > SKYNET_MAX_EVENT_SIZE) {
        return NULL;
    }

    /* 没有服务在读，事件无处可去。 */
    if (!g.ServiceConnected) {
        return NULL;
    }

    /* 这里不加锁读 SkEventBytes：上限只是个软限制，偶尔多放一个事件没有影响。 */
    if (SkEventBytes + aligned > SK_EVENT_QUEUE_MAX_BYTES) {
        SkRecordEventLoss();
        return NULL;
    }

    entry = (SK_EVENT_ENTRY*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(SK_EVENT_ENTRY) + aligned, SK_TAG_EVENT);
    if (entry == NULL) {
        SkRecordEventLoss();
        return NULL;
    }

    entry->Size = aligned;

    header = (SKYNET_EVENT_HEADER*)(entry + 1);
    header->size = aligned;
    header->type = Type;
    header->flags = Flags;
    KeQuerySystemTimePrecise(&now);
    header->timestamp = (UINT64)now.QuadPart;

    return header;
}

VOID SkEventDiscard(_In_ PVOID Event)
{
    SK_EVENT_ENTRY* entry = ((SK_EVENT_ENTRY*)Event) - 1;
    ExFreePoolWithTag(entry, SK_TAG_EVENT);
}

VOID SkEventQueue(_In_ PVOID Event)
{
    SK_EVENT_ENTRY* entry = ((SK_EVENT_ENTRY*)Event) - 1;
    KLOCK_QUEUE_HANDLE lock;

    KeAcquireInStackQueuedSpinLock(&SkEventLock, &lock);
    InsertTailList(&SkEventList, &entry->Link);
    SkEventBytes += entry->Size;
    KeReleaseInStackQueuedSpinLock(&lock);

    SK_STAT_INC(events_queued);
}

VOID SkEventDispatch(VOID)
{
    for (;;) {
        KLOCK_QUEUE_HANDLE lock;
        WDFREQUEST request;
        NTSTATUS status;
        PVOID buffer = NULL;
        size_t capacity = 0;
        size_t written = 0;
        LIST_ENTRY consumed;
        BOOLEAN nothing;

        KeAcquireInStackQueuedSpinLock(&SkEventLock, &lock);
        nothing = IsListEmpty(&SkEventList) && SkEventsLost == 0;
        KeReleaseInStackQueuedSpinLock(&lock);
        if (nothing) {
            break;
        }

        status = WdfIoQueueRetrieveNextRequest(g.EventQueue, &request);
        if (!NT_SUCCESS(status)) {
            /* 服务暂时没有空闲的请求，事件留在队列里等下一个请求到来。 */
            break;
        }

        status = WdfRequestRetrieveOutputBuffer(request, SKYNET_MIN_EVENT_BUFFER, &buffer, &capacity);
        if (!NT_SUCCESS(status)) {
            WdfRequestComplete(request, status);
            continue;
        }
        /* 上面的调用保证了缓冲不小于要求的最小长度；这一行只是把这件事告诉静态分析。 */
        _Analysis_assume_(capacity >= SKYNET_MIN_EVENT_BUFFER);

        InitializeListHead(&consumed);

        KeAcquireInStackQueuedSpinLock(&SkEventLock, &lock);

        if (SkEventsLost != 0) {
            SKYNET_EVENT_LOST* lost = (SKYNET_EVENT_LOST*)buffer;
            LARGE_INTEGER now;

            RtlZeroMemory(lost, sizeof(*lost));
            lost->header.size = sizeof(*lost);
            lost->header.type = SKYNET_EVT_LOST;
            KeQuerySystemTimePrecise(&now);
            lost->header.timestamp = (UINT64)now.QuadPart;
            lost->lost_count = SkEventsLost;
            SkEventsLost = 0;
            written = sizeof(*lost);
        }

        while (!IsListEmpty(&SkEventList)) {
            SK_EVENT_ENTRY* entry = CONTAINING_RECORD(SkEventList.Flink, SK_EVENT_ENTRY, Link);
            if (written + entry->Size > capacity) {
                break;
            }
            RemoveEntryList(&entry->Link);
            RtlCopyMemory((UINT8*)buffer + written, entry + 1, entry->Size);
            written += entry->Size;
            SkEventBytes -= entry->Size;
            InsertTailList(&consumed, &entry->Link);
        }

        KeReleaseInStackQueuedSpinLock(&lock);

        while (!IsListEmpty(&consumed)) {
            SK_EVENT_ENTRY* entry = CONTAINING_RECORD(RemoveHeadList(&consumed), SK_EVENT_ENTRY, Link);
            ExFreePoolWithTag(entry, SK_TAG_EVENT);
        }

        /* written 为 0 说明另一个线程抢先把事件取走了，服务收到空结果后会重新投递。 */
        WdfRequestCompleteWithInformation(request, STATUS_SUCCESS, written);
    }
}

VOID SkEventPublish(_In_ PVOID Event)
{
    SkEventQueue(Event);
    SkEventDispatch();
}

VOID SkEventPurge(VOID)
{
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY drained;

    InitializeListHead(&drained);

    KeAcquireInStackQueuedSpinLock(&SkEventLock, &lock);
    while (!IsListEmpty(&SkEventList)) {
        InsertTailList(&drained, RemoveHeadList(&SkEventList));
    }
    SkEventBytes = 0;
    SkEventsLost = 0;
    KeReleaseInStackQueuedSpinLock(&lock);

    while (!IsListEmpty(&drained)) {
        SK_EVENT_ENTRY* entry = CONTAINING_RECORD(RemoveHeadList(&drained), SK_EVENT_ENTRY, Link);
        ExFreePoolWithTag(entry, SK_TAG_EVENT);
    }
}
