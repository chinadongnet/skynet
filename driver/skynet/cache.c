/*
 * cache.c - 决定缓存。
 *
 * 服务对一次挂起给出决定时可以要求驱动缓存它，之后同样的连接不必再问服务。
 * 缓存按程序哈希分桶，命中时取粒度最细的一条（EXACT 优先于 APP_ADDR，再优先于 APP）。
 * 规则变化时服务调用 IOCTL_SKYNET_FLUSH_CACHE 整体清空。
 */
#include "skynet.h"

typedef struct _SK_CACHE_ENTRY {
    LIST_ENTRY  Link;
    UINT64      AppHash;
    UINT64      Expire;         /* 中断时间；0 表示不过期 */
    UINT8       Addr[16];
    UINT16      Port;
    UINT8       Family;
    UINT8       Protocol;
    UINT8       Direction;
    UINT8       Scope;          /* SKYNET_CACHE_* */
    UINT8       Verdict;        /* SKYNET_VERDICT_* */
} SK_CACHE_ENTRY;

static KSPIN_LOCK   SkCacheLock;
static LIST_ENTRY   SkCacheBuckets[SK_CACHE_BUCKETS];
static ULONG        SkCacheCount;

static ULONG SkCacheBucket(_In_ UINT64 AppHash)
{
    return (ULONG)((AppHash ^ (AppHash >> 32)) % SK_CACHE_BUCKETS);
}

static BOOLEAN SkCacheMatches(
    _In_ const SK_CACHE_ENTRY* Entry,
    _In_ UINT64 AppHash,
    _In_ const SKYNET_ENDPOINTS* Ep)
{
    if (Entry->AppHash != AppHash || Entry->Direction != Ep->direction) {
        return FALSE;
    }

    switch (Entry->Scope) {
    case SKYNET_CACHE_APP:
        return TRUE;

    case SKYNET_CACHE_APP_ADDR:
        return Entry->Family == Ep->family &&
               RtlEqualMemory(Entry->Addr, Ep->remote_addr, sizeof(Entry->Addr));

    case SKYNET_CACHE_EXACT:
        return Entry->Family == Ep->family &&
               Entry->Protocol == Ep->protocol &&
               Entry->Port == Ep->remote_port &&
               RtlEqualMemory(Entry->Addr, Ep->remote_addr, sizeof(Entry->Addr));

    default:
        return FALSE;
    }
}

/* 两条缓存是否描述同一个键（用于插入时覆盖旧值）。 */
static BOOLEAN SkCacheSameKey(_In_ const SK_CACHE_ENTRY* A, _In_ const SK_CACHE_ENTRY* B)
{
    if (A->AppHash != B->AppHash || A->Direction != B->Direction || A->Scope != B->Scope) {
        return FALSE;
    }
    if (A->Scope == SKYNET_CACHE_APP) {
        return TRUE;
    }
    if (A->Family != B->Family || !RtlEqualMemory(A->Addr, B->Addr, sizeof(A->Addr))) {
        return FALSE;
    }
    if (A->Scope == SKYNET_CACHE_APP_ADDR) {
        return TRUE;
    }
    return A->Protocol == B->Protocol && A->Port == B->Port;
}

/* 调用方必须持有 SkCacheLock。把所有条目移到 Drained，由调用方在锁外释放。 */
static VOID SkCacheDrainLocked(_Inout_ LIST_ENTRY* Drained)
{
    ULONG i;
    for (i = 0; i < SK_CACHE_BUCKETS; i++) {
        while (!IsListEmpty(&SkCacheBuckets[i])) {
            InsertTailList(Drained, RemoveHeadList(&SkCacheBuckets[i]));
        }
    }
    SkCacheCount = 0;
}

static VOID SkCacheFreeList(_Inout_ LIST_ENTRY* List)
{
    while (!IsListEmpty(List)) {
        SK_CACHE_ENTRY* entry = CONTAINING_RECORD(RemoveHeadList(List), SK_CACHE_ENTRY, Link);
        ExFreePoolWithTag(entry, SK_TAG_CACHE);
    }
}

VOID SkCacheInit(VOID)
{
    ULONG i;
    KeInitializeSpinLock(&SkCacheLock);
    for (i = 0; i < SK_CACHE_BUCKETS; i++) {
        InitializeListHead(&SkCacheBuckets[i]);
    }
    SkCacheCount = 0;
}

VOID SkCacheInsert(
    _In_ UINT64 AppHash,
    _In_ const SKYNET_ENDPOINTS* Ep,
    _In_ UINT8 Scope,
    _In_ UINT8 Verdict,
    _In_ UINT32 TtlMs)
{
    SK_CACHE_ENTRY* entry;
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY* bucket;
    LIST_ENTRY* it;
    LIST_ENTRY discarded;

    if (Scope < SKYNET_CACHE_EXACT || Scope > SKYNET_CACHE_APP) {
        return;
    }
    if (Verdict != SKYNET_VERDICT_ALLOW && Verdict != SKYNET_VERDICT_BLOCK) {
        return;
    }

    entry = (SK_CACHE_ENTRY*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*entry), SK_TAG_CACHE);
    if (entry == NULL) {
        return;     /* 缓存只是优化，放不进去就下次再问服务 */
    }

    entry->AppHash = AppHash;
    entry->Expire = (TtlMs == 0) ? 0 : SkNow() + SK_MS(TtlMs);
    entry->Direction = Ep->direction;
    entry->Scope = Scope;
    entry->Verdict = Verdict;
    if (Scope != SKYNET_CACHE_APP) {
        entry->Family = Ep->family;
        RtlCopyMemory(entry->Addr, Ep->remote_addr, sizeof(entry->Addr));
    }
    if (Scope == SKYNET_CACHE_EXACT) {
        entry->Protocol = Ep->protocol;
        entry->Port = Ep->remote_port;
    }

    InitializeListHead(&discarded);
    bucket = &SkCacheBuckets[SkCacheBucket(AppHash)];

    KeAcquireInStackQueuedSpinLock(&SkCacheLock, &lock);

    /* 容量到顶时整体清空。条目都可以由服务重新给出，这样比逐条淘汰简单可靠。 */
    if (SkCacheCount >= SK_MAX_CACHE_ENTRIES) {
        SkCacheDrainLocked(&discarded);
    }

    for (it = bucket->Flink; it != bucket; it = it->Flink) {
        SK_CACHE_ENTRY* existing = CONTAINING_RECORD(it, SK_CACHE_ENTRY, Link);
        if (SkCacheSameKey(existing, entry)) {
            RemoveEntryList(&existing->Link);
            InsertTailList(&discarded, &existing->Link);
            SkCacheCount--;
            break;
        }
    }

    InsertHeadList(bucket, &entry->Link);
    SkCacheCount++;

    KeReleaseInStackQueuedSpinLock(&lock);

    SkCacheFreeList(&discarded);
}

UINT8 SkCacheLookup(_In_ UINT64 AppHash, _In_ const SKYNET_ENDPOINTS* Ep)
{
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY* bucket = &SkCacheBuckets[SkCacheBucket(AppHash)];
    LIST_ENTRY* it;
    UINT64 now = SkNow();
    UINT8 verdict = 0;
    UINT8 bestScope = 0xFF;

    KeAcquireInStackQueuedSpinLock(&SkCacheLock, &lock);

    for (it = bucket->Flink; it != bucket; it = it->Flink) {
        SK_CACHE_ENTRY* entry = CONTAINING_RECORD(it, SK_CACHE_ENTRY, Link);
        if (entry->Expire != 0 && entry->Expire <= now) {
            continue;
        }
        /* Scope 数值越小粒度越细。 */
        if (entry->Scope < bestScope && SkCacheMatches(entry, AppHash, Ep)) {
            bestScope = entry->Scope;
            verdict = entry->Verdict;
        }
    }

    KeReleaseInStackQueuedSpinLock(&lock);

    return verdict;
}

VOID SkCacheFlush(VOID)
{
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY drained;

    InitializeListHead(&drained);

    KeAcquireInStackQueuedSpinLock(&SkCacheLock, &lock);
    SkCacheDrainLocked(&drained);
    KeReleaseInStackQueuedSpinLock(&lock);

    SkCacheFreeList(&drained);
}

VOID SkCacheTick(_In_ UINT64 Now)
{
    KLOCK_QUEUE_HANDLE lock;
    LIST_ENTRY expired;
    ULONG i;

    InitializeListHead(&expired);

    KeAcquireInStackQueuedSpinLock(&SkCacheLock, &lock);
    for (i = 0; i < SK_CACHE_BUCKETS; i++) {
        LIST_ENTRY* it = SkCacheBuckets[i].Flink;
        while (it != &SkCacheBuckets[i]) {
            SK_CACHE_ENTRY* entry = CONTAINING_RECORD(it, SK_CACHE_ENTRY, Link);
            it = it->Flink;
            if (entry->Expire != 0 && entry->Expire <= Now) {
                RemoveEntryList(&entry->Link);
                InsertTailList(&expired, &entry->Link);
                SkCacheCount--;
            }
        }
    }
    KeReleaseInStackQueuedSpinLock(&lock);

    SkCacheFreeList(&expired);
}
