//! Skynet 的持久化层。
//!
//! 目录结构（都在 [`Store::open`] 给定的目录下）：
//!
//! ```text
//! skynet.duckdb                         连接记录（近期）和明文记录的元数据
//! archive/flows/day=YYYY-MM-DD/*.parquet  按天归档的连接记录，仍然参与查询
//! blobs/ab/<sha256>.zst                 明文正文，按内容哈希寻址，zstd 压缩
//! index/                                明文记录的全文索引（Tantivy）
//! ```
//!
//! 连接记录只在流结束（或连接被拒绝）时写入一次，所以这里没有"更新"操作；
//! 活动中的流由服务放在内存里。

mod blobs;
mod flows;
mod http;
mod index;
mod redact;
mod util;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use duckdb::Connection;
use parking_lot::Mutex;
use skynet_ipc::{RetentionSettings, StoreStatus};

pub use http::{BodyCapture, HttpRecord};
pub use index::tokenize;
pub use redact::{redact_headers, REDACTED};
pub use util::{day_index, day_name, MS_PER_DAY};

/// 一次保留策略清理做了什么。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionReport {
    /// 新归档为 Parquet 的天数。
    pub days_archived: u32,
    /// 因超过保留期被删除的归档天数。
    pub archive_days_removed: u32,
    /// 删除的明文记录条数。
    pub http_removed: u64,
    /// 删除的正文文件个数。
    pub blobs_removed: u64,
}

pub struct Store {
    dir: PathBuf,
    /// 写连接。归档时同时持有读连接的锁（顺序固定：先写后读）。
    write: Mutex<Connection>,
    /// 读连接，和写连接指向同一个数据库实例，查询不会被批量写入长时间挡住。
    read: Mutex<Connection>,
    /// 保证"写正文文件 + 插入元数据"和"清理无引用正文"不会交错。
    http_lock: Mutex<()>,
    blobs: blobs::BlobStore,
    index: index::TextIndex,
    next_flow_id: AtomicU64,
    next_http_id: AtomicU64,
}

impl Store {
    pub fn open(dir: impl AsRef<Path>) -> Result<Store> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("无法创建数据目录 {}", dir.display()))?;

        let database = dir.join("skynet.duckdb");
        let write = Connection::open(&database)
            .with_context(|| format!("无法打开数据库 {}", database.display()))?;
        write.execute_batch(flows::SCHEMA)?;
        write.execute_batch(http::SCHEMA)?;

        let archive = dir.join("archive").join("flows");
        std::fs::create_dir_all(&archive)?;
        flows::empty_trash(&archive);
        flows::recover_interrupted_archive(&write, &archive)?;
        flows::refresh_view(&write, &archive)?;

        let max_flow_id: i64 =
            write.query_row("SELECT coalesce(max(id), 0) FROM flows_all", [], |row| {
                row.get(0)
            })?;
        let max_http_id: i64 =
            write.query_row("SELECT coalesce(max(id), 0) FROM http", [], |row| row.get(0))?;

        let read = write.try_clone()?;
        let blobs = blobs::BlobStore::open(dir.join("blobs"))?;
        let index = index::TextIndex::open(&dir.join("index"))?;
        // 删除已提交、索引提交前崩溃时，表里可能已经空了但索引仍占着旧编号：
        // 编号水位取库和索引的较大值，避免新记录撞上孤儿文档。
        let index_max = index.max_id().unwrap_or(0);
        let next_http = (max_http_id as u64).max(index_max).saturating_add(1);

        let store = Store {
            dir,
            write: Mutex::new(write),
            read: Mutex::new(read),
            http_lock: Mutex::new(()),
            blobs,
            index,
            next_flow_id: AtomicU64::new(max_flow_id as u64 + 1),
            next_http_id: AtomicU64::new(next_http),
        };
        // 补上库有索引无的缺口，并清掉库已删除、索引还留着的孤儿文档。
        store.reconcile_http_index()?;
        Ok(store)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn archive_dir(&self) -> PathBuf {
        self.dir.join("archive").join("flows")
    }

    /// 分配一个流编号。编号在重启后继续递增，不会和已有记录冲突。
    pub fn next_flow_id(&self) -> u64 {
        self.next_flow_id.fetch_add(1, Ordering::Relaxed)
    }

    /// 把全文索引里还没提交的内容落盘，并让它对检索可见。
    ///
    /// 与明文批量写入共用 `http_lock`：避免定时提交把尚未落库的文档先提交进索引。
    pub fn flush(&self) -> Result<()> {
        let _guard = self.http_lock.lock();
        self.index.commit()
    }

    pub fn status(&self) -> Result<StoreStatus> {
        let (flow_rows, http_rows) = {
            let conn = self.read.lock();
            let flows: i64 = conn.query_row("SELECT count(*) FROM flows", [], |row| row.get(0))?;
            let http: i64 = conn.query_row("SELECT count(*) FROM http", [], |row| row.get(0))?;
            (flows as u64, http as u64)
        };

        let mut database_bytes = 0;
        for name in ["skynet.duckdb", "skynet.duckdb.wal"] {
            if let Ok(meta) = std::fs::metadata(self.dir.join(name)) {
                database_bytes += meta.len();
            }
        }

        let archive = self.archive_dir();
        Ok(StoreStatus {
            flow_rows,
            archived_days: flows::archived_days(&archive)?.len() as u64,
            http_rows,
            database_bytes,
            archive_bytes: util::dir_size(&archive),
            blob_bytes: self.blobs.total_bytes(),
            index_bytes: util::dir_size(&self.dir.join("index")),
        })
    }

    /// 按保留策略清理一次：归档旧的连接记录、删除过期归档、删除过期或超量的明文记录。
    pub fn run_retention(&self, settings: &RetentionSettings, now_ms: i64) -> Result<RetentionReport> {
        let mut report = RetentionReport::default();
        let today = day_index(now_ms);

        // 当天的数据永远留在库里，所以至少保留 1 天。
        let hot_days = settings.flow_hot_days.max(1) as i64;
        report.days_archived = self.archive_flows_before(today - hot_days + 1)?;

        if settings.flow_archive_days > 0 {
            report.archive_days_removed =
                self.remove_archives_before(today - settings.flow_archive_days as i64)?;
        }

        let plaintext_cutoff = now_ms - settings.plaintext_days.max(1) as i64 * MS_PER_DAY;
        report.http_removed += self.delete_http_before(plaintext_cutoff)?;
        report.blobs_removed += self.collect_garbage_blobs()?;

        let cap = settings.plaintext_max_mb.saturating_mul(1024 * 1024);
        if cap > 0 {
            // 上限按“正文文件 + 全文索引”合计：空正文的请求也会占索引和元数据空间。
            while self.plaintext_bytes() > cap {
                let removed = self.delete_oldest_http_fraction()?;
                if removed == 0 {
                    break;
                }
                report.http_removed += removed;
                report.blobs_removed += self.collect_garbage_blobs()?;
                // 索引删除要提交后目录才会变小，否则会一直删到表空。
                self.flush()?;
            }
        }

        self.flush()?;
        self.write.lock().execute_batch("CHECKPOINT")?;
        Ok(report)
    }

    fn plaintext_bytes(&self) -> u64 {
        self.blobs.total_bytes() + util::dir_size(&self.dir.join("index"))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _guard = self.http_lock.lock();
        if let Err(error) = self.index.commit() {
            tracing::warn!(%error, "关闭时提交全文索引失败");
        }
    }
}
