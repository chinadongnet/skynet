//! 连接记录：写入、按天归档为 Parquet、查询与统计。

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use duckdb::types::Value;
use duckdb::{params, params_from_iter, Connection, Row};
use skynet_ipc::{
    AppInfo, FlowInfo, FlowPage, FlowQuery, FlowState, StatRow, StatsGroup, StatsQuery, TimeBucket,
    TimelineQuery,
};

use crate::util::{day_name, enum_from_str, enum_to_str, parse_day_name, sql_path, MS_PER_DAY};
use crate::Store;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS flows (
    id              BIGINT NOT NULL,
    started_at      BIGINT NOT NULL,
    ended_at        BIGINT,
    pid             BIGINT NOT NULL,
    app_path        VARCHAR NOT NULL,
    app_name        VARCHAR NOT NULL,
    signature       VARCHAR NOT NULL,
    publisher       VARCHAR,
    sha256          VARCHAR,
    services        VARCHAR NOT NULL,
    direction       VARCHAR NOT NULL,
    protocol        VARCHAR NOT NULL,
    protocol_number BIGINT NOT NULL,
    local_ip        VARCHAR NOT NULL,
    local_port      BIGINT NOT NULL,
    remote_ip       VARCHAR NOT NULL,
    remote_port     BIGINT NOT NULL,
    remote_host     VARCHAR,
    bytes_out       BIGINT NOT NULL,
    bytes_in        BIGINT NOT NULL,
    packets_out     BIGINT NOT NULL,
    packets_in      BIGINT NOT NULL,
    action          VARCHAR NOT NULL,
    rule_id         BIGINT,
    decrypted       BOOLEAN NOT NULL
);
ALTER TABLE flows ADD COLUMN IF NOT EXISTS interrupted BOOLEAN DEFAULT FALSE;
";

const COLUMNS: &str = "id, started_at, ended_at, pid, app_path, app_name, signature, publisher, \
    sha256, services, direction, protocol, protocol_number, local_ip, local_port, remote_ip, \
    remote_port, remote_host, bytes_out, bytes_in, packets_out, packets_in, action, rule_id, \
    decrypted, interrupted";

/// 服务名之间的分隔符。服务名里不会出现逗号。
const SERVICE_SEPARATOR: &str = ",";

/// 归档文件写完、但数据库事务是否已提交还不确定时用的后缀。
const PENDING_SUFFIX: &str = ".parquet.tmp";

fn flow_from_row(row: &Row<'_>) -> duckdb::Result<FlowInfo> {
    let services: String = row.get(9)?;
    Ok(FlowInfo {
        id: row.get::<_, i64>(0)? as u64,
        started_at: row.get(1)?,
        ended_at: row.get(2)?,
        pid: row.get::<_, i64>(3)? as u32,
        app: AppInfo {
            path: row.get(4)?,
            name: row.get(5)?,
            signature: enum_from_str(&row.get::<_, String>(6)?),
            publisher: row.get(7)?,
            sha256: row.get(8)?,
            services: services
                .split(SERVICE_SEPARATOR)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect(),
        },
        direction: enum_from_str(&row.get::<_, String>(10)?),
        protocol: enum_from_str(&row.get::<_, String>(11)?),
        protocol_number: row.get::<_, i64>(12)? as u8,
        local_ip: row.get(13)?,
        local_port: row.get::<_, i64>(14)? as u16,
        remote_ip: row.get(15)?,
        remote_port: row.get::<_, i64>(16)? as u16,
        remote_host: row.get(17)?,
        bytes_out: row.get::<_, i64>(18)? as u64,
        bytes_in: row.get::<_, i64>(19)? as u64,
        packets_out: row.get::<_, i64>(20)? as u64,
        packets_in: row.get::<_, i64>(21)? as u64,
        // 旧归档没有 interrupted 列，按正常结束读取。
        state: if row.get::<_, Option<bool>>(25)?.unwrap_or(false) {
            FlowState::Interrupted
        } else {
            FlowState::Closed
        },
        action: enum_from_str(&row.get::<_, String>(22)?),
        rule_id: row.get::<_, Option<i64>>(23)?.map(|id| id as u64),
        decrypted: row.get(24)?,
    })
}

// ---------------------------------------------------------------------------
// 归档目录
// ---------------------------------------------------------------------------

/// 已归档的日序号，升序。
pub fn archived_days(archive: &Path) -> Result<Vec<i64>> {
    let mut days = Vec::new();
    let Ok(entries) = fs::read_dir(archive) else {
        return Ok(days);
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(day) = name
            .to_str()
            .and_then(|name| name.strip_prefix("day="))
            .and_then(parse_day_name)
        else {
            continue;
        };
        if has_parquet(&entry.path()) {
            days.push(day);
        }
    }
    days.sort_unstable();
    Ok(days)
}

fn has_parquet(dir: &Path) -> bool {
    fs::read_dir(dir)
        .map(|entries| {
            entries.flatten().any(|entry| {
                entry
                    .path()
                    .extension()
                    .is_some_and(|extension| extension == "parquet")
            })
        })
        .unwrap_or(false)
}

fn day_dir(archive: &Path, day: i64) -> PathBuf {
    archive.join(format!("day={}", day_name(day)))
}

/// 重建 `flows_all` 视图：库内的表加上所有归档文件。
///
/// 没有任何归档文件时 `read_parquet` 的通配符会报错，所以那种情况下视图只包含表。
/// 归档目录用了 `day=...` 的命名，但分区列对查询没有用处（`started_at` 已经在数据里），
/// 所以关掉 hive 分区解析，免得多出一列。
pub fn refresh_view(conn: &Connection, archive: &Path) -> Result<()> {
    let sql = if archived_days(archive)?.is_empty() {
        format!("CREATE OR REPLACE VIEW flows_all AS SELECT {COLUMNS} FROM flows")
    } else {
        format!(
            "CREATE OR REPLACE VIEW flows_all AS \
             SELECT {COLUMNS} FROM flows \
             UNION ALL BY NAME \
             SELECT * FROM read_parquet('{}/*/*.parquet', \
                 union_by_name = true, hive_partitioning = false)",
            sql_path(archive)
        )
    };
    conn.execute_batch(&sql).context("重建 flows_all 视图失败")?;
    Ok(())
}

/// 处理上次归档中途被打断留下的文件。
///
/// 归档的步骤是：事务内"导出到临时文件 + 删除这些行" → 提交 → 临时文件改成正式名字。
/// 如果进程死在提交之前，行还在表里，临时文件应当丢弃；
/// 如果死在提交之后、改名之前，行已经不在表里，临时文件就是唯一的一份，必须转正。
/// 两种情况通过"临时文件里的行是否还在表里"来区分。
pub fn recover_interrupted_archive(conn: &Connection, archive: &Path) -> Result<()> {
    let Ok(day_dirs) = fs::read_dir(archive) else {
        return Ok(());
    };
    for day_dir in day_dirs.flatten() {
        let Ok(files) = fs::read_dir(day_dir.path()) else {
            continue;
        };
        for file in files.flatten() {
            let path = file.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(PENDING_SUFFIX) else {
                continue;
            };

            let still_in_table: Result<bool, duckdb::Error> = conn.query_row(
                &format!(
                    "SELECT EXISTS (SELECT 1 FROM flows WHERE id IN \
                     (SELECT id FROM read_parquet('{}')))",
                    sql_path(&path)
                ),
                [],
                |row| row.get(0),
            );

            match still_in_table {
                Ok(false) => {
                    let target = path.with_file_name(format!("{stem}.parquet"));
                    fs::rename(&path, &target)?;
                    tracing::warn!(file = %target.display(), "恢复了上次未完成的归档文件");
                }
                Ok(true) => {
                    fs::remove_file(&path)?;
                    tracing::warn!(file = %path.display(), "丢弃了上次未提交的归档临时文件");
                }
                Err(error) => {
                    // 文件本身写坏了（例如导出到一半断电）。此时事务不可能已提交。
                    fs::remove_file(&path)?;
                    tracing::warn!(file = %path.display(), %error, "丢弃了损坏的归档临时文件");
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 查询条件
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Filter {
    clauses: Vec<String>,
    values: Vec<Value>,
}

impl Filter {
    fn push(&mut self, clause: &str, value: Value) {
        self.clauses.push(clause.to_owned());
        self.values.push(value);
    }

    fn time_range(&mut self, from: Option<i64>, to: Option<i64>) {
        if let Some(from) = from {
            self.push("started_at >= ?", Value::BigInt(from));
        }
        if let Some(to) = to {
            self.push("started_at < ?", Value::BigInt(to));
        }
    }

    fn app(&mut self, app: &Option<String>) {
        if let Some(app) = non_empty(app) {
            self.push("contains(lower(app_path), lower(?))", Value::Text(app));
        }
    }

    fn where_sql(&self) -> String {
        if self.clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", self.clauses.join(" AND "))
        }
    }
}

fn non_empty(text: &Option<String>) -> Option<String> {
    text.as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn group_sql(group: StatsGroup) -> &'static str {
    match group {
        StatsGroup::App => "app_path",
        StatsGroup::Host => "coalesce(remote_host, remote_ip)",
        StatsGroup::RemoteIp => "remote_ip",
        StatsGroup::RemotePort => "protocol || '/' || CAST(remote_port AS VARCHAR)",
        StatsGroup::Publisher => "coalesce(publisher, '')",
    }
}

fn flow_filter(query: &FlowQuery) -> Filter {
    let mut filter = Filter::default();
    filter.time_range(query.from, query.to);
    filter.app(&query.app);
    if let Some(group) = &query.group {
        filter.push(&format!("{} = ?", group_sql(group.group_by)), Value::Text(group.key.clone()));
    }
    if let Some(host) = non_empty(&query.host) {
        filter.push(
            "contains(lower(coalesce(remote_host, '')), lower(?))",
            Value::Text(host),
        );
    }
    if let Some(ip) = non_empty(&query.remote_ip) {
        filter.push("starts_with(remote_ip, ?)", Value::Text(ip));
    }
    if let Some(port) = query.remote_port {
        filter.push("remote_port = ?", Value::BigInt(port as i64));
    }
    if let Some(protocol) = &query.protocol {
        filter.push("protocol = ?", Value::Text(enum_to_str(protocol)));
    }
    if let Some(direction) = &query.direction {
        filter.push("direction = ?", Value::Text(enum_to_str(direction)));
    }
    if let Some(action) = &query.action {
        filter.push("action = ?", Value::Text(enum_to_str(action)));
    }
    if let Some(pid) = query.pid {
        filter.push("pid = ?", Value::BigInt(pid as i64));
    }
    filter
}

// ---------------------------------------------------------------------------
// Store 上的操作
// ---------------------------------------------------------------------------

impl Store {
    /// 批量写入已经结束的流。
    pub fn insert_flows(&self, flows: &[FlowInfo]) -> Result<()> {
        if flows.is_empty() {
            return Ok(());
        }
        self.write_flow_batch(flows, false)
    }

    /// 仅重试原样保留的同一批次。事务原子提交，首行已存在即表示整批已提交。
    /// id 由当前 Store 单调分配；重试队列仅在本次服务运行期间有效。
    pub fn retry_flows(&self, flows: &[FlowInfo]) -> Result<()> {
        self.write_flow_batch(flows, true)
    }

    fn write_flow_batch(&self, flows: &[FlowInfo], retry: bool) -> Result<()> {
        let Some(first) = flows.first() else { return Ok(()) };
        let mut writer = self.write.lock();
        let conn = writer.transaction()?;
        if retry && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM flows_all WHERE id = ? AND started_at = ?)",
            params![first.id as i64, first.started_at], |row| row.get::<_, bool>(0),
        )? {
            return Ok(());
        }
        let mut appender = conn.appender("flows")?;
        for flow in flows {
            appender.append_row(params![
                flow.id as i64,
                flow.started_at,
                flow.ended_at,
                flow.pid as i64,
                flow.app.path,
                flow.app.name,
                enum_to_str(&flow.app.signature),
                flow.app.publisher,
                flow.app.sha256,
                flow.app.services.join(SERVICE_SEPARATOR),
                enum_to_str(&flow.direction),
                enum_to_str(&flow.protocol),
                flow.protocol_number as i64,
                flow.local_ip,
                flow.local_port as i64,
                flow.remote_ip,
                flow.remote_port as i64,
                flow.remote_host,
                flow.bytes_out as i64,
                flow.bytes_in as i64,
                flow.packets_out as i64,
                flow.packets_in as i64,
                enum_to_str(&flow.action),
                flow.rule_id.map(|id| id as i64),
                flow.decrypted,
                flow.state == FlowState::Interrupted,
            ])?;
        }
        appender.flush()?;
        drop(appender);
        conn.commit()?;
        Ok(())
    }

    /// 历史连接记录，新的在前。
    pub fn query_flows(&self, query: &FlowQuery) -> Result<FlowPage> {
        let filter = flow_filter(query);
        let conn = self.read.lock();

        let total: i64 = conn.query_row(
            &format!("SELECT count(*) FROM flows_all{}", filter.where_sql()),
            params_from_iter(filter.values.iter()),
            |row| row.get(0),
        )?;

        let mut values = filter.values.clone();
        values.push(Value::BigInt(query.limit.clamp(1, 5000) as i64));
        values.push(Value::BigInt(query.offset as i64));

        let mut statement = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM flows_all{} \
             ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?",
            filter.where_sql()
        ))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), flow_from_row)?
            .collect::<duckdb::Result<Vec<_>>>()?;

        Ok(FlowPage {
            total: total as u64,
            rows,
        })
    }

    /// 按程序、域名等分组统计，按流量从大到小。
    pub fn query_stats(&self, query: &StatsQuery) -> Result<Vec<StatRow>> {
        let key = group_sql(query.group_by);

        let mut filter = Filter::default();
        filter.time_range(query.from, query.to);
        filter.app(&query.app);
        let mut values = filter.values.clone();
        values.push(Value::BigInt(query.limit.clamp(1, 1000) as i64));

        let conn = self.read.lock();
        let mut statement = conn.prepare(&format!(
            "SELECT {key} AS key, \
                    count(*) AS flow_count, \
                    count(*) FILTER (WHERE action = 'blocked') AS blocked_count, \
                    CAST(coalesce(sum(bytes_out), 0) AS BIGINT) AS total_out, \
                    CAST(coalesce(sum(bytes_in), 0) AS BIGINT) AS total_in \
             FROM flows_all{} \
             GROUP BY key \
             ORDER BY total_out + total_in DESC, flow_count DESC, key \
             LIMIT ?",
            filter.where_sql()
        ))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), |row| {
                Ok(StatRow {
                    key: row.get(0)?,
                    flows: row.get::<_, i64>(1)? as u64,
                    blocked: row.get::<_, i64>(2)? as u64,
                    bytes_out: row.get::<_, i64>(3)? as u64,
                    bytes_in: row.get::<_, i64>(4)? as u64,
                })
            })?
            .collect::<duckdb::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// 流量随时间的变化。只返回有数据的桶。
    pub fn query_timeline(&self, query: &TimelineQuery) -> Result<Vec<TimeBucket>> {
        if query.to <= query.from {
            return Ok(Vec::new());
        }
        // 桶太细时放宽到最多 2000 个桶。
        let span = query.to - query.from;
        let min_bucket = (span + 1999) / 2000;
        let bucket_ms = (query.bucket_secs.max(1) as i64 * 1000).max(min_bucket);

        let mut filter = Filter::default();
        filter.time_range(Some(query.from), Some(query.to));
        filter.app(&query.app);

        let mut values = vec![Value::BigInt(bucket_ms), Value::BigInt(bucket_ms)];
        values.extend(filter.values.iter().cloned());

        let conn = self.read.lock();
        let mut statement = conn.prepare(&format!(
            "SELECT (started_at // ?) * ? AS bucket, \
                    count(*), \
                    CAST(coalesce(sum(bytes_out), 0) AS BIGINT), \
                    CAST(coalesce(sum(bytes_in), 0) AS BIGINT) \
             FROM flows_all{} \
             GROUP BY bucket ORDER BY bucket",
            filter.where_sql()
        ))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), |row| {
                Ok(TimeBucket {
                    ts: row.get(0)?,
                    flows: row.get::<_, i64>(1)? as u64,
                    bytes_out: row.get::<_, i64>(2)? as u64,
                    bytes_in: row.get::<_, i64>(3)? as u64,
                })
            })?
            .collect::<duckdb::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// 把日序号小于 `before_day` 的记录按天导出为 Parquet 并从表里删除。
    /// 返回归档的天数。
    pub fn archive_flows_before(&self, before_day: i64) -> Result<u32> {
        // 归档期间读连接也锁住：提交和改名之间有一小段时间，这些行两边都看不到。
        let conn = self.write.lock();
        let _read = self.read.lock();
        let archive = self.archive_dir();

        let days: Vec<i64> = {
            let mut statement = conn.prepare(
                "SELECT DISTINCT started_at // ? FROM flows WHERE started_at < ? ORDER BY 1",
            )?;
            let days = statement
                .query_map(params![MS_PER_DAY, before_day * MS_PER_DAY], |row| {
                    row.get(0)
                })?
                .collect::<duckdb::Result<Vec<i64>>>()?;
            days
        };

        for &day in &days {
            let dir = day_dir(&archive, day);
            fs::create_dir_all(&dir)?;

            // 同一天可能分几次归档（例如迟到的记录），每次一个新文件。
            let mut sequence = 0;
            let target = loop {
                let candidate = dir.join(format!("flows-{sequence}.parquet"));
                if !candidate.exists() {
                    break candidate;
                }
                sequence += 1;
            };
            let pending = dir.join(format!("flows-{sequence}{PENDING_SUFFIX}"));

            let from = day * MS_PER_DAY;
            let to = from + MS_PER_DAY;
            let result = conn.execute_batch(&format!(
                "BEGIN; \
                 COPY (SELECT {COLUMNS} FROM flows \
                       WHERE started_at >= {from} AND started_at < {to} \
                       ORDER BY started_at, id) \
                   TO '{}' (FORMAT PARQUET, COMPRESSION ZSTD); \
                 DELETE FROM flows WHERE started_at >= {from} AND started_at < {to}; \
                 COMMIT;",
                sql_path(&pending)
            ));
            if let Err(error) = result {
                let _ = conn.execute_batch("ROLLBACK");
                let _ = fs::remove_file(&pending);
                return Err(error).with_context(|| format!("归档 {} 失败", day_name(day)));
            }
            fs::rename(&pending, &target)?;
        }

        if !days.is_empty() {
            refresh_view(&conn, &archive)?;
        }
        Ok(days.len() as u32)
    }

    /// 删除日序号小于 `before_day` 的归档。返回删除的天数。
    pub fn remove_archives_before(&self, before_day: i64) -> Result<u32> {
        let conn = self.write.lock();
        let _read = self.read.lock();
        let archive = self.archive_dir();

        let expired: Vec<i64> = archived_days(&archive)?
            .into_iter()
            .filter(|&day| day < before_day)
            .collect();
        if expired.is_empty() {
            return Ok(0);
        }

        // 先把目录挪出归档目录（视图的通配符就匹配不到了），重建视图，再真正删除。
        // 这样即使删除中途失败，视图也不会指向只剩一半的目录。
        let trash = trash_dir(&archive);
        fs::create_dir_all(&trash)?;
        for &day in &expired {
            let dir = day_dir(&archive, day);
            fs::rename(&dir, trash.join(dir.file_name().expect("归档目录有名字")))?;
        }
        refresh_view(&conn, &archive)?;
        fs::remove_dir_all(&trash)?;
        Ok(expired.len() as u32)
    }
}

/// 待删除的归档先挪到这里。它在归档目录的旁边而不是里面。
fn trash_dir(archive: &Path) -> PathBuf {
    archive.with_file_name("flows.deleting")
}

/// 清掉上次没删完的归档。
pub fn empty_trash(archive: &Path) {
    let trash = trash_dir(archive);
    if trash.exists() {
        if let Err(error) = fs::remove_dir_all(&trash) {
            tracing::warn!(%error, dir = %trash.display(), "清理待删除的归档失败");
        }
    }
}
