//! 明文记录（解密代理捕获的 HTTP 请求/响应，以及非 HTTP 的明文字节流）。
//!
//! 元数据在数据库的 `http` 表里，正文在 [`crate::blobs`]，可检索文本在 [`crate::index`]。

use std::collections::HashSet;

use anyhow::Result;
use base64::Engine;
use duckdb::types::Value;
use duckdb::{params, params_from_iter, Row};
use skynet_ipc::{HttpBody, HttpDetail, HttpPage, HttpQuery, HttpSummary};

use crate::redact::redact_headers;
use crate::Store;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS http (
    id                  BIGINT NOT NULL,
    ts                  BIGINT NOT NULL,
    flow_id             BIGINT,
    pid                 BIGINT NOT NULL,
    app_path            VARCHAR NOT NULL,
    app_name            VARCHAR NOT NULL,
    protocol            VARCHAR NOT NULL,
    method              VARCHAR NOT NULL,
    host                VARCHAR NOT NULL,
    path                VARCHAR NOT NULL,
    status              BIGINT NOT NULL,
    content_type        VARCHAR,
    request_bytes       BIGINT NOT NULL,
    response_bytes      BIGINT NOT NULL,
    duration_ms         BIGINT NOT NULL,
    remote_ip           VARCHAR NOT NULL,
    remote_port         BIGINT NOT NULL,
    request_headers     VARCHAR NOT NULL,
    response_headers    VARCHAR NOT NULL,
    req_body_hash       VARCHAR,
    req_body_size       BIGINT NOT NULL,
    req_body_stored     BIGINT NOT NULL,
    req_body_truncated  BOOLEAN NOT NULL,
    resp_body_hash      VARCHAR,
    resp_body_size      BIGINT NOT NULL,
    resp_body_stored    BIGINT NOT NULL,
    resp_body_truncated BOOLEAN NOT NULL
);
";

const SUMMARY_COLUMNS: &str = "id, ts, pid, app_path, app_name, protocol, method, host, path, \
    status, content_type, request_bytes, response_bytes, duration_ms, remote_ip, remote_port";

/// 每个正文最多有这么多字节参与全文索引。
const INDEX_BODY_LIMIT: usize = 256 * 1024;

/// 捕获到的一段正文。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BodyCapture {
    /// 保存下来的内容（已按 Content-Encoding 解压，可能被截断）。
    pub data: Vec<u8>,
    /// 线路上的实际字节数。
    pub size: u64,
    /// `data` 因为超过大小上限而不完整。
    pub truncated: bool,
}

/// 要写入的一条明文记录。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpRecord {
    pub ts: i64,
    pub flow_id: Option<u64>,
    pub pid: u32,
    pub app_path: String,
    pub app_name: String,
    /// `http/1.1`、`h2` 或 `raw`。
    pub protocol: String,
    pub method: String,
    pub host: String,
    pub path: String,
    /// 没有收到响应时为 0。
    pub status: u16,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: Option<BodyCapture>,
    pub response_body: Option<BodyCapture>,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub duration_ms: u32,
    pub remote_ip: String,
    pub remote_port: u16,
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// 媒体类型（去掉 `; charset=...` 之类的参数）。优先取响应的。
fn content_type(record: &HttpRecord) -> Option<String> {
    header(&record.response_headers, "content-type")
        .or_else(|| header(&record.request_headers, "content-type"))
        .map(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|value| !value.is_empty())
}

/// 内容是文本时返回它。被截断的内容允许结尾有半个 UTF-8 字符。
fn as_text(data: &[u8]) -> Option<&str> {
    let text = match std::str::from_utf8(data) {
        Ok(text) => text,
        Err(error) if error.error_len().is_none() => {
            std::str::from_utf8(&data[..error.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    // 合法的 UTF-8 但带控制字符的，多半是二进制格式。
    let binary = text
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t' | '\u{000C}'));
    (!binary).then_some(text)
}

fn index_text(record: &HttpRecord) -> String {
    let mut text = format!("{} {} {}\n", record.method, record.host, record.path);
    for (name, value) in record
        .request_headers
        .iter()
        .chain(&record.response_headers)
    {
        text.push_str(name);
        text.push_str(": ");
        text.push_str(value);
        text.push('\n');
    }
    for body in [&record.request_body, &record.response_body]
        .into_iter()
        .flatten()
    {
        let slice = &body.data[..body.data.len().min(INDEX_BODY_LIMIT)];
        if let Some(body_text) = as_text(slice) {
            text.push_str(body_text);
            text.push('\n');
        }
    }
    text
}

fn index_text_from_detail(detail: &HttpDetail) -> String {
    let mut text = format!(
        "{} {} {}\n",
        detail.summary.method, detail.summary.host, detail.summary.path
    );
    for (name, value) in detail
        .request_headers
        .iter()
        .chain(&detail.response_headers)
    {
        text.push_str(name);
        text.push_str(": ");
        text.push_str(value);
        text.push('\n');
    }
    for body in [&detail.request_body, &detail.response_body]
        .into_iter()
        .flatten()
    {
        let bytes = if let Some(body_text) = &body.text {
            body_text.as_bytes().to_vec()
        } else if let Some(encoded) = &body.base64 {
            match base64::engine::general_purpose::STANDARD.decode(encoded) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            }
        } else {
            continue;
        };
        let slice = &bytes[..bytes.len().min(INDEX_BODY_LIMIT)];
        if let Some(body_text) = as_text(slice) {
            text.push_str(body_text);
            text.push('\n');
        }
    }
    text
}

fn summary_from_row(row: &Row<'_>) -> duckdb::Result<HttpSummary> {
    Ok(HttpSummary {
        id: row.get::<_, i64>(0)? as u64,
        ts: row.get(1)?,
        pid: row.get::<_, i64>(2)? as u32,
        app_path: row.get(3)?,
        app_name: row.get(4)?,
        protocol: row.get(5)?,
        method: row.get(6)?,
        host: row.get(7)?,
        path: row.get(8)?,
        status: row.get::<_, i64>(9)? as u16,
        content_type: row.get(10)?,
        request_bytes: row.get::<_, i64>(11)? as u64,
        response_bytes: row.get::<_, i64>(12)? as u64,
        duration_ms: row.get::<_, i64>(13)? as u32,
        remote_ip: row.get(14)?,
        remote_port: row.get::<_, i64>(15)? as u16,
    })
}

struct StoredBody {
    hash: Option<String>,
    size: u64,
    stored: u64,
    truncated: bool,
}

impl Store {
    fn store_body(&self, body: &Option<BodyCapture>) -> Result<StoredBody> {
        Ok(match body {
            Some(body) if !body.data.is_empty() => StoredBody {
                hash: Some(self.blobs.put(&body.data)?),
                size: body.size,
                stored: body.data.len() as u64,
                truncated: body.truncated,
            },
            Some(body) => StoredBody {
                hash: None,
                size: body.size,
                stored: 0,
                truncated: body.truncated,
            },
            None => StoredBody {
                hash: None,
                size: 0,
                stored: 0,
                truncated: false,
            },
        })
    }

    fn load_body(&self, body: StoredBody) -> Result<Option<HttpBody>> {
        if body.size == 0 && body.hash.is_none() {
            return Ok(None);
        }
        let data = match &body.hash {
            Some(hash) => self.blobs.get(hash)?,
            None => None,
        };
        let (text, base64) = match &data {
            Some(data) => match as_text(data) {
                Some(text) => (Some(text.to_owned()), None),
                None => (
                    None,
                    Some(base64::engine::general_purpose::STANDARD.encode(data)),
                ),
            },
            None => (None, None),
        };
        Ok(Some(HttpBody {
            size: body.size,
            stored: data.as_ref().map_or(0, |data| data.len() as u64),
            truncated: body.truncated,
            text,
            base64,
        }))
    }

    /// 批量写入明文记录，返回带编号的摘要（顺序与输入一致）。
    ///
    /// `redact` 为真时，敏感头的值在落盘和建索引之前就被替换掉，原值不会出现在任何文件里。
    /// 行写入并 `appender.flush` 成功后才提交全文索引，避免崩溃后留下无对应行的索引文档。
    pub fn insert_http(&self, records: Vec<HttpRecord>, redact: bool) -> Result<Vec<HttpSummary>> {
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let _guard = self.http_lock.lock();
        let conn = self.write.lock();
        let mut appender = conn.appender("http")?;
        let mut summaries = Vec::with_capacity(records.len());
        let mut pending_index = Vec::with_capacity(records.len());

        for mut record in records {
            if redact {
                redact_headers(&mut record.request_headers);
                redact_headers(&mut record.response_headers);
            }

            let id = self
                .next_http_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let request = self.store_body(&record.request_body)?;
            let response = self.store_body(&record.response_body)?;
            let content_type = content_type(&record);
            let text = index_text(&record);

            appender.append_row(params![
                id as i64,
                record.ts,
                record.flow_id.map(|id| id as i64),
                record.pid as i64,
                record.app_path,
                record.app_name,
                record.protocol,
                record.method,
                record.host,
                record.path,
                record.status as i64,
                content_type,
                record.request_bytes as i64,
                record.response_bytes as i64,
                record.duration_ms as i64,
                record.remote_ip,
                record.remote_port as i64,
                serde_json::to_string(&record.request_headers)?,
                serde_json::to_string(&record.response_headers)?,
                request.hash,
                request.size as i64,
                request.stored as i64,
                request.truncated,
                response.hash,
                response.size as i64,
                response.stored as i64,
                response.truncated,
            ])?;

            pending_index.push((id, text));

            summaries.push(HttpSummary {
                id,
                ts: record.ts,
                pid: record.pid,
                app_path: record.app_path,
                app_name: record.app_name,
                protocol: record.protocol,
                method: record.method,
                host: record.host,
                path: record.path,
                status: record.status,
                content_type,
                request_bytes: record.request_bytes,
                response_bytes: record.response_bytes,
                duration_ms: record.duration_ms,
                remote_ip: record.remote_ip,
                remote_port: record.remote_port,
            });
        }
        appender.flush()?;
        // 数据库行已经持久：现在才把文档交给索引，并立刻提交，避免定时 flush 抢跑。
        for (id, text) in &pending_index {
            self.index.add(*id, text)?;
        }
        self.index.commit()?;
        Ok(summaries)
    }

    /// 明文记录列表，新的在前。
    pub fn query_http(&self, query: &HttpQuery) -> Result<HttpPage> {
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<Value> = Vec::new();

        // 只读连接独占临时表。事务同时固定 count 和分页所看到的数据；
        // 查询结束（包括异常返回）时回滚临时表，不在用户库保留搜索结果。
        let mut reader = self.read.lock();
        let conn = reader.transaction()?;
        if let Some(text) = query.text.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
            conn.execute_batch("CREATE TEMP TABLE text_matches (id BIGINT NOT NULL)")?;
            let mut appender = conn.appender_to_catalog_and_db("text_matches", "temp", "main")?;
            self.index.visit_matches(text, |id| {
                appender.append_row([i64::try_from(id)?])?;
                Ok(())
            })?;
            appender.flush()?;
            clauses.push("id IN (SELECT id FROM text_matches)".into());
        }
        if let Some(from) = query.from {
            clauses.push("ts >= ?".into());
            values.push(Value::BigInt(from));
        }
        if let Some(to) = query.to {
            clauses.push("ts < ?".into());
            values.push(Value::BigInt(to));
        }
        let mut contains = |column: &str, text: &Option<String>| {
            if let Some(text) = text.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
                clauses.push(format!("contains(lower({column}), lower(?))"));
                values.push(Value::Text(text.to_owned()));
            }
        };
        contains("app_path", &query.app);
        contains("host", &query.host);
        if let Some(method) = query.method.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
            clauses.push("upper(method) = upper(?)".into());
            values.push(Value::Text(method.to_owned()));
        }
        if let Some(status) = query.status {
            clauses.push("status = ?".into());
            values.push(Value::BigInt(status as i64));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };

        let total: i64 = conn.query_row(
            &format!("SELECT count(*) FROM http{where_sql}"),
            params_from_iter(values.iter()),
            |row| row.get(0),
        )?;

        values.push(Value::BigInt(query.limit.clamp(1, 5000) as i64));
        values.push(Value::BigInt(query.offset as i64));
        let mut statement = conn.prepare(&format!(
            "SELECT {SUMMARY_COLUMNS} FROM http{where_sql} \
             ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
        ))?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), summary_from_row)?
            .collect::<duckdb::Result<Vec<_>>>()?;

        Ok(HttpPage {
            total: total as u64,
            rows,
        })
    }

    /// 一条明文记录的完整内容。记录不存在（或已被清理）时返回 `None`。
    pub fn get_http(&self, id: u64) -> Result<Option<HttpDetail>> {
        let row = {
            let conn = self.read.lock();
            let mut statement = conn.prepare(&format!(
                "SELECT {SUMMARY_COLUMNS}, request_headers, response_headers, \
                        req_body_hash, req_body_size, req_body_stored, req_body_truncated, \
                        resp_body_hash, resp_body_size, resp_body_stored, resp_body_truncated \
                 FROM http WHERE id = ?"
            ))?;
            let mut rows = statement.query_map(params![id as i64], |row| {
                let body = |base: usize| -> duckdb::Result<StoredBody> {
                    Ok(StoredBody {
                        hash: row.get(base)?,
                        size: row.get::<_, i64>(base + 1)? as u64,
                        stored: row.get::<_, i64>(base + 2)? as u64,
                        truncated: row.get(base + 3)?,
                    })
                };
                Ok((
                    summary_from_row(row)?,
                    row.get::<_, String>(16)?,
                    row.get::<_, String>(17)?,
                    body(18)?,
                    body(22)?,
                ))
            })?;
            match rows.next() {
                Some(row) => row?,
                None => return Ok(None),
            }
        };

        let (summary, request_headers, response_headers, request_body, response_body) = row;
        Ok(Some(HttpDetail {
            summary,
            request_headers: serde_json::from_str(&request_headers).unwrap_or_default(),
            response_headers: serde_json::from_str(&response_headers).unwrap_or_default(),
            request_body: self.load_body(request_body)?,
            response_body: self.load_body(response_body)?,
        }))
    }

    /// 打开存储时：把 DuckDB 里已有、全文索引还没提交的记录补进索引。
    pub(crate) fn reconcile_http_index(&self) -> Result<()> {
        let _guard = self.http_lock.lock();
        let db_ids: HashSet<u64> = {
            let conn = self.read.lock();
            let mut statement = conn.prepare("SELECT id FROM http")?;
            let rows = statement.query_map([], |row| Ok(row.get::<_, i64>(0)? as u64))?;
            rows.collect::<duckdb::Result<HashSet<_>>>()?
        };
        let index_ids: HashSet<u64> = self.index.all_ids()?.into_iter().collect();

        let missing: Vec<u64> = db_ids.difference(&index_ids).copied().collect();
        if !missing.is_empty() {
            tracing::warn!(count = missing.len(), "全文索引落后于明文记录，正在补建");
            for id in missing {
                if let Some(detail) = self.get_http(id)? {
                    self.index.add(id, &index_text_from_detail(&detail))?;
                }
            }
        }

        let orphans: Vec<u64> = index_ids.difference(&db_ids).copied().collect();
        if !orphans.is_empty() {
            tracing::warn!(count = orphans.len(), "清除全文索引中已无对应明文记录的文档");
            self.index.delete(&orphans);
        }

        self.index.commit()?;
        Ok(())
    }

    fn delete_http_where(&self, predicate: &str, value: i64) -> Result<u64> {
        let _guard = self.http_lock.lock();
        let conn = self.write.lock();
        let ids: Vec<u64> = {
            let mut statement = conn.prepare(&format!("SELECT id FROM http WHERE {predicate}"))?;
            let ids = statement
                .query_map(params![value], |row| row.get::<_, i64>(0))?
                .map(|id| id.map(|id| id as u64))
                .collect::<duckdb::Result<Vec<_>>>()?;
            ids
        };
        if ids.is_empty() {
            return Ok(0);
        }
        conn.execute(
            &format!("DELETE FROM http WHERE {predicate}"),
            params![value],
        )?;
        self.index.delete(&ids);
        Ok(ids.len() as u64)
    }

    /// 删除早于 `cutoff_ms` 的明文记录。正文文件由 [`Store::collect_garbage_blobs`] 清理。
    pub fn delete_http_before(&self, cutoff_ms: i64) -> Result<u64> {
        self.delete_http_where("ts < ?", cutoff_ms)
    }

    /// 删除最旧的大约十分之一明文记录（至少 1 条）。用于容量超限时腾空间：
    /// 调用方反复调用，直到占用回到上限以内。
    pub(crate) fn delete_oldest_http_fraction(&self) -> Result<u64> {
        let cutoff: Option<i64> = {
            let conn = self.read.lock();
            let count: i64 = conn.query_row("SELECT count(*) FROM http", [], |row| row.get(0))?;
            if count == 0 {
                return Ok(0);
            }
            let batch = (count / 10).max(1);
            conn.query_row(
                "SELECT ts FROM http ORDER BY ts, id LIMIT 1 OFFSET ?",
                params![batch - 1],
                |row| row.get(0),
            )?
        };
        match cutoff {
            Some(cutoff) => self.delete_http_where("ts <= ?", cutoff),
            None => Ok(0),
        }
    }

    /// 删除不再被任何记录引用的正文文件。返回删除的个数。
    pub fn collect_garbage_blobs(&self) -> Result<u64> {
        let _guard = self.http_lock.lock();
        let referenced: HashSet<String> = {
            let conn = self.read.lock();
            let mut statement = conn.prepare(
                "SELECT req_body_hash FROM http WHERE req_body_hash IS NOT NULL \
                 UNION \
                 SELECT resp_body_hash FROM http WHERE resp_body_hash IS NOT NULL",
            )?;
            let hashes = statement
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<duckdb::Result<HashSet<_>>>()?;
            hashes
        };
        self.blobs.retain(&referenced)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_detection() {
        assert_eq!(as_text(b"hello\r\n\tworld"), Some("hello\r\n\tworld"));
        assert_eq!(as_text("中文".as_bytes()), Some("中文"));
        // 截断在多字节字符中间：保留完整的部分。
        let cut = &"中文".as_bytes()[..4];
        assert_eq!(as_text(cut), Some("中"));
        // 中间有非法字节：不是文本。
        assert_eq!(as_text(b"ab\xffcd"), None);
        // 合法 UTF-8 但含 NUL：按二进制处理。
        assert_eq!(as_text(b"PK\x03\x04\x00\x00"), None);
        assert_eq!(as_text(b""), Some(""));
    }

    #[test]
    fn content_type_prefers_response_and_drops_parameters() {
        let mut record = HttpRecord {
            request_headers: vec![("Content-Type".into(), "application/json".into())],
            ..Default::default()
        };
        assert_eq!(content_type(&record).as_deref(), Some("application/json"));
        record.response_headers = vec![("content-type".into(), "Text/HTML; charset=utf-8".into())];
        assert_eq!(content_type(&record).as_deref(), Some("text/html"));
        record.request_headers.clear();
        record.response_headers.clear();
        assert_eq!(content_type(&record), None);
    }
}
