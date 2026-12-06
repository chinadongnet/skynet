//! 解析驱动通过 `IOCTL_GET_EVENTS` 返回的事件缓冲。
//!
//! 一个缓冲里是若干个首尾相接的事件，每个事件以 [`EventHeader`] 开头，
//! `size` 是含头在内的总长度（已对齐到 8）。

use std::net::SocketAddr;

use crate::{
    ip_from_bytes, read_pod, Endpoints, EventConnect, EventFlow, EventFlowData, EventFlowStats,
    EventHeader, EventLost, EventPendResolved, EVF_ORIG_DEST_VALID, EVT_CONNECT, EVT_FLOW_CLOSED,
    EVT_FLOW_DATA, EVT_FLOW_ESTABLISHED, EVT_FLOW_STATS, EVT_LOST, EVT_PEND_RESOLVED,
};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("事件缓冲在偏移 {offset} 处被截断")]
    Truncated { offset: usize },
    #[error("偏移 {offset} 处的事件长度 {size} 不合法")]
    BadSize { offset: usize, size: u32 },
    #[error("偏移 {offset} 处类型为 {event_type} 的事件比它的固定部分还短")]
    TooShort { offset: usize, event_type: u16 },
}

/// 一次连接尝试（授权层）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectEvent {
    pub timestamp: u64,
    pub flags: u16,
    /// `action` 为 `ACTION_PENDING` 时非 0。
    pub request_id: u64,
    pub process_id: u64,
    pub app_hash: u64,
    pub endpoints: Endpoints,
    /// 连接被重定向到本机代理时，重定向之前的目的地址。
    pub original_remote: Option<SocketAddr>,
    pub action: u8,
    /// 程序的 NT 设备路径，例如 `\device\harddiskvolume3\windows\system32\svchost.exe`。
    pub app_path: String,
}

impl ConnectEvent {
    /// 用于规则匹配和展示的远端地址：重定向过的连接取原始目的地址。
    pub fn effective_remote(&self) -> SocketAddr {
        self.original_remote.unwrap_or_else(|| self.endpoints.remote())
    }
}

/// 一条流建立。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEvent {
    pub timestamp: u64,
    pub flags: u16,
    pub flow_id: u64,
    pub process_id: u64,
    pub app_hash: u64,
    pub endpoints: Endpoints,
    pub app_path: String,
}

/// 驱动采集到的一段数据（流首部或 DNS 应答）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataEvent {
    pub timestamp: u64,
    pub flow_id: u64,
    pub offset: u32,
    pub direction: u8,
    pub kind: u8,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Connect(ConnectEvent),
    FlowEstablished(FlowEvent),
    FlowStats(EventFlowStats),
    FlowClosed(EventFlowStats),
    Data(DataEvent),
    PendResolved {
        timestamp: u64,
        request_id: u64,
        verdict: u8,
        reason: u8,
    },
    Lost {
        timestamp: u64,
        count: u64,
    },
    /// 协议版本更新后可能出现的未知事件，跳过即可。
    Unknown {
        event_type: u16,
    },
}

/// 遍历一个事件缓冲。遇到格式错误时返回一次 `Err` 然后结束。
pub struct EventIter<'a> {
    buffer: &'a [u8],
    offset: usize,
    failed: bool,
}

pub fn parse_events(buffer: &[u8]) -> EventIter<'_> {
    EventIter {
        buffer,
        offset: 0,
        failed: false,
    }
}

fn decode_path(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn parse_one(body: &[u8], header: &EventHeader, offset: usize) -> Result<Event, ParseError> {
    let too_short = || ParseError::TooShort {
        offset,
        event_type: header.r#type,
    };

    match header.r#type {
        EVT_CONNECT => {
            let raw: EventConnect = read_pod(body).ok_or_else(too_short)?;
            let fixed = size_of::<EventConnect>();
            let path = body
                .get(fixed..fixed + raw.app_path_bytes as usize)
                .ok_or_else(too_short)?;

            let original_remote = (header.flags & EVF_ORIG_DEST_VALID != 0).then(|| {
                SocketAddr::new(
                    ip_from_bytes(raw.endpoints.family, &raw.orig_remote_addr),
                    raw.orig_remote_port,
                )
            });

            Ok(Event::Connect(ConnectEvent {
                timestamp: header.timestamp,
                flags: header.flags,
                request_id: raw.request_id,
                process_id: raw.process_id,
                app_hash: raw.app_hash,
                endpoints: raw.endpoints,
                original_remote,
                action: raw.action,
                app_path: decode_path(path),
            }))
        }

        EVT_FLOW_ESTABLISHED => {
            let raw: EventFlow = read_pod(body).ok_or_else(too_short)?;
            let fixed = size_of::<EventFlow>();
            let path = body
                .get(fixed..fixed + raw.app_path_bytes as usize)
                .ok_or_else(too_short)?;

            Ok(Event::FlowEstablished(FlowEvent {
                timestamp: header.timestamp,
                flags: header.flags,
                flow_id: raw.flow_id,
                process_id: raw.process_id,
                app_hash: raw.app_hash,
                endpoints: raw.endpoints,
                app_path: decode_path(path),
            }))
        }

        EVT_FLOW_STATS => {
            let raw: EventFlowStats = read_pod(body).ok_or_else(too_short)?;
            Ok(Event::FlowStats(raw))
        }

        EVT_FLOW_CLOSED => {
            let raw: EventFlowStats = read_pod(body).ok_or_else(too_short)?;
            Ok(Event::FlowClosed(raw))
        }

        EVT_FLOW_DATA => {
            let raw: EventFlowData = read_pod(body).ok_or_else(too_short)?;
            let fixed = size_of::<EventFlowData>();
            let data = body
                .get(fixed..fixed + raw.data_bytes as usize)
                .ok_or_else(too_short)?;

            Ok(Event::Data(DataEvent {
                timestamp: header.timestamp,
                flow_id: raw.flow_id,
                offset: raw.offset,
                direction: raw.direction,
                kind: raw.kind,
                data: data.to_vec(),
            }))
        }

        EVT_PEND_RESOLVED => {
            let raw: EventPendResolved = read_pod(body).ok_or_else(too_short)?;
            Ok(Event::PendResolved {
                timestamp: header.timestamp,
                request_id: raw.request_id,
                verdict: raw.verdict,
                reason: raw.reason,
            })
        }

        EVT_LOST => {
            let raw: EventLost = read_pod(body).ok_or_else(too_short)?;
            Ok(Event::Lost {
                timestamp: header.timestamp,
                count: raw.lost_count,
            })
        }

        other => Ok(Event::Unknown { event_type: other }),
    }
}

impl Iterator for EventIter<'_> {
    type Item = Result<Event, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.offset >= self.buffer.len() {
            return None;
        }

        let offset = self.offset;
        let rest = &self.buffer[offset..];

        let Some(header) = read_pod::<EventHeader>(rest) else {
            self.failed = true;
            return Some(Err(ParseError::Truncated { offset }));
        };

        let size = header.size as usize;
        if size < size_of::<EventHeader>() || size % 8 != 0 {
            self.failed = true;
            return Some(Err(ParseError::BadSize {
                offset,
                size: header.size,
            }));
        }
        if size > rest.len() {
            self.failed = true;
            return Some(Err(ParseError::Truncated { offset }));
        }

        self.offset += size;

        let result = parse_one(&rest[..size], &header, offset);
        if result.is_err() {
            self.failed = true;
        }
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pod_bytes, ACTION_PENDING, DATA_DNS_RESPONSE, DIR_IN, DIR_OUT, EVF_REDIRECTED, FAMILY_V4,
        IPPROTO_TCP, RESOLVE_TIMEOUT, VERDICT_BLOCK,
    };

    /// 按驱动的方式把一个事件写进缓冲：固定部分 + 变长尾部，补零到 8 的倍数，
    /// 并回填头里的 size。
    fn push_event<T: crate::Pod>(buffer: &mut Vec<u8>, fixed: &T, tail: &[u8]) {
        let start = buffer.len();
        buffer.extend_from_slice(pod_bytes(fixed));
        buffer.extend_from_slice(tail);
        while (buffer.len() - start) % 8 != 0 {
            buffer.push(0);
        }
        let size = (buffer.len() - start) as u32;
        buffer[start..start + 4].copy_from_slice(&size.to_ne_bytes());
    }

    fn utf16_bytes(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn sample_endpoints() -> Endpoints {
        let mut endpoints = Endpoints {
            local_port: 50123,
            remote_port: 8443,
            family: FAMILY_V4,
            protocol: IPPROTO_TCP,
            direction: DIR_OUT,
            ..Default::default()
        };
        endpoints.local_addr[..4].copy_from_slice(&[192, 168, 1, 10]);
        endpoints.remote_addr[..4].copy_from_slice(&[127, 0, 0, 1]);
        endpoints
    }

    #[test]
    fn parses_a_mixed_buffer() {
        let path = r"\device\harddiskvolume3\program files\app\app.exe";
        let path_bytes = utf16_bytes(path);
        let mut buffer = Vec::new();

        let mut connect = EventConnect {
            header: EventHeader {
                r#type: EVT_CONNECT,
                flags: EVF_REDIRECTED | EVF_ORIG_DEST_VALID,
                timestamp: 1000,
                ..Default::default()
            },
            request_id: 7,
            process_id: 4321,
            app_hash: crate::hash_app_id(path),
            endpoints: sample_endpoints(),
            orig_remote_port: 443,
            action: ACTION_PENDING,
            app_path_bytes: path_bytes.len() as u16,
            ..Default::default()
        };
        connect.orig_remote_addr[..4].copy_from_slice(&[93, 184, 216, 34]);
        push_event(&mut buffer, &connect, &path_bytes);

        let stats = EventFlowStats {
            header: EventHeader {
                r#type: EVT_FLOW_CLOSED,
                timestamp: 2000,
                ..Default::default()
            },
            flow_id: 99,
            bytes_out: 1234,
            bytes_in: 5678,
            packets_out: 3,
            packets_in: 4,
        };
        push_event(&mut buffer, &stats, &[]);

        let data = EventFlowData {
            header: EventHeader {
                r#type: EVT_FLOW_DATA,
                timestamp: 3000,
                ..Default::default()
            },
            flow_id: 99,
            offset: 0,
            data_bytes: 5,
            direction: DIR_IN,
            kind: DATA_DNS_RESPONSE,
        };
        push_event(&mut buffer, &data, b"hello");

        let resolved = EventPendResolved {
            header: EventHeader {
                r#type: EVT_PEND_RESOLVED,
                timestamp: 4000,
                ..Default::default()
            },
            request_id: 7,
            verdict: VERDICT_BLOCK,
            reason: RESOLVE_TIMEOUT,
            ..Default::default()
        };
        push_event(&mut buffer, &resolved, &[]);

        let events: Vec<Event> = parse_events(&buffer).collect::<Result<_, _>>().unwrap();
        assert_eq!(events.len(), 4);

        let Event::Connect(parsed) = &events[0] else {
            panic!("第一个事件应当是 Connect: {:?}", events[0]);
        };
        assert_eq!(parsed.request_id, 7);
        assert_eq!(parsed.process_id, 4321);
        assert_eq!(parsed.app_path, path);
        assert_eq!(parsed.action, ACTION_PENDING);
        assert_eq!(parsed.endpoints.remote(), "127.0.0.1:8443".parse().unwrap());
        assert_eq!(parsed.original_remote, Some("93.184.216.34:443".parse().unwrap()));
        assert_eq!(parsed.effective_remote(), "93.184.216.34:443".parse().unwrap());

        assert_eq!(events[1], Event::FlowClosed(stats_with_size(stats)));

        let Event::Data(parsed) = &events[2] else {
            panic!("第三个事件应当是 Data: {:?}", events[2]);
        };
        assert_eq!(parsed.data, b"hello");
        assert_eq!(parsed.kind, DATA_DNS_RESPONSE);

        assert_eq!(
            events[3],
            Event::PendResolved {
                timestamp: 4000,
                request_id: 7,
                verdict: VERDICT_BLOCK,
                reason: RESOLVE_TIMEOUT,
            }
        );
    }

    /// push_event 回填了 size，这里构造出解析结果里应有的值。
    fn stats_with_size(mut stats: EventFlowStats) -> EventFlowStats {
        stats.header.size = size_of::<EventFlowStats>() as u32;
        stats
    }

    #[test]
    fn original_remote_absent_without_flag() {
        let mut buffer = Vec::new();
        let connect = EventConnect {
            header: EventHeader {
                r#type: EVT_CONNECT,
                ..Default::default()
            },
            endpoints: sample_endpoints(),
            orig_remote_port: 443,
            ..Default::default()
        };
        push_event(&mut buffer, &connect, &[]);

        let events: Vec<Event> = parse_events(&buffer).collect::<Result<_, _>>().unwrap();
        let Event::Connect(parsed) = &events[0] else {
            panic!("应当是 Connect");
        };
        assert_eq!(parsed.original_remote, None);
        assert_eq!(parsed.effective_remote(), "127.0.0.1:8443".parse().unwrap());
        assert_eq!(parsed.app_path, "");
    }

    #[test]
    fn unknown_event_types_are_skipped_not_fatal() {
        let mut buffer = Vec::new();
        let unknown = EventLost {
            header: EventHeader {
                r#type: 999,
                ..Default::default()
            },
            lost_count: 0,
        };
        push_event(&mut buffer, &unknown, &[]);
        let lost = EventLost {
            header: EventHeader {
                r#type: EVT_LOST,
                timestamp: 5,
                ..Default::default()
            },
            lost_count: 42,
        };
        push_event(&mut buffer, &lost, &[]);

        let events: Vec<Event> = parse_events(&buffer).collect::<Result<_, _>>().unwrap();
        assert_eq!(
            events,
            vec![
                Event::Unknown { event_type: 999 },
                Event::Lost {
                    timestamp: 5,
                    count: 42
                }
            ]
        );
    }

    #[test]
    fn rejects_truncated_and_malformed_buffers() {
        // 头都不完整
        let results: Vec<_> = parse_events(&[0u8; 7]).collect();
        assert_eq!(results, vec![Err(ParseError::Truncated { offset: 0 })]);

        // size 小于头的长度
        let header = EventHeader {
            size: 8,
            r#type: EVT_LOST,
            ..Default::default()
        };
        let results: Vec<_> = parse_events(pod_bytes(&header)).collect();
        assert_eq!(results, vec![Err(ParseError::BadSize { offset: 0, size: 8 })]);

        // size 超出缓冲
        let header = EventHeader {
            size: 64,
            r#type: EVT_LOST,
            ..Default::default()
        };
        let results: Vec<_> = parse_events(pod_bytes(&header)).collect();
        assert_eq!(results, vec![Err(ParseError::Truncated { offset: 0 })]);

        // 声明的路径长度超出事件本身
        let mut buffer = Vec::new();
        let connect = EventConnect {
            header: EventHeader {
                r#type: EVT_CONNECT,
                ..Default::default()
            },
            app_path_bytes: 200,
            ..Default::default()
        };
        push_event(&mut buffer, &connect, &[]);
        let results: Vec<_> = parse_events(&buffer).collect();
        assert_eq!(
            results,
            vec![Err(ParseError::TooShort {
                offset: 0,
                event_type: EVT_CONNECT
            })]
        );
    }

    #[test]
    fn empty_buffer_yields_nothing() {
        assert_eq!(parse_events(&[]).count(), 0);
    }
}
