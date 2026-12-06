//! 一条明文连接上的协议识别与记录：HTTP/2、HTTP/1.x，或者原样记下开头的字节。

use crate::capture::{BodyBuffer, Exchange};
use crate::h2::{H2, PREFACE};
use crate::http1::{looks_like_http1, Http1};

enum State {
    /// 还没看出是什么协议，先把两个方向的数据攒着。
    Undecided { client: Vec<u8>, server: Vec<u8> },
    Http1(Http1),
    H2(H2),
    Raw(Raw),
}

/// 不认识的协议：两个方向各记下开头的一段。
struct Raw {
    started_at_ms: Option<i64>,
    client: BodyBuffer,
    server: BodyBuffer,
}

impl Raw {
    fn new(limit: usize) -> Raw {
        Raw {
            started_at_ms: None,
            client: BodyBuffer::new(limit),
            server: BodyBuffer::new(limit),
        }
    }

    fn finish(self, now_ms: i64) -> Option<Exchange> {
        let started_at_ms = self.started_at_ms?;
        let request_bytes = self.client.size();
        let response_bytes = self.server.size();
        Some(Exchange {
            started_at_ms,
            duration_ms: (now_ms - started_at_ms).clamp(0, u32::MAX as i64) as u32,
            protocol: "raw",
            request_body: self.client.finish(None),
            response_body: self.server.finish(None),
            request_bytes,
            response_bytes,
            ..Default::default()
        })
    }
}

pub struct Inspector {
    limit: usize,
    state: State,
    finished: Vec<Exchange>,
}

impl Inspector {
    /// `alpn` 是 TLS 握手协商出的应用层协议（没有协商或不是 TLS 时为 `None`）。
    /// `body_limit` 是每个正文最多保存的字节数。
    pub fn new(alpn: Option<&[u8]>, body_limit: usize) -> Inspector {
        let state = match alpn {
            Some(b"h2") => State::H2(H2::new(body_limit)),
            _ => State::Undecided {
                client: Vec::new(),
                server: Vec::new(),
            },
        };
        Inspector {
            limit: body_limit,
            state,
            finished: Vec::new(),
        }
    }

    /// 根据攒下的数据决定协议。`None` 表示还要再等等。
    fn decide(client: &[u8], server: &[u8]) -> Option<&'static str> {
        if client.is_empty() {
            // 服务器先开口的协议（SMTP、MySQL 之类）不是 HTTP。
            return (!server.is_empty()).then_some("raw");
        }
        let common = client.len().min(PREFACE.len());
        if client[..common] == PREFACE[..common] {
            return (client.len() >= PREFACE.len()).then_some("h2");
        }
        looks_like_http1(client).map(|yes| if yes { "http1" } else { "raw" })
    }

    fn settle(&mut self, now_ms: i64) {
        let State::Undecided { client, server } = &mut self.state else {
            return;
        };
        let Some(protocol) = Self::decide(client, server) else {
            return;
        };
        let client = std::mem::take(client);
        let server = std::mem::take(server);
        self.state = match protocol {
            "h2" => State::H2(H2::new(self.limit)),
            "http1" => State::Http1(Http1::new(self.limit)),
            _ => State::Raw(Raw::new(self.limit)),
        };
        // 把攒下的数据补喂给选定的解析器。
        if !client.is_empty() {
            self.client_data(&client, now_ms);
        }
        if !server.is_empty() {
            self.server_data(&server, now_ms);
        }
    }

    pub fn client_data(&mut self, data: &[u8], now_ms: i64) {
        match &mut self.state {
            State::Undecided { client, .. } => {
                client.extend_from_slice(data);
                self.settle(now_ms);
            }
            State::Http1(parser) => parser.client_data(data, now_ms),
            State::H2(parser) => parser.client_data(data, now_ms),
            State::Raw(raw) => {
                raw.started_at_ms.get_or_insert(now_ms);
                raw.client.push(data);
            }
        }
    }

    pub fn server_data(&mut self, data: &[u8], now_ms: i64) {
        match &mut self.state {
            State::Undecided { server, .. } => {
                server.extend_from_slice(data);
                self.settle(now_ms);
            }
            State::Http1(parser) => parser.server_data(data, now_ms),
            State::H2(parser) => parser.server_data(data, now_ms),
            State::Raw(raw) => {
                raw.started_at_ms.get_or_insert(now_ms);
                raw.server.push(data);
            }
        }
    }

    /// 取走已经完成的记录。
    pub fn take(&mut self) -> Vec<Exchange> {
        match &mut self.state {
            State::Http1(parser) => self.finished.extend(parser.take()),
            State::H2(parser) => self.finished.extend(parser.take()),
            State::Undecided { .. } | State::Raw(_) => {}
        }
        std::mem::take(&mut self.finished)
    }

    /// 连接结束，返回所有剩下的记录。
    pub fn finish(mut self, now_ms: i64) -> Vec<Exchange> {
        // 到结束都没判断出协议（数据太少）：按原始字节记录。
        if let State::Undecided { client, server } = &mut self.state {
            let mut raw = Raw::new(self.limit);
            if !client.is_empty() || !server.is_empty() {
                raw.started_at_ms = Some(now_ms);
            }
            raw.client.push(client);
            raw.server.push(server);
            self.state = State::Raw(raw);
        }
        let mut out = std::mem::take(&mut self.finished);
        match self.state {
            State::Http1(mut parser) => {
                parser.finish(now_ms);
                out.extend(parser.take());
            }
            State::H2(mut parser) => {
                parser.finish(now_ms);
                out.extend(parser.take());
            }
            State::Raw(raw) => out.extend(raw.finish(now_ms)),
            State::Undecided { .. } => unreachable!("上面已经转成 Raw"),
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http1_is_detected_from_the_first_bytes() {
        let mut inspector = Inspector::new(None, 1 << 20);
        // 一个字节一个字节地来。
        for (index, byte) in b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n".iter().enumerate() {
            inspector.client_data(&[*byte], index as i64);
        }
        inspector.server_data(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 100);
        let exchanges = inspector.take();
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].protocol, "http/1.1");
        assert_eq!(exchanges[0].path, "/x");
        assert!(inspector.finish(200).is_empty());
    }

    #[test]
    fn h2_by_alpn_and_by_prior_knowledge() {
        // ALPN 说是 h2：服务器先发 SETTINGS 也没问题。
        let mut inspector = Inspector::new(Some(b"h2"), 1 << 20);
        inspector.server_data(&[0, 0, 0, 4, 0, 0, 0, 0, 0], 0);
        inspector.client_data(PREFACE, 1);
        assert!(inspector.take().is_empty());
        assert!(inspector.finish(2).is_empty());

        // 没有 ALPN，但客户端发了 h2 的连接前言（明文 h2c）。
        let mut inspector = Inspector::new(None, 1 << 20);
        inspector.client_data(&PREFACE[..10], 0);
        inspector.client_data(&PREFACE[10..], 1);
        assert!(matches!(inspector.state, State::H2(_)));
    }

    #[test]
    fn unknown_protocols_are_recorded_raw() {
        let mut inspector = Inspector::new(Some(b"mqtt"), 8);
        inspector.client_data(b"\x10\x0c\x00\x04MQTT\x04\x02", 10);
        inspector.server_data(b"\x20\x02\x00\x00", 20);
        inspector.client_data(b"more client bytes", 30);
        assert!(inspector.take().is_empty(), "原始记录在连接结束时才产生");
        let exchanges = inspector.finish(50);
        assert_eq!(exchanges.len(), 1);
        let one = &exchanges[0];
        assert_eq!(one.protocol, "raw");
        assert_eq!(one.started_at_ms, 10);
        assert_eq!(one.duration_ms, 40);
        let request = one.request_body.as_ref().unwrap();
        assert_eq!(request.data, b"\x10\x0c\x00\x04MQTT");
        assert_eq!(request.size, 27);
        assert!(request.truncated);
        assert_eq!(one.response_body.as_ref().unwrap().data, b"\x20\x02\x00\x00");
        assert_eq!(one.request_bytes, 27);
        assert_eq!(one.response_bytes, 4);
    }

    #[test]
    fn server_speaks_first_means_raw() {
        let mut inspector = Inspector::new(None, 100);
        inspector.server_data(b"220 mail.example.com ESMTP\r\n", 5);
        inspector.client_data(b"EHLO client\r\n", 6);
        let exchanges = inspector.finish(7);
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].protocol, "raw");
        assert_eq!(
            exchanges[0].response_body.as_ref().unwrap().data,
            b"220 mail.example.com ESMTP\r\n"
        );
        assert_eq!(exchanges[0].request_body.as_ref().unwrap().data, b"EHLO client\r\n");
    }

    #[test]
    fn nothing_recorded_for_an_empty_connection() {
        assert!(Inspector::new(None, 100).finish(1).is_empty());
        // 只有两三个字节、判断不出协议的连接：按原始字节记录。
        let mut inspector = Inspector::new(None, 100);
        inspector.client_data(b"GE", 3);
        let exchanges = inspector.finish(9);
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].protocol, "raw");
        assert_eq!(exchanges[0].request_body.as_ref().unwrap().data, b"GE");
    }
}
