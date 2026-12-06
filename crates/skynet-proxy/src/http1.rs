//! HTTP/1.x 的被动解析。
//!
//! 代理把两个方向的明文原样转发，同时各抄一份喂给这里。解析器只观察，
//! 不改动也不阻塞流量；遇到看不懂的内容就停止解析（[`Http1::is_opaque`]），
//! 连接本身不受影响。

use std::collections::VecDeque;

use crate::capture::{header, Body, BodyBuffer, Exchange};

/// 请求头或响应头的长度上限。
const MAX_HEAD_BYTES: usize = 256 * 1024;
/// 分块编码里一行（块大小行、尾部头）的长度上限。
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 256;
/// 管线化时最多同时记住这么多个等待响应的请求。
const MAX_PENDING: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    None,
    Length(u64),
    Chunked,
    UntilClose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    /// 正在读块大小那一行。
    Size,
    Data(u64),
    /// 块数据后面的 CRLF。
    DataEnd,
    /// 最后一个块之后的尾部头，直到空行。
    Trailers,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Head,
    /// 头已经交给调用方，等它决定正文的形式。
    Decide,
    Length(u64),
    Chunked(Chunk),
    UntilClose,
}

enum Event {
    Head(Vec<u8>),
    End,
}

struct Malformed;

/// 一个方向上的消息切分：头 → 正文 → 头 → ……
struct Half {
    phase: Phase,
    /// 头，或分块编码里正在读的一行。
    buf: Vec<u8>,
    body: BodyBuffer,
    /// 当前消息在线路上的字节数。
    wire: u64,
    limit: usize,
}

impl Half {
    fn new(limit: usize) -> Half {
        Half {
            phase: Phase::Head,
            buf: Vec::new(),
            body: BodyBuffer::new(limit),
            wire: 0,
            limit,
        }
    }

    fn begin_body(&mut self, kind: BodyKind) {
        debug_assert_eq!(self.phase, Phase::Decide);
        self.phase = match kind {
            BodyKind::None | BodyKind::Length(0) => Phase::Length(0),
            BodyKind::Length(length) => Phase::Length(length),
            BodyKind::Chunked => Phase::Chunked(Chunk::Size),
            BodyKind::UntilClose => Phase::UntilClose,
        };
    }

    /// 取走当前消息的正文和线路字节数，为下一条消息做准备。
    fn take_message(&mut self) -> (BodyBuffer, u64) {
        let body = std::mem::replace(&mut self.body, BodyBuffer::new(self.limit));
        (body, std::mem::take(&mut self.wire))
    }

    /// 读一行（到 `\n` 为止）进 `buf`。读完整返回 true。
    fn read_line(&mut self, input: &mut &[u8]) -> Result<bool, Malformed> {
        match input.iter().position(|&byte| byte == b'\n') {
            Some(index) => {
                self.buf.extend_from_slice(&input[..=index]);
                self.wire += index as u64 + 1;
                *input = &input[index + 1..];
                Ok(true)
            }
            None => {
                self.buf.extend_from_slice(input);
                self.wire += input.len() as u64;
                *input = &[];
                if self.buf.len() > MAX_LINE_BYTES {
                    return Err(Malformed);
                }
                Ok(false)
            }
        }
    }

    /// 消耗输入直到产生一个事件，或输入用完。
    fn step(&mut self, input: &mut &[u8]) -> Result<Option<Event>, Malformed> {
        loop {
            match self.phase {
                Phase::Head => {
                    // 消息之间多余的空行是允许的。
                    if self.buf.is_empty() {
                        while let [b'\r' | b'\n', rest @ ..] = *input {
                            *input = rest;
                        }
                    }
                    if input.is_empty() {
                        return Ok(None);
                    }
                    // 结束标记可能跨在上一次和这一次的数据之间，所以从已有内容的末尾往回一点开始找。
                    let old = self.buf.len();
                    self.buf.extend_from_slice(input);
                    let from = old.saturating_sub(3);
                    match find(&self.buf[from..], b"\r\n\r\n") {
                        Some(index) => {
                            let end = from + index + 4;
                            let consumed = end - old;
                            self.buf.truncate(end);
                            *input = &input[consumed..];
                            self.wire += end as u64;
                            self.phase = Phase::Decide;
                            return Ok(Some(Event::Head(std::mem::take(&mut self.buf))));
                        }
                        None => {
                            *input = &[];
                            if self.buf.len() > MAX_HEAD_BYTES {
                                return Err(Malformed);
                            }
                            return Ok(None);
                        }
                    }
                }
                Phase::Decide => unreachable!("调用方必须先调用 begin_body"),
                Phase::Length(0) => {
                    self.phase = Phase::Head;
                    return Ok(Some(Event::End));
                }
                Phase::Length(remaining) => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    let take = (remaining.min(input.len() as u64)) as usize;
                    self.body.push(&input[..take]);
                    self.wire += take as u64;
                    *input = &input[take..];
                    self.phase = Phase::Length(remaining - take as u64);
                }
                Phase::Chunked(Chunk::Size) => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    if !self.read_line(input)? {
                        return Ok(None);
                    }
                    let line = std::mem::take(&mut self.buf);
                    let text = std::str::from_utf8(&line).map_err(|_| Malformed)?;
                    // 块大小后面可以跟 `;扩展`。
                    let digits = text.split(';').next().unwrap_or("").trim();
                    let size = u64::from_str_radix(digits, 16).map_err(|_| Malformed)?;
                    self.phase = Phase::Chunked(if size == 0 {
                        Chunk::Trailers
                    } else {
                        Chunk::Data(size)
                    });
                }
                Phase::Chunked(Chunk::Data(0)) => {
                    self.phase = Phase::Chunked(Chunk::DataEnd);
                }
                Phase::Chunked(Chunk::Data(remaining)) => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    let take = (remaining.min(input.len() as u64)) as usize;
                    self.body.push(&input[..take]);
                    self.wire += take as u64;
                    *input = &input[take..];
                    self.phase = Phase::Chunked(Chunk::Data(remaining - take as u64));
                }
                Phase::Chunked(Chunk::DataEnd) => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    if !self.read_line(input)? {
                        return Ok(None);
                    }
                    let line = std::mem::take(&mut self.buf);
                    if !line.iter().all(|byte| matches!(byte, b'\r' | b'\n')) {
                        return Err(Malformed);
                    }
                    self.phase = Phase::Chunked(Chunk::Size);
                }
                Phase::Chunked(Chunk::Trailers) => {
                    if input.is_empty() {
                        return Ok(None);
                    }
                    if !self.read_line(input)? {
                        return Ok(None);
                    }
                    let line = std::mem::take(&mut self.buf);
                    if line.iter().all(|byte| matches!(byte, b'\r' | b'\n')) {
                        self.phase = Phase::Head;
                        return Ok(Some(Event::End));
                    }
                }
                Phase::UntilClose => {
                    self.body.push(input);
                    self.wire += input.len() as u64;
                    *input = &[];
                    return Ok(None);
                }
            }
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn collect_headers(headers: &[httparse::Header<'_>]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|header| {
            (
                header.name.to_owned(),
                String::from_utf8_lossy(header.value).trim().to_owned(),
            )
        })
        .collect()
}

fn is_chunked(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
        .any(|(_, value)| {
            value
                .rsplit(',')
                .next()
                .is_some_and(|last| last.trim().eq_ignore_ascii_case("chunked"))
        })
}

fn content_length(headers: &[(String, String)]) -> Option<u64> {
    header(headers, "content-length")?.trim().parse().ok()
}

/// 已经看到请求头、还没有配上响应的请求。
struct Pending {
    started_at_ms: i64,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Body>,
    wire: u64,
    /// 请求的正文已经收完。
    complete: bool,
}

struct ResponseHead {
    status: u16,
    headers: Vec<(String, String)>,
    /// 1xx 临时响应：不和请求配对，读完就丢。
    interim: bool,
    /// 这个响应之后连接不再是 HTTP（101 或 CONNECT 成功）。
    switches_protocol: bool,
}

pub struct Http1 {
    request: Half,
    response: Half,
    pending: VecDeque<Pending>,
    response_head: Option<ResponseHead>,
    out: Vec<Exchange>,
    opaque: bool,
}

impl Http1 {
    /// `body_limit` 是每个正文最多保存的字节数。
    pub fn new(body_limit: usize) -> Http1 {
        Http1 {
            request: Half::new(body_limit),
            response: Half::new(body_limit),
            pending: VecDeque::new(),
            response_head: None,
            out: Vec::new(),
            opaque: false,
        }
    }

    /// 解析器已经放弃（内容不是合法的 HTTP/1，或连接升级成了别的协议）。
    pub fn is_opaque(&self) -> bool {
        self.opaque
    }

    /// 取走已经完成的记录。
    pub fn take(&mut self) -> Vec<Exchange> {
        std::mem::take(&mut self.out)
    }

    /// 客户端发往服务器的数据。
    pub fn client_data(&mut self, mut data: &[u8], now_ms: i64) {
        while !self.opaque {
            match self.request.step(&mut data) {
                Ok(Some(Event::Head(head))) => {
                    if self.on_request_head(&head, now_ms).is_none() {
                        self.opaque = true;
                    }
                }
                Ok(Some(Event::End)) => self.on_request_end(),
                Ok(None) => break,
                Err(Malformed) => self.opaque = true,
            }
        }
    }

    /// 服务器发往客户端的数据。
    pub fn server_data(&mut self, mut data: &[u8], now_ms: i64) {
        while !self.opaque {
            match self.response.step(&mut data) {
                Ok(Some(Event::Head(head))) => {
                    if self.on_response_head(&head).is_none() {
                        self.opaque = true;
                    }
                }
                Ok(Some(Event::End)) => self.on_response_end(now_ms, false),
                Ok(None) => break,
                Err(Malformed) => self.opaque = true,
            }
        }
    }

    /// 连接结束。把进行到一半的请求和响应也记下来。
    pub fn finish(&mut self, now_ms: i64) {
        if self.opaque {
            return;
        }
        self.opaque = true;

        // 正在接收的请求正文：没收完。
        if let Some(last) = self.pending.back_mut() {
            if !last.complete {
                let (mut body, wire) = self.request.take_message();
                body.mark_incomplete();
                last.wire = wire;
                last.body = body.finish(header(&last.headers, "content-encoding"));
                last.complete = true;
            }
        }

        // 正在接收的响应：靠关闭连接来结束的正文算完整，其余算被截断。
        if self.response_head.as_ref().is_some_and(|head| !head.interim) {
            let complete = self.response.phase == Phase::UntilClose;
            self.on_response_end(now_ms, !complete);
        }

        // 剩下的请求都没有等到响应。
        while let Some(pending) = self.pending.pop_front() {
            self.out.push(exchange(pending, None, now_ms));
        }
    }

    fn on_request_head(&mut self, head: &[u8], now_ms: i64) -> Option<()> {
        let mut storage = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut parsed = httparse::Request::new(&mut storage);
        if !parsed.parse(head).ok()?.is_complete() {
            return None;
        }
        let headers = collect_headers(parsed.headers);
        let kind = if is_chunked(&headers) {
            BodyKind::Chunked
        } else {
            BodyKind::Length(content_length(&headers).unwrap_or(0))
        };

        if self.pending.len() >= MAX_PENDING {
            return None;
        }
        self.pending.push_back(Pending {
            started_at_ms: now_ms,
            method: parsed.method?.to_owned(),
            path: parsed.path?.to_owned(),
            headers,
            body: None,
            wire: 0,
            complete: false,
        });
        self.request.begin_body(kind);
        Some(())
    }

    fn on_request_end(&mut self) {
        let (body, wire) = self.request.take_message();
        // 正在接收的请求一定是队尾那个；如果它的响应提前到了（已出队），这份正文就没处放了。
        if let Some(last) = self.pending.back_mut() {
            if !last.complete {
                last.complete = true;
                last.wire = wire;
                last.body = body.finish(header(&last.headers, "content-encoding"));
            }
        }
    }

    fn on_response_head(&mut self, head: &[u8]) -> Option<()> {
        let mut storage = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut parsed = httparse::Response::new(&mut storage);
        if !parsed.parse(head).ok()?.is_complete() {
            return None;
        }
        let status = parsed.code?;
        let headers = collect_headers(parsed.headers);

        // 响应必须对应一个请求。
        let request = self.pending.front()?;
        let is_head = request.method.eq_ignore_ascii_case("HEAD");
        let is_connect = request.method.eq_ignore_ascii_case("CONNECT");

        let interim = (100..200).contains(&status) && status != 101;
        let switches_protocol = status == 101 || (is_connect && (200..300).contains(&status));

        let kind = if interim || switches_protocol || is_head || status == 204 || status == 304 {
            BodyKind::None
        } else if is_chunked(&headers) {
            BodyKind::Chunked
        } else if let Some(length) = content_length(&headers) {
            BodyKind::Length(length)
        } else {
            BodyKind::UntilClose
        };

        self.response_head = Some(ResponseHead {
            status,
            headers,
            interim,
            switches_protocol,
        });
        self.response.begin_body(kind);
        Some(())
    }

    fn on_response_end(&mut self, now_ms: i64, incomplete: bool) {
        let (mut body, wire) = self.response.take_message();
        let Some(head) = self.response_head.take() else {
            return;
        };
        if head.interim {
            return;
        }
        let Some(mut pending) = self.pending.pop_front() else {
            return;
        };

        // 响应先于请求正文结束（服务器提前回了错误）：请求正文记到目前为止收到的部分。
        if !pending.complete {
            let (mut request_body, request_wire) = self.request.take_message();
            request_body.mark_incomplete();
            pending.wire = request_wire;
            pending.body = request_body.finish(header(&pending.headers, "content-encoding"));
            // 这个请求剩下的正文还会继续到来，但已经没有地方可记，也无法可靠地继续切分消息。
            self.opaque = true;
        }

        if incomplete {
            body.mark_incomplete();
        }
        let switches = head.switches_protocol;
        let response_body = body.finish(header(&head.headers, "content-encoding"));
        self.out.push(exchange(
            pending,
            Some((head.status, head.headers, response_body, wire)),
            now_ms,
        ));
        if switches {
            self.opaque = true;
        }
    }
}

type ResponseParts = (u16, Vec<(String, String)>, Option<Body>, u64);

fn exchange(request: Pending, response: Option<ResponseParts>, now_ms: i64) -> Exchange {
    let host = header(&request.headers, "host").unwrap_or("").to_owned();
    let (status, response_headers, response_body, response_bytes) =
        response.unwrap_or((0, Vec::new(), None, 0));
    Exchange {
        started_at_ms: request.started_at_ms,
        duration_ms: (now_ms - request.started_at_ms).clamp(0, u32::MAX as i64) as u32,
        protocol: "http/1.1",
        method: request.method,
        host,
        path: request.path,
        status,
        request_headers: request.headers,
        response_headers,
        request_body: request.body,
        response_body,
        request_bytes: request.wire,
        response_bytes,
    }
}

/// 连接开头的字节看起来是不是 HTTP/1 请求。`None` 表示数据还不够判断。
pub fn looks_like_http1(data: &[u8]) -> Option<bool> {
    // 方法名：最多 16 个大写字母，后面跟一个空格。
    for (index, &byte) in data.iter().enumerate().take(17) {
        match byte {
            b'A'..=b'Z' => continue,
            b' ' => return Some(index >= 3),
            _ => return Some(false),
        }
    }
    if data.len() >= 17 {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: usize = 1 << 20;

    /// 把两个方向的数据喂进去，可以指定切成多大的块。
    fn run(script: &[(char, &[u8])], chunk: usize) -> (Vec<Exchange>, bool) {
        let mut parser = Http1::new(LIMIT);
        let mut now = 1000;
        for (direction, data) in script {
            for piece in data.chunks(chunk.max(1)) {
                now += 1;
                match direction {
                    'c' => parser.client_data(piece, now),
                    's' => parser.server_data(piece, now),
                    _ => unreachable!(),
                }
            }
        }
        let opaque_before_finish = parser.is_opaque();
        parser.finish(now + 1);
        (parser.take(), opaque_before_finish)
    }

    fn text(body: &Option<Body>) -> String {
        String::from_utf8(body.as_ref().expect("应当有正文").data.clone()).unwrap()
    }

    #[test]
    fn simple_get_with_content_length() {
        let script: &[(char, &[u8])] = &[
            ('c', b"GET /index.html?q=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\n"),
            ('s', b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"),
        ];
        // 无论数据怎么切，结果都一样。
        let (reference, _) = run(script, usize::MAX);
        for chunk in [1, 2, 3, 7, 64] {
            let (exchanges, opaque) = run(script, chunk);
            assert!(!opaque);
            assert_eq!(exchanges.len(), 1, "chunk {chunk}");
            let one = &exchanges[0];
            assert_eq!(one.method, "GET");
            assert_eq!(one.host, "example.com");
            assert_eq!(one.path, "/index.html?q=1");
            assert_eq!(one.status, 200);
            assert_eq!(one.protocol, "http/1.1");
            assert_eq!(one.request_headers, reference[0].request_headers);
            assert_eq!(one.request_headers[1], ("Accept".to_owned(), "*/*".to_owned()));
            assert_eq!(one.request_body, None);
            assert_eq!(text(&one.response_body), "hello");
            assert!(!one.response_body.as_ref().unwrap().truncated);
            assert_eq!(one.request_bytes, script[0].1.len() as u64);
            assert_eq!(one.response_bytes, script[1].1.len() as u64);
        }
    }

    #[test]
    fn keep_alive_post_then_chunked_response() {
        let script: &[(char, &[u8])] = &[
            ('c', b"POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 7\r\n\r\nfoo=bar"),
            ('s', b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"),
            ('c', b"GET /b HTTP/1.1\r\nHost: h\r\n\r\n"),
            (
                's',
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                  4\r\nWiki\r\n6;ext=1\r\npedia \r\nE\r\nin \r\n\r\nchunks.\r\n0\r\nTrailer: x\r\n\r\n",
            ),
            ('c', b"DELETE /c HTTP/1.1\r\nHost: h\r\n\r\n"),
            ('s', b"HTTP/1.1 204 No Content\r\n\r\n"),
        ];
        for chunk in [1, 5, usize::MAX] {
            let (exchanges, opaque) = run(script, chunk);
            assert!(!opaque, "chunk {chunk}");
            assert_eq!(exchanges.len(), 3, "chunk {chunk}");
            assert_eq!(exchanges[0].method, "POST");
            assert_eq!(text(&exchanges[0].request_body), "foo=bar");
            assert_eq!(exchanges[0].status, 201);
            assert_eq!(exchanges[0].response_body, None);
            assert_eq!(exchanges[1].path, "/b");
            assert_eq!(text(&exchanges[1].response_body), "Wikipedia in \r\n\r\nchunks.");
            assert_eq!(exchanges[2].method, "DELETE");
            assert_eq!(exchanges[2].status, 204);
        }
    }

    #[test]
    fn pipelined_requests_pair_up_in_order() {
        let script: &[(char, &[u8])] = &[
            ('c', b"GET /1 HTTP/1.1\r\nHost: h\r\n\r\nGET /2 HTTP/1.1\r\nHost: h\r\n\r\n"),
            (
                's',
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\noneHTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\ntwo",
            ),
        ];
        let (exchanges, _) = run(script, 4);
        assert_eq!(exchanges.len(), 2);
        assert_eq!((exchanges[0].path.as_str(), exchanges[0].status), ("/1", 200));
        assert_eq!(text(&exchanges[0].response_body), "one");
        assert_eq!((exchanges[1].path.as_str(), exchanges[1].status), ("/2", 404));
        assert_eq!(text(&exchanges[1].response_body), "two");
    }

    #[test]
    fn head_and_interim_responses_have_no_body() {
        let script: &[(char, &[u8])] = &[
            ('c', b"HEAD /big HTTP/1.1\r\nHost: h\r\n\r\n"),
            ('s', b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n"),
            ('c', b"PUT /up HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n"),
            ('s', b"HTTP/1.1 100 Continue\r\n\r\n"),
            ('c', b"data"),
            ('s', b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
            ('c', b"GET /nm HTTP/1.1\r\nHost: h\r\n\r\n"),
            ('s', b"HTTP/1.1 304 Not Modified\r\nContent-Length: 50\r\n\r\n"),
        ];
        for chunk in [1, usize::MAX] {
            let (exchanges, opaque) = run(script, chunk);
            assert!(!opaque);
            assert_eq!(exchanges.len(), 3);
            assert_eq!(exchanges[0].method, "HEAD");
            assert_eq!(exchanges[0].response_body, None);
            assert_eq!(exchanges[1].status, 200, "100 Continue 不应当被当成最终响应");
            assert_eq!(text(&exchanges[1].request_body), "data");
            assert_eq!(text(&exchanges[1].response_body), "ok");
            assert_eq!(exchanges[2].status, 304);
            assert_eq!(exchanges[2].response_body, None);
        }
    }

    #[test]
    fn response_delimited_by_connection_close() {
        let script: &[(char, &[u8])] = &[
            ('c', b"GET / HTTP/1.0\r\n\r\n"),
            ('s', b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<html>"),
            ('s', b"</html>"),
        ];
        let (exchanges, _) = run(script, 3);
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].host, "");
        assert_eq!(text(&exchanges[0].response_body), "<html></html>");
        assert!(!exchanges[0].response_body.as_ref().unwrap().truncated);
    }

    #[test]
    fn gzip_response_is_decoded() {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(br#"{"ok":true}"#).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        )
        .into_bytes();
        response.extend_from_slice(&compressed);

        let script: &[(char, &[u8])] = &[('c', b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"), ('s', &response)];
        let (exchanges, _) = run(script, 9);
        let body = exchanges[0].response_body.as_ref().unwrap();
        assert_eq!(body.data, br#"{"ok":true}"#);
        assert_eq!(body.size, compressed.len() as u64);
    }

    #[test]
    fn connection_dropped_mid_exchange() {
        // 响应正文收到一半断开。
        let script: &[(char, &[u8])] = &[
            ('c', b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n"),
            ('s', b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial"),
        ];
        let (exchanges, _) = run(script, usize::MAX);
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].status, 200);
        let body = exchanges[0].response_body.as_ref().unwrap();
        assert_eq!(body.data, b"partial");
        assert!(body.truncated);

        // 请求发出后没等到响应；后面还有一个请求正文只发了一半。
        let script: &[(char, &[u8])] = &[
            ('c', b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n"),
            ('c', b"POST /b HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nabc"),
        ];
        let (exchanges, _) = run(script, usize::MAX);
        assert_eq!(exchanges.len(), 2);
        assert_eq!((exchanges[0].path.as_str(), exchanges[0].status), ("/a", 0));
        assert_eq!((exchanges[1].path.as_str(), exchanges[1].status), ("/b", 0));
        let body = exchanges[1].request_body.as_ref().unwrap();
        assert_eq!(body.data, b"abc");
        assert!(body.truncated);
    }

    #[test]
    fn websocket_upgrade_stops_parsing() {
        let script: &[(char, &[u8])] = &[
            ('c', b"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"),
            ('s', b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"),
            ('s', b"\x81\x05hello"),
            ('c', b"\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58"),
        ];
        let (exchanges, opaque) = run(script, usize::MAX);
        assert!(opaque);
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].status, 101);
        assert_eq!(exchanges[0].path, "/chat");
    }

    #[test]
    fn garbage_makes_the_parser_give_up_without_panicking() {
        let cases: &[&[(char, &[u8])]] = &[
            &[('c', b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03 binary \r\n\r\n")],
            &[('c', b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"), ('s', b"not http at all\r\n\r\n")],
            // 没有请求却来了响应。
            &[('s', b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")],
            // 分块大小不是十六进制。
            &[
                ('c', b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"),
                ('s', b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\ndata\r\n"),
            ],
        ];
        for script in cases {
            for chunk in [1, usize::MAX] {
                let (_, opaque) = run(script, chunk);
                assert!(opaque);
            }
        }

        // 头太大。
        let mut parser = Http1::new(LIMIT);
        parser.client_data(b"GET / HTTP/1.1\r\n", 0);
        let filler = vec![b'a'; 64 * 1024];
        for _ in 0..8 {
            parser.client_data(&filler, 0);
        }
        assert!(parser.is_opaque());
    }

    #[test]
    fn body_limit_applies_per_body() {
        let mut parser = Http1::new(10);
        parser.client_data(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", 0);
        parser.server_data(b"HTTP/1.1 200 OK\r\nContent-Length: 26\r\n\r\nabcdefghijklmnopqrstuvwxyz", 5);
        let exchanges = parser.take();
        let body = exchanges[0].response_body.as_ref().unwrap();
        assert_eq!(body.data, b"abcdefghij");
        assert_eq!(body.size, 26);
        assert!(body.truncated);
        assert_eq!(exchanges[0].duration_ms, 5);
    }

    #[test]
    fn early_response_before_request_body_completes() {
        let script: &[(char, &[u8])] = &[
            ('c', b"POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: 1000\r\n\r\nfirst-part"),
            ('s', b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n"),
            ('c', b"more data that keeps coming"),
        ];
        let (exchanges, opaque) = run(script, usize::MAX);
        assert!(opaque);
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].status, 413);
        let body = exchanges[0].request_body.as_ref().unwrap();
        assert_eq!(body.data, b"first-part");
        assert!(body.truncated);
    }

    #[test]
    fn sniffing_http1() {
        assert_eq!(looks_like_http1(b"GET / HTTP/1.1"), Some(true));
        assert_eq!(looks_like_http1(b"PROPFIND /dav"), Some(true));
        assert_eq!(looks_like_http1(b"GE"), None);
        assert_eq!(looks_like_http1(b""), None);
        assert_eq!(looks_like_http1(b"\x16\x03\x01"), Some(false));
        assert_eq!(looks_like_http1(b"get / http/1.1"), Some(false));
        assert_eq!(looks_like_http1(b"A B"), Some(false));
        assert_eq!(looks_like_http1(b"AAAAAAAAAAAAAAAAAAAAAAAA"), Some(false));
        assert_eq!(looks_like_http1(b"SSH-2.0-OpenSSH"), Some(false));
    }
}
