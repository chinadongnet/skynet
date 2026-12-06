//! HTTP/2 的被动解析。
//!
//! 和 [`crate::http1`] 一样只观察不干预：代理原样转发帧，这里从旁边把帧拆开，
//! 用 HPACK 解出头，把每个流的请求和响应配成一条记录。
//!
//! HPACK 是有状态的（动态表），所以每个方向上的头块必须一个不落、按顺序全部解码，
//! 哪怕是我们不关心的流。任何一处解不开，后面的头都不可信，解析器就此放弃。

use std::collections::BTreeMap;

use fluke_hpack::Decoder;

use crate::capture::{header, BodyBuffer, Exchange};

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// 除 DATA 以外的帧需要整帧缓存，超过这个大小就放弃。
const MAX_CONTROL_FRAME: usize = 1 << 20;
/// 一个头块（HEADERS 加上所有 CONTINUATION）的上限。
const MAX_HEADER_BLOCK: usize = 2 << 20;
/// 同时跟踪的流的上限。超出的流不记录（但头仍然会解码）。
const MAX_STREAMS: usize = 4096;

const TYPE_DATA: u8 = 0;
const TYPE_HEADERS: u8 = 1;
const TYPE_RST_STREAM: u8 = 3;
const TYPE_PUSH_PROMISE: u8 = 5;
const TYPE_CONTINUATION: u8 = 9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

struct Malformed;

enum ReadState {
    /// 客户端一侧开头的连接前言，已经匹配了这么多字节。
    Preface(usize),
    FrameHeader {
        buf: [u8; 9],
        have: usize,
    },
    /// 非 DATA 帧：攒够整个负载再处理。
    Control {
        kind: u8,
        flags: u8,
        stream: u32,
        length: usize,
        payload: Vec<u8>,
    },
    /// DATA 帧：负载边到边处理，不缓存。
    Data {
        stream: u32,
        end_stream: bool,
        /// 还没读到填充长度字节。
        need_pad_length: bool,
        /// 帧里还剩多少字节（数据加填充）。
        frame_left: usize,
        /// 结尾有多少字节是填充。
        padding: usize,
    },
}

struct PendingBlock {
    stream: u32,
    end_stream: bool,
    /// PUSH_PROMISE 的头块：必须解码以保持 HPACK 状态，但内容不用。
    discard: bool,
    block: Vec<u8>,
}

/// 帧处理过程中产生的、需要作用到流表上的动作。
enum Action {
    Headers {
        stream: u32,
        fields: Vec<(Vec<u8>, Vec<u8>)>,
        end_stream: bool,
        wire: usize,
    },
    Data {
        stream: u32,
        chunk_start: usize,
        chunk_end: usize,
    },
    EndStream(u32),
    Reset(u32),
}

struct Side {
    state: ReadState,
    hpack: Decoder<'static>,
    pending: Option<PendingBlock>,
}

impl Side {
    fn new(expect_preface: bool) -> Side {
        Side {
            state: if expect_preface {
                ReadState::Preface(0)
            } else {
                ReadState::FrameHeader {
                    buf: [0; 9],
                    have: 0,
                }
            },
            hpack: Decoder::new(),
            pending: None,
        }
    }

    fn frame_header() -> ReadState {
        ReadState::FrameHeader {
            buf: [0; 9],
            have: 0,
        }
    }

    /// 处理一段输入。动作里的 `Data` 用 `input` 里的下标表示，避免拷贝。
    fn feed(&mut self, input: &[u8], actions: &mut Vec<Action>) -> Result<(), Malformed> {
        let mut at = 0;
        while at < input.len() {
            match &mut self.state {
                ReadState::Preface(matched) => {
                    let take = (PREFACE.len() - *matched).min(input.len() - at);
                    if input[at..at + take] != PREFACE[*matched..*matched + take] {
                        return Err(Malformed);
                    }
                    *matched += take;
                    at += take;
                    if *matched == PREFACE.len() {
                        self.state = Side::frame_header();
                    }
                }
                ReadState::FrameHeader { buf, have } => {
                    let take = (9 - *have).min(input.len() - at);
                    buf[*have..*have + take].copy_from_slice(&input[at..at + take]);
                    *have += take;
                    at += take;
                    if *have < 9 {
                        continue;
                    }
                    let length = (buf[0] as usize) << 16 | (buf[1] as usize) << 8 | buf[2] as usize;
                    let kind = buf[3];
                    let flags = buf[4];
                    let stream = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7fff_ffff;

                    // 头块没结束之前，只允许同一个流的 CONTINUATION。
                    if self.pending.is_some() && kind != TYPE_CONTINUATION {
                        return Err(Malformed);
                    }

                    if kind == TYPE_DATA {
                        let padded = flags & FLAG_PADDED != 0;
                        let end_stream = flags & FLAG_END_STREAM != 0;
                        if padded && length == 0 {
                            return Err(Malformed);
                        }
                        if length == 0 {
                            if end_stream {
                                actions.push(Action::EndStream(stream));
                            }
                            self.state = Side::frame_header();
                        } else {
                            self.state = ReadState::Data {
                                stream,
                                end_stream,
                                need_pad_length: padded,
                                frame_left: length,
                                padding: 0,
                            };
                        }
                    } else {
                        if length > MAX_CONTROL_FRAME {
                            return Err(Malformed);
                        }
                        self.state = ReadState::Control {
                            kind,
                            flags,
                            stream,
                            length,
                            payload: Vec::with_capacity(length.min(64 * 1024)),
                        };
                        // 长度为 0 的帧没有负载可等，直接处理。
                        if length == 0 {
                            self.finish_control(actions)?;
                        }
                    }
                }
                ReadState::Control {
                    length, payload, ..
                } => {
                    let take = (*length - payload.len()).min(input.len() - at);
                    payload.extend_from_slice(&input[at..at + take]);
                    at += take;
                    if payload.len() == *length {
                        self.finish_control(actions)?;
                    }
                }
                ReadState::Data {
                    stream,
                    end_stream,
                    need_pad_length,
                    frame_left,
                    padding,
                } => {
                    if *need_pad_length {
                        *padding = input[at] as usize;
                        at += 1;
                        *frame_left -= 1;
                        *need_pad_length = false;
                        if *padding > *frame_left {
                            return Err(Malformed);
                        }
                    }
                    let data_left = *frame_left - *padding;
                    let take = data_left.min(input.len() - at);
                    if take > 0 {
                        actions.push(Action::Data {
                            stream: *stream,
                            chunk_start: at,
                            chunk_end: at + take,
                        });
                        at += take;
                        *frame_left -= take;
                    }
                    // 数据读完之后跳过填充。
                    if *frame_left == *padding {
                        let skip = (*padding).min(input.len() - at);
                        at += skip;
                        *frame_left -= skip;
                        *padding -= skip;
                    }
                    if *frame_left == 0 {
                        if *end_stream {
                            actions.push(Action::EndStream(*stream));
                        }
                        self.state = Side::frame_header();
                    }
                }
            }
        }
        Ok(())
    }

    fn finish_control(&mut self, actions: &mut Vec<Action>) -> Result<(), Malformed> {
        let ReadState::Control {
            kind,
            flags,
            stream,
            payload,
            ..
        } = std::mem::replace(&mut self.state, Side::frame_header())
        else {
            unreachable!("只在 Control 状态下调用");
        };

        match kind {
            TYPE_HEADERS | TYPE_PUSH_PROMISE => {
                let mut fragment = &payload[..];
                if flags & FLAG_PADDED != 0 {
                    let (&pad, rest) = fragment.split_first().ok_or(Malformed)?;
                    let pad = pad as usize;
                    if pad > rest.len() {
                        return Err(Malformed);
                    }
                    fragment = &rest[..rest.len() - pad];
                }
                let discard = kind == TYPE_PUSH_PROMISE;
                if discard {
                    // 被承诺的流编号。
                    fragment = fragment.get(4..).ok_or(Malformed)?;
                } else if flags & FLAG_PRIORITY != 0 {
                    fragment = fragment.get(5..).ok_or(Malformed)?;
                }
                let block = PendingBlock {
                    stream,
                    end_stream: !discard && flags & FLAG_END_STREAM != 0,
                    discard,
                    block: fragment.to_vec(),
                };
                if flags & FLAG_END_HEADERS != 0 {
                    self.decode_block(block, actions)?;
                } else {
                    self.pending = Some(block);
                }
            }
            TYPE_CONTINUATION => {
                let mut block = self.pending.take().ok_or(Malformed)?;
                if block.stream != stream || block.block.len() + payload.len() > MAX_HEADER_BLOCK {
                    return Err(Malformed);
                }
                block.block.extend_from_slice(&payload);
                if flags & FLAG_END_HEADERS != 0 {
                    self.decode_block(block, actions)?;
                } else {
                    self.pending = Some(block);
                }
            }
            TYPE_RST_STREAM => actions.push(Action::Reset(stream)),
            // SETTINGS、PING、GOAWAY、WINDOW_UPDATE、PRIORITY 和未知类型的帧不影响记录。
            _ => {}
        }
        Ok(())
    }

    fn decode_block(&mut self, block: PendingBlock, actions: &mut Vec<Action>) -> Result<(), Malformed> {
        let fields = self.hpack.decode(&block.block).map_err(|_| Malformed)?;
        if !block.discard {
            actions.push(Action::Headers {
                stream: block.stream,
                fields,
                end_stream: block.end_stream,
                wire: block.block.len(),
            });
        }
        Ok(())
    }
}

struct Stream {
    started_at_ms: i64,
    method: String,
    authority: String,
    path: String,
    request_headers: Vec<(String, String)>,
    request_body: BodyBuffer,
    request_wire: u64,
    request_done: bool,
    status: u16,
    response_headers: Vec<(String, String)>,
    response_body: BodyBuffer,
    response_wire: u64,
    response_done: bool,
}

pub struct H2 {
    limit: usize,
    client: Side,
    server: Side,
    streams: BTreeMap<u32, Stream>,
    out: Vec<Exchange>,
    dead: bool,
}

fn lossy(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

impl H2 {
    /// `body_limit` 是每个正文最多保存的字节数。
    pub fn new(body_limit: usize) -> H2 {
        H2 {
            limit: body_limit,
            client: Side::new(true),
            server: Side::new(false),
            streams: BTreeMap::new(),
            out: Vec::new(),
            dead: false,
        }
    }

    /// 解析器已经放弃（帧格式错误或 HPACK 解码失败）。
    pub fn is_opaque(&self) -> bool {
        self.dead
    }

    pub fn take(&mut self) -> Vec<Exchange> {
        std::mem::take(&mut self.out)
    }

    pub fn client_data(&mut self, data: &[u8], now_ms: i64) {
        self.feed(true, data, now_ms);
    }

    pub fn server_data(&mut self, data: &[u8], now_ms: i64) {
        self.feed(false, data, now_ms);
    }

    fn feed(&mut self, from_client: bool, data: &[u8], now_ms: i64) {
        if self.dead {
            return;
        }
        let mut actions = Vec::new();
        let side = if from_client {
            &mut self.client
        } else {
            &mut self.server
        };
        let result = side.feed(data, &mut actions);

        // 出错之前已经完整解析出来的帧仍然有效。
        for action in actions {
            match action {
                Action::Headers {
                    stream,
                    fields,
                    end_stream,
                    wire,
                } => self.on_headers(from_client, stream, fields, end_stream, wire, now_ms),
                Action::Data {
                    stream,
                    chunk_start,
                    chunk_end,
                } => self.on_data(from_client, stream, &data[chunk_start..chunk_end]),
                Action::EndStream(stream) => self.on_end_stream(from_client, stream, now_ms),
                Action::Reset(stream) => self.emit(stream, now_ms),
            }
        }
        if result.is_err() {
            self.dead = true;
        }
    }

    fn on_headers(
        &mut self,
        from_client: bool,
        id: u32,
        fields: Vec<(Vec<u8>, Vec<u8>)>,
        end_stream: bool,
        wire: usize,
        now_ms: i64,
    ) {
        if from_client {
            if !self.streams.contains_key(&id) {
                if self.streams.len() >= MAX_STREAMS {
                    return;
                }
                let mut stream = Stream {
                    started_at_ms: now_ms,
                    method: String::new(),
                    authority: String::new(),
                    path: String::new(),
                    request_headers: Vec::new(),
                    request_body: BodyBuffer::new(self.limit),
                    request_wire: wire as u64,
                    request_done: false,
                    status: 0,
                    response_headers: Vec::new(),
                    response_body: BodyBuffer::new(self.limit),
                    response_wire: 0,
                    response_done: false,
                };
                for (name, value) in fields {
                    let value = lossy(value);
                    match name.as_slice() {
                        b":method" => stream.method = value,
                        b":authority" => stream.authority = value,
                        b":path" => stream.path = value,
                        b":scheme" => {}
                        _ => stream.request_headers.push((lossy(name), value)),
                    }
                }
                self.streams.insert(id, stream);
            }
            // 已有的流上再来的 HEADERS 是尾部头，不记录。
        } else if let Some(stream) = self.streams.get_mut(&id) {
            let status = fields
                .iter()
                .find(|(name, _)| name == b":status")
                .and_then(|(_, value)| std::str::from_utf8(value).ok()?.parse::<u16>().ok());
            match status {
                // 1xx 临时响应：最终响应还在后面。
                Some(code) if (100..200).contains(&code) => return,
                Some(code) if stream.status == 0 => {
                    stream.status = code;
                    stream.response_wire += wire as u64;
                    stream.response_headers = fields
                        .into_iter()
                        .filter(|(name, _)| !name.starts_with(b":"))
                        .map(|(name, value)| (lossy(name), lossy(value)))
                        .collect();
                }
                // 没有 :status 的是尾部头。
                _ => {}
            }
        }
        if end_stream {
            self.on_end_stream(from_client, id, now_ms);
        }
    }

    fn on_data(&mut self, from_client: bool, id: u32, chunk: &[u8]) {
        if let Some(stream) = self.streams.get_mut(&id) {
            if from_client {
                stream.request_body.push(chunk);
                stream.request_wire += chunk.len() as u64;
            } else {
                stream.response_body.push(chunk);
                stream.response_wire += chunk.len() as u64;
            }
        }
    }

    fn on_end_stream(&mut self, from_client: bool, id: u32, now_ms: i64) {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        if from_client {
            stream.request_done = true;
        } else {
            stream.response_done = true;
            // 响应结束就算这次交换结束。
            self.emit(id, now_ms);
        }
    }

    fn emit(&mut self, id: u32, now_ms: i64) {
        let Some(mut stream) = self.streams.remove(&id) else {
            return;
        };
        if !stream.request_done {
            stream.request_body.mark_incomplete();
        }
        if !stream.response_done {
            stream.response_body.mark_incomplete();
        }
        let request_encoding = header(&stream.request_headers, "content-encoding").map(str::to_owned);
        let response_encoding =
            header(&stream.response_headers, "content-encoding").map(str::to_owned);
        self.out.push(Exchange {
            started_at_ms: stream.started_at_ms,
            duration_ms: (now_ms - stream.started_at_ms).clamp(0, u32::MAX as i64) as u32,
            protocol: "h2",
            method: stream.method,
            host: stream.authority,
            path: stream.path,
            status: stream.status,
            request_headers: stream.request_headers,
            response_headers: stream.response_headers,
            request_body: stream.request_body.finish(request_encoding.as_deref()),
            response_body: stream.response_body.finish(response_encoding.as_deref()),
            request_bytes: stream.request_wire,
            response_bytes: stream.response_wire,
        });
    }

    /// 连接结束。还没结束的流也记下来（正文标记为不完整）。
    pub fn finish(&mut self, now_ms: i64) {
        let open: Vec<u32> = self.streams.keys().copied().collect();
        for id in open {
            self.emit(id, now_ms);
        }
        self.dead = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluke_hpack::Encoder;

    const LIMIT: usize = 1 << 20;

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        out.push(kind);
        out.push(flags);
        out.extend_from_slice(&stream.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn encode(encoder: &mut Encoder<'_>, fields: &[(&str, &str)]) -> Vec<u8> {
        encoder.encode(fields.iter().map(|(name, value)| (name.as_bytes(), value.as_bytes())))
    }

    fn request_fields<'a>(method: &'a str, path: &'a str) -> Vec<(&'a str, &'a str)> {
        vec![
            (":method", method),
            (":scheme", "https"),
            (":authority", "api.example.com"),
            (":path", path),
            ("user-agent", "test-client/1.0"),
            ("accept", "*/*"),
            // 名字不在静态表里：第一次出现时进动态表，之后的请求用索引引用它。
            ("x-request-source", "unit-test"),
        ]
    }

    fn settings() -> Vec<u8> {
        frame(4, 0, 0, &[0, 3, 0, 0, 0, 100])
    }

    fn run(script: &[(char, Vec<u8>)], chunk: usize) -> (Vec<Exchange>, bool) {
        let mut parser = H2::new(LIMIT);
        let mut now = 0;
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
        let dead = parser.is_opaque();
        parser.finish(now + 1);
        (parser.take(), dead)
    }

    fn text(body: &Option<crate::capture::Body>) -> String {
        String::from_utf8(body.as_ref().expect("应当有正文").data.clone()).unwrap()
    }

    #[test]
    fn get_with_response_at_every_chunk_size() {
        let mut client = Encoder::new();
        let mut server = Encoder::new();

        let mut c2s = PREFACE.to_vec();
        c2s.extend(settings());
        c2s.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &encode(&mut client, &request_fields("GET", "/v1/items?page=2")),
        ));

        let mut s2c = settings();
        s2c.extend(frame(4, 1, 0, &[])); // SETTINGS ACK
        s2c.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS,
            1,
            &encode(&mut server, &[(":status", "200"), ("content-type", "application/json")]),
        ));
        s2c.extend(frame(TYPE_DATA, 0, 1, br#"{"items":"#));
        s2c.extend(frame(TYPE_DATA, FLAG_END_STREAM, 1, b"[1,2,3]}"));

        let script = vec![('c', c2s), ('s', s2c)];
        for chunk in [1, 2, 3, 5, 8, 13, 1000] {
            let (exchanges, dead) = run(&script, chunk);
            assert!(!dead, "chunk {chunk}");
            assert_eq!(exchanges.len(), 1, "chunk {chunk}");
            let one = &exchanges[0];
            assert_eq!(one.protocol, "h2");
            assert_eq!(one.method, "GET");
            assert_eq!(one.host, "api.example.com");
            assert_eq!(one.path, "/v1/items?page=2");
            assert_eq!(one.status, 200);
            assert_eq!(
                one.request_headers,
                [
                    ("user-agent".to_owned(), "test-client/1.0".to_owned()),
                    ("accept".to_owned(), "*/*".to_owned()),
                    ("x-request-source".to_owned(), "unit-test".to_owned())
                ]
            );
            assert_eq!(
                one.response_headers,
                [("content-type".to_owned(), "application/json".to_owned())]
            );
            assert_eq!(one.request_body, None);
            assert_eq!(text(&one.response_body), r#"{"items":[1,2,3]}"#);
            assert!(!one.response_body.as_ref().unwrap().truncated);
        }
    }

    #[test]
    fn interleaved_streams_padding_priority_continuation_and_dynamic_table() {
        let mut client = Encoder::new();
        let mut server = Encoder::new();

        // 流 1：POST，头块拆成 HEADERS + 两个 CONTINUATION，带 PRIORITY 和填充。
        let block = encode(&mut client, &request_fields("POST", "/upload"));
        let (first, rest) = block.split_at(block.len() / 3);
        let (second, third) = rest.split_at(rest.len() / 2);
        let mut headers_payload = vec![4u8]; // 填充长度
        headers_payload.extend_from_slice(&[0, 0, 0, 0, 16]); // 优先级
        headers_payload.extend_from_slice(first);
        headers_payload.extend_from_slice(&[0; 4]); // 填充

        let mut c2s = PREFACE.to_vec();
        c2s.extend(frame(TYPE_HEADERS, FLAG_PADDED | FLAG_PRIORITY, 1, &headers_payload));
        c2s.extend(frame(TYPE_CONTINUATION, 0, 1, second));
        c2s.extend(frame(TYPE_CONTINUATION, FLAG_END_HEADERS, 1, third));
        // 流 3：GET。它的头会引用流 1 放进动态表里的条目。
        c2s.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            3,
            &encode(&mut client, &request_fields("GET", "/status")),
        ));
        // 流 1 的正文：带填充的 DATA，然后是空的结束帧。
        let mut padded = vec![3u8];
        padded.extend_from_slice(b"hello ");
        padded.extend_from_slice(&[0; 3]);
        c2s.extend(frame(TYPE_DATA, FLAG_PADDED, 1, &padded));
        c2s.extend(frame(6, 0, 0, &[0; 8])); // PING 夹在中间
        c2s.extend(frame(TYPE_DATA, 0, 1, b"world"));
        c2s.extend(frame(TYPE_DATA, FLAG_END_STREAM, 1, b""));

        // 响应：流 3 先回，流 1 后回；中间有 1xx 和尾部头。
        let mut s2c = Vec::new();
        s2c.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS,
            3,
            &encode(&mut server, &[(":status", "200"), ("server", "test")]),
        ));
        s2c.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS,
            1,
            &encode(&mut server, &[(":status", "103"), ("link", "</style.css>")]),
        ));
        s2c.extend(frame(TYPE_DATA, 0, 3, b"up"));
        s2c.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS,
            1,
            &encode(&mut server, &[(":status", "201"), ("server", "test")]),
        ));
        s2c.extend(frame(TYPE_DATA, 0, 1, b"created"));
        s2c.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &encode(&mut server, &[("grpc-status", "0")]),
        ));
        s2c.extend(frame(TYPE_DATA, FLAG_END_STREAM, 3, b""));

        let script = vec![('c', c2s), ('s', s2c)];
        for chunk in [1, 4, 7, 10_000] {
            let (exchanges, dead) = run(&script, chunk);
            assert!(!dead, "chunk {chunk}");
            assert_eq!(exchanges.len(), 2, "chunk {chunk}");
            // 按响应结束的先后顺序输出：流 1 的尾部头先到。
            let upload = &exchanges[0];
            assert_eq!((upload.method.as_str(), upload.path.as_str()), ("POST", "/upload"));
            assert_eq!(upload.status, 201, "103 不应当被当成最终响应");
            assert_eq!(text(&upload.request_body), "hello world");
            assert_eq!(text(&upload.response_body), "created");
            assert_eq!(upload.response_headers, [("server".to_owned(), "test".to_owned())]);

            let status = &exchanges[1];
            assert_eq!((status.method.as_str(), status.path.as_str()), ("GET", "/status"));
            assert_eq!(status.host, "api.example.com");
            assert_eq!(status.status, 200);
            assert_eq!(
                status.request_headers[2],
                ("x-request-source".to_owned(), "unit-test".to_owned()),
                "动态表里的条目应当被正确还原"
            );
            assert_eq!(text(&status.response_body), "up");
        }
    }

    #[test]
    fn push_promise_keeps_hpack_state_in_sync() {
        let mut client = Encoder::new();
        let mut server = Encoder::new();

        let mut c2s = PREFACE.to_vec();
        c2s.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &encode(&mut client, &request_fields("GET", "/")),
        ));

        // 服务器先推送一个承诺（它的头块会往动态表里加条目），再回响应。
        let mut promise = 2u32.to_be_bytes().to_vec();
        promise.extend(encode(
            &mut server,
            &[(":method", "GET"), (":path", "/pushed.css"), ("x-custom-header", "custom-value")],
        ));
        let mut s2c = frame(TYPE_PUSH_PROMISE, FLAG_END_HEADERS, 1, &promise);
        s2c.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &encode(&mut server, &[(":status", "200"), ("x-custom-header", "custom-value")]),
        ));

        let (exchanges, dead) = run(&[('c', c2s), ('s', s2c)], 3);
        assert!(!dead);
        assert_eq!(exchanges.len(), 1);
        assert_eq!(
            exchanges[0].response_headers,
            [("x-custom-header".to_owned(), "custom-value".to_owned())]
        );
    }

    #[test]
    fn reset_and_unfinished_streams_are_still_recorded() {
        let mut client = Encoder::new();
        let mut server = Encoder::new();

        let mut c2s = PREFACE.to_vec();
        for (id, path) in [(1, "/reset"), (3, "/cut-off"), (5, "/no-response")] {
            c2s.extend(frame(
                TYPE_HEADERS,
                FLAG_END_HEADERS | FLAG_END_STREAM,
                id,
                &encode(&mut client, &request_fields("GET", path)),
            ));
        }
        let mut s2c = Vec::new();
        s2c.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS,
            3,
            &encode(&mut server, &[(":status", "200")]),
        ));
        s2c.extend(frame(TYPE_DATA, 0, 3, b"part"));
        s2c.extend(frame(TYPE_RST_STREAM, 0, 1, &[0, 0, 0, 8]));

        let (exchanges, _) = run(&[('c', c2s), ('s', s2c)], 1000);
        assert_eq!(exchanges.len(), 3);
        assert_eq!((exchanges[0].path.as_str(), exchanges[0].status), ("/reset", 0));
        assert_eq!((exchanges[1].path.as_str(), exchanges[1].status), ("/cut-off", 200));
        let body = exchanges[1].response_body.as_ref().unwrap();
        assert_eq!(body.data, b"part");
        assert!(body.truncated, "没收到 END_STREAM 的正文应当标记为不完整");
        assert_eq!((exchanges[2].path.as_str(), exchanges[2].status), ("/no-response", 0));
    }

    #[test]
    fn malformed_input_stops_parsing_without_panicking() {
        // 前言不对。
        let (_, dead) = run(&[('c', b"GET / HTTP/1.1\r\n\r\n".to_vec())], 1);
        assert!(dead);

        // HPACK 解不开。
        let mut c2s = PREFACE.to_vec();
        c2s.extend(frame(TYPE_HEADERS, FLAG_END_HEADERS, 1, &[0xff, 0xff, 0xff, 0xff, 0xff]));
        let (exchanges, dead) = run(&[('c', c2s)], 1000);
        assert!(dead);
        assert!(exchanges.is_empty());

        // 头块没结束就来了别的帧。
        let mut client = Encoder::new();
        let mut c2s = PREFACE.to_vec();
        c2s.extend(frame(TYPE_HEADERS, 0, 1, &encode(&mut client, &request_fields("GET", "/"))));
        c2s.extend(frame(TYPE_DATA, 0, 1, b"x"));
        assert!(run(&[('c', c2s)], 1000).1);

        // 填充长度超过帧长。
        let mut c2s = PREFACE.to_vec();
        c2s.extend(frame(TYPE_DATA, FLAG_PADDED, 1, &[200, 1, 2]));
        assert!(run(&[('c', c2s)], 1).1);

        // 出错之前已经完成的记录保留。
        let mut client = Encoder::new();
        let mut server = Encoder::new();
        let mut c2s = PREFACE.to_vec();
        c2s.extend(frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &encode(&mut client, &request_fields("GET", "/ok")),
        ));
        let mut s2c = frame(
            TYPE_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &encode(&mut server, &[(":status", "204")]),
        );
        s2c.extend(frame(TYPE_CONTINUATION, 0, 1, b"stray"));
        let (exchanges, dead) = run(&[('c', c2s), ('s', s2c)], 1000);
        assert!(dead);
        assert_eq!(exchanges.len(), 1);
        assert_eq!(exchanges[0].status, 204);

        // 随机字节不会 panic。
        let mut state = 0x1234_5678_9abc_def0u64;
        let noise: Vec<u8> = (0..20_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let mut c2s = PREFACE.to_vec();
        c2s.extend_from_slice(&noise);
        let _ = run(&[('c', c2s), ('s', noise)], 97);
    }
}
