//! 解析器的输出类型，以及正文的缓存与解压。

use std::io::Read;

/// 一段捕获到的正文。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Body {
    /// 保存下来的内容：已按 Content-Encoding 解压，最多 `limit` 字节。
    pub data: Vec<u8>,
    /// 线路上的字节数（解压前）。
    pub size: u64,
    /// `data` 不是完整的正文（超过上限，或连接中途断开）。
    pub truncated: bool,
}

/// 一次请求/响应，或者一条非 HTTP 连接上双向的明文字节。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Exchange {
    /// 请求开始的时间（Unix 毫秒）。
    pub started_at_ms: i64,
    pub duration_ms: u32,
    /// `http/1.1`、`h2` 或 `raw`。
    pub protocol: &'static str,
    pub method: String,
    /// 请求里的主机名（Host 头或 `:authority`）；请求没带时为空，由调用方用 SNI 补上。
    pub host: String,
    pub path: String,
    /// 没有收到响应时为 0。
    pub status: u16,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: Option<Body>,
    pub response_body: Option<Body>,
    /// 线路上的字节数，包含头。
    pub request_bytes: u64,
    pub response_bytes: u64,
}

/// 边收边存的正文缓存：只保留前 `limit` 字节，但记下总长度。
#[derive(Debug, Default)]
pub struct BodyBuffer {
    data: Vec<u8>,
    size: u64,
    limit: usize,
    /// 正文没有收完（连接中途断开）。
    incomplete: bool,
}

impl BodyBuffer {
    pub fn new(limit: usize) -> BodyBuffer {
        BodyBuffer {
            data: Vec::new(),
            size: 0,
            limit,
            incomplete: false,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) {
        self.size += chunk.len() as u64;
        let room = self.limit.saturating_sub(self.data.len());
        self.data.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn mark_incomplete(&mut self) {
        self.incomplete = true;
    }

    /// 结束收集。`encoding` 是 Content-Encoding 头的值。没有任何内容时返回 `None`。
    pub fn finish(self, encoding: Option<&str>) -> Option<Body> {
        if self.size == 0 {
            return None;
        }
        let cut = self.size > self.data.len() as u64 || self.incomplete;
        let encoding = encoding.map(|value| value.trim().to_ascii_lowercase());

        match encoding.as_deref() {
            None | Some("") | Some("identity") => Some(Body {
                data: self.data,
                size: self.size,
                truncated: cut,
            }),
            Some(encoding) => match decode(encoding, &self.data, self.limit) {
                Some((data, complete)) => Some(Body {
                    data,
                    size: self.size,
                    // 压缩数据被截断时，解出来的也只是开头的一部分。
                    truncated: cut || !complete,
                }),
                // 解不开（未知编码、数据损坏）：原样保留。
                None => Some(Body {
                    data: self.data,
                    size: self.size,
                    truncated: cut,
                }),
            },
        }
    }
}

/// 解压。返回解出的内容（最多 `limit` 字节）和"是否完整解完"。
/// 一个字节都解不出来时返回 `None`。
fn decode(encoding: &str, data: &[u8], limit: usize) -> Option<(Vec<u8>, bool)> {
    fn drain(reader: impl Read, limit: usize) -> Option<(Vec<u8>, bool)> {
        let mut out = Vec::new();
        // 多读一个字节，用来区分"正好到上限"和"超过上限"。
        let result = reader.take(limit as u64 + 1).read_to_end(&mut out);
        let over = out.len() > limit;
        out.truncate(limit);
        match result {
            Ok(_) => Some((out, !over)),
            // 输入被截断时解压器会报错，但之前解出来的部分是有效的。
            Err(_) if !out.is_empty() => Some((out, false)),
            Err(_) => None,
        }
    }

    match encoding {
        "gzip" | "x-gzip" => drain(flate2::read::MultiGzDecoder::new(data), limit),
        // 规范说 deflate 是 zlib 格式，但有的服务器发的是裸 deflate 流。
        "deflate" => drain(flate2::read::ZlibDecoder::new(data), limit)
            .or_else(|| drain(flate2::read::DeflateDecoder::new(data), limit)),
        "br" => drain(brotli::Decompressor::new(data, 4096), limit),
        "zstd" => drain(zstd::stream::read::Decoder::new(data).ok()?, limit),
        _ => None,
    }
}

/// 不区分大小写地找一个头。
pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn buffer(limit: usize, chunks: &[&[u8]]) -> BodyBuffer {
        let mut body = BodyBuffer::new(limit);
        for chunk in chunks {
            body.push(chunk);
        }
        body
    }

    #[test]
    fn empty_body_is_none() {
        assert_eq!(BodyBuffer::new(100).finish(None), None);
        assert_eq!(buffer(100, &[b""]).finish(Some("gzip")), None);
    }

    #[test]
    fn plain_body_respects_the_limit() {
        let body = buffer(8, &[b"hello", b" ", b"world"]).finish(None).unwrap();
        assert_eq!(body.data, b"hello wo");
        assert_eq!(body.size, 11);
        assert!(body.truncated);

        let body = buffer(11, &[b"hello world"]).finish(Some("identity")).unwrap();
        assert_eq!(body.data, b"hello world");
        assert!(!body.truncated);
    }

    #[test]
    fn every_supported_encoding_round_trips() {
        let text = "压缩测试 compressible text ".repeat(200);
        let plain = text.as_bytes();

        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(plain).unwrap();
        let zlib = zlib.finish().unwrap();

        let mut raw_deflate =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        raw_deflate.write_all(plain).unwrap();
        let raw_deflate = raw_deflate.finish().unwrap();

        let mut br = Vec::new();
        brotli::CompressorWriter::new(&mut br, 4096, 5, 20)
            .write_all(plain)
            .unwrap();

        let zst = zstd::bulk::compress(plain, 3).unwrap();

        for (encoding, compressed) in [
            ("gzip", gzip(plain)),
            ("GZIP", gzip(plain)),
            ("x-gzip", gzip(plain)),
            ("deflate", zlib),
            ("deflate", raw_deflate),
            ("br", br),
            ("zstd", zst),
        ] {
            assert!(compressed.len() < plain.len());
            let body = buffer(1 << 20, &[&compressed]).finish(Some(encoding)).unwrap();
            assert_eq!(body.data, plain, "{encoding}");
            assert_eq!(body.size, compressed.len() as u64, "{encoding}");
            assert!(!body.truncated, "{encoding}");
        }
    }

    #[test]
    fn decoded_output_is_capped() {
        // 一个很小的压缩包解出来很大：只保留上限以内的部分，不会把内存撑爆。
        let plain = vec![b'a'; 4 * 1024 * 1024];
        let compressed = gzip(&plain);
        assert!(compressed.len() < 10_000);
        let body = buffer(1000, &[&compressed[..]]).finish(Some("gzip")).unwrap();
        assert_eq!(body.data.len(), 1000);
        assert!(body.data.iter().all(|&byte| byte == b'a'));
        assert!(body.truncated);
    }

    #[test]
    fn truncated_compressed_input_yields_the_decodable_prefix() {
        let plain: Vec<u8> = (0..200_000u32).flat_map(|n| n.to_le_bytes()).collect();
        let compressed = gzip(&plain);
        // 上限比压缩后的数据小：只存下了压缩流的前一半。
        let half = compressed.len() / 2;
        let body = buffer(half, &[&compressed[..]]).finish(Some("gzip")).unwrap();
        assert!(body.truncated);
        assert!(!body.data.is_empty());
        assert!(plain.starts_with(&body.data), "解出的应当是原文的前缀");
        assert_eq!(body.size, compressed.len() as u64);
    }

    #[test]
    fn undecodable_bodies_are_kept_raw() {
        let body = buffer(100, &[b"not gzip at all"]).finish(Some("gzip")).unwrap();
        assert_eq!(body.data, b"not gzip at all");
        assert!(!body.truncated);

        let body = buffer(100, &[b"whatever"]).finish(Some("unknown-coding")).unwrap();
        assert_eq!(body.data, b"whatever");
    }

    #[test]
    fn incomplete_marks_truncated() {
        let mut body = buffer(100, &[b"partial"]);
        body.mark_incomplete();
        let body = body.finish(None).unwrap();
        assert_eq!(body.data, b"partial");
        assert!(body.truncated);
    }
}
