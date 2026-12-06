//! 从 TLS ClientHello 里取出服务器名（SNI）和 ALPN 列表。
//!
//! 只做解析，不依赖任何 TLS 库：代理用它决定一条连接要不要解密，
//! 服务用它给没有经过代理的连接补上域名（驱动会上报每条 TCP 流开头的一小段字节）。

/// 一条 TLS 记录的最大明文长度，外加一点余量。超过这个长度的"记录"不是 TLS。
const MAX_RECORD_LEN: usize = 16_384 + 256;

/// 握手消息的长度上限。真实的 ClientHello 只有几百到两三千字节。
const MAX_HELLO_LEN: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientHello {
    /// 服务器名，已转成小写。客户端没带 SNI 扩展时为 `None`。
    pub server_name: Option<String>,
    /// 客户端提出的应用层协议，按客户端的优先顺序。
    pub alpn: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloParse {
    /// 目前的数据看起来是 ClientHello 的开头，但还不完整。
    Incomplete,
    /// 不是 TLS ClientHello。
    NotTls,
    Hello(ClientHello),
}

/// 带边界检查的顺序读取。
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        if self.data.len() < count {
            return None;
        }
        let (head, tail) = self.data.split_at(count);
        self.data = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|bytes| bytes[0] as usize)
    }

    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]) as usize)
    }

    /// 读一个带 1 字节长度前缀的块。
    fn block8(&mut self) -> Option<&'a [u8]> {
        let length = self.u8()?;
        self.take(length)
    }

    /// 读一个带 2 字节长度前缀的块。
    fn block16(&mut self) -> Option<&'a [u8]> {
        let length = self.u16()?;
        self.take(length)
    }

    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// 解析连接开头的字节。
///
/// `data` 是客户端发来的、从连接第一个字节开始的数据，可以不完整：
/// 返回 [`HelloParse::Incomplete`] 时，拿到更多数据后带上全部数据再调一次。
pub fn parse_client_hello(data: &[u8]) -> HelloParse {
    // ClientHello 可以跨多条 TLS 记录，先把握手层的字节拼出来。
    let mut handshake: Vec<u8> = Vec::new();
    let mut rest = data;
    let mut needed: Option<usize> = None;

    loop {
        if let Some(needed) = needed {
            if handshake.len() >= needed {
                break;
            }
        }

        // 记录头：类型(1) 版本(2) 长度(2)
        if rest.is_empty() {
            return HelloParse::Incomplete;
        }
        if rest[0] != 0x16 {
            return HelloParse::NotTls;
        }
        if rest.len() >= 2 && rest[1] != 0x03 {
            return HelloParse::NotTls;
        }
        if rest.len() < 5 {
            return HelloParse::Incomplete;
        }
        let length = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if length == 0 || length > MAX_RECORD_LEN {
            return HelloParse::NotTls;
        }
        let available = (rest.len() - 5).min(length);
        handshake.extend_from_slice(&rest[5..5 + available]);

        // 握手头：类型(1) 长度(3)。尽早判断，免得对着非 TLS 的数据一直等下去。
        if needed.is_none() {
            if handshake.first().is_some_and(|&kind| kind != 0x01) {
                return HelloParse::NotTls;
            }
            if handshake.len() >= 4 {
                let body = (handshake[1] as usize) << 16
                    | (handshake[2] as usize) << 8
                    | handshake[3] as usize;
                if body > MAX_HELLO_LEN {
                    return HelloParse::NotTls;
                }
                needed = Some(4 + body);
            }
        }

        if available < length {
            // 这条记录还没收全。握手消息本身可能已经完整了（记录后半段是别的握手消息）。
            if needed.is_some_and(|needed| handshake.len() >= needed) {
                break;
            }
            return HelloParse::Incomplete;
        }
        rest = &rest[5 + length..];
    }

    let needed = needed.expect("循环只在长度已知时退出");
    match parse_hello_body(&handshake[4..needed]) {
        Some(hello) => HelloParse::Hello(hello),
        None => HelloParse::NotTls,
    }
}

fn parse_hello_body(body: &[u8]) -> Option<ClientHello> {
    let mut reader = Reader { data: body };
    reader.take(2)?; // client_version
    reader.take(32)?; // random
    reader.block8()?; // session_id
    reader.block16()?; // cipher_suites
    reader.block8()?; // compression_methods

    let mut hello = ClientHello::default();
    if reader.is_empty() {
        // 没有扩展（非常老的客户端）。
        return Some(hello);
    }

    let mut extensions = Reader {
        data: reader.block16()?,
    };
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let mut content = Reader {
            data: extensions.block16()?,
        };
        match kind {
            // server_name
            0 => {
                let mut names = Reader {
                    data: content.block16()?,
                };
                while !names.is_empty() {
                    let name_type = names.u8()?;
                    let name = names.block16()?;
                    if name_type == 0 && hello.server_name.is_none() {
                        hello.server_name = valid_host_name(name);
                    }
                }
            }
            // application_layer_protocol_negotiation
            16 => {
                let mut protocols = Reader {
                    data: content.block16()?,
                };
                while !protocols.is_empty() {
                    let protocol = protocols.block8()?;
                    if !protocol.is_empty() {
                        hello.alpn.push(protocol.to_vec());
                    }
                }
            }
            _ => {}
        }
    }
    Some(hello)
}

/// SNI 里的名字必须是一个普通的 DNS 主机名。不合规的（空的、带控制字符或路径分隔符的）
/// 一律当作没有：这个名字之后会被用来签发证书、写日志、显示在界面上。
fn valid_host_name(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    let valid = raw
        .iter()
        .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'));
    if !valid || raw[0] == b'.' || raw.contains(&0) {
        return None;
    }
    let name = String::from_utf8(raw.to_vec()).ok()?.to_ascii_lowercase();
    Some(name.trim_end_matches('.').to_owned()).filter(|name| !name.is_empty())
}

/// 供测试和其他 crate 的测试使用：构造一个最小的 ClientHello。
pub fn build_client_hello(server_name: Option<&str>, alpn: &[&[u8]]) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = server_name {
        let mut entry = vec![0u8];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name.as_bytes());
        let mut list = (entry.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&entry);
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&list);
    }
    if !alpn.is_empty() {
        let mut protocols = Vec::new();
        for protocol in alpn {
            protocols.push(protocol.len() as u8);
            protocols.extend_from_slice(protocol);
        }
        let mut list = (protocols.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&protocols);
        extensions.extend_from_slice(&16u16.to_be_bytes());
        extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&list);
    }

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x42; 32]);
    body.push(0); // session_id
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
    body.extend_from_slice(&[0x01, 0x00]); // compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(data: &[u8]) -> ClientHello {
        match parse_client_hello(data) {
            HelloParse::Hello(hello) => hello,
            other => panic!("应当解析成功，实际是 {other:?}"),
        }
    }

    #[test]
    fn extracts_sni_and_alpn() {
        let record = build_client_hello(Some("WWW.Example.COM"), &[b"h2", b"http/1.1"]);
        let parsed = hello(&record);
        assert_eq!(parsed.server_name.as_deref(), Some("www.example.com"));
        assert_eq!(parsed.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    }

    #[test]
    fn hello_without_sni_or_extensions() {
        let parsed = hello(&build_client_hello(None, &[]));
        assert_eq!(parsed, ClientHello::default());

        let parsed = hello(&build_client_hello(None, &[b"h2"]));
        assert_eq!(parsed.server_name, None);
        assert_eq!(parsed.alpn, vec![b"h2".to_vec()]);
    }

    #[test]
    fn every_prefix_is_incomplete_never_wrong() {
        let record = build_client_hello(Some("example.com"), &[b"h2"]);
        for cut in 0..record.len() {
            assert_eq!(
                parse_client_hello(&record[..cut]),
                HelloParse::Incomplete,
                "前 {cut} 个字节"
            );
        }
        // 后面跟着别的数据不影响结果。
        let mut extended = record.clone();
        extended.extend_from_slice(b"trailing application data");
        assert_eq!(hello(&extended).server_name.as_deref(), Some("example.com"));
    }

    #[test]
    fn hello_split_across_records() {
        let record = build_client_hello(Some("split.example.com"), &[b"http/1.1"]);
        let handshake = &record[5..];
        // 拆成三条记录。
        let mut split = Vec::new();
        for chunk in handshake.chunks(handshake.len() / 3 + 1) {
            split.extend_from_slice(&[0x16, 0x03, 0x03]);
            split.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            split.extend_from_slice(chunk);
        }
        assert_eq!(hello(&split).server_name.as_deref(), Some("split.example.com"));
        for cut in 0..split.len() {
            assert_eq!(parse_client_hello(&split[..cut]), HelloParse::Incomplete);
        }
    }

    #[test]
    fn non_tls_is_rejected_quickly() {
        assert_eq!(parse_client_hello(b"GET / HTTP/1.1\r\n"), HelloParse::NotTls);
        assert_eq!(parse_client_hello(b"G"), HelloParse::NotTls);
        assert_eq!(parse_client_hello(b"SSH-2.0-OpenSSH"), HelloParse::NotTls);
        // 握手记录，但不是 ClientHello（是 ServerHello）。
        assert_eq!(
            parse_client_hello(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0, 0, 0]),
            HelloParse::NotTls
        );
        // 版本号不对。
        assert_eq!(parse_client_hello(&[0x16, 0x02, 0x00, 0x00, 0x10]), HelloParse::NotTls);
        // 记录长度离谱。
        assert_eq!(parse_client_hello(&[0x16, 0x03, 0x01, 0xff, 0xff, 0x01]), HelloParse::NotTls);
        // 握手长度离谱。
        assert_eq!(
            parse_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0xff, 0xff, 0xff]),
            HelloParse::NotTls
        );
        assert_eq!(parse_client_hello(b""), HelloParse::Incomplete);
    }

    #[test]
    fn malformed_bodies_do_not_panic() {
        let record = build_client_hello(Some("example.com"), &[b"h2"]);
        // 翻转每一个字节，确认不会 panic，结果只可能是三种之一。
        for index in 0..record.len() {
            let mut corrupted = record.clone();
            corrupted[index] ^= 0xff;
            let _ = parse_client_hello(&corrupted);
        }
        // 握手体被截短但长度字段声称完整。
        let mut short = record.clone();
        let new_len = (record.len() - 5 - 10) as u16;
        short.truncate(record.len() - 10);
        short[3..5].copy_from_slice(&new_len.to_be_bytes());
        let body_len = (new_len as usize - 4) as u32;
        short[6..9].copy_from_slice(&body_len.to_be_bytes()[1..]);
        assert_eq!(parse_client_hello(&short), HelloParse::NotTls);
    }

    #[test]
    fn suspicious_server_names_are_dropped() {
        for name in ["../../etc/passwd", "a b.com", "evil\0.com", ".leading.dot", "名字.com"] {
            let parsed = hello(&build_client_hello(Some(name), &[]));
            assert_eq!(parsed.server_name, None, "{name:?}");
        }
        let parsed = hello(&build_client_hello(Some("trailing.dot."), &[]));
        assert_eq!(parsed.server_name.as_deref(), Some("trailing.dot"));
        let parsed = hello(&build_client_hello(Some("_srv.under_score.example"), &[]));
        assert_eq!(parsed.server_name.as_deref(), Some("_srv.under_score.example"));
    }
}
