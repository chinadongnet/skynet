//! 给远端地址找域名：DNS 应答的解析与缓存，以及从 TCP 流开头取主机名。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use skynet_proxy::sni::{parse_client_hello, HelloParse};

/// 缓存里最多放多少个地址。
const MAX_ENTRIES: usize = 100_000;

/// 一个 DNS 应答里和我们有关的内容。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    /// 被查询的名字（小写，不带结尾的点）。
    pub name: String,
    /// 应答里所有的 A / AAAA 地址。CNAME 链上的地址也算在被查询的名字头上——
    /// 程序连的是它查的那个名字。
    pub addresses: Vec<IpAddr>,
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.data.get(self.position..self.position + 2)?;
        self.position += 2;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let bytes = self.data.get(self.position..self.position.checked_add(count)?)?;
        self.position += count;
        Some(bytes)
    }

    /// 读一个域名，处理压缩指针。读完后位置停在名字在原处的结尾。
    fn name(&mut self) -> Option<String> {
        let mut name = String::new();
        let mut cursor = self.position;
        let mut resume = None;
        // 压缩指针只能指向前面，跳转次数有限，防止成环。
        let mut jumps = 0;
        loop {
            let length = *self.data.get(cursor)? as usize;
            match length {
                0 => {
                    cursor += 1;
                    break;
                }
                length if length & 0xC0 == 0xC0 => {
                    let low = *self.data.get(cursor + 1)? as usize;
                    let target = ((length & 0x3F) << 8) | low;
                    if resume.is_none() {
                        resume = Some(cursor + 2);
                    }
                    jumps += 1;
                    if jumps > 32 || target >= cursor {
                        return None;
                    }
                    cursor = target;
                }
                length if length & 0xC0 != 0 => return None,
                length => {
                    let label = self.data.get(cursor + 1..cursor + 1 + length)?;
                    if !name.is_empty() {
                        name.push('.');
                    }
                    for &byte in label {
                        // 只接受主机名里会出现的字符，其余的（包括点和控制字符）整个丢弃。
                        if !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) {
                            return None;
                        }
                        name.push(byte.to_ascii_lowercase() as char);
                    }
                    if name.len() > 253 {
                        return None;
                    }
                    cursor += 1 + length;
                }
            }
        }
        self.position = resume.unwrap_or(cursor);
        Some(name)
    }
}

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// 解析一个 DNS 应答报文。不是应答、不是成功的查询结果、或者格式不对时返回 `None`。
pub fn parse_dns_response(data: &[u8]) -> Option<DnsAnswer> {
    let mut reader = Reader { data, position: 0 };
    let _id = reader.u16()?;
    let flags = reader.u16()?;
    let questions = reader.u16()?;
    let answers = reader.u16()?;
    let _authority = reader.u16()?;
    let _additional = reader.u16()?;

    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xF;
    let rcode = flags & 0xF;
    if !is_response || opcode != 0 || rcode != 0 || questions != 1 {
        return None;
    }

    let name = reader.name()?;
    let _qtype = reader.u16()?;
    let qclass = reader.u16()?;
    if qclass != CLASS_IN || name.is_empty() {
        return None;
    }

    let mut addresses = Vec::new();
    for _ in 0..answers {
        reader.name()?;
        let record_type = reader.u16()?;
        let class = reader.u16()?;
        let _ttl = reader.take(4)?;
        let length = reader.u16()? as usize;
        let rdata = reader.take(length)?;
        if class != CLASS_IN {
            continue;
        }
        match (record_type, rdata.len()) {
            (TYPE_A, 4) => addresses.push(IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]))),
            (TYPE_AAAA, 16) => {
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(rdata);
                addresses.push(IpAddr::V6(Ipv6Addr::from(bytes)));
            }
            _ => {}
        }
    }
    Some(DnsAnswer { name, addresses })
}

/// 解析驱动送上来的 DNS 数据。
///
/// 驱动在数据报层截到的入站数据，按系统版本和路径的不同，可能从 DNS 报文开始，
/// 也可能前面还带着 8 字节的 UDP 头。两种都试，严格的格式检查保证不会认错。
pub fn parse_dns_datagram(data: &[u8]) -> Option<DnsAnswer> {
    parse_dns_response(data).or_else(|| data.get(8..).and_then(parse_dns_response))
}

/// 地址 → 域名的缓存。
///
/// 同一个地址对应多个名字时记最近查到的那个。这只是个猜测（共享 IP 的站点会猜错），
/// 能拿到 TLS SNI 或 HTTP Host 时以那个为准。
#[derive(Default)]
pub struct NameCache {
    entries: HashMap<IpAddr, (String, u64)>,
    /// 单调递增的序号，用来在缓存满时淘汰最旧的一半。
    clock: u64,
}

impl NameCache {
    pub fn record(&mut self, answer: &DnsAnswer) {
        for &address in &answer.addresses {
            if address.is_unspecified() || address.is_loopback() {
                continue;
            }
            self.clock += 1;
            self.entries.insert(address, (answer.name.clone(), self.clock));
        }
        if self.entries.len() > MAX_ENTRIES {
            let cutoff = self.clock - (MAX_ENTRIES / 2) as u64;
            self.entries.retain(|_, (_, stamp)| *stamp > cutoff);
        }
    }

    /// 只补上还不认识的地址，已经有名字的不动。用于导入比现有记录更旧的数据
    /// （启动时读到的系统 DNS 缓存）。返回新补上的地址数。
    pub fn record_missing(&mut self, answer: &DnsAnswer) -> usize {
        let mut added = 0;
        for &address in &answer.addresses {
            if address.is_unspecified() || address.is_loopback() || self.entries.contains_key(&address) {
                continue;
            }
            if self.entries.len() >= MAX_ENTRIES {
                break;
            }
            self.clock += 1;
            self.entries.insert(address, (answer.name.clone(), self.clock));
            added += 1;
        }
        added
    }

    pub fn lookup(&self, address: IpAddr) -> Option<&str> {
        self.entries.get(&address).map(|(name, _)| name.as_str())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// 从一条 TCP 流出站方向开头的字节里取主机名。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadHost {
    /// 找到了。
    Found(String),
    /// 数据还不够，再来一些也许能找到。
    NeedMore,
    /// 这条流里没有主机名。
    None,
}

/// TLS ClientHello 取 SNI；明文 HTTP 请求取 Host 头。
pub fn host_from_stream_head(data: &[u8]) -> HeadHost {
    match parse_client_hello(data) {
        HelloParse::Hello(hello) => {
            return hello.server_name.map_or(HeadHost::None, HeadHost::Found);
        }
        HelloParse::Incomplete => return HeadHost::NeedMore,
        HelloParse::NotTls => {}
    }
    match skynet_proxy::http1::looks_like_http1(data) {
        Some(true) => {}
        Some(false) => return HeadHost::None,
        None => return HeadHost::NeedMore,
    }
    let Some(head_end) = data.windows(4).position(|window| window == b"\r\n\r\n") else {
        return HeadHost::NeedMore;
    };
    let head = String::from_utf8_lossy(&data[..head_end]);
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("host") {
            continue;
        }
        // 去掉端口；IPv6 字面量形如 [::1]:8080。
        let value = value.trim();
        let host = match value.strip_prefix('[') {
            Some(rest) => rest.split(']').next().unwrap_or(rest),
            None => value.rsplit_once(':').map_or(value, |(host, port)| {
                if port.bytes().all(|byte| byte.is_ascii_digit()) {
                    host
                } else {
                    value
                }
            }),
        };
        let valid = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b':'));
        return if valid {
            HeadHost::Found(host.to_ascii_lowercase())
        } else {
            HeadHost::None
        };
    }
    HeadHost::None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.').filter(|label| !label.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// 构造一个应答：问题是 `name`，应答里先是一条 CNAME，然后是若干地址记录，
    /// 记录名都用压缩指针。
    fn response(name: &str, addresses: &[IpAddr]) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0x81, 0x80, 0, 1];
        out.extend_from_slice(&(addresses.len() as u16 + 1).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend(encode_name(name));
        out.extend_from_slice(&[0, 1, 0, 1]);

        // CNAME：name -> cdn.example.net
        out.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
        let target = encode_name("cdn.example.net");
        let target_offset = out.len() + 2;
        out.extend_from_slice(&(target.len() as u16).to_be_bytes());
        out.extend(target);

        for address in addresses {
            out.extend_from_slice(&[0xC0 | (target_offset >> 8) as u8, target_offset as u8]);
            match address {
                IpAddr::V4(v4) => {
                    out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.extend_from_slice(&[0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                    out.extend_from_slice(&v6.octets());
                }
            }
        }
        out
    }

    #[test]
    fn parses_answers_through_cname_and_compression() {
        let addresses: Vec<IpAddr> = vec![
            "93.184.216.34".parse().unwrap(),
            "2606:2800:220:1::1".parse().unwrap(),
        ];
        let packet = response("WWW.Example.com", &addresses);
        let answer = parse_dns_response(&packet).unwrap();
        assert_eq!(answer.name, "www.example.com");
        assert_eq!(answer.addresses, addresses);

        // 前面带 UDP 头也能认出来。
        let mut with_udp_header = vec![0x00, 0x35, 0xC0, 0x01, 0x00, 0x40, 0x00, 0x00];
        with_udp_header.extend_from_slice(&packet);
        assert_eq!(parse_dns_response(&with_udp_header), None);
        assert_eq!(parse_dns_datagram(&with_udp_header), Some(answer));
    }

    #[test]
    fn rejects_queries_errors_and_garbage() {
        let good = response("example.com", &["1.2.3.4".parse().unwrap()]);

        let mut query = good.clone();
        query[2] &= 0x7F;
        assert_eq!(parse_dns_response(&query), None, "查询不是应答");

        let mut failed = good.clone();
        failed[3] |= 0x03;
        assert_eq!(parse_dns_response(&failed), None, "NXDOMAIN");

        // 每一种截断都不能崩溃，也不能得到地址比完整报文还多的结果。
        for length in 0..good.len() {
            if let Some(answer) = parse_dns_response(&good[..length]) {
                panic!("截断到 {length} 字节不应解析成功：{answer:?}");
            }
        }

        // 指向自己的压缩指针。
        let mut looped = vec![0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        looped.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        assert_eq!(parse_dns_response(&looped), None);

        // 名字里有不该出现的字符。
        let mut odd = vec![0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        odd.extend_from_slice(&[3, b'a', b' ', b'b', 0, 0, 1, 0, 1]);
        assert_eq!(parse_dns_response(&odd), None);

        for seed in 0..2000u32 {
            let noise: Vec<u8> = (0..64).map(|index| (seed.wrapping_mul(2654435761).rotate_left(index) >> 3) as u8).collect();
            let _ = parse_dns_datagram(&noise);
        }
    }

    #[test]
    fn cache_keeps_the_latest_name_and_stays_bounded() {
        let mut cache = NameCache::default();
        let address: IpAddr = "203.0.113.5".parse().unwrap();
        cache.record(&DnsAnswer {
            name: "old.example".into(),
            addresses: vec![address, "127.0.0.1".parse().unwrap(), "0.0.0.0".parse().unwrap()],
        });
        cache.record(&DnsAnswer {
            name: "new.example".into(),
            addresses: vec![address],
        });
        assert_eq!(cache.lookup(address), Some("new.example"));
        assert_eq!(cache.lookup("127.0.0.1".parse().unwrap()), None, "回环和未指定地址不记");
        assert_eq!(cache.len(), 1);

        for index in 0..(MAX_ENTRIES as u32 + 10) {
            cache.record(&DnsAnswer {
                name: "bulk.example".into(),
                addresses: vec![IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + index))],
            });
        }
        assert!(cache.len() <= MAX_ENTRIES);
        let newest = IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + MAX_ENTRIES as u32 + 9));
        assert_eq!(cache.lookup(newest), Some("bulk.example"), "淘汰的是旧的");
    }

    #[test]
    fn older_data_only_fills_the_gaps() {
        let known: IpAddr = "93.184.216.34".parse().unwrap();
        let unknown: IpAddr = "93.184.216.35".parse().unwrap();
        let mut cache = NameCache::default();
        cache.record(&DnsAnswer {
            name: "fresh.example".into(),
            addresses: vec![known],
        });

        // 系统 DNS 缓存里的数据比我们亲眼看到的应答旧：只补空缺，不覆盖。
        let added = cache.record_missing(&DnsAnswer {
            name: "stale.example".into(),
            addresses: vec![known, unknown, "127.0.0.1".parse().unwrap()],
        });
        assert_eq!(added, 1);
        assert_eq!(cache.lookup(known), Some("fresh.example"));
        assert_eq!(cache.lookup(unknown), Some("stale.example"));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn host_from_tls_and_http() {
        let hello = skynet_proxy::sni::build_client_hello(Some("secure.example.com"), &[b"h2"]);
        assert_eq!(host_from_stream_head(&hello), HeadHost::Found("secure.example.com".into()));
        assert_eq!(host_from_stream_head(&hello[..20]), HeadHost::NeedMore);
        let no_sni = skynet_proxy::sni::build_client_hello(None, &[]);
        assert_eq!(host_from_stream_head(&no_sni), HeadHost::None);

        let request = b"GET /index.html HTTP/1.1\r\nUser-Agent: x\r\nHost: Plain.Example.com:8080\r\n\r\n";
        assert_eq!(host_from_stream_head(request), HeadHost::Found("plain.example.com".into()));
        assert_eq!(host_from_stream_head(&request[..30]), HeadHost::NeedMore);
        assert_eq!(
            host_from_stream_head(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n"),
            HeadHost::Found("2001:db8::1".into())
        );
        assert_eq!(host_from_stream_head(b"GET / HTTP/1.0\r\n\r\n"), HeadHost::None);
        assert_eq!(host_from_stream_head(b"GET / HTTP/1.1\r\nHost: bad host\r\n\r\n"), HeadHost::None);
        assert_eq!(host_from_stream_head(b"SSH-2.0-OpenSSH_9.6\r\n"), HeadHost::None);
        assert_eq!(host_from_stream_head(b""), HeadHost::NeedMore);
    }
}
