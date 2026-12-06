//! 启动时从 Windows 的 DNS 客户端缓存里补上"地址 → 域名"的对应关系。
//!
//! 域名是靠驱动截到的 DNS 应答认出来的（见 [`crate::names`]）。服务启动或重启之前
//! 解析过的名字还留在系统的 DNS 缓存里，程序再连这些地方时系统不会重新查询，服务也就
//! 认不出域名——按域名写的规则对这些连接不起作用，直到系统缓存过期为止。
//! 所以服务启动时把系统缓存读一遍。只读，不发任何网络请求，也不改动系统缓存。
//!
//! 缓存里有哪些名字要靠 `DnsGetCacheDataTable` 列出来（`ipconfig /displaydns` 用的就是它）。
//! 这个函数没有写进 SDK 的头文件，所以运行时按名字去找，找不到就当缓存是空的；
//! 每个名字对应的地址再用有文档的 `DnsQuery_W`（只查缓存）取出来。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use windows_sys::Win32::NetworkManagement::Dns::{
    DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_NO_WIRE_QUERY, DNS_RECORDA, DNS_RECORDW, DNS_TYPE_A,
    DNS_TYPE_AAAA,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32};

use crate::names::DnsAnswer;

/// 最多读这么多个名字。系统缓存一般只有几十到几百条。
const MAX_NAMES: usize = 4096;
/// 域名的最大长度（字符）。
const MAX_NAME_CHARS: usize = 253;

/// `DnsGetCacheDataTable` 返回的链表节点。只用到前三个字段。
#[repr(C)]
struct CacheEntry {
    next: *mut CacheEntry,
    name: *const u16,
    record_type: u16,
    _data_length: u16,
    _flags: u32,
}

type GetCacheDataTable = unsafe extern "system" fn(*mut *mut CacheEntry) -> i32;

/// 系统缓存里有地址记录的名字（以 0 结尾的 UTF-16）和记录类型。
fn cached_names() -> Vec<(Vec<u16>, u16)> {
    let dll: Vec<u16> = "dnsapi.dll".encode_utf16().chain(Some(0)).collect();
    let mut names = Vec::new();
    // SAFETY: 字符串都以 0 结尾；函数按它实际的签名调用；链表节点在本函数里只读，
    // 每个指针在解引用前都检查过是否为空，名字的长度有上限。
    unsafe {
        let module = LoadLibraryExW(dll.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() {
            return names;
        }
        let Some(function) = GetProcAddress(module, c"DnsGetCacheDataTable".as_ptr().cast()) else {
            return names;
        };
        let function: GetCacheDataTable = std::mem::transmute(function);

        let mut head: *mut CacheEntry = ptr::null_mut();
        if function(&mut head) == 0 {
            return names;
        }
        // 这张表故意不释放：它由系统的 RPC 存根分配，该用哪个函数释放没有文档，
        // 用错了会破坏堆。服务每次启动只读一次，大小不过几十 KB。
        let mut entry = head;
        while !entry.is_null() && names.len() < MAX_NAMES {
            let current = &*entry;
            if !current.name.is_null()
                && (current.record_type == DNS_TYPE_A || current.record_type == DNS_TYPE_AAAA)
            {
                let mut length = 0;
                while length <= MAX_NAME_CHARS && *current.name.add(length) != 0 {
                    length += 1;
                }
                if length > 0 && length <= MAX_NAME_CHARS {
                    let mut name = std::slice::from_raw_parts(current.name, length).to_vec();
                    name.push(0);
                    names.push((name, current.record_type));
                }
            }
            entry = current.next;
        }
    }
    names
}

/// 把缓存里的名字整理成和 DNS 应答里一样的写法；不像主机名的返回 `None`。
fn clean_name(raw: &[u16]) -> Option<String> {
    let name = String::from_utf16(raw).ok()?;
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let acceptable = !name.is_empty()
        && name.len() <= MAX_NAME_CHARS
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    acceptable.then_some(name)
}

/// 只查系统缓存，取一个名字的地址。
fn cached_addresses(name: &[u16], record_type: u16) -> Vec<IpAddr> {
    let mut addresses = Vec::new();
    let mut records: *mut DNS_RECORDA = ptr::null_mut();
    // SAFETY: name 以 0 结尾；DNS_QUERY_NO_WIRE_QUERY 保证不发网络请求；
    // 返回的记录链表只读，用完交还给 DnsFree。
    unsafe {
        let status = DnsQuery_W(
            name.as_ptr(),
            record_type,
            DNS_QUERY_NO_WIRE_QUERY,
            ptr::null_mut(),
            &mut records,
            ptr::null_mut(),
        );
        if status != 0 || records.is_null() {
            return addresses;
        }
        let mut record = records.cast::<DNS_RECORDW>();
        while !record.is_null() {
            let current = &*record;
            match current.wType {
                DNS_TYPE_A if current.wDataLength as usize >= 4 => {
                    // 地址在内存里是网络字节序。
                    addresses.push(IpAddr::V4(Ipv4Addr::from(current.Data.A.IpAddress.to_ne_bytes())));
                }
                DNS_TYPE_AAAA if current.wDataLength as usize >= 16 => {
                    addresses.push(IpAddr::V6(Ipv6Addr::from(current.Data.AAAA.Ip6Address.IP6Byte)));
                }
                // CNAME 之类：链上的地址都算在被查询的名字头上。
                _ => {}
            }
            record = current.pNext;
        }
        DnsFree(records.cast(), DnsFreeRecordList);
    }
    addresses
}

/// 读出系统 DNS 缓存里所有"名字 → 地址"的对应关系。读不到时返回空列表。
pub fn read_system_cache() -> Vec<DnsAnswer> {
    let mut answers = Vec::new();
    for (raw, record_type) in cached_names() {
        let Some(name) = clean_name(&raw[..raw.len() - 1]) else {
            continue;
        };
        let addresses = cached_addresses(&raw, record_type);
        if !addresses.is_empty() {
            answers.push(DnsAnswer { name, addresses });
        }
    }
    answers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_normalised_like_dns_answers() {
        let utf16 = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(clean_name(&utf16("WWW.Example.COM.")).as_deref(), Some("www.example.com"));
        assert_eq!(clean_name(&utf16("_srv.host-1.local")).as_deref(), Some("_srv.host-1.local"));
        assert_eq!(clean_name(&utf16("")), None);
        assert_eq!(clean_name(&utf16("bad name")), None);
        assert_eq!(clean_name(&utf16("exa\u{4e2d}mple.com")), None);
    }

    /// 只读地走一遍真实的系统缓存：不管里面有什么，都不能出错，结果要像样。
    #[test]
    fn reading_the_system_cache_is_harmless() {
        for answer in read_system_cache() {
            assert!(!answer.name.is_empty());
            assert!(!answer.addresses.is_empty());
        }
    }
}
