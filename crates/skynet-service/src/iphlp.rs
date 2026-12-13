//! 没有驱动时的替代数据来源：定时读系统的 TCP 连接表。
//!
//! 只用于开发和演示（`--no-driver`）。它**不能拦截任何东西**，看不到 UDP，没有字节计数，
//! 存在时间短于轮询间隔的连接也会漏掉。好处是不需要驱动就能把服务、存储和界面跑起来。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use skynet_proto as proto;
use skynet_proto::{Event, EventFlowStats, EventHeader, FlowEvent};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::core::{Backend, Core};

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const MIB_TCP_STATE_LISTEN: u32 = 2;
const MIB_TCP_STATE_ESTAB: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Row {
    pid: u32,
    local: SocketAddr,
    remote: SocketAddr,
}

/// 连接表里的端口是网络字节序，放在 32 位字段的低 16 位。
fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

/// 读一种地址族的连接表。返回（已建立的连接, 正在监听的端口）。
fn read_table(family: u16) -> (Vec<Row>, HashSet<(u32, u16)>) {
    let mut rows = Vec::new();
    let mut listening = HashSet::new();

    // 用 u64 数组保证表头和各行是对齐的。
    let mut buffer: Vec<u64> = vec![0; 16 * 1024];
    for _ in 0..4 {
        let mut size = (buffer.len() * 8) as u32;
        // SAFETY: 缓冲的字节数如实传入，不够时系统把需要的大小写回 size。
        let status = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut size,
                0,
                family as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if status == ERROR_INSUFFICIENT_BUFFER {
            buffer = vec![0; size as usize / 8 + 1024];
            continue;
        }
        if status != NO_ERROR {
            return (rows, listening);
        }

        if family == AF_INET {
            // SAFETY: 调用成功，缓冲开头是表头，后面紧跟 dwNumEntries 行。
            let entries = unsafe {
                let table = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
                std::slice::from_raw_parts(
                    std::ptr::addr_of!((*table).table).cast::<MIB_TCPROW_OWNER_PID>(),
                    (*table).dwNumEntries as usize,
                )
            };
            for entry in entries {
                // 地址是网络字节序的 32 位整数，按内存里的字节顺序读出来就是点分顺序。
                let local = IpAddr::V4(Ipv4Addr::from(entry.dwLocalAddr.to_ne_bytes()));
                let remote = IpAddr::V4(Ipv4Addr::from(entry.dwRemoteAddr.to_ne_bytes()));
                match entry.dwState {
                    MIB_TCP_STATE_LISTEN => {
                        listening.insert((entry.dwOwningPid, port(entry.dwLocalPort)));
                    }
                    MIB_TCP_STATE_ESTAB => rows.push(Row {
                        pid: entry.dwOwningPid,
                        local: SocketAddr::new(local, port(entry.dwLocalPort)),
                        remote: SocketAddr::new(remote, port(entry.dwRemotePort)),
                    }),
                    _ => {}
                }
            }
        } else {
            // SAFETY: 同上，只是行的类型不同。
            let entries = unsafe {
                let table = buffer.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>();
                std::slice::from_raw_parts(
                    std::ptr::addr_of!((*table).table).cast::<MIB_TCP6ROW_OWNER_PID>(),
                    (*table).dwNumEntries as usize,
                )
            };
            for entry in entries {
                let local = IpAddr::V6(Ipv6Addr::from(entry.ucLocalAddr));
                let remote = IpAddr::V6(Ipv6Addr::from(entry.ucRemoteAddr));
                match entry.dwState {
                    MIB_TCP_STATE_LISTEN => {
                        listening.insert((entry.dwOwningPid, port(entry.dwLocalPort)));
                    }
                    MIB_TCP_STATE_ESTAB => rows.push(Row {
                        pid: entry.dwOwningPid,
                        local: SocketAddr::new(local, port(entry.dwLocalPort)),
                        remote: SocketAddr::new(remote, port(entry.dwRemotePort)),
                    }),
                    _ => {}
                }
            }
        }
        break;
    }
    (rows, listening)
}

/// 当前所有已建立的 TCP 连接，以及每条是不是入站的（本地端口正被同一个进程监听）。
fn snapshot() -> HashMap<Row, bool> {
    let mut connections = HashMap::new();
    for family in [AF_INET, AF_INET6] {
        let (rows, listening) = read_table(family);
        for row in rows {
            let inbound = listening.contains(&(row.pid, row.local.port()));
            connections.insert(row, inbound);
        }
    }
    connections
}

pub struct IphlpBackend {
    report_loopback: AtomicBool,
    stop: AtomicBool,
}

impl Backend for IphlpBackend {
    fn kind(&self) -> &'static str {
        "iphlp"
    }
    fn connected(&self) -> bool {
        true
    }
    fn driver_version(&self) -> Option<u32> {
        None
    }
    fn stats(&self) -> Option<proto::Stats> {
        None
    }
    fn set_verdict(&self, _verdict: proto::Verdict) -> Result<()> {
        Ok(())
    }
    fn flush_cache(&self) -> Result<()> {
        Ok(())
    }
    fn set_config(&self, config: proto::Config) -> Result<()> {
        self.report_loopback
            .store(config.flags & proto::CFG_REPORT_LOOPBACK != 0, Ordering::Relaxed);
        Ok(())
    }
    fn set_redirect(&self, _config: proto::RedirectConfig, _app_hashes: &[u64]) -> Result<()> {
        Ok(())
    }
}

pub struct IphlpTask {
    backend: Arc<IphlpBackend>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl IphlpTask {
    pub fn start(core: Arc<Core>) -> IphlpTask {
        let backend = Arc::new(IphlpBackend {
            report_loopback: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        });
        let epoch = core.set_backend(backend.clone());
        let thread = {
            let backend = backend.clone();
            std::thread::Builder::new()
                .name("skynet-iphlp".into())
                .spawn(move || run(core, backend, epoch))
                .expect("创建线程失败")
        };
        IphlpTask {
            backend,
            thread: Some(thread),
        }
    }

    pub fn stop(&mut self) {
        self.backend.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for IphlpTask {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(core: Arc<Core>, backend: Arc<IphlpBackend>, epoch: u64) {
    let mut known: HashMap<Row, u64> = HashMap::new();
    let mut next_id = 1u64;
    while !backend.stop.load(Ordering::SeqCst) {
        let current = snapshot();
        let report_loopback = backend.report_loopback.load(Ordering::Relaxed);

        let gone: Vec<Row> = known.keys().filter(|row| !current.contains_key(row)).copied().collect();
        for row in gone {
            if let Some(flow_id) = known.remove(&row) {
                core.handle_backend_event(epoch, Event::FlowClosed(EventFlowStats {
                    header: EventHeader::default(),
                    flow_id,
                    ..EventFlowStats::default()
                }));
            }
        }

        for (row, inbound) in current {
            if known.contains_key(&row) {
                continue;
            }
            let loopback = row.remote.ip().is_loopback() || row.local.ip() == row.remote.ip();
            if loopback && !report_loopback {
                continue;
            }
            let flow_id = next_id;
            next_id += 1;
            known.insert(row, flow_id);
            core.handle_backend_event(epoch, Event::FlowEstablished(FlowEvent {
                timestamp: 0,
                flags: if loopback { proto::EVF_LOOPBACK } else { 0 },
                flow_id,
                process_id: row.pid as u64,
                app_hash: 0,
                endpoints: crate::core::endpoints(
                    proto::IPPROTO_TCP,
                    if inbound { proto::DIR_IN } else { proto::DIR_OUT },
                    row.local,
                    row.remote,
                ),
                app_path: String::new(),
            }));
        }

        let deadline = std::time::Instant::now() + POLL_INTERVAL;
        while std::time::Instant::now() < deadline && !backend.stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sees_a_real_loopback_connection_with_the_right_direction() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(address).unwrap();
        let (server, _) = listener.accept().unwrap();
        let pid = std::process::id();

        let connections = snapshot();
        let outbound = Row {
            pid,
            local: client.local_addr().unwrap(),
            remote: address,
        };
        let inbound = Row {
            pid,
            local: address,
            remote: client.local_addr().unwrap(),
        };
        assert_eq!(connections.get(&outbound), Some(&false), "客户端一侧是出站");
        assert_eq!(connections.get(&inbound), Some(&true), "服务端一侧是入站");
        drop((client, server));
    }
}
