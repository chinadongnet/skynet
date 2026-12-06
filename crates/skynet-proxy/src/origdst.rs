//! 查出一条被驱动重定向过来的连接原本要去哪里。
//!
//! 驱动把目的地址改成代理时，会按"连接在客户端一侧的端口"记下一份
//! [`skynet_proto::RedirectContext`]（原始目的地址和发起连接的进程）。代理接受连接后，
//! 拿对端端口向驱动把它取回来（`IOCTL_SKYNET_QUERY_REDIRECT`，每条记录只能取一次）。
//!
//! 没有用 WFP 自带的重定向上下文（`SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT`）：那块内存
//! 由驱动分配、WFP 持有，要到客户端关闭套接字才释放，驱动卸载时可能还在，开着
//! Driver Verifier 时会被当成驱动的内存泄漏而蓝屏。
//!
//! 另外还有一份"重定向记录"（`SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS`），是 WFP
//! 内部用的不透明数据。代理向真正的目的地发起连接之前，要用
//! `SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS` 把它设到新套接字上，WFP 才知道这条新连接
//! 是原连接的延续。

use std::io;
use std::net::SocketAddr;

use tokio::net::{TcpSocket, TcpStream};

/// 一条被重定向的连接的来历。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// 原始目的地址。
    pub remote: SocketAddr,
    /// 发起连接的进程；不知道时为 0。
    pub pid: u32,
    /// WFP 的重定向记录，原样传给出站套接字。可以为空。
    pub records: Vec<u8>,
}

pub trait OriginalDestination: Send + Sync + 'static {
    /// 查询 `client` 这条连接的来历。
    ///
    /// 返回 `Ok(None)` 表示它不是被驱动重定向过来的（有人直接连了代理端口），
    /// 这样的连接代理会直接关掉。
    fn resolve(&self, client: &TcpStream) -> io::Result<Option<Redirect>>;

    /// 在 `upstream` 发起连接之前调用。
    fn prepare_upstream(&self, upstream: &TcpSocket, redirect: &Redirect) -> io::Result<()>;
}

#[cfg(windows)]
pub use windows_impl::WfpRedirect;

#[cfg(windows)]
mod windows_impl {
    use std::os::windows::io::AsRawSocket;
    use std::ptr;

    use std::sync::Arc;

    use skynet_proto::{RedirectContext, FAMILY_V4, FAMILY_V6};
    use windows_sys::Win32::Networking::WinSock::{
        WSAGetLastError, WSAIoctl, SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
        SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS, SOCKET,
    };

    use super::*;

    /// 重定向记录的大小没有文档上限，实际只有几百字节。
    const RECORDS_BUFFER: usize = 8192;

    /// 向驱动查询一条连接的来历。参数是代理接到连接的地址族（`FAMILY_*`）和连接在
    /// 客户端一侧的端口；不是被重定向来的连接返回 `None`。
    pub type RedirectLookup = dyn Fn(u8, u16) -> Option<RedirectContext> + Send + Sync;

    /// 原始目的地址向驱动查询，重定向记录通过 WFP 的套接字控制码查询。
    pub struct WfpRedirect {
        lookup: Arc<RedirectLookup>,
    }

    impl WfpRedirect {
        pub fn new(lookup: Arc<RedirectLookup>) -> WfpRedirect {
            WfpRedirect { lookup }
        }
    }

    /// 查询类的 WSAIoctl。返回写入 `out` 的字节数。
    fn query(socket: SOCKET, code: u32, out: &mut [u8]) -> io::Result<usize> {
        let mut returned = 0u32;
        // SAFETY: 输出缓冲区和长度来自同一个切片；不使用重叠 I/O。
        let result = unsafe {
            WSAIoctl(
                socket,
                code,
                ptr::null(),
                0,
                out.as_mut_ptr().cast(),
                out.len() as u32,
                &mut returned,
                ptr::null_mut(),
                None,
            )
        };
        if result != 0 {
            // SAFETY: 读取线程的最后一个 Winsock 错误码。
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(returned as usize)
    }


    impl OriginalDestination for WfpRedirect {
        fn resolve(&self, client: &TcpStream) -> io::Result<Option<Redirect>> {
            let socket = client.as_raw_socket() as SOCKET;

            let peer = client.peer_addr()?;
            let family = if peer.is_ipv4() { FAMILY_V4 } else { FAMILY_V6 };
            let Some(context) = (self.lookup)(family, peer.port()) else {
                return Ok(None);
            };
            // 魔数不对：不是我们的驱动给的东西。
            let Some(remote) = context.original_destination() else {
                return Ok(None);
            };

            let mut records = vec![0u8; RECORDS_BUFFER];
            let records = match query(socket, SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS, &mut records)
            {
                Ok(length) => {
                    records.truncate(length);
                    records
                }
                // 拿不到记录不影响代理工作，只是出站连接少了一层关联。
                Err(error) => {
                    tracing::debug!(%error, "查询重定向记录失败");
                    Vec::new()
                }
            };

            Ok(Some(Redirect {
                remote,
                pid: context.process_id as u32,
                records,
            }))
        }

        fn prepare_upstream(&self, upstream: &TcpSocket, redirect: &Redirect) -> io::Result<()> {
            if redirect.records.is_empty() {
                return Ok(());
            }
            let mut returned = 0u32;
            // SAFETY: 输入缓冲区和长度来自同一个 Vec；不使用重叠 I/O。
            let result = unsafe {
                WSAIoctl(
                    upstream.as_raw_socket() as SOCKET,
                    SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS,
                    redirect.records.as_ptr().cast(),
                    redirect.records.len() as u32,
                    ptr::null_mut(),
                    0,
                    &mut returned,
                    ptr::null_mut(),
                    None,
                )
            };
            if result != 0 {
                // SAFETY: 读取线程的最后一个 Winsock 错误码。
                return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// 一条普通的本机连接（没有经过驱动重定向）应当被识别为"不是重定向来的"，
        /// 而不是报错或给出一个瞎编的目的地址。
        #[tokio::test]
        async fn plain_connections_are_not_mistaken_for_redirected_ones() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let client = tokio::spawn(TcpStream::connect(address));
            let (accepted, _) = listener.accept().await.unwrap();
            let _client = client.await.unwrap().unwrap();

            let nothing = WfpRedirect::new(Arc::new(|_, _| None));
            assert_eq!(nothing.resolve(&accepted).unwrap(), None);
        }

        /// 驱动认得这条连接时，按"地址族 + 客户端端口"查到它的来历。
        #[tokio::test]
        async fn the_driver_is_asked_about_the_clients_port() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let client = tokio::spawn(TcpStream::connect(address));
            let (accepted, _) = listener.accept().await.unwrap();
            let client = client.await.unwrap().unwrap();
            let client_port = client.local_addr().unwrap().port();

            let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
            let lookup = {
                let asked = asked.clone();
                move |family: u8, port: u16| {
                    asked.lock().unwrap().push((family, port));
                    let mut context = RedirectContext {
                        magic: skynet_proto::REDIRECT_MAGIC,
                        family: FAMILY_V4,
                        remote_port: 443,
                        process_id: 4321,
                        ..Default::default()
                    };
                    context.remote_addr[..4].copy_from_slice(&[93, 184, 216, 34]);
                    Some(context)
                }
            };

            let redirect = WfpRedirect::new(Arc::new(lookup)).resolve(&accepted).unwrap().unwrap();
            assert_eq!(redirect.remote, "93.184.216.34:443".parse().unwrap());
            assert_eq!(redirect.pid, 4321);
            // 这条连接其实没有经过 WFP 重定向，所以没有重定向记录。
            assert!(redirect.records.is_empty());
            assert_eq!(*asked.lock().unwrap(), vec![(FAMILY_V4, client_port)]);
        }
    }
}
