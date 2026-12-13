//! 程序和进程的信息：路径换算、数字签名、文件哈希、父进程链、服务宿主里的服务名。
//!
//! 签名校验不联网：吊销检查关闭，证书链只用本机缓存。这个服务本身就是防火墙，
//! 在判定连接的路径上发起网络请求会让自己等自己。

use std::collections::HashMap;
use std::ffi::c_void;
use std::io::Read;
use std::ptr;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use skynet_ipc::{AppInfo, ProcessRef, SignatureState};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_MORE_DATA, FILETIME, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, QueryDosDeviceW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::core::{bare_app, AppResolver};

/// 没有内嵌签名。
const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B_0003_u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B_0001_u32 as i32;
/// 缓存的程序信息多久重新核对一次文件有没有变。
const RECHECK_INTERVAL: Duration = Duration::from_secs(5);
/// 服务名列表缓存多久。
const SERVICES_TTL: Duration = Duration::from_secs(5);
/// 父进程链最多追多少层。
const MAX_PARENTS: usize = 8;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

fn from_wide(buffer: &[u16]) -> String {
    let length = buffer.iter().position(|&unit| unit == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..length])
}

/// 自动关闭的句柄。
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: 句柄由对应的打开函数返回，只在这里关闭一次。
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// 以只读、最大共享的方式打开文件（正在运行的程序也能打开）。
fn open_file(path: &str) -> Option<Handle> {
    let path = wide(path);
    // SAFETY: path 以 0 结尾，其余参数是常量。
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    (handle != INVALID_HANDLE_VALUE).then_some(Handle(handle))
}

// ---------------------------------------------------------------------------
// 路径换算
// ---------------------------------------------------------------------------

/// 盘符和 NT 设备名的对应表，例如 `C:` ↔ `\Device\HarddiskVolume3`。
#[derive(Default)]
struct Volumes {
    /// (小写的设备名, 盘符)。
    entries: Vec<(String, String)>,
    loaded: Option<Instant>,
}

impl Volumes {
    fn load() -> Volumes {
        let mut entries = Vec::new();
        let mut buffer = [0u16; 512];
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let name = wide(&drive);
            // SAFETY: name 以 0 结尾；buffer 的长度如实传入。
            let length = unsafe { QueryDosDeviceW(name.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32) };
            if length != 0 {
                entries.push((from_wide(&buffer).to_lowercase(), drive));
            }
        }
        Volumes {
            entries,
            loaded: Some(Instant::now()),
        }
    }

    fn to_dos(&self, nt_path: &str) -> Option<String> {
        for (device, drive) in &self.entries {
            let Some(prefix) = nt_path.get(..device.len()) else {
                continue;
            };
            let rest = &nt_path[device.len()..];
            if prefix.eq_ignore_ascii_case(device) && (rest.is_empty() || rest.starts_with('\\')) {
                return Some(format!("{drive}{rest}"));
            }
        }
        None
    }

    fn to_nt(&self, dos_path: &str) -> Option<String> {
        let drive = dos_path.get(..2)?;
        let (device, _) = self
            .entries
            .iter()
            .find(|(_, candidate)| candidate.eq_ignore_ascii_case(drive))?;
        Some(format!("{device}{}", &dos_path[2..]))
    }
}

/// 网络路径：`\device\mup\server\share\...` → `\\server\share\...`。
fn unc_from_nt(nt_path: &str) -> Option<String> {
    const PREFIXES: [&str; 2] = [r"\device\mup\", r"\device\lanmanredirector\"];
    let lower = nt_path.to_lowercase();
    PREFIXES
        .iter()
        .find(|prefix| lower.starts_with(*prefix))
        .map(|prefix| format!(r"\\{}", &nt_path[prefix.len()..]))
}

/// 进程的映像路径（DOS 形式，保留磁盘上的大小写）。进程已经退出或无权访问时为空。
fn image_path(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    // SAFETY: 参数是常量和调用者给的进程号。
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let process = Handle(process);
    let mut buffer = vec![0u16; 4096];
    let mut length = buffer.len() as u32;
    // SAFETY: buffer 的长度如实传入，函数把实际长度写回 length。
    let ok = unsafe { QueryFullProcessImageNameW(process.0, 0, buffer.as_mut_ptr(), &mut length) };
    (ok != 0).then(|| String::from_utf16_lossy(&buffer[..length as usize]))
}

/// 进程的创建时间（FILETIME）。
fn creation_time(pid: u32) -> Option<u64> {
    // SAFETY: 参数是常量和调用者给的进程号。
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let process = Handle(process);
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: 四个输出参数都指向有效的 FILETIME。
    let ok = unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) };
    (ok != 0).then(|| ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64)
}

// ---------------------------------------------------------------------------
// 数字签名
// ---------------------------------------------------------------------------

/// 从校验留下的状态里取签名者的名字。
///
/// # Safety
///
/// `state` 必须是一次 `WTD_STATEACTION_VERIFY` 调用留下的、尚未关闭的状态句柄。
unsafe fn signer_name(state: HANDLE) -> Option<String> {
    let provider = WTHelperProvDataFromStateData(state);
    if provider.is_null() {
        return None;
    }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
    if signer.is_null() {
        return None;
    }
    let certificate = WTHelperGetProvCertFromChain(signer, 0);
    if certificate.is_null() || (*certificate).pCert.is_null() {
        return None;
    }
    let mut buffer = [0u16; 512];
    let length = CertGetNameStringW(
        (*certificate).pCert,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0,
        ptr::null(),
        buffer.as_mut_ptr(),
        buffer.len() as u32,
    );
    (length > 1).then(|| from_wide(&buffer)).filter(|name| !name.is_empty())
}

/// 调用 WinVerifyTrust，返回 (结果码, 签名者)。`fill` 负责填写要校验的对象。
fn verify_with(fill: impl FnOnce(&mut WINTRUST_DATA)) -> (i32, Option<String>) {
    // SAFETY: WINTRUST_DATA 全零是合法的初始状态。
    let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    fill(&mut data);

    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let window = INVALID_HANDLE_VALUE as _;
    // SAFETY: data 按文档填写，它引用的结构体由调用者保证在本函数返回前有效；
    // 校验和关闭成对调用，状态句柄只在两次调用之间使用。
    unsafe {
        let status = WinVerifyTrust(window, &mut action, (&mut data as *mut WINTRUST_DATA).cast::<c_void>());
        let signer = if data.hWVTStateData.is_null() {
            None
        } else {
            signer_name(data.hWVTStateData)
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(window, &mut action, (&mut data as *mut WINTRUST_DATA).cast::<c_void>());
        (status, signer)
    }
}

/// 校验文件内嵌的签名。
fn verify_embedded(path: &[u16]) -> (i32, Option<String>) {
    // SAFETY: 全零是合法的初始状态。
    let mut file: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
    file.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    file.pcwszFilePath = path.as_ptr();
    verify_with(|data| {
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
    })
}

/// 在系统的目录（catalog）里找这个文件的签名。Windows 自带的大多数程序是这样签的。
///
/// 返回 `None` 表示没有任何目录收录它。
fn verify_catalog(path: &[u16], file: &Handle, algorithm: Option<&str>) -> Option<(i32, Option<String>)> {
    let algorithm = algorithm.map(wide);
    let mut admin: isize = 0;
    // SAFETY: 输出参数有效；算法名要么为空要么以 0 结尾。
    let ok = unsafe {
        CryptCATAdminAcquireContext2(
            &mut admin,
            ptr::null(),
            algorithm.as_ref().map_or(ptr::null(), |name| name.as_ptr()),
            ptr::null(),
            0,
        )
    };
    if ok == 0 {
        return None;
    }

    struct Admin(isize);
    impl Drop for Admin {
        fn drop(&mut self) {
            // SAFETY: 句柄由 CryptCATAdminAcquireContext2 返回，只释放一次。
            unsafe {
                CryptCATAdminReleaseContext(self.0, 0);
            }
        }
    }
    let admin = Admin(admin);

    let mut hash = [0u8; 64];
    let mut hash_length = hash.len() as u32;
    // SAFETY: hash 的长度如实传入，实际长度写回 hash_length。
    let ok = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(admin.0, file.0, &mut hash_length, hash.as_mut_ptr(), 0)
    };
    if ok == 0 {
        return None;
    }
    let hash = &mut hash[..hash_length as usize];

    // SAFETY: hash 指针和长度有效；最后一个参数为空表示从头开始找。
    let catalog = unsafe {
        CryptCATAdminEnumCatalogFromHash(admin.0, hash.as_ptr(), hash.len() as u32, 0, ptr::null_mut())
    };
    if catalog == 0 {
        return None;
    }

    // SAFETY: 全零是合法的初始状态。
    let mut info: CATALOG_INFO = unsafe { std::mem::zeroed() };
    info.cbStruct = size_of::<CATALOG_INFO>() as u32;
    // SAFETY: catalog 是刚拿到的有效句柄，info 是有效的输出。
    let ok = unsafe { CryptCATCatalogInfoFromContext(catalog, &mut info, 0) };

    let result = (ok != 0).then(|| {
        let tag = wide(&hex::encode_upper(&*hash));
        // SAFETY: 全零是合法的初始状态。
        let mut member: WINTRUST_CATALOG_INFO = unsafe { std::mem::zeroed() };
        member.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
        member.pcwszCatalogFilePath = info.wszCatalogFile.as_ptr();
        member.pcwszMemberTag = tag.as_ptr();
        member.pcwszMemberFilePath = path.as_ptr();
        member.hMemberFile = file.0;
        member.pbCalculatedFileHash = hash.as_mut_ptr();
        member.cbCalculatedFileHash = hash.len() as u32;
        member.hCatAdmin = admin.0;
        verify_with(|data| {
            data.dwUnionChoice = WTD_CHOICE_CATALOG;
            data.Anonymous.pCatalog = &mut member;
        })
    });

    // SAFETY: catalog 由上面的枚举返回，只释放一次。
    unsafe {
        CryptCATAdminReleaseCatalogContext(admin.0, catalog, 0);
    }
    result
}

/// 校验一个文件的数字签名。
fn verify_signature(path: &str) -> (SignatureState, Option<String>) {
    let wide_path = wide(path);
    let (status, signer) = verify_embedded(&wide_path);
    if status == 0 {
        return (SignatureState::Valid, signer);
    }
    // 这三个结果都表示"文件里没有内嵌签名"：后两个出现在文件不是系统认识的可签名格式时
    // （比如损坏的、非标准的可执行文件）。其余的结果表示有签名但不被信任
    // （被篡改、证书过期且无时间戳、根不受信任等）。
    let no_embedded_signature =
        [TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN].contains(&status);
    if !no_embedded_signature {
        return (SignatureState::Invalid, signer);
    }
    let Some(file) = open_file(path) else {
        return (SignatureState::Unknown, None);
    };
    for algorithm in [Some("SHA256"), None] {
        match verify_catalog(&wide_path, &file, algorithm) {
            Some((0, signer)) => return (SignatureState::Valid, signer),
            Some((_, signer)) => return (SignatureState::Invalid, signer),
            None => {}
        }
    }
    (SignatureState::Unsigned, None)
}

fn sha256_of(path: &str) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let count = file.read(&mut buffer).ok()?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// 文件的大小和修改时间，用来发现"同一个路径换了内容"。
fn file_stamp(path: &str) -> Option<(u64, std::time::SystemTime)> {
    let metadata = std::fs::metadata(path).ok()?;
    Some((metadata.len(), metadata.modified().ok()?))
}

// ---------------------------------------------------------------------------
// 进程表与服务
// ---------------------------------------------------------------------------

/// 当前所有进程：进程号 → (父进程号, 映像文件名)。
fn snapshot_processes() -> HashMap<u32, (u32, String)> {
    let mut processes = HashMap::new();
    // SAFETY: 参数是常量。
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return processes;
    }
    let snapshot = Handle(snapshot);
    // SAFETY: 全零是合法的初始状态。
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    // SAFETY: entry.dwSize 已设置，entry 是有效的输出。
    let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0;
    while more {
        processes.insert(
            entry.th32ProcessID,
            (entry.th32ParentProcessID, from_wide(&entry.szExeFile)),
        );
        // SAFETY: 同上。
        more = unsafe { Process32NextW(snapshot.0, &mut entry) } != 0;
    }
    processes
}

/// 正在运行的 Win32 服务：进程号 → 服务名。
fn running_services() -> HashMap<u32, Vec<String>> {
    let mut services: HashMap<u32, Vec<String>> = HashMap::new();
    // SAFETY: 两个名字为空表示本机的活动数据库。
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if manager.is_null() {
        return services;
    }

    // 用 u64 数组保证返回的结构体数组是对齐的。
    let mut buffer: Vec<u64> = vec![0; 32 * 1024];
    let mut resume = 0u32;
    loop {
        let mut needed = 0u32;
        let mut count = 0u32;
        // SAFETY: 缓冲的字节数如实传入；其余输出参数有效。
        let ok = unsafe {
            EnumServicesStatusExW(
                manager,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buffer.as_mut_ptr().cast::<u8>(),
                (buffer.len() * 8) as u32,
                &mut needed,
                &mut count,
                &mut resume,
                ptr::null(),
            )
        };
        // SAFETY: 紧跟在失败的调用之后读取错误码。
        let more = ok == 0 && unsafe { GetLastError() } == ERROR_MORE_DATA;
        if ok == 0 && !more {
            break;
        }
        // SAFETY: 系统在缓冲开头写了 count 个结构体，其中的字符串指针指向缓冲内部。
        let entries =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize) };
        for entry in entries {
            let pid = entry.ServiceStatusProcess.dwProcessId;
            if pid == 0 || entry.lpServiceName.is_null() {
                continue;
            }
            // SAFETY: lpServiceName 是以 0 结尾、位于缓冲内部的字符串。
            let name = unsafe {
                let mut length = 0;
                while *entry.lpServiceName.add(length) != 0 {
                    length += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(entry.lpServiceName, length))
            };
            services.entry(pid).or_default().push(name);
        }
        if !more {
            break;
        }
    }
    // SAFETY: manager 由 OpenSCManagerW 返回，只关闭一次。
    unsafe {
        CloseServiceHandle(manager);
    }
    for names in services.values_mut() {
        names.sort();
    }
    services
}

// ---------------------------------------------------------------------------
// 对外的查询接口
// ---------------------------------------------------------------------------

struct CachedApp {
    info: AppInfo,
    stamp: Option<(u64, std::time::SystemTime)>,
    checked: Instant,
}

pub struct ProcessInspector {
    volumes: RwLock<Volumes>,
    /// 以小写路径为键。
    apps: std::sync::Arc<Mutex<HashMap<String, CachedApp>>>,
    services: Mutex<Option<(Instant, HashMap<u32, Vec<String>>)>>,
    /// 交给后台线程算哈希的路径。
    hash_queue: Mutex<mpsc::Sender<String>>,
}

impl Default for ProcessInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessInspector {
    pub fn new() -> ProcessInspector {
        let apps: std::sync::Arc<Mutex<HashMap<String, CachedApp>>> = Default::default();
        let (sender, receiver) = mpsc::channel::<String>();
        {
            // 文件哈希在后台算：大文件要读很久，不能挡住连接事件的处理。
            let apps = apps.clone();
            std::thread::Builder::new()
                .name("skynet-hash".into())
                .spawn(move || {
                    for path in receiver {
                        let key = path.to_lowercase();
                        // 记下开始哈希时缓存里的文件戳：算完之后若文件已被替换，绝不能把旧哈希写到新条目上。
                        let expected_stamp = {
                            let apps = apps.lock();
                            match apps.get(&key) {
                                Some(cached) if cached.info.sha256.is_none() => cached.stamp,
                                _ => continue,
                            }
                        };
                        let hash = sha256_of(&path);
                        if file_stamp(&path) != expected_stamp {
                            continue;
                        }
                        if let Some(cached) = apps.lock().get_mut(&key) {
                            if cached.stamp == expected_stamp && cached.info.sha256.is_none() {
                                cached.info.sha256 = hash;
                            }
                        }
                    }
                })
                .expect("创建线程失败");
        }
        ProcessInspector {
            volumes: RwLock::new(Volumes::load()),
            apps,
            services: Mutex::new(None),
            hash_queue: Mutex::new(sender),
        }
    }

    /// 换算失败时（比如刚插上的盘）重新读一次对应表，但不要太频繁。
    fn with_volumes<T>(&self, convert: impl Fn(&Volumes) -> Option<T>) -> Option<T> {
        if let Some(result) = convert(&self.volumes.read()) {
            return Some(result);
        }
        let stale = self
            .volumes
            .read()
            .loaded
            .is_none_or(|loaded| loaded.elapsed() > Duration::from_secs(10));
        if !stale {
            return None;
        }
        let mut volumes = self.volumes.write();
        *volumes = Volumes::load();
        convert(&volumes)
    }

    /// 驱动给的 NT 路径（全小写）换成 DOS 路径，并尽量恢复磁盘上的大小写。
    fn dos_path(&self, pid: u32, nt_path: &str) -> String {
        let live = image_path(pid);
        if nt_path.is_empty() {
            return live.unwrap_or_default();
        }
        if !nt_path.starts_with('\\') {
            // "System" 这样的伪路径。
            return nt_path.to_owned();
        }
        let converted = self
            .with_volumes(|volumes| volumes.to_dos(nt_path))
            .or_else(|| unc_from_nt(nt_path))
            .unwrap_or_else(|| nt_path.to_owned());
        match live {
            // 进程号可能已经被别的进程复用，所以只在路径一致时采用它的写法。
            Some(live) if live.eq_ignore_ascii_case(&converted) || live.to_lowercase() == converted.to_lowercase() => live,
            _ => converted,
        }
    }

    fn services_of(&self, pid: u32) -> Vec<String> {
        let mut cached = self.services.lock();
        let fresh = cached
            .as_ref()
            .is_some_and(|(at, _)| at.elapsed() < SERVICES_TTL);
        if !fresh {
            *cached = Some((Instant::now(), running_services()));
        }
        cached
            .as_ref()
            .and_then(|(_, services)| services.get(&pid).cloned())
            .unwrap_or_default()
    }

    fn inspect(&self, path: &str, need_hash: bool) -> AppInfo {
        let key = path.to_lowercase();
        {
            let mut apps = self.apps.lock();
            if let Some(cached) = apps.get_mut(&key) {
                let unchanged = cached.checked.elapsed() < RECHECK_INTERVAL || {
                    cached.checked = Instant::now();
                    file_stamp(path) == cached.stamp
                };
                if unchanged && (!need_hash || cached.info.sha256.is_some()) {
                    return cached.info.clone();
                }
                if !unchanged {
                    apps.remove(&key);
                }
            }
        }

        // 不持锁做慢的事情：校验签名要读整个文件，可能几十到几百毫秒。
        let stamp = file_stamp(path);
        let mut info = bare_app(path);
        if stamp.is_some() {
            let (signature, publisher) = verify_signature(path);
            info.signature = signature;
            info.publisher = publisher;
            if need_hash {
                info.sha256 = sha256_of(path);
            }
        }

        let mut apps = self.apps.lock();
        if apps.len() > 4096 {
            apps.clear();
        }
        // 后台线程可能已经把哈希算好了，别覆盖掉。
        if info.sha256.is_none() {
            info.sha256 = apps.get(&key).and_then(|cached| cached.info.sha256.clone());
        }
        apps.insert(
            key,
            CachedApp {
                info: info.clone(),
                stamp,
                checked: Instant::now(),
            },
        );
        drop(apps);
        if info.sha256.is_none() && stamp.is_some() {
            let _ = self.hash_queue.lock().send(path.to_owned());
        }
        info
    }
}

impl AppResolver for ProcessInspector {
    fn app(&self, pid: u32, nt_path: &str, need_hash: bool) -> AppInfo {
        let path = self.dos_path(pid, nt_path);
        if path.is_empty() {
            // 进程已经退出，驱动也没给路径。
            return AppInfo {
                path: String::new(),
                name: if pid == 4 { "System".into() } else { format!("进程 {pid}") },
                ..AppInfo::default()
            };
        }
        if !path.contains('\\') {
            return bare_app(&path);
        }
        let mut info = self.inspect(&path, need_hash);
        // 服务宿主：告诉用户里面跑的是哪些服务。
        if info.name.eq_ignore_ascii_case("svchost.exe") || info.name.eq_ignore_ascii_case("services.exe") {
            info.services = self.services_of(pid);
        }
        info
    }

    fn parents(&self, pid: u32) -> Vec<ProcessRef> {
        let processes = snapshot_processes();
        let mut chain = Vec::new();
        let mut current = pid;
        let mut child_created = creation_time(pid);
        while chain.len() < MAX_PARENTS {
            let Some(&(parent, _)) = processes.get(&current) else {
                break;
            };
            let Some((_, name)) = processes.get(&parent) else {
                break;
            };
            if parent == 0 || parent == current {
                break;
            }
            // 父进程退出后它的进程号可能被复用：真正的父进程一定比子进程创建得早。
            let parent_created = creation_time(parent);
            if let (Some(parent_time), Some(child_time)) = (parent_created, child_created) {
                if parent_time > child_time {
                    break;
                }
            }
            chain.push(ProcessRef {
                pid: parent,
                name: name.clone(),
                path: image_path(parent),
            });
            current = parent;
            child_created = parent_created;
        }
        chain
    }

    fn refresh_volumes(&self) {
        *self.volumes.write() = Volumes::load();
    }

    fn app_hash(&self, dos_path: &str) -> Option<u64> {
        if !dos_path.contains('\\') {
            return Some(skynet_proto::hash_app_id(dos_path));
        }
        let nt_path = self.with_volumes(|volumes| volumes.to_nt(dos_path))?;
        Some(skynet_proto::hash_app_id(&nt_path.to_lowercase()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system32(file: &str) -> String {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{root}\System32\{file}")
    }

    #[test]
    fn volume_paths_round_trip() {
        let inspector = ProcessInspector::new();
        let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let nt = inspector
            .with_volumes(|volumes| volumes.to_nt(&exe))
            .expect("测试程序所在的盘应当能换算");
        assert!(nt.starts_with(r"\device\"), "{nt}");
        let back = inspector.with_volumes(|volumes| volumes.to_dos(&nt)).unwrap();
        assert!(back.eq_ignore_ascii_case(&exe) || back.to_lowercase() == exe.to_lowercase(), "{back} != {exe}");

        // 设备名只是前缀相同的不算（harddiskvolume1 和 harddiskvolume10）。
        let volumes = Volumes {
            entries: vec![(r"\device\harddiskvolume1".into(), "C:".into())],
            loaded: None,
        };
        assert_eq!(volumes.to_dos(r"\Device\HarddiskVolume1\Windows\x.exe").as_deref(), Some(r"C:\Windows\x.exe"));
        assert_eq!(volumes.to_dos(r"\device\harddiskvolume10\windows\x.exe"), None);
        assert_eq!(volumes.to_nt(r"c:\Windows\x.exe").as_deref(), Some(r"\device\harddiskvolume1\Windows\x.exe"));
        assert_eq!(volumes.to_nt(r"D:\x.exe"), None);

        assert_eq!(
            unc_from_nt(r"\Device\Mup\server\share\tool.exe").as_deref(),
            Some(r"\\server\share\tool.exe")
        );
    }

    #[test]
    fn driver_hash_matches_the_nt_path() {
        let inspector = ProcessInspector::new();
        let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let nt = inspector.with_volumes(|volumes| volumes.to_nt(&exe)).unwrap();
        // 驱动对全小写的 NT 路径算哈希；哈希对 ASCII 大小写不敏感，所以两边一致。
        assert_eq!(inspector.app_hash(&exe), Some(skynet_proto::hash_app_id(&nt.to_lowercase())));
    }

    #[test]
    fn own_process_is_resolved_from_a_lowercase_nt_path() {
        let inspector = ProcessInspector::new();
        let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let nt = inspector
            .with_volumes(|volumes| volumes.to_nt(&exe))
            .unwrap()
            .to_lowercase();

        let info = inspector.app(std::process::id(), &nt, true);
        assert_eq!(info.path, exe, "应当恢复磁盘上的大小写");
        assert_eq!(info.name, crate::util::file_name(&exe));
        assert_eq!(info.signature, SignatureState::Unsigned, "测试程序没有签名");
        let hash = info.sha256.expect("要求了哈希就必须算出来");
        assert_eq!(hash, sha256_of(&exe).unwrap());

        // 第二次来自缓存，结果一致。
        assert_eq!(inspector.app(std::process::id(), &nt, false).sha256, Some(hash));

        // 进程号对不上（已退出或被复用）时仍然能用驱动给的路径。
        let stale = inspector.app(0, &nt, false);
        assert!(stale.path.eq_ignore_ascii_case(&exe) || stale.path.to_lowercase() == exe.to_lowercase());
    }

    #[test]
    fn windows_binaries_are_signed_by_microsoft() {
        // notepad.exe 没有内嵌签名，靠目录签名：这条路径最容易写错。
        for file in ["notepad.exe", "svchost.exe", "ntdll.dll"] {
            let path = system32(file);
            if !std::path::Path::new(&path).exists() {
                continue;
            }
            let (state, publisher) = verify_signature(&path);
            assert_eq!(state, SignatureState::Valid, "{path}");
            let publisher = publisher.unwrap_or_else(|| panic!("{path} 应当有签名者"));
            assert!(publisher.contains("Microsoft"), "{path}: {publisher}");
        }
    }

    #[test]
    fn unsigned_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.exe");
        std::fs::write(&path, b"MZ this is not really a program").unwrap();
        let (state, publisher) = verify_signature(&path.to_string_lossy());
        assert_eq!(state, SignatureState::Unsigned);
        assert_eq!(publisher, None);

        // 一个真正的、没有签名的可执行文件：测试程序自己。
        let own = std::env::current_exe().unwrap();
        let (state, publisher) = verify_signature(&own.to_string_lossy());
        assert_eq!(state, SignatureState::Unsigned);
        assert_eq!(publisher, None);

        let inspector = ProcessInspector::new();
        let missing = inspector.inspect(r"C:\definitely\not\here.exe", true);
        assert_eq!(missing.signature, SignatureState::Unknown);
        assert_eq!(missing.sha256, None);
        assert_eq!(missing.name, "here.exe");
    }

    #[test]
    fn replaced_files_are_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tool.exe").to_string_lossy().into_owned();
        std::fs::write(&path, b"version one").unwrap();

        let inspector = ProcessInspector::new();
        let first = inspector.inspect(&path, true).sha256.unwrap();

        std::fs::write(&path, b"version two, different length").unwrap();
        // 让缓存过了"免检"时间。
        inspector.apps.lock().get_mut(&path.to_lowercase()).unwrap().checked =
            Instant::now() - RECHECK_INTERVAL - Duration::from_secs(1);
        let second = inspector.inspect(&path, true).sha256.unwrap();
        assert_ne!(first, second, "文件换了内容，哈希必须重新算");
    }

    #[test]
    fn background_hashing_fills_in_later() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lazy.exe").to_string_lossy().into_owned();
        std::fs::write(&path, b"some content").unwrap();

        let inspector = ProcessInspector::new();
        let _ = inspector.inspect(&path, false);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(hash) = inspector.inspect(&path, false).sha256 {
                assert_eq!(hash, sha256_of(&path).unwrap());
                break;
            }
            assert!(Instant::now() < deadline, "后台线程没有算出哈希");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn parent_chain_of_this_process() {
        let inspector = ProcessInspector::new();
        let parents = inspector.parents(std::process::id());
        assert!(!parents.is_empty(), "测试进程至少有一个父进程（cargo）");
        assert!(parents.len() <= MAX_PARENTS);
        assert!(parents.iter().all(|parent| parent.pid != std::process::id()));
        assert!(inspector.parents(0xFFFF_FFF0).is_empty(), "不存在的进程没有父进程链");
    }

    #[test]
    fn services_are_listed_for_service_hosts() {
        let services = running_services();
        assert!(!services.is_empty(), "系统里总有服务在运行");
        assert!(
            services.values().flatten().any(|name| name.eq_ignore_ascii_case("Dnscache")
                || name.eq_ignore_ascii_case("EventLog")
                || name.eq_ignore_ascii_case("RpcSs")),
            "应当能看到常见的系统服务"
        );
    }
}
