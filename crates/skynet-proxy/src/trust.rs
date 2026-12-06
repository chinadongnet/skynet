//! 把根证书装进 / 移出 Windows 的"受信任的根证书颁发机构"（本机范围）。
//!
//! 写操作需要管理员权限，而且会改变整台机器的信任关系，所以只由服务在用户明确
//! 要求时调用；测试只做只读查询。

use std::ptr;

use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Security::Cryptography::{
    CertAddEncodedCertificateToStore, CertCloseStore, CertCreateCertificateContext,
    CertDeleteCertificateFromStore, CertFindCertificateInStore, CertFreeCertificateContext,
    CertOpenStore, CERT_CONTEXT, CERT_FIND_EXISTING, CERT_OPEN_STORE_FLAGS,
    CERT_STORE_ADD_REPLACE_EXISTING, CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W,
    CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_LOCAL_MACHINE, HCERTSTORE, PKCS_7_ASN_ENCODING,
    X509_ASN_ENCODING,
};

const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

/// "ROOT" 的 UTF-16 形式。
const ROOT: [u16; 5] = [b'R' as u16, b'O' as u16, b'O' as u16, b'T' as u16, 0];

struct Store(HCERTSTORE);

impl Store {
    fn open(flags: CERT_OPEN_STORE_FLAGS) -> Result<Store> {
        // SAFETY: 参数都是常量或指向静态数据的指针。
        let handle = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG | flags,
                ROOT.as_ptr().cast(),
            )
        };
        if handle.is_null() {
            // SAFETY: 读取线程的最后错误码。
            bail!("打开系统根证书存储失败，错误码 {}", unsafe { GetLastError() });
        }
        Ok(Store(handle))
    }

    /// 在存储里找和 `der` 完全相同的证书。返回的上下文需要调用方释放或删除。
    fn find(&self, der: &[u8]) -> Result<*mut CERT_CONTEXT> {
        // SAFETY: `der` 在调用期间有效；创建出的上下文在函数结束前释放。
        unsafe {
            let wanted = CertCreateCertificateContext(ENCODING, der.as_ptr(), der.len() as u32);
            if wanted.is_null() {
                bail!("证书无法解析，错误码 {}", GetLastError());
            }
            let found = CertFindCertificateInStore(
                self.0,
                ENCODING,
                0,
                CERT_FIND_EXISTING,
                wanted.cast(),
                ptr::null(),
            );
            CertFreeCertificateContext(wanted);
            Ok(found)
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: 句柄来自 CertOpenStore，只关闭一次。
        unsafe {
            CertCloseStore(self.0, 0);
        }
    }
}

/// 这个证书是否在本机的受信任根存储里。
pub fn is_installed(der: &[u8]) -> Result<bool> {
    let store = Store::open(CERT_STORE_READONLY_FLAG)?;
    let found = store.find(der)?;
    if found.is_null() {
        return Ok(false);
    }
    // SAFETY: `found` 是 CertFindCertificateInStore 返回的有效上下文。
    unsafe {
        CertFreeCertificateContext(found);
    }
    Ok(true)
}

/// 把证书加入本机的受信任根存储。需要管理员权限。
pub fn install(der: &[u8]) -> Result<()> {
    let store = Store::open(0)?;
    // SAFETY: `der` 在调用期间有效；不要求返回上下文。
    let ok = unsafe {
        CertAddEncodedCertificateToStore(
            store.0,
            ENCODING,
            der.as_ptr(),
            der.len() as u32,
            CERT_STORE_ADD_REPLACE_EXISTING,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        // SAFETY: 读取线程的最后错误码。
        bail!(
            "把根证书加入系统存储失败，错误码 {}（需要管理员权限）",
            unsafe { GetLastError() }
        );
    }
    Ok(())
}

/// 从本机的受信任根存储移除证书。本来就不在时返回 `Ok(false)`。需要管理员权限。
pub fn uninstall(der: &[u8]) -> Result<bool> {
    let store = Store::open(0)?;
    let found = store.find(der)?;
    if found.is_null() {
        return Ok(false);
    }
    // SAFETY: `found` 有效；CertDeleteCertificateFromStore 无论成败都会释放它。
    let ok = unsafe { CertDeleteCertificateFromStore(found) };
    if ok == 0 {
        // SAFETY: 读取线程的最后错误码。
        bail!(
            "从系统存储移除根证书失败，错误码 {}（需要管理员权限）",
            unsafe { GetLastError() }
        );
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 只读查询：一张刚生成、从没安装过的证书不在系统存储里。
    /// 这个测试不安装也不删除任何东西。
    #[test]
    fn a_fresh_certificate_is_not_trusted() {
        let (authority, _) = crate::ca::CertAuthority::generate("Skynet Unit Test (never installed)").unwrap();
        assert!(!is_installed(authority.certificate_der()).unwrap());
        assert!(is_installed(b"definitely not a certificate").is_err());
    }
}
