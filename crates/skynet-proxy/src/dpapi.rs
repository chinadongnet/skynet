//! 用 Windows DPAPI 保护根证书私钥。
//!
//! 用的是"当前账户"范围（不带 `CRYPTPROTECT_LOCAL_MACHINE`）：密文只能由加密它的那个
//! 账户在这台机器上解开。服务以 LocalSystem 运行，所以普通用户进程即使读到了密文文件
//! 也解不开。反过来也意味着：在控制台里以管理员账户生成的根证书，服务（LocalSystem）
//! 加载不了，需要重新生成。

use std::ptr;

use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

use crate::ca::KeyProtector;

/// 附加熵：让别的程序即使以同一账户调用 DPAPI，也不能直接拿通用工具解开这份密文。
/// 它不是秘密（就在源码里），只是把密文和用途绑在一起。
const ENTROPY: &[u8] = b"skynet-root-ca-private-key-v1";

pub struct Dpapi;

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

/// 把 DPAPI 返回的缓冲区拷出来并释放。
///
/// # Safety
/// `out` 必须是 DPAPI 成功返回的输出。
unsafe fn take_output(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
    LocalFree(out.pbData.cast());
    bytes
}

impl KeyProtector for Dpapi {
    fn protect(&self, plain: &[u8]) -> Result<Vec<u8>> {
        let input = blob(plain);
        let entropy = blob(ENTROPY);
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: 输入的两个 blob 指向在调用期间有效的切片；输出由 DPAPI 分配，下面负责释放。
        unsafe {
            let ok = CryptProtectData(
                &input,
                ptr::null(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            );
            if ok == 0 {
                bail!("CryptProtectData 失败，错误码 {}", GetLastError());
            }
            Ok(take_output(output))
        }
    }

    fn unprotect(&self, protected: &[u8]) -> Result<Vec<u8>> {
        let input = blob(protected);
        let entropy = blob(ENTROPY);
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: 同上。
        unsafe {
            let ok = CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &entropy,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            );
            if ok == 0 {
                bail!("CryptUnprotectData 失败，错误码 {}", GetLastError());
            }
            Ok(take_output(output))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper_detection() {
        let secret = b"-----PRIVATE KEY MATERIAL-----".repeat(10);
        let protected = Dpapi.protect(&secret).unwrap();

        assert_ne!(protected, secret);
        assert!(
            !protected.windows(16).any(|window| window == &secret[..16]),
            "密文里不应当出现明文片段"
        );
        assert_eq!(Dpapi.unprotect(&protected).unwrap(), secret);

        // 密文被改动后解不开，而不是解出错误的内容。
        let mut tampered = protected.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(Dpapi.unprotect(&tampered).is_err());
        assert!(Dpapi.unprotect(b"not a dpapi blob").is_err());
    }
}
