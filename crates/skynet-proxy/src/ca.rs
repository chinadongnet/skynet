//! 本机根证书：生成、保存、加载，以及为每个主机名签发叶子证书。
//!
//! 根证书的私钥是这台机器上所有 TLS 流量的"万能钥匙"：谁拿到它，谁就能冒充任何网站
//! 而不被这台机器上的浏览器发现。所以：
//! - 私钥只以 [`KeyProtector`] 保护后的形式落盘（Windows 上是 DPAPI）
//! - 每台机器各自生成，不随安装包分发
//! - 根证书带 pathLen=0 约束，只能直接签发叶子证书

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};

const CERT_FILE: &str = "skynet-root-ca.crt";
const KEY_FILE: &str = "skynet-root-ca.key.protected";

/// 根证书有效期。
const CA_VALIDITY: Duration = Duration::from_secs(10 * 365 * 86_400);
/// 叶子证书有效期。它们只存在于内存里，每次启动重新签发。
const LEAF_VALIDITY: Duration = Duration::from_secs(365 * 86_400);
/// 起始时间往前拨一点，容忍时钟偏差。
const BACKDATE: Duration = Duration::from_secs(86_400);
/// 叶子证书缓存的上限。超过后整个清空重来。
const LEAF_CACHE_LIMIT: usize = 4096;
/// 吊销列表的有效期。每次被请求时现签一份，所以不需要很长。
const CRL_VALIDITY: Duration = Duration::from_secs(86_400);
/// 吊销列表在代理上的路径。
pub const CRL_PATH: &str = "/skynet-root.crl";

/// 私钥落盘前后的保护。
pub trait KeyProtector: Send + Sync {
    fn protect(&self, plain: &[u8]) -> Result<Vec<u8>>;
    fn unprotect(&self, protected: &[u8]) -> Result<Vec<u8>>;
}

pub struct CertAuthority {
    cert_der: CertificateDer<'static>,
    cert_pem: String,
    not_after_ms: i64,
    issuer: Issuer<'static, KeyPair>,
    /// 所有叶子证书共用一个密钥对：省去每个主机名生成一次密钥的开销。
    leaf_key: KeyPair,
    leaf_signer: Arc<dyn rustls::sign::SigningKey>,
    leaves: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    serial: AtomicU64,
    /// 写进叶子证书"CRL 分发点"里的地址，见 [`CertAuthority::set_crl_url`]。
    crl_url: Mutex<Option<String>>,
}

fn offset_time(time: SystemTime) -> time::OffsetDateTime {
    time::OffsetDateTime::from(time)
}

fn random_serial(counter: u64, name: &str) -> SerialNumber {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(counter.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(name.as_bytes());
    let mut bytes = hasher.finalize()[..16].to_vec();
    // 序列号是正整数：最高位清零。
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    SerialNumber::from_slice(&bytes)
}

impl CertAuthority {
    /// 生成一个新的根证书。返回它和需要保存的私钥（PKCS#8 DER）。
    pub fn generate(common_name: &str) -> Result<(CertAuthority, Vec<u8>)> {
        let key = KeyPair::generate().context("生成根证书密钥失败")?;
        let now = SystemTime::now();

        let mut params = CertificateParams::default();
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, common_name);
        name.push(DnType::OrganizationName, "Skynet Firewall (local)");
        params.distinguished_name = name;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = offset_time(now - BACKDATE);
        params.not_after = offset_time(now + CA_VALIDITY);
        params.serial_number = Some(random_serial(0, common_name));

        let certificate = params.self_signed(&key).context("签发根证书失败")?;
        let key_der = key.serialize_der();
        let authority = CertAuthority::from_parts(certificate.der().to_vec(), &key_der)?;
        Ok((authority, key_der))
    }

    /// 从证书（DER）和私钥（PKCS#8 DER）还原。
    pub fn from_parts(cert_der: Vec<u8>, key_pkcs8_der: &[u8]) -> Result<CertAuthority> {
        let cert_der = CertificateDer::from(cert_der);
        let key = KeyPair::try_from(key_pkcs8_der).map_err(|error| anyhow!("根证书私钥无效: {error}"))?;

        let (_, parsed) = x509_parser::parse_x509_certificate(&cert_der)
            .map_err(|error| anyhow!("根证书无法解析: {error}"))?;
        if parsed.public_key().raw != rcgen::PublicKeyData::subject_public_key_info(&key).as_slice() {
            bail!("根证书和私钥不匹配");
        }
        let not_after_ms = parsed.validity().not_after.timestamp() * 1000;

        let issuer = Issuer::from_ca_cert_der(&cert_der, key)
            .map_err(|error| anyhow!("根证书不能用于签发: {error}"))?;

        let leaf_key = KeyPair::generate().context("生成叶子证书密钥失败")?;
        let leaf_signer = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
        ))
        .map_err(|error| anyhow!("叶子证书密钥不可用: {error}"))?;

        let cert_pem = pem_encode(&cert_der);
        Ok(CertAuthority {
            cert_der,
            cert_pem,
            not_after_ms,
            issuer,
            leaf_key,
            leaf_signer,
            leaves: Mutex::new(HashMap::new()),
            serial: AtomicU64::new(1),
            crl_url: Mutex::new(None),
        })
    }

    /// 设置吊销列表的下载地址。之后签发的叶子证书都带上它。
    ///
    /// 用 Schannel 并且严格检查吊销的程序（Windows 自带的 curl、默认配置的 git、打开了
    /// 吊销检查的 .NET 程序）遇到查不到吊销状态的证书会直接拒绝连接
    /// （0x80092012 CRYPT_E_NO_REVOCATION_CHECK）。给它们一个能下载到的、空的吊销列表
    /// 就能通过检查。地址变了以后已经缓存的叶子证书作废。
    pub fn set_crl_url(&self, url: Option<String>) {
        let mut current = self.crl_url.lock();
        if *current != url {
            *current = url;
            self.leaves.lock().clear();
        }
    }

    /// 现签一份空的吊销列表（DER）：这个根证书从不吊销它签的证书——叶子证书只活在内存里，
    /// 根证书本身不要了就直接从系统里卸载。
    pub fn crl_der(&self) -> Result<Vec<u8>> {
        let now = SystemTime::now();
        let seconds = now
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(1)
            .max(1);
        let params = CertificateRevocationListParams {
            this_update: offset_time(now - Duration::from_secs(3600)),
            next_update: offset_time(now + CRL_VALIDITY),
            // 编号要求单调递增，用时间就够了。
            crl_number: SerialNumber::from(seconds),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: KeyIdMethod::Sha256,
        };
        let crl = params
            .signed_by(&self.issuer)
            .map_err(|error| anyhow!("签发吊销列表失败: {error}"))?;
        Ok(crl.der().to_vec())
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn certificate_pem(&self) -> &str {
        &self.cert_pem
    }

    /// 证书的 SHA-256 指纹（十六进制小写）。
    pub fn fingerprint(&self) -> String {
        hex::encode(Sha256::digest(&self.cert_der))
    }

    /// 到期时间（Unix 毫秒）。
    pub fn not_after_ms(&self) -> i64 {
        self.not_after_ms
    }

    /// 给一个主机名（或 IP 地址）签发叶子证书。结果会缓存。
    pub fn leaf_for(&self, name: &str) -> Result<Arc<CertifiedKey>> {
        let name = name.to_ascii_lowercase();
        if let Some(found) = self.leaves.lock().get(&name) {
            return Ok(found.clone());
        }

        let now = SystemTime::now();
        // `CertificateParams::new` 会把 IP 字面量放进 iPAddress 类型的 SAN，其余的放进 dNSName。
        let mut params = CertificateParams::new(vec![name.clone()])
            .map_err(|error| anyhow!("主机名 {name:?} 不能用于证书: {error}"))?;
        let mut subject = DistinguishedName::new();
        subject.push(DnType::CommonName, name.as_str());
        params.distinguished_name = subject;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        if let Some(url) = self.crl_url.lock().clone() {
            params.crl_distribution_points = vec![CrlDistributionPoint { uris: vec![url] }];
        }
        params.not_before = offset_time(now - BACKDATE);
        params.not_after = offset_time(now + LEAF_VALIDITY);
        params.serial_number = Some(random_serial(
            self.serial.fetch_add(1, Ordering::Relaxed),
            &name,
        ));

        let certificate = params
            .signed_by(&self.leaf_key, &self.issuer)
            .map_err(|error| anyhow!("为 {name} 签发证书失败: {error}"))?;
        let certified = Arc::new(CertifiedKey::new(
            vec![certificate.der().clone()],
            self.leaf_signer.clone(),
        ));

        let mut leaves = self.leaves.lock();
        if leaves.len() >= LEAF_CACHE_LIMIT {
            leaves.clear();
        }
        leaves.insert(name, certified.clone());
        Ok(certified)
    }

    /// 给一条连接选证书用的名字：有 SNI 用 SNI，没有就用目的 IP。
    pub fn leaf_name(server_name: Option<&str>, remote: IpAddr) -> String {
        match server_name {
            Some(name) => name.to_owned(),
            None => remote.to_string(),
        }
    }
}

fn pem_encode(der: &[u8]) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("Base64 是 ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn pem_decode(pem: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let body: String = pem
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != "-----BEGIN CERTIFICATE-----")
        .skip(1)
        .take_while(|line| *line != "-----END CERTIFICATE-----")
        .collect();
    if body.is_empty() {
        bail!("不是 PEM 格式的证书");
    }
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .context("证书的 Base64 内容无效")
}
/// 根证书在磁盘上的位置。
pub struct CaStore {
    dir: PathBuf,
}

impl CaStore {
    pub fn new(dir: impl AsRef<Path>) -> CaStore {
        CaStore {
            dir: dir.as_ref().to_path_buf(),
        }
    }

    fn cert_path(&self) -> PathBuf {
        self.dir.join(CERT_FILE)
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join(KEY_FILE)
    }

    pub fn exists(&self) -> bool {
        self.cert_path().exists() && self.key_path().exists()
    }

    /// 加载已有的根证书。还没有生成过时返回 `None`。
    pub fn load(&self, protector: &dyn KeyProtector) -> Result<Option<CertAuthority>> {
        if !self.exists() {
            return Ok(None);
        }
        let pem = std::fs::read_to_string(self.cert_path()).context("读取根证书失败")?;
        let protected = std::fs::read(self.key_path()).context("读取根证书私钥失败")?;
        let key = protector.unprotect(&protected).context(
            "根证书私钥解不开（它只能由生成它的那个账户在这台机器上解开）",
        )?;
        Ok(Some(CertAuthority::from_parts(pem_decode(&pem)?, &key)?))
    }

    /// 只读证书（DER），不碰私钥。私钥解不开时仍然可以靠它把证书从系统信任库里移除。
    pub fn certificate_der(&self) -> Result<Option<Vec<u8>>> {
        match std::fs::read_to_string(self.cert_path()) {
            Ok(pem) => Ok(Some(pem_decode(&pem)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).context("读取根证书失败"),
        }
    }

    /// 生成新的根证书并保存。已有的会被覆盖。
    pub fn create(&self, protector: &dyn KeyProtector, common_name: &str) -> Result<CertAuthority> {
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("无法创建目录 {}", self.dir.display()))?;
        let (authority, key) = CertAuthority::generate(common_name)?;
        let protected = protector.protect(&key)?;
        // 先写私钥再写证书：只有两个文件都在才算"已生成"。
        std::fs::write(self.key_path(), protected).context("保存根证书私钥失败")?;
        std::fs::write(self.cert_path(), authority.certificate_pem()).context("保存根证书失败")?;
        Ok(authority)
    }

    /// 删除磁盘上的根证书和私钥。
    pub fn delete(&self) -> Result<()> {
        for path in [self.cert_path(), self.key_path()] {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("删除 {} 失败", path.display()))
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{ServerName, UnixTime};

    /// 测试用：只做异或，验证"落盘的不是明文"和"能解回来"。
    struct XorProtector;

    impl KeyProtector for XorProtector {
        fn protect(&self, plain: &[u8]) -> Result<Vec<u8>> {
            Ok(plain.iter().map(|byte| byte ^ 0x5a).collect())
        }
        fn unprotect(&self, protected: &[u8]) -> Result<Vec<u8>> {
            Ok(protected.iter().map(|byte| byte ^ 0x5a).collect())
        }
    }

    /// 用 rustls 自带的校验器，以这个 CA 为唯一信任根，校验它签出的叶子证书。
    fn verify(authority: &CertAuthority, leaf: &CertifiedKey, name: &str) -> Result<(), rustls::Error> {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(authority.certificate_der().to_vec()))
            .unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            crate::tls_provider(),
        )
        .build()
        .unwrap();
        use rustls::client::danger::ServerCertVerifier;
        verifier
            .verify_server_cert(
                &leaf.cert[0],
                &leaf.cert[1..],
                &ServerName::try_from(name.to_owned()).unwrap(),
                &[],
                UnixTime::now(),
            )
            .map(|_| ())
    }

    #[test]
    fn leaves_chain_to_the_root_and_match_their_names() {
        let (authority, _) = CertAuthority::generate("Skynet Test Root").unwrap();

        let leaf = authority.leaf_for("www.example.com").unwrap();
        verify(&authority, &leaf, "www.example.com").unwrap();
        // 名字不匹配必须校验失败。
        assert!(verify(&authority, &leaf, "other.example.com").is_err());

        // IP 地址用 iPAddress 类型的 SAN。
        let leaf = authority.leaf_for("192.0.2.7").unwrap();
        verify(&authority, &leaf, "192.0.2.7").unwrap();
        let leaf = authority.leaf_for("2001:db8::1").unwrap();
        verify(&authority, &leaf, "2001:db8::1").unwrap();

        // 另一个 CA 签的证书不被这个 CA 认可。
        let (other, _) = CertAuthority::generate("Another Root").unwrap();
        let foreign = other.leaf_for("www.example.com").unwrap();
        assert!(verify(&authority, &foreign, "www.example.com").is_err());
    }

    #[test]
    fn leaves_point_at_the_crl_and_the_crl_is_signed_by_the_root() {
        use x509_parser::prelude::FromDer;

        let (authority, _) = CertAuthority::generate("Skynet Test Root").unwrap();
        let before = authority.leaf_for("www.example.com").unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&before.cert[0]).unwrap();
        assert!(
            !parsed.extensions().iter().any(|ext| ext.oid == x509_parser::oid_registry::OID_X509_EXT_CRL_DISTRIBUTION_POINTS),
            "没有设置地址时不带分发点"
        );

        authority.set_crl_url(Some("http://127.0.0.1:4567/skynet-root.crl".into()));
        let after = authority.leaf_for("www.example.com").unwrap();
        assert!(!Arc::ptr_eq(&before, &after), "地址变了，缓存的证书要重签");
        let (_, parsed) = x509_parser::parse_x509_certificate(&after.cert[0]).unwrap();
        let points = parsed
            .extensions()
            .iter()
            .find(|ext| ext.oid == x509_parser::oid_registry::OID_X509_EXT_CRL_DISTRIBUTION_POINTS)
            .expect("带分发点");
        let text = String::from_utf8_lossy(points.value);
        assert!(text.contains("http://127.0.0.1:4567/skynet-root.crl"), "{text}");
        verify(&authority, &after, "www.example.com").unwrap();

        let der = authority.crl_der().unwrap();
        let (rest, crl) = x509_parser::revocation_list::CertificateRevocationList::from_der(&der).unwrap();
        assert!(rest.is_empty());
        assert_eq!(crl.iter_revoked_certificates().count(), 0);
        let (_, root) = x509_parser::parse_x509_certificate(authority.certificate_der()).unwrap();
        assert_eq!(crl.issuer(), root.subject());
        crl.verify_signature(root.public_key()).expect("吊销列表由根证书签名");
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        assert!(crl.last_update().timestamp() < now);
        assert!(crl.next_update().unwrap().timestamp() > now + 3600);
    }

    #[test]
    fn leaves_are_cached_case_insensitively() {
        let (authority, _) = CertAuthority::generate("Skynet Test Root").unwrap();
        let first = authority.leaf_for("Example.COM").unwrap();
        let second = authority.leaf_for("example.com").unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        let third = authority.leaf_for("example.org").unwrap();
        assert!(!Arc::ptr_eq(&first, &third));
        assert_ne!(first.cert[0], third.cert[0]);
    }

    #[test]
    fn the_root_is_a_constrained_ca() {
        let (authority, _) = CertAuthority::generate("Skynet Test Root").unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(authority.certificate_der()).unwrap();
        let constraints = parsed.basic_constraints().unwrap().unwrap().value;
        assert!(constraints.ca);
        assert_eq!(constraints.path_len_constraint, Some(0));
        assert!(parsed.subject().to_string().contains("Skynet Test Root"));

        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
        let years = (authority.not_after_ms() - now_ms) as f64 / (365.0 * 86_400_000.0);
        assert!((9.9..10.1).contains(&years), "{years}");
        assert_eq!(authority.fingerprint().len(), 64);
    }

    #[test]
    fn store_round_trip_keeps_the_key_protected() {
        let dir = tempfile::tempdir().unwrap();
        let store = CaStore::new(dir.path().join("ca"));
        assert!(!store.exists());
        assert!(store.load(&XorProtector).unwrap().is_none());

        let created = store.create(&XorProtector, "Skynet Test Root").unwrap();
        assert!(store.exists());

        // 落盘的私钥不是明文的 PKCS#8。
        let (_, plain_key) = CertAuthority::generate("unused").unwrap();
        let on_disk = std::fs::read(dir.path().join("ca").join(KEY_FILE)).unwrap();
        assert_ne!(&on_disk[..4], &plain_key[..4], "PKCS#8 的 DER 头不应当原样出现");

        let loaded = store.load(&XorProtector).unwrap().unwrap();
        assert_eq!(loaded.fingerprint(), created.fingerprint());
        assert_eq!(loaded.certificate_pem(), created.certificate_pem());
        assert_eq!(loaded.not_after_ms(), created.not_after_ms());

        // 重新加载的 CA 签出的证书，用原来的根能验过。
        let leaf = loaded.leaf_for("reloaded.example.com").unwrap();
        verify(&created, &leaf, "reloaded.example.com").unwrap();

        store.delete().unwrap();
        assert!(!store.exists());
        store.delete().unwrap();
    }

    #[test]
    fn mismatched_or_corrupt_material_is_rejected() {
        let (first, _) = CertAuthority::generate("First").unwrap();
        let (_, second_key) = CertAuthority::generate("Second").unwrap();
        assert!(CertAuthority::from_parts(first.certificate_der().to_vec(), &second_key).is_err());
        assert!(CertAuthority::from_parts(vec![1, 2, 3], &second_key).is_err());
        assert!(CertAuthority::from_parts(first.certificate_der().to_vec(), b"junk").is_err());
        assert!(pem_decode("not a pem").is_err());
    }

    #[test]
    fn pem_round_trip() {
        for length in [0usize, 1, 2, 3, 4, 47, 48, 49, 100, 1000] {
            let data: Vec<u8> = (0..length).map(|n| (n * 37 % 251) as u8).collect();
            let pem = pem_encode(&data);
            if length == 0 {
                assert!(pem_decode(&pem).is_err());
            } else {
                assert_eq!(pem_decode(&pem).unwrap(), data, "长度 {length}");
            }
            assert!(pem.lines().all(|line| line.len() <= 64));
        }
    }
}
