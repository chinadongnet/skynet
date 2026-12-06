//! 明文正文的存放：按内容的 SHA-256 寻址，zstd 压缩，相同内容只存一份。

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

const ZSTD_LEVEL: i32 = 3;
const SUFFIX: &str = ".zst";

pub struct BlobStore {
    root: PathBuf,
    /// 压缩后占用的总字节数。打开时扫描一次，之后增量维护。
    total: AtomicU64,
}

impl BlobStore {
    pub fn open(root: PathBuf) -> Result<BlobStore> {
        fs::create_dir_all(&root)
            .with_context(|| format!("无法创建正文目录 {}", root.display()))?;
        let total = crate::util::dir_size(&root);
        Ok(BlobStore {
            root,
            total: AtomicU64::new(total),
        })
    }

    pub fn total_bytes(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    fn path_of(&self, hash: &str) -> PathBuf {
        self.root.join(&hash[..2]).join(format!("{hash}{SUFFIX}"))
    }

    /// 保存一段内容，返回它的哈希。已经存在时不重复写。
    pub fn put(&self, data: &[u8]) -> Result<String> {
        let hash = hex::encode(Sha256::digest(data));
        let path = self.path_of(&hash);
        if path.exists() {
            return Ok(hash);
        }

        let dir = path.parent().expect("正文路径一定有父目录");
        fs::create_dir_all(dir)?;

        // 先写临时文件再改名，崩溃时不会留下写了一半却占着正式名字的文件。
        let compressed = zstd::bulk::compress(data, ZSTD_LEVEL)?;
        let temp = dir.join(format!("{hash}.tmp"));
        {
            let mut file = fs::File::create(&temp)?;
            file.write_all(&compressed)?;
        }
        fs::rename(&temp, &path)?;
        self.total
            .fetch_add(compressed.len() as u64, Ordering::Relaxed);
        Ok(hash)
    }

    /// 读回内容。文件不存在（已被清理）时返回 `None`。
    pub fn get(&self, hash: &str) -> Result<Option<Vec<u8>>> {
        if !is_hash(hash) {
            return Ok(None);
        }
        let compressed = match fs::read(self.path_of(hash)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(Some(zstd::stream::decode_all(compressed.as_slice())?))
    }

    /// 删除所有不在 `referenced` 里的正文，返回删除的个数。
    pub fn retain(&self, referenced: &HashSet<String>) -> Result<u64> {
        let mut removed = 0;
        let mut total = 0;
        for shard in fs::read_dir(&self.root)?.flatten() {
            if !shard.path().is_dir() {
                continue;
            }
            for entry in fs::read_dir(shard.path())?.flatten() {
                let path = entry.path();
                let size = entry.metadata().map(|meta| meta.len()).unwrap_or(0);
                if keep(&path, referenced) {
                    total += size;
                } else if fs::remove_file(&path).is_ok() {
                    removed += 1;
                } else {
                    total += size;
                }
            }
        }
        self.total.store(total, Ordering::Relaxed);
        Ok(removed)
    }
}

fn keep(path: &Path, referenced: &HashSet<String>) -> bool {
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
    match name.strip_suffix(SUFFIX) {
        Some(hash) => referenced.contains(hash),
        // 残留的临时文件：调用方持有锁，此刻没有正在进行的写入，可以删。
        None => false,
    }
}

fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_get_dedup_and_retain() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore::open(dir.path().join("blobs")).unwrap();

        let body = "你好, world! ".repeat(1000);
        let first = store.put(body.as_bytes()).unwrap();
        let size_after_first = store.total_bytes();
        assert!(size_after_first > 0);
        assert!(size_after_first < body.len() as u64, "应当被压缩");

        // 相同内容不重复占空间。
        let again = store.put(body.as_bytes()).unwrap();
        assert_eq!(first, again);
        assert_eq!(store.total_bytes(), size_after_first);

        let other = store.put(b"other").unwrap();
        assert_ne!(first, other);

        assert_eq!(store.get(&first).unwrap().unwrap(), body.as_bytes());
        assert_eq!(store.get(&"0".repeat(64)).unwrap(), None);
        assert_eq!(store.get("../../etc/passwd").unwrap(), None);

        let referenced: HashSet<String> = [first.clone()].into_iter().collect();
        assert_eq!(store.retain(&referenced).unwrap(), 1);
        assert!(store.get(&first).unwrap().is_some());
        assert_eq!(store.get(&other).unwrap(), None);
        assert_eq!(store.total_bytes(), size_after_first);

        // 重新打开后大小统计一致。
        let reopened = BlobStore::open(dir.path().join("blobs")).unwrap();
        assert_eq!(reopened.total_bytes(), size_after_first);
    }
}
