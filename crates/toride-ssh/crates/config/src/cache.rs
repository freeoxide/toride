//! Process-wide memoization of SSH config reads and parses, keyed by the
//! file's stamp: `(mtime_ns, len)` plus, on Unix, `(dev, ino)` so an atomic
//! replace with the same mtime/length still invalidates the entry. An
//! unmeasurable mtime bypasses the cache.

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use crate::ast;

struct CachedConfig {
    stamp: FileStamp,
    content: Arc<String>,
    ast: Option<Arc<ast::ConfigAst>>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct FileStamp {
    mtime_ns: u128,
    len: u64,
    /// Device id of the file (`#[cfg(unix)]` only).
    #[cfg(unix)]
    dev: u64,
    /// Inode number of the file (`#[cfg(unix)]` only). Distinguishes an
    /// atomic replace (new inode) from an in-place rewrite at the same
    /// `(mtime, len)`.
    #[cfg(unix)]
    ino: u64,
}

fn mtime_ns_of(metadata: &std::fs::Metadata) -> Option<u128> {
    metadata
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_nanos())
}

#[cfg(unix)]
fn stamp_of(metadata: &std::fs::Metadata) -> Option<FileStamp> {
    use std::os::unix::fs::MetadataExt;

    Some(FileStamp {
        mtime_ns: mtime_ns_of(metadata)?,
        len: metadata.len(),
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

#[cfg(not(unix))]
fn stamp_of(metadata: &std::fs::Metadata) -> Option<FileStamp> {
    Some(FileStamp {
        mtime_ns: mtime_ns_of(metadata)?,
        len: metadata.len(),
    })
}

static CONFIG_CACHE: LazyLock<SharedCache> = LazyLock::new(SharedCache::new);

const CONFIG_CACHE_CAP: usize = 256;

struct ConfigCache {
    entries: HashMap<PathBuf, CachedConfig>,
    order: VecDeque<PathBuf>,
}

impl ConfigCache {
    fn empty() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn insert_bounded(&mut self, path: &Path, entry: CachedConfig) {
        if !self.entries.contains_key(path) {
            if self.entries.len() >= CONFIG_CACHE_CAP {
                while let Some(victim) = self.order.pop_front() {
                    if self.entries.remove(&victim).is_some() {
                        break;
                    }
                }
            }
            self.order.push_back(path.to_path_buf());
        }
        self.entries.insert(path.to_path_buf(), entry);
    }

    fn remove(&mut self, path: &Path) -> Option<CachedConfig> {
        if let Some(pos) = self.order.iter().position(|p| p == path) {
            self.order.remove(pos);
        }
        self.entries.remove(path)
    }
}

enum Probe {
    Parsed(Arc<ast::ConfigAst>),
    Content(Arc<String>),
}

struct SharedCache(Mutex<ConfigCache>);

impl SharedCache {
    fn new() -> Self {
        Self(Mutex::new(ConfigCache::empty()))
    }

    /// Lock the cache map, recovering from mutex poisoning by clearing it.
    ///
    /// A thread that panicked while holding the lock must not permanently
    /// crash every subsequent config load: the map is dropped and rebuilt
    /// from disk on the next miss.
    fn lock_map(&self) -> std::sync::MutexGuard<'_, ConfigCache> {
        self.0.lock().unwrap_or_else(|e| {
            let mut guard = e.into_inner();
            guard.entries.clear();
            guard.order.clear();
            guard
        })
    }

    /// Drop any cached entry for `path`, forcing the next load to re-read
    /// the file.
    pub fn invalidate(&self, path: &Path) {
        self.lock_map().remove(path);
    }

    /// Open `path` for reading, evicting its stale cache entry on
    /// `NotFound` so a deleted file never keeps serving old bytes.
    fn open_for_read(&self, path: &Path) -> std::io::Result<std::fs::File> {
        match std::fs::File::open(path) {
            Ok(file) => Ok(file),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::NotFound {
                    self.invalidate(path);
                }
                Err(e)
            }
        }
    }

    fn load_cached_ast(&self, path: &Path) -> std::io::Result<Arc<ast::ConfigAst>> {
        // Fast path: a metadata probe. `NotFound` evicts any stale entry.
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::NotFound {
                    self.invalidate(path);
                }
                return Err(e);
            }
        };
        let Some(stamp) = stamp_of(&metadata) else {
            let mut file = self.open_for_read(path)?;
            let mut content = String::new();
            file.read_to_string(&mut content)?;
            return Ok(Arc::new(ast::parse(&content)));
        };

        let probe = {
            let cache = self.lock_map();
            cache
                .entries
                .get(path)
                .filter(|entry| entry.stamp == stamp)
                .map(|entry| match &entry.ast {
                    Some(ast) => Probe::Parsed(Arc::clone(ast)),
                    None => Probe::Content(Arc::clone(&entry.content)),
                })
        };
        match probe {
            Some(Probe::Parsed(ast)) => return Ok(ast),
            Some(Probe::Content(content)) => {
                let ast = Arc::new(ast::parse(&content));
                {
                    let mut cache = self.lock_map();
                    if let Some(entry) = cache.entries.get_mut(path)
                        && entry.stamp == stamp
                    {
                        entry.ast = Some(Arc::clone(&ast));
                    }
                }
                return Ok(ast);
            }
            None => {}
        }

        // Cache miss: open a single handle and take the stamp and the bytes
        // from that same fd, eliminating the path-level stat/read TOCTOU
        // (a concurrent atomic replace between `metadata(path)` and
        // `read_to_string(path)` can no longer cache new bytes under the
        // old stamp).
        let mut file = self.open_for_read(path)?;
        let Some(fd_stamp) = stamp_of(&file.metadata()?) else {
            let mut content = String::new();
            file.read_to_string(&mut content)?;
            return Ok(Arc::new(ast::parse(&content)));
        };
        let mut content = String::new();
        file.read_to_string(&mut content)?;
        let ast = Arc::new(ast::parse(&content));

        let mut cache = self.lock_map();
        // Another thread may have cached this exact version while we read:
        // never downgrade its entry.
        let same_stamp_ast = cache
            .entries
            .get(path)
            .filter(|entry| entry.stamp == fd_stamp)
            .map(|entry| entry.ast.clone());
        match same_stamp_ast {
            Some(Some(existing_ast)) => return Ok(existing_ast),
            Some(None) => {
                // Same version cached as content only: fill in the AST
                // without replacing the shared content buffer.
                if let Some(entry) = cache.entries.get_mut(path) {
                    entry.ast = Some(Arc::clone(&ast));
                }
                return Ok(ast);
            }
            None => {
                let newer_exists = cache
                    .entries
                    .get(path)
                    .is_some_and(|entry| entry.stamp.mtime_ns > fd_stamp.mtime_ns);
                if newer_exists {
                    // A strictly newer version is already cached; do not
                    // overwrite it with this older read. The AST above is
                    // still correct for the file as opened.
                    return Ok(ast);
                }
            }
        }
        cache.insert_bounded(
            path,
            CachedConfig {
                stamp: fd_stamp,
                content: Arc::new(content),
                ast: Some(Arc::clone(&ast)),
            },
        );
        Ok(ast)
    }

    fn load_cached_content(&self, path: &Path) -> std::io::Result<Arc<String>> {
        // Fast path: a metadata probe. `NotFound` evicts any stale entry
        // (mirroring `load_cached_ast`).
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::NotFound {
                    self.invalidate(path);
                }
                return Err(e);
            }
        };
        let Some(stamp) = stamp_of(&metadata) else {
            let mut file = self.open_for_read(path)?;
            let mut content = String::new();
            file.read_to_string(&mut content)?;
            return Ok(Arc::new(content));
        };

        {
            let cache = self.lock_map();
            if let Some(entry) = cache.entries.get(path).filter(|entry| entry.stamp == stamp) {
                return Ok(Arc::clone(&entry.content));
            }
        }

        // Cache miss: stamp and bytes come from the same open handle (see
        // `load_cached_ast`).
        let mut file = self.open_for_read(path)?;
        let Some(fd_stamp) = stamp_of(&file.metadata()?) else {
            let mut content = String::new();
            file.read_to_string(&mut content)?;
            return Ok(Arc::new(content));
        };
        let mut content = String::new();
        file.read_to_string(&mut content)?;
        let content = Arc::new(content);

        let mut cache = self.lock_map();
        // Same version already cached (possibly with a parsed AST): keep
        // that entry untouched instead of clobbering its AST with `None`.
        let same_stamp_content = cache
            .entries
            .get(path)
            .filter(|entry| entry.stamp == fd_stamp)
            .map(|entry| Arc::clone(&entry.content));
        if let Some(existing_content) = same_stamp_content {
            return Ok(existing_content);
        }
        let newer_exists = cache
            .entries
            .get(path)
            .is_some_and(|entry| entry.stamp.mtime_ns > fd_stamp.mtime_ns);
        if newer_exists {
            // A strictly newer version is already cached; do not overwrite
            // it with this older read.
            return Ok(content);
        }
        cache.insert_bounded(
            path,
            CachedConfig {
                stamp: fd_stamp,
                content: Arc::clone(&content),
                ast: None,
            },
        );
        Ok(content)
    }

    #[cfg(test)]
    fn clear(&self, path: &Path) {
        self.lock_map().remove(path);
    }

    #[cfg(test)]
    fn clear_all(&self) {
        let mut cache = self.lock_map();
        cache.entries.clear();
        cache.order.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock_map().entries.len()
    }

    #[cfg(test)]
    fn contains(&self, path: &Path) -> bool {
        self.lock_map().entries.contains_key(path)
    }
}

/// Read and parse the config at `path`, memoized on its file stamp
/// (`(mtime, len)`, plus `(dev, ino)` on Unix).
///
/// # Errors
/// As `std::fs::metadata` / `std::fs::File::open` on the underlying file.
/// A `NotFound` error also drops any stale entry for the path. A poisoned
/// cache mutex is recovered by clearing the cache instead of panicking.
pub fn load_cached_ast(path: &Path) -> std::io::Result<Arc<ast::ConfigAst>> {
    CONFIG_CACHE.load_cached_ast(path)
}

/// Read the config at `path` as raw content, memoized on its file stamp
/// (`(mtime, len)`, plus `(dev, ino)` on Unix).
///
/// # Errors
/// As `std::fs::metadata` / `std::fs::File::open` on the underlying file.
/// A `NotFound` error also drops any stale entry for the path. A poisoned
/// cache mutex is recovered by clearing the cache instead of panicking.
pub fn load_cached_content(path: &Path) -> std::io::Result<Arc<String>> {
    CONFIG_CACHE.load_cached_content(path)
}

/// Drop any cached entry for `path`, forcing the next load to re-read it.
///
/// Call after writing the file through a path the cache cannot observe
/// (see `ConfigService::save`) so stale bytes are never served.
pub fn invalidate(path: &Path) {
    CONFIG_CACHE.invalidate(path);
}

#[cfg(test)]
#[path = "cache.test.rs"]
mod tests;
