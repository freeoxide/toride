use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use super::{SharedCache, load_cached_ast, load_cached_content};

fn rewrite_with_new_stamp(path: &Path, previous: SystemTime, content: &str) {
    loop {
        std::fs::write(path, content).expect("write fixture");
        let now = std::fs::metadata(path)
            .expect("stat fixture")
            .modified()
            .expect("mtime");
        if now != previous {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

fn mtime_of(path: &Path) -> SystemTime {
    std::fs::metadata(path)
        .expect("stat fixture")
        .modified()
        .expect("mtime")
}

#[test]
fn missing_file_returns_not_found_like_read_to_string() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("config");
    cache.clear(&missing);
    let err = cache
        .load_cached_ast(&missing)
        .expect_err("missing config must err");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::NotFound,
        "error kind must match read_to_string semantics"
    );
}

#[test]
fn unchanged_file_shares_one_ast() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    cache.clear(&path);
    std::fs::write(&path, "Host alpha\n    User alice\n").expect("write fixture");

    let first = cache.load_cached_ast(&path).expect("parse");
    let second = cache.load_cached_ast(&path).expect("parse");
    assert!(
        Arc::ptr_eq(&first, &second),
        "an unchanged file must serve the same Arc (no re-parse)"
    );
    assert_eq!(first.nodes.len(), 1);
}

#[test]
fn changed_file_reparses() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    cache.clear(&path);
    std::fs::write(&path, "Host alpha\n    User alice\n").expect("write fixture");

    let first = cache.load_cached_ast(&path).expect("parse");
    rewrite_with_new_stamp(&path, mtime_of(&path), "Host alpha\nHost beta\n");
    let second = cache.load_cached_ast(&path).expect("re-parse");

    assert!(
        !Arc::ptr_eq(&first, &second),
        "a rewrite must miss the cache"
    );
    assert_eq!(second.nodes.len(), 2, "the new content must be parsed");
}

#[test]
fn same_length_rewrite_reparses() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    cache.clear(&path);
    std::fs::write(&path, "Host alpha\n").expect("write fixture");
    let first = cache.load_cached_ast(&path).expect("parse");
    assert_eq!(first.nodes.len(), 1);

    rewrite_with_new_stamp(&path, mtime_of(&path), "Host bravo\n");
    let second = cache.load_cached_ast(&path).expect("re-parse");
    let second_host = second
        .nodes
        .iter()
        .find_map(|n| match n {
            crate::ast::ConfigNode::HostBlock(b) => b.patterns.first().cloned(),
            _ => None,
        })
        .expect("host block present");
    assert_eq!(
        second_host, "bravo",
        "same-length rewrite must be re-parsed"
    );
}

#[test]
fn distinct_paths_cache_independently() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let a = dir.path().join("config_a");
    let b = dir.path().join("config_b");
    cache.clear(&a);
    cache.clear(&b);
    std::fs::write(&a, "Host a\n").expect("write a");
    std::fs::write(&b, "Host b\n").expect("write b");

    let ast_a = cache.load_cached_ast(&a).expect("parse a");
    let ast_b = cache.load_cached_ast(&b).expect("parse b");
    assert!(!Arc::ptr_eq(&ast_a, &ast_b));
}

#[test]
fn content_load_shares_one_buffer_for_unchanged_file() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    cache.clear(&path);
    std::fs::write(&path, "Host alpha\n    VerifyHostKeyDNS yes\n").expect("write fixture");

    let first = cache.load_cached_content(&path).expect("content load");
    let second = cache.load_cached_content(&path).expect("content load");
    assert!(
        Arc::ptr_eq(&first, &second),
        "an unchanged file must serve the same shared content"
    );
    assert!(first.contains("VerifyHostKeyDNS yes"));
}

#[test]
fn ast_after_content_parses_cached_bytes_without_reread() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    cache.clear(&path);
    std::fs::write(&path, "Host alpha\nHost beta\n").expect("write fixture");

    let content = cache.load_cached_content(&path).expect("content load");
    let ast = cache
        .load_cached_ast(&path)
        .expect("ast load after content");
    assert_eq!(
        ast.nodes.len(),
        2,
        "AST must be parsed from the cached content"
    );
    let content_again = cache.load_cached_content(&path).expect("content reload");
    assert!(
        Arc::ptr_eq(&content, &content_again),
        "the AST fill must not replace the shared content buffer"
    );
    let ast_again = cache.load_cached_ast(&path).expect("ast reload");
    assert!(Arc::ptr_eq(&ast, &ast_again));
}

#[test]
fn content_after_ast_shares_the_same_entry() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    cache.clear(&path);
    std::fs::write(&path, "Host alpha\n").expect("write fixture");

    let ast = cache.load_cached_ast(&path).expect("ast load");
    let content = cache.load_cached_content(&path).expect("content load");
    assert_eq!(ast.nodes.len(), 1);
    assert_eq!(content.as_str(), "Host alpha\n");
}

#[test]
fn changed_file_invalidates_content_too() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    cache.clear(&path);
    std::fs::write(&path, "Host alpha\n").expect("write fixture");
    let first = cache.load_cached_content(&path).expect("content load");

    rewrite_with_new_stamp(&path, mtime_of(&path), "Host bravo\n");
    let second = cache.load_cached_content(&path).expect("content reload");
    assert!(
        !Arc::ptr_eq(&first, &second),
        "a rewrite must invalidate the memoized content"
    );
    assert_eq!(second.as_str(), "Host bravo\n");
}

#[test]
fn cache_entries_are_capped() {
    let cache = SharedCache::new();
    cache.clear_all();
    let dir = tempfile::tempdir().expect("tempdir");
    for i in 0..300 {
        let path = dir.path().join(format!("config-{i}"));
        std::fs::write(&path, format!("Host h{i}\n    Port {i}\n")).unwrap();
        cache.load_cached_ast(&path).unwrap();
    }
    assert!(
        cache.len() <= 256,
        "cache must stay bounded, got {}",
        cache.len()
    );
}

#[test]
fn eviction_removes_the_oldest_entry_not_the_newest() {
    let cache = SharedCache::new();
    cache.clear_all();
    let dir = tempfile::tempdir().expect("tempdir");
    let fill_count = super::CONFIG_CACHE_CAP;
    for i in 0..fill_count {
        let path = dir.path().join(format!("fill-{i}"));
        std::fs::write(&path, "Host fill\n").expect("write fixture");
        cache.load_cached_ast(&path).expect("fill insert");
    }

    let fresh = dir.path().join("fresh-entry");
    std::fs::write(&fresh, "Host fresh\n").expect("write fixture");
    let fresh_ast = cache.load_cached_ast(&fresh).expect("fresh insert");

    let extra = dir.path().join("extra");
    std::fs::write(&extra, "Host extra\n").expect("write fixture");
    cache.load_cached_ast(&extra).expect("insert past the cap");

    assert!(
        cache.contains(&fresh),
        "the newest entry must survive an eviction at the cap"
    );
    assert!(
        !cache.contains(&dir.path().join("fill-0")),
        "the oldest entry must be the eviction victim"
    );
    let again = cache.load_cached_ast(&fresh).expect("fresh reload");
    assert!(
        Arc::ptr_eq(&fresh_ast, &again),
        "a surviving entry must serve the memoized Arc"
    );
}

#[test]
fn deleting_a_file_drops_its_stale_entry() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config");
    std::fs::write(&path, "Host h\n    Port 22\n").unwrap();
    cache.load_cached_ast(&path).unwrap();
    assert!(cache.contains(&path));

    std::fs::remove_file(&path).unwrap();
    assert!(cache.load_cached_ast(&path).is_err());
    assert!(
        !cache.contains(&path),
        "a NotFound probe must evict the stale entry"
    );
}

#[test]
fn global_entrypoints_share_cached_entries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    std::fs::write(&path, "Host alpha\n    User alice\n").expect("write fixture");

    let first_ast = load_cached_ast(&path).expect("parse");
    let second_ast = load_cached_ast(&path).expect("parse");
    assert!(
        Arc::ptr_eq(&first_ast, &second_ast),
        "the global cache must serve the same Arc for an unchanged file"
    );

    let first_content = load_cached_content(&path).expect("content load");
    let second_content = load_cached_content(&path).expect("content load");
    assert!(
        Arc::ptr_eq(&first_content, &second_content),
        "the global cache must serve the same content buffer for an unchanged file"
    );
}

#[test]
fn load_cached_content_evicts_on_not_found() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config");
    std::fs::write(&path, "Host h\n    Port 22\n").unwrap();
    cache.load_cached_content(&path).unwrap();
    assert!(cache.contains(&path));

    std::fs::remove_file(&path).unwrap();
    let err = cache
        .load_cached_content(&path)
        .expect_err("missing config must err");
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    assert!(
        !cache.contains(&path),
        "a NotFound probe must evict the stale entry (content path)"
    );
}

#[test]
fn content_after_ast_preserves_cached_ast() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    cache.clear(&path);
    std::fs::write(&path, "Host alpha\n").expect("write fixture");

    let ast = cache.load_cached_ast(&path).expect("ast load");
    let content = cache.load_cached_content(&path).expect("content load");
    assert_eq!(content.as_str(), "Host alpha\n");

    let ast_again = cache.load_cached_ast(&path).expect("ast reload");
    assert!(
        Arc::ptr_eq(&ast, &ast_again),
        "a content load must not clobber the already-parsed AST"
    );
}

#[test]
fn invalidate_drops_cached_entry() {
    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    std::fs::write(&path, "Host alpha\n").expect("write fixture");

    let first = cache.load_cached_ast(&path).expect("parse");
    assert!(cache.contains(&path));

    cache.invalidate(&path);
    assert!(!cache.contains(&path), "invalidate must drop the entry");

    let second = cache
        .load_cached_ast(&path)
        .expect("re-parse after invalidate");
    assert!(
        !Arc::ptr_eq(&first, &second),
        "after invalidation the file must be re-parsed"
    );
    assert_eq!(second.nodes.len(), 1);
}

#[test]
fn global_invalidate_drops_cached_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    std::fs::write(&path, "Host alpha\n").expect("write fixture");

    let first = load_cached_ast(&path).expect("parse");
    super::invalidate(&path);
    let second = load_cached_ast(&path).expect("re-parse after global invalidate");
    assert!(
        !Arc::ptr_eq(&first, &second),
        "the module-level invalidate must drop the global entry"
    );
}

#[cfg(unix)]
#[test]
fn same_mtime_same_length_atomic_replacement_invalidates_cache() {
    use std::os::unix::fs::MetadataExt;

    let cache = SharedCache::new();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    std::fs::write(&path, "Host alpha\n").expect("write fixture");

    let first_content = cache.load_cached_content(&path).expect("content load");
    let first_ast = cache.load_cached_ast(&path).expect("ast load");

    let original = std::fs::metadata(&path).expect("stat original");
    let original_mtime = original.modified().expect("original mtime");

    // Stage a same-length replacement with a *new inode* but the exact same
    // mtime and length, then atomically rename it over the config. Under
    // the old `(mtime, len)`-only stamp this collided and served stale bytes;
    // the Unix `(dev, ino)` stamp component must distinguish it.
    let staging = dir.path().join("config.staging");
    std::fs::write(&staging, "Host bravo\n").expect("write staging");
    {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&staging)
            .expect("open staging");
        file.set_modified(original_mtime)
            .expect("force staging mtime to the original");
    }
    let staged = std::fs::metadata(&staging).expect("stat staging");
    assert_eq!(staged.len(), original.len(), "forced same-length collision");
    assert_eq!(
        staged.modified().expect("staging mtime"),
        original_mtime,
        "forced same-mtime collision"
    );
    assert_ne!(
        staged.ino(),
        original.ino(),
        "an atomic replace must carry a different inode"
    );
    std::fs::rename(&staging, &path).expect("atomic replace");

    let second_content = cache.load_cached_content(&path).expect("content reload");
    assert_eq!(second_content.as_str(), "Host bravo\n");
    assert!(
        !Arc::ptr_eq(&first_content, &second_content),
        "same mtime/length but new inode must miss the cache"
    );
    let second_ast = cache.load_cached_ast(&path).expect("ast reload");
    assert!(!Arc::ptr_eq(&first_ast, &second_ast));
    let host = second_ast
        .nodes
        .iter()
        .find_map(|n| match n {
            crate::ast::ConfigNode::HostBlock(b) => b.patterns.first().cloned(),
            _ => None,
        })
        .expect("host block present");
    assert_eq!(host, "bravo");
}

#[test]
fn poisoned_mutex_recovers_by_clearing_the_cache() {
    let cache = std::sync::Arc::new(SharedCache::new());
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config");
    std::fs::write(&path, "Host alpha\n").expect("write fixture");
    cache.load_cached_ast(&path).expect("prime cache");
    assert!(cache.contains(&path));

    let poison_cache = Arc::clone(&cache);
    let handle = std::thread::spawn(move || {
        let _guard = poison_cache.lock_map();
        panic!("simulated panic while holding the cache lock");
    });
    assert!(handle.join().is_err(), "the poisoning thread must panic");

    // Recovery, not a crash: the poisoned map was cleared and the file is
    // simply re-read. (A std mutex stays poisoned for its lifetime, so each
    // recovered lock clears again and the cache stays cold-but-correct;
    // loads must keep serving the right bytes.)
    let ast = cache
        .load_cached_ast(&path)
        .expect("load after poisoning must recover, not panic");
    assert_eq!(ast.nodes.len(), 1);
    let ast_again = cache
        .load_cached_ast(&path)
        .expect("second load after poisoning must also recover");
    assert_eq!(ast_again.nodes.len(), 1);
}
