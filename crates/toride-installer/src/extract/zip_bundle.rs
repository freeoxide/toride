use std::collections::HashSet;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use zip::ZipArchive;
use zip::read::ZipFile;

use crate::error::{Error, Result};
use crate::installer::DEFAULT_MAX_BYTES;

const ARCHIVE_KIND: &str = "zip";
const COPY_CHUNK: usize = 64 * 1024;
const MAX_COMPONENT_BYTES: usize = 255;
const DEFAULT_MAX_ENTRIES: usize = 10_000;
const DEFAULT_MAX_TOTAL_BYTES: u64 = 4 * DEFAULT_MAX_BYTES;

const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;
const ANY_EXECUTE: u32 = 0o111;

const WINDOWS_FORBIDDEN_CHARS: &[char] = &['<', '>', ':', '"', '|', '?', '*'];
const WINDOWS_RESERVED_NAMES: &[&str] = &["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
const WINDOWS_NUMBERED_DEVICES: &[&str] = &["COM", "LPT"];
const WINDOWS_DEVICE_SUFFIXES: &[&str] = &[
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "\u{b9}", "\u{b2}", "\u{b3}",
];

/// Limits on the number of ZIP entries and their uncompressed sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipLimits {
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for ZipLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_entry_bytes: DEFAULT_MAX_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
        }
    }
}

/// Extract a ZIP into an existing empty staging directory with default limits.
/// The caller must have exclusive use of the directory. A failed write removes
/// partially extracted contents. Verify the archive digest before calling.
pub fn extract_zip_bundle(bytes: &[u8], dest: &Path) -> Result<()> {
    extract_zip_bundle_with_limits(bytes, dest, ZipLimits::default())
}

/// Like [`extract_zip_bundle`], with caller-specified extraction limits.
/// Rejects unsafe paths, links and file collisions before writing the bundle.
pub fn extract_zip_bundle_with_limits(bytes: &[u8], dest: &Path, limits: ZipLimits) -> Result<()> {
    check_destination(dest)?;
    let mut archive = open_archive(bytes)?;
    let plan = plan_bundle(&mut archive, limits)?;
    if let Err(error) = write_bundle(&mut archive, &plan, dest, limits) {
        clear_directory(dest);
        return Err(error);
    }
    Ok(())
}

pub(super) fn extract_zip_executable(bytes: &[u8], tool: &str, bin_path: &str) -> Result<Vec<u8>> {
    let mut archive = open_archive(bytes)?;
    if archive.has_duplicate_names() {
        return Err(unsafe_entry(bin_path, "duplicate entry name"));
    }
    let wanted_path = bin_path.strip_prefix("./").unwrap_or(bin_path);
    let single_component = !wanted_path.contains('/');
    let wanted_name = wanted_path.rsplit('/').next().unwrap_or(wanted_path);

    let mut basename_hit = None;
    let mut ambiguous = false;
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).map_err(zip_error)?;
        if classify(&entry) != EntryKind::File {
            continue;
        }
        let Ok(name) = entry.name() else {
            continue;
        };
        let name = name.strip_prefix("./").unwrap_or(&name);
        let exact = name == wanted_path;
        let basename = single_component && name.rsplit('/').next() == Some(wanted_name);
        if exact || basename {
            safe_components(name).map_err(|why| unsafe_entry(name, why))?;
        }
        drop(entry);
        if exact {
            return read_entry(&mut archive, index, DEFAULT_MAX_BYTES);
        }
        if basename && basename_hit.replace(index).is_some() {
            ambiguous = true;
        }
    }
    if ambiguous {
        return Err(unsafe_entry(bin_path, "multiple matching executable names"));
    }

    match basename_hit {
        Some(index) => read_entry(&mut archive, index, DEFAULT_MAX_BYTES),
        None => Err(Error::EntryNotFound {
            tool: tool.to_owned(),
            bin_path: bin_path.to_owned(),
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    File,
    Directory,
    Symlink,
    Special,
}

#[derive(Debug)]
struct PlannedEntry {
    index: usize,
    components: Vec<String>,
    directory: bool,
    executable: bool,
}

#[derive(Default)]
struct ClaimedPaths {
    files: HashSet<String>,
    directories: HashSet<String>,
}

impl ClaimedPaths {
    fn claim(
        &mut self,
        components: &[String],
        directory: bool,
    ) -> std::result::Result<(), &'static str> {
        for depth in 1..components.len() {
            let parent = collision_key(&components[..depth]);
            if self.files.contains(&parent) {
                return Err("path nests under a file entry");
            }
            self.directories.insert(parent);
        }
        let key = collision_key(components);
        if self.files.contains(&key) {
            return Err("duplicate entry path");
        }
        if directory {
            self.directories.insert(key);
        } else {
            if self.directories.contains(&key) {
                return Err("file entry collides with a directory");
            }
            self.files.insert(key);
        }
        Ok(())
    }
}

fn collision_key(components: &[String]) -> String {
    components.join("/").to_lowercase()
}

fn open_archive(bytes: &[u8]) -> Result<ZipArchive<Cursor<&[u8]>>> {
    ZipArchive::new(Cursor::new(bytes)).map_err(zip_error)
}

fn zip_error(error: zip::result::ZipError) -> Error {
    archive_error(error.into())
}

fn archive_error(source: std::io::Error) -> Error {
    Error::Archive {
        kind: ARCHIVE_KIND,
        source,
    }
}

fn unsafe_entry(entry: &str, reason: &'static str) -> Error {
    Error::UnsafeArchiveEntry {
        entry: entry.to_owned(),
        reason,
    }
}

fn destination_error(dest: &Path, reason: &'static str) -> Error {
    Error::BundleDestination {
        path: dest.to_path_buf(),
        reason,
    }
}

fn check_destination(dest: &Path) -> Result<()> {
    let metadata = fs::metadata(dest).map_err(|_| destination_error(dest, "does not exist"))?;
    if !metadata.is_dir() {
        return Err(destination_error(dest, "is not a directory"));
    }
    if fs::read_dir(dest)?.next().is_some() {
        return Err(destination_error(dest, "is not empty"));
    }
    Ok(())
}

fn clear_directory(dest: &Path) {
    let Ok(entries) = fs::read_dir(dest) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let _ = match entry.file_type() {
            Ok(kind) if kind.is_dir() => fs::remove_dir_all(&path),
            _ => fs::remove_file(&path),
        };
    }
}

fn classify<R: Read>(entry: &ZipFile<'_, R>) -> EntryKind {
    if entry.is_symlink() {
        return EntryKind::Symlink;
    }
    let file_type = entry.unix_mode().map_or(0, |mode| mode & S_IFMT);
    if file_type != 0 && file_type != S_IFREG && file_type != S_IFDIR {
        return EntryKind::Special;
    }
    if entry.is_dir() {
        EntryKind::Directory
    } else {
        EntryKind::File
    }
}

fn plan_bundle(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    limits: ZipLimits,
) -> Result<Vec<PlannedEntry>> {
    if archive.len() > limits.max_entries {
        return Err(Error::ArchiveLimit {
            limit: "entry count",
            max: u64::try_from(limits.max_entries).unwrap_or(u64::MAX),
        });
    }
    if archive.has_duplicate_names() {
        return Err(unsafe_entry("", "duplicate entry name"));
    }

    let mut claimed = ClaimedPaths::default();
    let mut declared_total: u64 = 0;
    let mut plan = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let entry = archive.by_index_raw(index).map_err(zip_error)?;
        let display = String::from_utf8_lossy(entry.name_raw()).into_owned();
        let reject = |reason| unsafe_entry(&display, reason);

        if entry.encrypted() {
            return Err(reject("encrypted entry"));
        }
        let directory = match classify(&entry) {
            EntryKind::Symlink => return Err(reject("symbolic link")),
            EntryKind::Special => return Err(reject("special file type")),
            EntryKind::Directory => true,
            EntryKind::File => false,
        };
        if entry.name_raw().contains(&0) {
            return Err(reject("NUL byte in name"));
        }
        let name = entry.name().map_err(zip_error)?;
        let components = safe_components(&name).map_err(reject)?;
        claimed.claim(&components, directory).map_err(reject)?;

        if !directory {
            if entry.size() > limits.max_entry_bytes {
                return Err(Error::ArchiveLimit {
                    limit: "entry size",
                    max: limits.max_entry_bytes,
                });
            }
            declared_total = declared_total.saturating_add(entry.size());
            if declared_total > limits.max_total_bytes {
                return Err(Error::ArchiveLimit {
                    limit: "total size",
                    max: limits.max_total_bytes,
                });
            }
        }

        plan.push(PlannedEntry {
            index,
            components,
            directory,
            executable: entry
                .unix_mode()
                .is_some_and(|mode| mode & ANY_EXECUTE != 0),
        });
    }
    Ok(plan)
}

fn safe_components(name: &str) -> std::result::Result<Vec<String>, &'static str> {
    // Bound the work and memory used to index all parent paths.
    if name.len() > 4096 || name.split('/').count() > 64 {
        return Err("path too long or deeply nested");
    }
    if name.starts_with('/') {
        return Err("absolute path");
    }
    if name.contains('\\') {
        return Err("backslash in path");
    }
    let mut components = Vec::new();
    for component in name.split('/') {
        match component {
            "" | "." => {}
            ".." => return Err("parent directory component"),
            _ => {
                check_portable_component(component)?;
                components.push(component.to_owned());
            }
        }
    }
    if components.is_empty() {
        return Err("empty path");
    }
    Ok(components)
}

fn check_portable_component(component: &str) -> std::result::Result<(), &'static str> {
    if component.len() > MAX_COMPONENT_BYTES {
        return Err("path component too long");
    }
    if component.chars().any(char::is_control) {
        return Err("control character in name");
    }
    if component.contains(WINDOWS_FORBIDDEN_CHARS) {
        return Err("character not allowed on Windows");
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Err("trailing dot or space not allowed on Windows");
    }
    if is_windows_device_name(component) {
        return Err("reserved Windows device name");
    }
    Ok(())
}

fn is_windows_device_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end()
        .to_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&stem.as_str()) {
        return true;
    }
    WINDOWS_NUMBERED_DEVICES.iter().any(|device| {
        stem.strip_prefix(device)
            .is_some_and(|suffix| WINDOWS_DEVICE_SUFFIXES.contains(&suffix))
    })
}

fn write_bundle(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    plan: &[PlannedEntry],
    dest: &Path,
    limits: ZipLimits,
) -> Result<()> {
    let mut total: u64 = 0;
    for item in plan {
        let target: PathBuf = item
            .components
            .iter()
            .fold(dest.to_path_buf(), |path, part| path.join(part));
        if item.directory {
            fs::create_dir_all(&target)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let remaining_total = limits.max_total_bytes.saturating_sub(total);
        let (budget, limit) = if limits.max_entry_bytes <= remaining_total {
            (limits.max_entry_bytes, "entry size")
        } else {
            (remaining_total, "total size")
        };
        let mut entry = archive.by_index(item.index).map_err(zip_error)?;
        let mut out = create_new_file(&target, item.executable)?;
        let written = copy_bounded(&mut entry, &mut out, budget)
            .map_err(|exceeded| exceeded.unwrap_or(Error::ArchiveLimit { limit, max: budget }))?;
        total = total.saturating_add(written);
    }
    Ok(())
}

fn copy_bounded<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    budget: u64,
) -> std::result::Result<u64, Option<Error>> {
    let mut chunk = vec![0_u8; COPY_CHUNK];
    let mut written: u64 = 0;
    loop {
        let read = reader
            .read(&mut chunk)
            .map_err(|e| Some(archive_error(e)))?;
        if read == 0 {
            return Ok(written);
        }
        written = written.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
        if written > budget {
            return Err(None);
        }
        writer
            .write_all(&chunk[..read])
            .map_err(|e| Some(Error::Io(e)))?;
    }
}

fn create_new_file(path: &Path, executable: bool) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if executable { 0o755 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = executable;
    Ok(options.open(path)?)
}

fn read_entry(archive: &mut ZipArchive<Cursor<&[u8]>>, index: usize, max: u64) -> Result<Vec<u8>> {
    let mut entry = archive.by_index(index).map_err(zip_error)?;
    if entry.size() > max {
        return Err(Error::ArchiveLimit {
            limit: "entry size",
            max,
        });
    }
    let mut buf = Vec::with_capacity(usize::try_from(entry.size()).unwrap_or(0));
    copy_bounded(&mut entry, &mut buf, max).map_err(|exceeded| {
        exceeded.unwrap_or(Error::ArchiveLimit {
            limit: "entry size",
            max,
        })
    })?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extract::extract_executable;
    use crate::tool::ArtifactKind;
    use zip::CompressionMethod;
    use zip::write::SimpleFileOptions;

    enum Item<'a> {
        File(&'a str, &'a [u8]),
        Mode(&'a str, &'a [u8], u32),
        Dir(&'a str),
        Link(&'a str, &'a str),
    }

    fn build(items: &[Item<'_>], method: CompressionMethod) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(method);
        for item in items {
            match item {
                Item::File(name, data) => {
                    writer.start_file(*name, options).unwrap();
                    writer.write_all(data).unwrap();
                }
                Item::Mode(name, data, mode) => {
                    writer
                        .start_file(*name, options.unix_permissions(*mode))
                        .unwrap();
                    writer.write_all(data).unwrap();
                }
                Item::Dir(name) => writer.add_directory(*name, options).unwrap(),
                Item::Link(name, target) => writer.add_symlink(*name, *target, options).unwrap(),
            }
        }
        writer.finish().unwrap().into_inner()
    }

    fn deflated(items: &[Item<'_>]) -> Vec<u8> {
        build(items, CompressionMethod::Deflated)
    }

    fn extract(bytes: &[u8]) -> (tempfile::TempDir, Result<()>) {
        let dir = tempfile::tempdir().unwrap();
        let result = extract_zip_bundle(bytes, dir.path());
        (dir, result)
    }

    fn assert_empty(dir: &Path) {
        assert!(
            fs::read_dir(dir).unwrap().next().is_none(),
            "destination was not left empty"
        );
    }

    fn assert_rejected(items: &[Item<'_>]) {
        let (dir, result) = extract(&deflated(items));
        assert!(
            matches!(result, Err(Error::UnsafeArchiveEntry { .. })),
            "expected rejection, got {result:?}"
        );
        assert_empty(dir.path());
    }

    #[test]
    fn deflated_bundle_preserves_nested_tree() {
        let bytes = deflated(&[
            Item::File("top/README", b"readme"),
            Item::File("top/sub/deep/file.txt", b"deep"),
            Item::Dir("empty/"),
            Item::File("./dot/x", b"dot"),
            Item::File("a//b", b"ab"),
        ]);
        let (dir, result) = extract(&bytes);
        result.unwrap();
        let root = dir.path();
        assert_eq!(fs::read(root.join("top/README")).unwrap(), b"readme");
        assert_eq!(
            fs::read(root.join("top/sub/deep/file.txt")).unwrap(),
            b"deep"
        );
        assert_eq!(fs::read(root.join("dot/x")).unwrap(), b"dot");
        assert_eq!(fs::read(root.join("a/b")).unwrap(), b"ab");
        assert!(root.join("empty").is_dir());
        assert!(fs::read_dir(root.join("empty")).unwrap().next().is_none());
    }

    #[test]
    fn stored_entries_extract_too() {
        let bytes = build(
            &[Item::File("bin/tool", b"stored")],
            CompressionMethod::Stored,
        );
        let (dir, result) = extract(&bytes);
        result.unwrap();
        assert_eq!(fs::read(dir.path().join("bin/tool")).unwrap(), b"stored");
    }

    #[cfg(unix)]
    #[test]
    fn executable_bit_kept_and_special_bits_dropped() {
        use std::os::unix::fs::PermissionsExt;
        let bytes = deflated(&[
            Item::Mode("bin/run", b"#!", 0o4755),
            Item::Mode("share/data", b"d", 0o666),
        ]);
        let (dir, result) = extract(&bytes);
        result.unwrap();
        let run = fs::metadata(dir.path().join("bin/run"))
            .unwrap()
            .permissions()
            .mode();
        let data = fs::metadata(dir.path().join("share/data"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(run & 0o100, 0);
        assert_eq!(run & 0o7000, 0);
        assert_eq!(data & 0o111, 0);
        assert_eq!(data & 0o022, 0);
    }

    #[test]
    fn parent_traversal_is_rejected() {
        assert_rejected(&[Item::File("ok", b"x"), Item::File("../evil", b"x")]);
        assert_rejected(&[Item::File("a/../../evil", b"x")]);
    }

    #[test]
    fn absolute_path_is_rejected() {
        assert_rejected(&[Item::File("/etc/evil", b"x")]);
    }

    #[test]
    fn backslash_and_drive_paths_are_rejected() {
        assert_rejected(&[Item::File("..\\evil", b"x")]);
        assert_rejected(&[Item::File("C:/evil", b"x")]);
    }

    #[test]
    fn symlink_entry_is_rejected() {
        assert_rejected(&[Item::File("real", b"x"), Item::Link("link", "/etc/passwd")]);
    }

    #[test]
    fn case_insensitive_duplicate_is_rejected() {
        assert_rejected(&[Item::File("bin/Tool", b"1"), Item::File("bin/tool", b"2")]);
    }

    #[test]
    fn file_and_directory_collision_is_rejected() {
        assert_rejected(&[Item::File("a", b"1"), Item::File("a/b", b"2")]);
        assert_rejected(&[Item::File("a/b", b"1"), Item::File("a", b"2")]);
        assert_rejected(&[Item::Dir("a/"), Item::File("a", b"2")]);
    }

    #[test]
    fn exact_duplicate_name_is_rejected() {
        let bytes = build(
            &[Item::File("aa.txt", b"one"), Item::File("ab.txt", b"two")],
            CompressionMethod::Stored,
        );
        let patched = replace_all(&bytes, b"ab.txt", b"aa.txt");
        let (dir, result) = extract(&patched);
        assert!(
            matches!(
                result,
                Err(Error::UnsafeArchiveEntry { .. } | Error::Archive { .. })
            ),
            "expected rejection, got {result:?}"
        );
        assert_empty(dir.path());
    }

    fn replace_all(haystack: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let mut out = haystack.to_vec();
        let mut start = 0;
        while let Some(offset) = out[start..].windows(from.len()).position(|w| w == from) {
            let at = start + offset;
            out[at..at + from.len()].copy_from_slice(to);
            start = at + from.len();
        }
        out
    }

    #[test]
    fn windows_unsafe_names_are_rejected() {
        for name in [
            "CON",
            "dir/nul.txt",
            "com1.log",
            "LPT9",
            "aux .txt",
            "a:b",
            "what?",
            "star*",
            "pipe|x",
            "quote\"x",
            "angle<x",
            "trailing.",
            "trailing ",
            "tab\tname",
        ] {
            let (dir, result) = extract(&deflated(&[Item::File(name, b"x")]));
            assert!(
                matches!(result, Err(Error::UnsafeArchiveEntry { .. })),
                "{name:?} should be rejected, got {result:?}"
            );
            assert_empty(dir.path());
        }
    }

    #[test]
    fn windows_lookalike_names_are_allowed() {
        let bytes = deflated(&[
            Item::File("console", b"x"),
            Item::File("com10", b"x"),
            Item::File("nullable.txt", b"x"),
            Item::File(".hidden", b"x"),
        ]);
        let (_dir, result) = extract(&bytes);
        result.unwrap();
    }

    #[test]
    fn oversized_entry_hits_entry_limit() {
        let bytes = deflated(&[Item::File("bomb", &vec![0_u8; 64 * 1024])]);
        let dir = tempfile::tempdir().unwrap();
        let limits = ZipLimits {
            max_entry_bytes: 1024,
            ..ZipLimits::default()
        };
        let err = extract_zip_bundle_with_limits(&bytes, dir.path(), limits).unwrap_err();
        assert!(matches!(
            err,
            Error::ArchiveLimit {
                limit: "entry size",
                ..
            }
        ));
        assert_empty(dir.path());
    }

    #[test]
    fn combined_entries_hit_total_limit() {
        let bytes = deflated(&[Item::File("a", &[1_u8; 600]), Item::File("b", &[2_u8; 600])]);
        let dir = tempfile::tempdir().unwrap();
        let limits = ZipLimits {
            max_total_bytes: 1000,
            ..ZipLimits::default()
        };
        let err = extract_zip_bundle_with_limits(&bytes, dir.path(), limits).unwrap_err();
        assert!(matches!(
            err,
            Error::ArchiveLimit {
                limit: "total size",
                ..
            }
        ));
        assert_empty(dir.path());
    }

    #[test]
    fn too_many_entries_hit_count_limit() {
        let bytes = deflated(&[Item::File("a", b"1"), Item::File("b", b"2")]);
        let dir = tempfile::tempdir().unwrap();
        let limits = ZipLimits {
            max_entries: 1,
            ..ZipLimits::default()
        };
        let err = extract_zip_bundle_with_limits(&bytes, dir.path(), limits).unwrap_err();
        assert!(matches!(
            err,
            Error::ArchiveLimit {
                limit: "entry count",
                ..
            }
        ));
    }

    #[test]
    fn destination_must_exist_be_a_directory_and_be_empty() {
        let bytes = deflated(&[Item::File("a", b"1")]);
        let dir = tempfile::tempdir().unwrap();

        let missing = dir.path().join("missing");
        let err = extract_zip_bundle(&bytes, &missing).unwrap_err();
        assert!(matches!(
            err,
            Error::BundleDestination {
                reason: "does not exist",
                ..
            }
        ));

        let file = dir.path().join("file");
        fs::write(&file, b"x").unwrap();
        let err = extract_zip_bundle(&bytes, &file).unwrap_err();
        assert!(matches!(
            err,
            Error::BundleDestination {
                reason: "is not a directory",
                ..
            }
        ));

        let err = extract_zip_bundle(&bytes, dir.path()).unwrap_err();
        assert!(matches!(
            err,
            Error::BundleDestination {
                reason: "is not empty",
                ..
            }
        ));
        assert_eq!(fs::read(&file).unwrap(), b"x");
    }

    #[test]
    fn garbage_bytes_are_an_archive_error() {
        let (dir, result) = extract(b"definitely not a zip");
        assert!(matches!(result, Err(Error::Archive { kind: "zip", .. })));
        assert_empty(dir.path());
    }

    #[test]
    fn zip_kind_extracts_exact_entry() {
        let bytes = deflated(&[
            Item::File("other/tool", b"WRONG"),
            Item::File("bin/tool", b"RIGHT"),
        ]);
        let out = extract_executable(&bytes, ArtifactKind::Zip, "tool", Some("bin/tool")).unwrap();
        assert_eq!(out, b"RIGHT");
    }

    #[test]
    fn zip_rejects_ambiguous_and_unsafe_executable_paths() {
        let ambiguous = deflated(&[Item::File("one/hc", b"1"), Item::File("two/hc", b"2")]);
        let traversal = deflated(&[Item::File("../hc", b"x")]);
        for bytes in [ambiguous, traversal] {
            assert!(extract_executable(&bytes, ArtifactKind::Zip, "hc", Some("hc")).is_err());
        }
        assert!(safe_components(&"a/".repeat(100)).is_err());
    }

    #[test]
    fn zip_kind_matches_bare_filename() {
        let bytes = deflated(&[Item::File("tool-1.0/tool", b"X")]);
        let out = extract_executable(&bytes, ArtifactKind::Zip, "tool", Some("tool")).unwrap();
        assert_eq!(out, b"X");
    }

    #[test]
    fn zip_kind_skips_symlink_and_directory_with_wanted_name() {
        let bytes = deflated(&[
            Item::Link("tool", "/etc/passwd"),
            Item::Dir("x/tool/"),
            Item::File("real/tool", b"REAL"),
        ]);
        let out = extract_executable(&bytes, ArtifactKind::Zip, "tool", Some("tool")).unwrap();
        assert_eq!(out, b"REAL");
    }

    #[test]
    fn zip_kind_multi_component_path_needs_exact_match() {
        let bytes = deflated(&[Item::File("other/tool", b"WRONG")]);
        let err =
            extract_executable(&bytes, ArtifactKind::Zip, "tool", Some("bin/tool")).unwrap_err();
        assert!(matches!(err, Error::EntryNotFound { .. }));
    }

    #[test]
    fn zip_kind_without_bin_path_is_missing_config() {
        let bytes = deflated(&[Item::File("tool", b"x")]);
        let err = extract_executable(&bytes, ArtifactKind::Zip, "tool", None).unwrap_err();
        assert!(matches!(err, Error::MissingConfig { .. }));
    }

    #[test]
    fn zip_kind_garbage_is_an_archive_error() {
        let err = extract_executable(b"nope", ArtifactKind::Zip, "tool", Some("tool")).unwrap_err();
        assert!(matches!(err, Error::Archive { kind: "zip", .. }));
    }

    #[test]
    fn zip_tool_requires_bin_path_to_build() {
        let err = crate::Tool::builder()
            .name("tool")
            .artifact(ArtifactKind::Zip)
            .bin_name("tool")
            .build()
            .unwrap_err();
        assert!(matches!(err, Error::MissingConfig { .. }));
    }
}
