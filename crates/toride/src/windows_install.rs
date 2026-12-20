use color_eyre::eyre::{Result, WrapErr, ensure, eyre};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    ffi::{OsStr, OsString},
    fs, io,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::TempDir;

const VERSION: &str = "0.1.23";
const URL: &str = "https://releases.herdr.dev/core/0.1.23/herdr-core-windows-x86_64.zip";
const SHA256: &str = "453e31fdb4827b087ae0e8e596e73882fe66be0d6c9e9d27afe4a90f8b31d723";
const MAX_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;
const DIR_NAME: &str = "herdr-core";
const BINARY: &str = "herdr-core.exe";
const ALIAS: &str = "hc.exe";
const MARKER: &str = ".toride-install";
const MARKER_OWNER: &str = "herdr-core";
const BUNDLE_TOP_LEVEL: [&str; 4] = [BINARY, "conpty", "LICENSE", "THIRD-PARTY-NOTICES"];
const BUNDLE_REQUIRED: [&str; 4] = [
    BINARY,
    "conpty/conpty.dll",
    "conpty/x64/OpenConsole.exe",
    "LICENSE",
];

pub fn install(manage_path: bool) -> Result<PathBuf> {
    ensure!(
        cfg!(target_arch = "x86_64"),
        "herdr-core is only published for Windows x86_64"
    );
    let root = programs_dir(std::env::var_os("LOCALAPPDATA"))?;
    let bytes = download()?;
    let dir = deploy(&root, &bytes)?;
    eprintln!("Installed herdr-core {VERSION} to {}", dir.display());
    for conflict in path_conflicts(&dir, std::env::var_os("PATH").as_deref()) {
        eprintln!(
            "warning: {} is also on PATH and may shadow this install",
            conflict.display()
        );
    }
    if manage_path {
        register_path(&dir)?;
    } else {
        eprintln!(
            "Skipped PATH registration; add {} to PATH to use hc",
            dir.display()
        );
    }
    Ok(dir)
}

fn programs_dir(local_app_data: Option<OsString>) -> Result<PathBuf> {
    let base = local_app_data
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| eyre!("LOCALAPPDATA is not set"))?;
    ensure!(
        base.is_absolute(),
        "LOCALAPPDATA must be an absolute path, got {}",
        base.display()
    );
    Ok(base.join("Programs"))
}

fn download() -> Result<Vec<u8>> {
    eprintln!("Downloading herdr-core {VERSION} from {URL}");
    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_mins(15))
        .user_agent(concat!("toride/", env!("CARGO_PKG_VERSION")))
        .build()
        .wrap_err("building the HTTP client")?;
    let response = client
        .get(URL)
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .wrap_err_with(|| format!("downloading {URL}"))?;
    if let Some(length) = response.content_length() {
        ensure!(
            length <= MAX_DOWNLOAD_BYTES,
            "herdr-core archive is {length} bytes, over the {MAX_DOWNLOAD_BYTES} byte cap"
        );
    }
    let mut bytes = Vec::new();
    response
        .take(MAX_DOWNLOAD_BYTES + 1)
        .read_to_end(&mut bytes)
        .wrap_err_with(|| format!("reading {URL}"))?;
    ensure!(
        u64::try_from(bytes.len()).is_ok_and(|len| len <= MAX_DOWNLOAD_BYTES),
        "herdr-core archive exceeds the {MAX_DOWNLOAD_BYTES} byte cap"
    );
    verify_sha256(&bytes, SHA256)?;
    Ok(bytes)
}

fn verify_sha256(bytes: &[u8], expected: &str) -> Result<()> {
    let actual = format!("{:x}", Sha256::digest(bytes));
    ensure!(
        actual.eq_ignore_ascii_case(expected),
        "herdr-core SHA-256 mismatch: expected {expected}, got {actual}"
    );
    Ok(())
}

fn deploy(root: &Path, bytes: &[u8]) -> Result<PathBuf> {
    deploy_with(root, |stage| {
        toride_installer::extract_zip_bundle(bytes, stage)
            .wrap_err("extracting the herdr-core archive")?;
        Ok(())
    })
}

fn deploy_with(root: &Path, populate: impl FnOnce(&Path) -> Result<()>) -> Result<PathBuf> {
    fs::create_dir_all(root).wrap_err_with(|| format!("creating {}", root.display()))?;
    let target = root.join(DIR_NAME);

    let stage = tempfile::Builder::new()
        .prefix(".herdr-core.stage-")
        .tempdir_in(root)
        .wrap_err_with(|| format!("creating a staging directory in {}", root.display()))?;
    populate(stage.path())?;
    validate_bundle(stage.path())?;
    fs::hard_link(stage.path().join(BINARY), stage.path().join(ALIAS))
        .wrap_err("creating the hc.exe alias")?;
    if matches_release(&target, stage.path()) {
        eprintln!("Verified existing Herdr Core files at {}", target.display());
        return Ok(target);
    }
    let replacing = check_target(&target)?;
    fs::write(stage.path().join(MARKER), marker_contents())
        .wrap_err("writing the install marker")?;
    commit(root, &target, stage, replacing)?;
    Ok(target)
}

// The official installer omits LICENSE and has no Toride marker. Reuse
// identical runtime files without taking ownership or interrupting a live core.
fn matches_release(target: &Path, stage: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const REPARSE_POINT: u32 = 0x400;
    for dir in ["", "conpty", "conpty/x64"] {
        if !fs::symlink_metadata(target.join(dir))
            .is_ok_and(|m| m.is_dir() && m.file_attributes() & REPARSE_POINT == 0)
        {
            return false;
        }
    }
    [
        BINARY,
        ALIAS,
        "conpty/conpty.dll",
        "conpty/x64/OpenConsole.exe",
    ]
    .iter()
    .all(|name| {
        let path = target.join(name);
        let Ok(expected) = fs::read(stage.join(name)) else {
            return false;
        };
        fs::symlink_metadata(&path).is_ok_and(|m| {
            m.is_file()
                && m.file_attributes() & REPARSE_POINT == 0
                && m.len() == expected.len() as u64
        }) && fs::read(path).is_ok_and(|actual| actual == expected)
    })
}

fn marker_contents() -> String {
    format!("{MARKER_OWNER}\n{VERSION}\n{SHA256}\n")
}

fn is_owned(dir: &Path) -> bool {
    let marker = dir.join(MARKER);
    fs::symlink_metadata(&marker).is_ok_and(|meta| meta.is_file())
        && fs::read_to_string(&marker).is_ok_and(|text| text.lines().next() == Some(MARKER_OWNER))
}

fn check_target(target: &Path) -> Result<bool> {
    match fs::symlink_metadata(target) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).wrap_err_with(|| format!("inspecting {}", target.display())),
        Ok(meta) => {
            ensure!(
                meta.is_dir() && !meta.file_type().is_symlink(),
                "{} exists and is not a plain directory; refusing to replace it",
                target.display()
            );
            ensure!(
                is_owned(target),
                "{} exists but was not installed by toride; move it aside and retry",
                target.display()
            );
            Ok(true)
        }
    }
}

fn validate_bundle(stage: &Path) -> Result<()> {
    for entry in fs::read_dir(stage).wrap_err("reading the extracted bundle")? {
        let name = entry?.file_name();
        ensure!(
            name.to_str().is_some_and(|n| BUNDLE_TOP_LEVEL.contains(&n)),
            "herdr-core archive contains unexpected entry {}",
            name.to_string_lossy()
        );
    }
    reject_links(stage)?;
    for required in BUNDLE_REQUIRED {
        let path = stage.join(required);
        ensure!(
            fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()),
            "herdr-core archive is missing {required}"
        );
    }
    Ok(())
}

fn reject_links(dir: &Path) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        ensure!(
            !kind.is_symlink(),
            "herdr-core archive contains a link at {}",
            entry.path().display()
        );
        if kind.is_dir() {
            reject_links(&entry.path())?;
        }
    }
    Ok(())
}

fn commit(root: &Path, target: &Path, stage: TempDir, replacing: bool) -> Result<()> {
    if !replacing {
        let staged = stage.keep();
        if let Err(err) = fs::rename(&staged, target) {
            let _ = fs::remove_dir_all(&staged);
            return Err(err)
                .wrap_err_with(|| format!("moving the staged install to {}", target.display()));
        }
        return Ok(());
    }
    let backup = tempfile::Builder::new()
        .prefix(".herdr-core.previous-")
        .tempdir_in(root)
        .wrap_err("creating a backup directory")?;
    let staged = stage.keep();
    let previous = backup.path().join(DIR_NAME);
    if let Err(err) = fs::rename(target, &previous) {
        let _ = fs::remove_dir_all(&staged);
        return Err(err).wrap_err_with(|| {
            format!(
                "moving the existing install at {} aside; close any running herdr-core or hc and retry",
                target.display()
            )
        });
    }
    if let Err(err) = fs::rename(&staged, target) {
        let _ = fs::remove_dir_all(&staged);
        return match fs::rename(&previous, target) {
            Ok(()) => {
                Err(err).wrap_err("activating the new install; the previous install was restored")
            }
            Err(restore) => {
                let kept = backup.keep();
                Err(err).wrap_err(format!(
                    "activating the new install failed and restoring the previous one failed ({restore}); it is kept at {}",
                    kept.join(DIR_NAME).display()
                ))
            }
        };
    }
    if let Err(err) = backup.close() {
        eprintln!("warning: could not remove the previous install: {err}");
    }
    Ok(())
}

fn path_conflicts(dir: &Path, path_var: Option<&OsStr>) -> Vec<PathBuf> {
    let Some(path_var) = path_var else {
        return Vec::new();
    };
    let own = dir.to_string_lossy();
    std::env::split_paths(path_var)
        .filter(|entry| !same_dir(&entry.to_string_lossy(), &own))
        .flat_map(|entry| [entry.join(ALIAS), entry.join(BINARY)])
        .filter(|candidate| candidate.is_file())
        .collect()
}

fn path_entry(dir: &Path) -> Result<String> {
    let entry = dir
        .to_str()
        .ok_or_else(|| eyre!("{} is not valid Unicode", dir.display()))?;
    ensure!(
        !entry.contains(';'),
        "{entry} contains ';' and cannot be added to PATH"
    );
    Ok(entry.to_owned())
}

fn normalize_dir(entry: &str) -> &str {
    entry.trim().trim_matches('"').trim_end_matches(['\\', '/'])
}

fn same_dir(a: &str, b: &str) -> bool {
    let (a, b) = (normalize_dir(a), normalize_dir(b));
    !a.is_empty() && a.eq_ignore_ascii_case(b)
}

fn path_with_entry(current: &str, dir: &str) -> Option<String> {
    if current.split(';').any(|entry| same_dir(entry, dir)) {
        return None;
    }
    Some(if current.is_empty() {
        dir.to_owned()
    } else if current.ends_with(';') {
        format!("{current}{dir}")
    } else {
        format!("{current};{dir}")
    })
}

fn decode_wide(bytes: &[u8]) -> Result<String> {
    ensure!(
        bytes.len().is_multiple_of(2),
        "registry PATH value has an odd byte length"
    );
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect();
    let end = units
        .iter()
        .rposition(|&unit| unit != 0)
        .map_or(0, |i| i + 1);
    let text = String::from_utf16(&units[..end])
        .map_err(|_| eyre!("registry PATH value is not valid UTF-16"))?;
    ensure!(
        !text.contains('\0'),
        "registry PATH value contains an embedded NUL; refusing to modify it"
    );
    Ok(text)
}

fn encode_wide(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn register_path(dir: &Path) -> Result<()> {
    use winreg::{
        RegKey, RegValue,
        enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, RegType},
    };
    let entry = path_entry(dir)?;
    let env = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags("Environment", KEY_READ | KEY_WRITE)
        .wrap_err("opening HKCU\\Environment")?;
    let updated = match env.get_raw_value("Path") {
        Ok(RegValue { bytes, vtype }) => {
            ensure!(
                matches!(vtype, RegType::REG_SZ | RegType::REG_EXPAND_SZ),
                "HKCU\\Environment\\Path has unsupported type {vtype:?}; refusing to modify it"
            );
            path_with_entry(&decode_wide(&bytes)?, &entry).map(|next| RegValue {
                bytes: Cow::Owned(encode_wide(&next)),
                vtype,
            })
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Some(RegValue {
            bytes: Cow::Owned(encode_wide(&entry)),
            vtype: RegType::REG_EXPAND_SZ,
        }),
        Err(err) => return Err(err).wrap_err("reading HKCU\\Environment\\Path"),
    };
    match updated {
        None => eprintln!("{entry} is already on your user PATH"),
        Some(value) => {
            env.set_raw_value("Path", &value)
                .wrap_err("writing HKCU\\Environment\\Path")?;
            broadcast_environment_change();
            eprintln!(
                "Added {entry} to your user PATH; reconnect SSH or sign out and back in if your desktop still has the old PATH"
            );
        }
    }
    Ok(())
}

fn broadcast_environment_change() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
    };
    let topic: Vec<u16> = "Environment"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut result = 0usize;
    // SAFETY: topic is a NUL-terminated UTF-16 buffer that outlives this synchronous call, and result is a valid out pointer.
    unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            topic.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            5000,
            &raw mut result,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use color_eyre::eyre::bail;

    fn write_file(path: &Path, contents: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn fake_bundle(stage: &Path, binary: &[u8]) {
        write_file(&stage.join(BINARY), binary);
        write_file(&stage.join("conpty/conpty.dll"), b"dll");
        write_file(&stage.join("conpty/x64/OpenConsole.exe"), b"console");
        write_file(&stage.join("LICENSE"), b"license");
        write_file(&stage.join("THIRD-PARTY-NOTICES/notice.txt"), b"notice");
    }

    fn populate_ok(binary: &'static [u8]) -> impl FnOnce(&Path) -> Result<()> {
        move |stage| {
            fake_bundle(stage, binary);
            Ok(())
        }
    }

    fn root_entries(root: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::{Cursor, Write};
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for &(name, bytes) in entries {
            if name.ends_with('/') {
                zip.add_directory(name, options).unwrap();
            } else {
                zip.start_file(name, options).unwrap();
                zip.write_all(bytes).unwrap();
            }
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn official_install_is_verified_without_claiming_it() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join(DIR_NAME);
        fake_bundle(&target, b"core");
        write_file(&target.join(ALIAS), b"core");
        fs::remove_file(target.join("LICENSE")).unwrap();
        deploy_with(root.path(), populate_ok(b"core")).unwrap();
        assert!(!is_owned(&target));
        write_file(&target.join(ALIAS), b"fake");
        assert!(deploy_with(root.path(), populate_ok(b"core")).is_err());
    }

    #[test]
    fn pinned_release_is_consistent() {
        assert!(URL.starts_with("https://"));
        assert!(URL.contains(VERSION));
        assert_eq!(SHA256.len(), 64);
        assert!(SHA256.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn sha256_accepts_match_and_rejects_mismatch() {
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        verify_sha256(b"abc", abc).unwrap();
        assert!(verify_sha256(b"abd", abc).is_err());
        assert!(verify_sha256(b"abc", SHA256).is_err());
    }

    #[test]
    fn programs_dir_requires_absolute_local_app_data() {
        let base = tempfile::tempdir().unwrap();
        assert_eq!(
            programs_dir(Some(base.path().as_os_str().to_owned())).unwrap(),
            base.path().join("Programs")
        );
        assert!(programs_dir(None).is_err());
        assert!(programs_dir(Some(OsString::new())).is_err());
        assert!(programs_dir(Some(OsString::from(r"relative\dir"))).is_err());
        assert!(programs_dir(Some(OsString::from(r"\no-drive"))).is_err());
    }

    #[test]
    fn reinstall_with_running_alias_handle_fails_safely_or_succeeds() {
        let root = tempfile::tempdir().unwrap();
        let dir = deploy_with(root.path(), populate_ok(b"core-v1")).unwrap();
        let held = fs::File::open(dir.join(ALIAS)).unwrap();
        let outcome = deploy_with(root.path(), populate_ok(b"core-v2"));
        drop(held);
        let binary = fs::read(dir.join(BINARY)).unwrap();
        match outcome {
            Ok(_) => assert_eq!(binary, b"core-v2"),
            Err(_) => assert_eq!(binary, b"core-v1"),
        }
        assert!(is_owned(&dir));
        assert_eq!(root_entries(root.path()), vec![DIR_NAME.to_owned()]);
    }

    #[test]
    fn fresh_install_deploys_bundle_alias_and_marker() {
        let root = tempfile::tempdir().unwrap();
        let dir = deploy_with(root.path(), populate_ok(b"core-v1")).unwrap();
        assert_eq!(dir, root.path().join(DIR_NAME));
        assert_eq!(fs::read(dir.join(BINARY)).unwrap(), b"core-v1");
        assert_eq!(fs::read(dir.join(ALIAS)).unwrap(), b"core-v1");
        assert_eq!(fs::read(dir.join("conpty/conpty.dll")).unwrap(), b"dll");
        assert!(dir.join("conpty/x64/OpenConsole.exe").is_file());
        assert!(dir.join("THIRD-PARTY-NOTICES/notice.txt").is_file());
        assert!(is_owned(&dir));
        assert_eq!(root_entries(root.path()), vec![DIR_NAME.to_owned()]);
    }

    #[test]
    fn reinstall_replaces_owned_install_without_leftovers() {
        let root = tempfile::tempdir().unwrap();
        let dir = deploy_with(root.path(), populate_ok(b"core-v1")).unwrap();
        write_file(&dir.join("stray.txt"), b"old");
        deploy_with(root.path(), populate_ok(b"core-v2")).unwrap();
        assert_eq!(fs::read(dir.join(BINARY)).unwrap(), b"core-v2");
        assert_eq!(fs::read(dir.join(ALIAS)).unwrap(), b"core-v2");
        assert!(!dir.join("stray.txt").exists());
        assert_eq!(root_entries(root.path()), vec![DIR_NAME.to_owned()]);
    }

    #[test]
    fn refuses_to_replace_foreign_directory() {
        let root = tempfile::tempdir().unwrap();
        let foreign = root.path().join(DIR_NAME);
        write_file(&foreign.join("mine.txt"), b"keep");
        let err = deploy_with(root.path(), populate_ok(b"core")).unwrap_err();
        assert!(err.to_string().contains("not installed by toride"));
        assert_eq!(fs::read(foreign.join("mine.txt")).unwrap(), b"keep");
        assert_eq!(root_entries(root.path()), vec![DIR_NAME.to_owned()]);
    }

    #[test]
    fn refuses_marker_from_another_owner() {
        let root = tempfile::tempdir().unwrap();
        let foreign = root.path().join(DIR_NAME);
        write_file(&foreign.join(MARKER), b"someone-else\n");
        assert!(deploy_with(root.path(), populate_ok(b"core")).is_err());
        assert_eq!(fs::read(foreign.join(MARKER)).unwrap(), b"someone-else\n");
    }

    #[test]
    fn refuses_when_target_is_a_file() {
        let root = tempfile::tempdir().unwrap();
        write_file(&root.path().join(DIR_NAME), b"file");
        let err = deploy_with(root.path(), populate_ok(b"core")).unwrap_err();
        assert!(err.to_string().contains("not a plain directory"));
        assert_eq!(fs::read(root.path().join(DIR_NAME)).unwrap(), b"file");
    }

    #[test]
    fn failed_extraction_keeps_existing_install_and_cleans_stage() {
        let root = tempfile::tempdir().unwrap();
        let dir = deploy_with(root.path(), populate_ok(b"core-v1")).unwrap();
        let err = deploy_with(root.path(), |_| bail!("boom")).unwrap_err();
        assert!(err.to_string().contains("boom"));
        assert_eq!(fs::read(dir.join(BINARY)).unwrap(), b"core-v1");
        assert_eq!(root_entries(root.path()), vec![DIR_NAME.to_owned()]);
    }

    #[test]
    fn bundle_missing_conpty_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let err = deploy_with(root.path(), |stage| {
            fake_bundle(stage, b"core");
            fs::remove_file(stage.join("conpty/x64/OpenConsole.exe"))?;
            Ok(())
        })
        .unwrap_err();
        assert!(err.to_string().contains("conpty/x64/OpenConsole.exe"));
        assert!(root_entries(root.path()).is_empty());
    }

    #[test]
    fn bundle_with_unexpected_entry_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let err = deploy_with(root.path(), |stage| {
            fake_bundle(stage, b"core");
            write_file(&stage.join(ALIAS), b"planted");
            Ok(())
        })
        .unwrap_err();
        assert!(err.to_string().contains("unexpected entry"));
        assert!(root_entries(root.path()).is_empty());
    }

    #[test]
    fn deploy_extracts_zip_archive() {
        let root = tempfile::tempdir().unwrap();
        let archive = stored_zip(&[
            (BINARY, b"zip-core"),
            ("conpty/", b""),
            ("conpty/conpty.dll", b"dll"),
            ("conpty/x64/", b""),
            ("conpty/x64/OpenConsole.exe", b"console"),
            ("LICENSE", b"license"),
            ("THIRD-PARTY-NOTICES/", b""),
            ("THIRD-PARTY-NOTICES/a.txt", b"notice"),
        ]);
        let dir = deploy(root.path(), &archive).unwrap();
        assert_eq!(fs::read(dir.join(ALIAS)).unwrap(), b"zip-core");
        assert_eq!(
            fs::read(dir.join("conpty/x64/OpenConsole.exe")).unwrap(),
            b"console"
        );
        assert!(is_owned(&dir));
    }

    #[test]
    fn path_entry_is_appended_once() {
        let dir = r"C:\Users\me\AppData\Local\Programs\herdr-core";
        assert_eq!(path_with_entry("", dir).as_deref(), Some(dir));
        assert_eq!(
            path_with_entry(r"%USERPROFILE%\bin", dir).unwrap(),
            format!(r"%USERPROFILE%\bin;{dir}")
        );
        assert_eq!(
            path_with_entry(r"C:\a;", dir).unwrap(),
            format!(r"C:\a;{dir}")
        );
        let upper = dir.to_uppercase();
        assert_eq!(path_with_entry(&format!(r"C:\a;{upper}\"), dir), None);
        assert_eq!(path_with_entry(&format!("\"{dir}\";C:\\a"), dir), None);
    }

    #[test]
    fn empty_path_segments_never_match() {
        assert!(!same_dir("", ""));
        assert!(path_with_entry(";;", r"C:\x").is_some());
    }

    #[test]
    fn wide_strings_round_trip_and_reject_malformed_values() {
        let text = r"%SystemRoot%\system32;C:\tools\ü";
        let encoded = encode_wide(text);
        assert_eq!(&encoded[encoded.len() - 2..], &[0, 0]);
        assert_eq!(decode_wide(&encoded).unwrap(), text);
        let mut padded = encoded.clone();
        padded.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(decode_wide(&padded).unwrap(), text);
        assert_eq!(decode_wide(&[]).unwrap(), "");
        assert!(decode_wide(&[b'a']).is_err());
        assert!(decode_wide(&[b'a', 0, 0, 0, b'b', 0]).is_err());
        assert!(decode_wide(&[0x00, 0xD8, b'a', 0]).is_err());
    }

    #[test]
    fn path_entry_rejects_separator() {
        assert!(path_entry(Path::new(r"C:\a;b")).is_err());
        assert_eq!(path_entry(Path::new(r"C:\ab")).unwrap(), r"C:\ab");
    }

    #[test]
    fn path_conflicts_report_foreign_binaries_only() {
        let root = tempfile::tempdir().unwrap();
        let own = root.path().join(DIR_NAME);
        let other = root.path().join("other");
        let empty = root.path().join("empty");
        write_file(&own.join(ALIAS), b"own");
        write_file(&other.join(ALIAS), b"foreign");
        fs::create_dir(&empty).unwrap();
        let path_var = std::env::join_paths([&own, &empty, &other]).unwrap();
        assert_eq!(
            path_conflicts(&own, Some(path_var.as_os_str())),
            vec![other.join(ALIAS)]
        );
        assert!(path_conflicts(&own, None).is_empty());
    }
}
