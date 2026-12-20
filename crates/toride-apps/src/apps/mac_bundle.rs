//! Signed macOS applications distributed as pinned tar.gz downloads.
use super::{App, AppStatus, AppsBlocking, BackendId, EnsureAppOutcome, InstallRecord, NativeIds};
use crate::{manifest::MacBundle, plan::is_single_path_component};
use std::{
    fs,
    io::{Error, Result},
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::Command,
};

fn location(bundle: &MacBundle, bin: &Path) -> Result<(PathBuf, PathBuf)> {
    if !is_single_path_component(&bundle.name)
        || Path::new(&bundle.name).extension() != Some(std::ffi::OsStr::new("app"))
        || bundle.name.starts_with('.')
        || bundle.identifier.is_empty()
        || !bundle
            .identifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        || bundle.team.len() != 10
        || !bundle.team.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(Error::other(
            "invalid macOS bundle name or signing identity",
        ));
    }
    let root = dirs::home_dir()
        .ok_or_else(|| Error::other("missing home directory"))?
        .join("Applications/Toride");
    let app = root.join(&bundle.name);
    let exe = app.join("Contents/MacOS").join(
        bin.file_name()
            .ok_or_else(|| Error::other("invalid command"))?,
    );
    Ok((app, exe))
}

fn verify(app: &Path, bundle: &MacBundle) -> Result<()> {
    let requirement = format!(
        "=identifier \"{}\" and anchor apple generic and certificate leaf[subject.OU] = \"{}\"",
        bundle.identifier, bundle.team
    );
    if !app.symlink_metadata()?.is_dir()
        || !Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict", "--deep", "-R", &requirement])
            .arg(app)
            .status()?
            .success()
    {
        return Err(Error::other(
            "application signature or developer identity mismatch",
        ));
    }
    Ok(())
}

fn same_binary(bin: &Path, other: &Path) -> Result<bool> {
    Ok(other.is_file()
        && Command::new("/usr/bin/cmp")
            .arg("-s")
            .arg(bin)
            .arg(other)
            .status()?
            .success())
}

fn extract(dir: &Path, bundle: &MacBundle, bin: &Path) -> Result<()> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(fs::File::open(
        dir.join("archive"),
    )?));
    let mut remaining = 1024_u64 * 1024 * 1024;
    for (index, entry) in archive.entries()?.enumerate() {
        if index >= 50000 {
            return Err(Error::other("too many archive entries"));
        }
        let mut entry = entry?;
        let path = entry.path()?;
        let path = path.strip_prefix(".").unwrap_or(&path);
        let standalone = path
            == Path::new(
                bin.file_name()
                    .ok_or_else(|| Error::other("invalid command name"))?,
            );
        if !standalone && !path.starts_with(&bundle.name) {
            continue;
        }
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_dir())
            || path
                .components()
                .any(|p| !matches!(p, std::path::Component::Normal(_)))
        {
            return Err(Error::other("unsafe or unsupported app archive entry"));
        }
        remaining = remaining
            .checked_sub(entry.size())
            .ok_or_else(|| Error::other("expanded bundle exceeds 1 GiB"))?;
        if standalone {
            entry.unpack(dir.join("standalone"))?;
            continue;
        }
        if !entry.unpack_in(dir)? {
            return Err(Error::other("unsafe archive path"));
        }
    }
    verify(&dir.join(&bundle.name), bundle)
}

// None means the signed install is current. Otherwise report whether a
// previously recorded flat executable needs migration.
fn check_existing(
    prior: Option<&InstallRecord>,
    ids: &NativeIds,
    bundle: &MacBundle,
    bin: &Path,
    dest: &Path,
    exe: &Path,
) -> Result<Option<bool>> {
    if let Some(old) = prior {
        if &old.ids != ids
            || old.plan.is_none()
            || old.mac_bundle.as_ref().is_some_and(|b| b != bundle)
        {
            return Err(Error::other("different installation already recorded"));
        }
        if old.mac_bundle.is_some() {
            if dest.exists() {
                verify(dest, bundle)?;
                if !exe.is_file() {
                    return Err(Error::other("missing application executable"));
                }
                if bin.symlink_metadata().is_err() {
                    symlink(exe, bin)?;
                }
                if fs::read_link(bin)? != exe {
                    return Err(Error::other("command link changed"));
                }
                return Ok(None);
            }
            if let Ok(meta) = bin.symlink_metadata()
                && meta.file_type().is_symlink()
                && !bin.exists()
                && fs::read_link(bin)? == exe
            {
                fs::remove_file(bin)?;
            }
        }
    }
    let migrate = bin.symlink_metadata().is_ok();
    if dest.symlink_metadata().is_ok()
        || (migrate && (prior.is_none() || !bin.symlink_metadata()?.is_file()))
    {
        return Err(Error::other(
            "refusing to overwrite existing app or command",
        ));
    }
    Ok(Some(migrate))
}

impl AppsBlocking {
    /// Install a signed application and expose its executable in the direct bin directory.
    /// An earlier flat install may migrate only if its record and bytes match.
    ///
    /// # Errors
    /// Refuses untracked files, invalid signatures, and mismatched artifacts.
    pub fn ensure_mac_bundle(&mut self, app: &App, bundle: &MacBundle) -> Result<EnsureAppOutcome> {
        let plan = crate::plan_install(app, &self.target(), &crate::InstallOptions::new())
            .map_err(Error::other)?;
        let ids = self
            .apps
            .native_ids_from_executed(&plan)
            .map_err(Error::other)?;
        let NativeIds::Direct {
            bin_path,
            url,
            checksum: Some(digest),
        } = &ids
        else {
            return Err(Error::other("a bundle needs a pinned direct download"));
        };
        if !url.starts_with("https://") || !url.ends_with(".tar.gz") {
            return Err(Error::other("expected an HTTPS tar.gz release"));
        }
        let bin = Path::new(bin_path);
        let backend = self
            .apps
            .backends
            .direct
            .as_ref()
            .ok_or_else(|| Error::other("missing direct backend"))?;
        if bin.parent() != Some(backend.install_dir().as_std_path()) {
            return Err(Error::other("bundle command path outside install dir"));
        }
        let (dest, exe) = location(bundle, bin)?;
        let prior = self.apps.records.get(&app.id).cloned();
        let Some(migrate) = check_existing(prior.as_ref(), &ids, bundle, bin, &dest, &exe)? else {
            return Ok(EnsureAppOutcome::AlreadyPresent(AppStatus::Installed {
                backend: BackendId::Direct,
                version: None,
            }));
        };
        let parent = dest
            .parent()
            .ok_or_else(|| Error::other("invalid destination"))?;
        fs::create_dir_all(parent)?;
        let stage = tempfile::tempdir_in(parent)?;
        backend
            .stage_archive(url, digest, stage.path(), self.target())
            .map_err(Error::other)?;
        extract(stage.path(), bundle, bin)?;
        let staged = stage.path().join(&bundle.name);
        let candidate = staged.join(exe.strip_prefix(&dest).map_err(Error::other)?);
        if !candidate.symlink_metadata()?.is_file()
            || (migrate
                && !same_binary(bin, &candidate)?
                && !same_binary(bin, &stage.path().join("standalone"))?)
        {
            return Err(Error::other(
                "command is missing or the previous binary has changed",
            ));
        }
        let commands = backend.install_dir().as_std_path();
        fs::create_dir_all(commands)?;
        let links = tempfile::tempdir_in(commands)?;
        let backup = links.path().join("old");
        if migrate {
            fs::hard_link(bin, &backup)?;
        }
        fs::rename(&staged, &dest)?;
        let publish = if migrate {
            let new = links.path().join("new");
            symlink(&exe, &new).and_then(|()| fs::rename(new, bin))
        } else {
            symlink(&exe, bin)
        };
        if let Err(error) = publish {
            fs::rename(&dest, &staged)?;
            return Err(error);
        }
        let mut record = InstallRecord::new(plan, ids.clone(), None);
        record.mac_bundle = Some(bundle.clone());
        if let Some(old) = &prior {
            record.command_links.clone_from(&old.command_links);
        }
        self.apps.records.insert(app.id.clone(), record);
        if let Err(error) = self.apps.save_records_sync() {
            self.apps.records.remove(&app.id);
            if let Some(old) = prior {
                self.apps.records.insert(app.id.clone(), old);
            }
            let restore_bin = if migrate {
                fs::rename(backup, bin)
            } else {
                fs::remove_file(bin)
            };
            let restore_app = fs::rename(&dest, &staged);
            let mut details = vec![error.to_string()];
            if let Err(e) = restore_bin {
                details.push(format!("rollback command failed: {e}"));
            }
            if let Err(e) = restore_app {
                details.push(format!("rollback app failed: {e}"));
            }
            return Err(Error::other(details.join("; ")));
        }
        Ok(EnsureAppOutcome::Installed {
            backend: BackendId::Direct,
            ids,
            verified: true,
            version: None,
            warning: None,
        })
    }
}

pub(super) fn uninstall(
    record: &InstallRecord,
    dir: Option<&camino::Utf8PathBuf>,
) -> crate::Result<bool> {
    let Some(bundle) = &record.mac_bundle else {
        return Ok(false);
    };
    let NativeIds::Direct { bin_path, .. } = &record.ids else {
        return Ok(false);
    };
    let bin = Path::new(bin_path);
    let remove = || -> Result<()> {
        let (app, exe) = location(bundle, bin)?;
        if bin.parent() != dir.map(|d| d.as_std_path()) || fs::read_link(bin)? != exe {
            return Err(Error::other("bundle command path changed"));
        }
        verify(&app, bundle)?;
        let stage = tempfile::tempdir_in(
            app.parent()
                .ok_or_else(|| Error::other("invalid bundle path"))?,
        )?;
        let trash = stage.path().join("removed");
        fs::rename(&app, &trash)?;
        if let Err(error) = fs::remove_file(bin) {
            fs::rename(trash, &app)?;
            return Err(error);
        }
        stage.close()
    };
    remove().map_err(|e| crate::Error::DirectUninstallFailed {
        path: bin_path.clone(),
        reason: e.to_string(),
    })?;
    Ok(true)
}
