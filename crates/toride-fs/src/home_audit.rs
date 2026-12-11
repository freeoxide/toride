//! Read-only audit of a home directory for dotfiles that belong under an
//! XDG base directory.
//!
//! The idea and the relocation knowledge come from
//! [xdg-ninja](https://github.com/b3nj5m1n/xdg-ninja) (MIT), which keeps a
//! crowd-sourced rule per program. This module ships a compact static table
//! of the same shape ([`Rule`]) and uses the same detection: one
//! non-recursive read of the home directory's own entries. Nothing is read,
//! moved or written. An entry is classified by its name alone.
//!
//! The audit lists dot-entries only, skips the three default XDG
//! directories, and never follows a symlink. It does not compute sizes: a
//! recursive walk of a large cache directory is far too slow for a periodic
//! refresh.
//!
//! # Examples
//!
//! ```no_run
//! let home = dirs::home_dir().unwrap();
//! let report = toride_fs::home_audit::audit(&home).unwrap();
//! for entry in report.relocatable() {
//!     println!("{}: {}", entry.name, entry.rule.unwrap().fix);
//! }
//! ```

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// What can be done about an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A documented setting moves the entry under an XDG base directory.
    Relocatable,
    /// The tool that writes the entry hardcodes where it lives.
    Keep,
}

/// One entry name this audit knows how to classify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Name under the home directory, leading dot included. A trailing `*`
    /// matches every suffix, so `.zcompdump*` covers versioned dumps.
    pub path: &'static str,
    /// The tool or program the entry belongs to.
    pub tool: &'static str,
    /// Whether the entry can be moved.
    pub verdict: Verdict,
    /// The setting that relocates the entry, or for [`Verdict::Keep`] the
    /// reason it stays.
    pub fix: &'static str,
    /// A caveat: a version the tool needs, a second step, a hazard.
    pub note: Option<&'static str>,
}

const fn relocate(
    path: &'static str,
    tool: &'static str,
    fix: &'static str,
    note: Option<&'static str>,
) -> Rule {
    Rule {
        path,
        tool,
        verdict: Verdict::Relocatable,
        fix,
        note,
    }
}

const fn keep(path: &'static str, tool: &'static str, reason: &'static str) -> Rule {
    Rule {
        path,
        tool,
        verdict: Verdict::Keep,
        fix: reason,
        note: None,
    }
}

/// Every rule, grouped by theme. A name appears at most once; see
/// [`rule_for`] for how a name is looked up.
pub static RULES: &[Rule] = &[
    // Shells and terminals.
    relocate(
        ".bash_history",
        "bash",
        "HISTFILE=\"$XDG_STATE_HOME/bash/history\"",
        Some("create the directory first"),
    ),
    keep(
        ".bash_login",
        "bash",
        "bash's alternative login rc; the path is fixed",
    ),
    keep(
        ".bash_logout",
        "bash",
        "bash reads it from this path when a login shell exits",
    ),
    keep(
        ".bash_profile",
        "bash",
        "bash's login rc; the path is fixed",
    ),
    keep(
        ".bashrc",
        "bash",
        "bash reads it for every interactive shell; the path is fixed",
    ),
    relocate(
        ".histfile",
        "zsh",
        "HISTFILE=\"$XDG_STATE_HOME/zsh/history\"",
        Some("create the directory first"),
    ),
    relocate(
        ".inputrc",
        "readline",
        "INPUTRC=\"$XDG_CONFIG_HOME/readline/inputrc\"",
        None,
    ),
    relocate(
        ".lesshst",
        "less",
        "LESSHISTFILE=\"$XDG_STATE_HOME/lesshst\"",
        Some("`LESSHISTFILE=-` turns history off instead"),
    ),
    relocate(
        ".lesskey",
        "less",
        "LESSKEY=\"$XDG_CONFIG_HOME/lesskey\"",
        None,
    ),
    keep(
        ".mailcap",
        "mail clients",
        "read from this path by many clients; the path is fixed",
    ),
    keep(
        ".mime.types",
        "mail clients",
        "read from this path by many programs; the path is fixed",
    ),
    relocate(
        ".oh-my-zsh",
        "zsh",
        "ZSH=\"$XDG_CONFIG_HOME/oh-my-zsh\"",
        Some("the directory you source `oh-my-zsh.sh` from"),
    ),
    relocate(
        ".p10k.zsh",
        "zsh",
        "ZDOTDIR=\"$XDG_CONFIG_HOME/zsh\"",
        Some("powerlevel10k loads it from `$ZDOTDIR`"),
    ),
    keep(
        ".profile",
        "sh",
        "login shells and display managers read it from here",
    ),
    relocate(
        ".screenrc",
        "screen",
        "SCREENRC=\"$XDG_CONFIG_HOME/screen/screenrc\"",
        None,
    ),
    relocate(
        ".tmux.conf",
        "tmux",
        "move to $XDG_CONFIG_HOME/tmux/tmux.conf",
        Some("tmux 3.1 or later"),
    ),
    relocate(
        ".zcompdump*",
        "zsh",
        "compinit -d \"$XDG_CACHE_HOME/zsh/zcompdump\"",
        None,
    ),
    keep(
        ".zshenv",
        "zsh",
        "the file that can set `ZDOTDIR`, so it has to stay",
    ),
    relocate(
        ".zhistory",
        "zsh",
        "HISTFILE=\"$XDG_STATE_HOME/zsh/history\"",
        Some("create the directory first"),
    ),
    relocate(
        ".zlogin",
        "zsh",
        "ZDOTDIR=\"$XDG_CONFIG_HOME/zsh\"",
        Some("export it in `~/.zshenv` and create the directory first"),
    ),
    relocate(
        ".zlogout",
        "zsh",
        "ZDOTDIR=\"$XDG_CONFIG_HOME/zsh\"",
        Some("export it in `~/.zshenv` and create the directory first"),
    ),
    relocate(
        ".zprofile",
        "zsh",
        "ZDOTDIR=\"$XDG_CONFIG_HOME/zsh\"",
        Some("export it in `~/.zshenv` and create the directory first"),
    ),
    relocate(
        ".zsh_history",
        "zsh",
        "HISTFILE=\"$XDG_STATE_HOME/zsh/history\"",
        Some("create the directory first"),
    ),
    relocate(
        ".zshrc",
        "zsh",
        "ZDOTDIR=\"$XDG_CONFIG_HOME/zsh\"",
        Some("export it in `~/.zshenv` and create the directory first"),
    ),
    // Version control, keys and secrets.
    relocate(
        ".git-credentials",
        "git",
        "move to $XDG_CONFIG_HOME/git/credentials",
        None,
    ),
    relocate(
        ".gitattributes",
        "git",
        "move to $XDG_CONFIG_HOME/git/attributes",
        None,
    ),
    keep(
        ".gitignore",
        "git",
        "the right place when `$HOME` is itself a repository; a global ignore \
         list belongs at `$XDG_CONFIG_HOME/git/ignore`",
    ),
    relocate(".gitk", "git", "move to $XDG_CONFIG_HOME/git/gitk", None),
    relocate(
        ".gitconfig",
        "git",
        "move to $XDG_CONFIG_HOME/git/config",
        None,
    ),
    relocate(
        ".gnupg",
        "GnuPG",
        "GNUPGHOME=\"$XDG_DATA_HOME/gnupg\"",
        Some(
            "systemd socket units are keyed to the path: check \
             `gpgconf --list-dirs socketdir` after the move",
        ),
    ),
    relocate(
        ".password-store",
        "pass",
        "PASSWORD_STORE_DIR=\"$XDG_DATA_HOME/password-store\"",
        None,
    ),
    keep(
        ".netrc",
        "netrc",
        "ftp, curl, wget and friends read only this path",
    ),
    keep(
        ".pki",
        "NSS",
        "the user certificate database; the path is compiled in",
    ),
    keep(".ssh", "OpenSSH", "assumed by every ssh client and daemon"),
    relocate(
        ".aws",
        "AWS CLI",
        "AWS_CONFIG_FILE=\"$XDG_CONFIG_HOME/aws/config\"",
        Some(
            "also set \
             `AWS_SHARED_CREDENTIALS_FILE=\"$XDG_CONFIG_HOME/aws/credentials\"`",
        ),
    ),
    relocate(
        ".azure",
        "Azure CLI",
        "AZURE_CONFIG_DIR=\"$XDG_CONFIG_HOME/azure\"",
        None,
    ),
    // Toolchains and package managers.
    relocate(
        ".asdf",
        "asdf",
        "ASDF_DATA_DIR=\"$XDG_DATA_HOME/asdf\"",
        Some("asdf 0.14 or later"),
    ),
    relocate(
        ".bun",
        "Bun",
        "BUN_INSTALL=\"$XDG_DATA_HOME/bun\"",
        Some("put `$BUN_INSTALL/bin` on `PATH`"),
    ),
    relocate(
        ".cargo",
        "Cargo",
        "CARGO_HOME=\"$XDG_DATA_HOME/cargo\"",
        Some(
            "`registry/` is a cache you can delete; put `$CARGO_HOME/bin` on \
             `PATH`",
        ),
    ),
    relocate(
        ".gradle",
        "Gradle",
        "GRADLE_USER_HOME=\"$XDG_DATA_HOME/gradle\"",
        Some("`caches/` is safe to delete"),
    ),
    relocate(
        ".m2",
        "Maven",
        "MAVEN_ARGS=\"--settings $XDG_CONFIG_HOME/maven/settings.xml\"",
        Some("Maven 3.9 or later; `-Dmaven.repo.local` moves the repository"),
    ),
    relocate(
        ".mypy_cache",
        "mypy",
        "MYPY_CACHE_DIR=\"$XDG_CACHE_HOME/mypy\"",
        Some("a cache; safe to delete"),
    ),
    relocate(
        ".node_repl_history",
        "Node.js",
        "NODE_REPL_HISTORY=\"$XDG_DATA_HOME/node_repl_history\"",
        None,
    ),
    relocate(
        ".npm",
        "npm",
        "NPM_CONFIG_CACHE=\"$XDG_CACHE_HOME/npm\"",
        Some("holds the cache and logs; safe to delete"),
    ),
    relocate(
        ".npmrc",
        "npm",
        "NPM_CONFIG_USERCONFIG=\"$XDG_CONFIG_HOME/npm/npmrc\"",
        None,
    ),
    relocate(
        ".nvm",
        "nvm",
        "NVM_DIR=\"$XDG_DATA_HOME/nvm\"",
        Some("export it before sourcing `nvm.sh`"),
    ),
    relocate(
        ".ruff_cache",
        "Ruff",
        "RUFF_CACHE_DIR=\"$XDG_CACHE_HOME/ruff\"",
        Some("a cache; safe to delete"),
    ),
    relocate(
        ".rustup",
        "rustup",
        "RUSTUP_HOME=\"$XDG_DATA_HOME/rustup\"",
        Some("toolchains download again on first use after the move"),
    ),
    relocate(
        ".stack",
        "Stack",
        "STACK_ROOT=\"$XDG_DATA_HOME/stack\"",
        None,
    ),
    // Python, Ruby and R.
    relocate(
        ".bundle",
        "Bundler",
        "BUNDLE_USER_CONFIG=\"$XDG_CONFIG_HOME/bundle/config\"",
        Some("also set `BUNDLE_USER_CACHE=\"$XDG_CACHE_HOME/bundle\"`"),
    ),
    relocate(
        ".condarc",
        "conda",
        "CONDARC=\"$XDG_CONFIG_HOME/conda/condarc\"",
        None,
    ),
    relocate(
        ".gemrc",
        "RubyGems",
        "GEMRC=\"$XDG_CONFIG_HOME/gem/gemrc\"",
        None,
    ),
    relocate(
        ".irbrc",
        "irb",
        "IRBRC=\"$XDG_CONFIG_HOME/irb/irbrc\"",
        None,
    ),
    relocate(
        ".ipython",
        "IPython",
        "IPYTHONDIR=\"$XDG_CONFIG_HOME/ipython\"",
        None,
    ),
    relocate(
        ".jupyter",
        "Jupyter",
        "JUPYTER_CONFIG_DIR=\"$XDG_CONFIG_HOME/jupyter\"",
        Some(
            "`JUPYTER_DATA_DIR`, `JUPYTER_CACHE_DIR` and `JUPYTER_RUNTIME_DIR` \
             move the rest",
        ),
    ),
    relocate(
        ".matplotlib",
        "matplotlib",
        "MPLCONFIGDIR=\"$XDG_CONFIG_HOME/matplotlib\"",
        None,
    ),
    relocate(
        ".pip",
        "pip",
        "move pip.conf to $XDG_CONFIG_HOME/pip/pip.conf",
        Some("pip 6 or later"),
    ),
    relocate(
        ".pyenv",
        "pyenv",
        "PYENV_ROOT=\"$XDG_DATA_HOME/pyenv\"",
        None,
    ),
    relocate(
        ".python-eggs",
        "setuptools",
        "PYTHON_EGG_CACHE=\"$XDG_CACHE_HOME/python-eggs\"",
        None,
    ),
    relocate(
        ".python_history",
        "Python",
        "PYTHON_HISTORY=\"$XDG_STATE_HOME/python_history\"",
        Some("Python 3.13 or later; the directory must exist"),
    ),
    relocate(
        ".Rhistory",
        "R",
        "R_HISTFILE=\"$XDG_STATE_HOME/r/history\"",
        None,
    ),
    relocate(
        ".rbenv",
        "rbenv",
        "RBENV_ROOT=\"$XDG_DATA_HOME/rbenv\"",
        None,
    ),
    relocate(
        ".Rprofile",
        "R",
        "R_PROFILE_USER=\"$XDG_CONFIG_HOME/r/Rprofile\"",
        None,
    ),
    // Cloud, containers and infrastructure.
    keep(".android", "Android SDK", "adb writes its keys here"),
    relocate(
        ".ansible",
        "Ansible",
        "ANSIBLE_HOME=\"$XDG_CONFIG_HOME/ansible\"",
        Some("Ansible 2.14 or later"),
    ),
    keep(
        ".cmake",
        "CMake",
        "the user package registry; the path is compiled in",
    ),
    relocate(
        ".docker",
        "Docker",
        "DOCKER_CONFIG=\"$XDG_CONFIG_HOME/docker\"",
        Some("holds registry logins: move it rather than recreating it"),
    ),
    relocate(
        ".kube",
        "kubectl",
        "KUBECONFIG=\"$XDG_CONFIG_HOME/kube/config\"",
        Some("`KUBECACHEDIR` moves the cache"),
    ),
    relocate(
        ".minikube",
        "minikube",
        "MINIKUBE_HOME=\"$XDG_DATA_HOME/minikube\"",
        None,
    ),
    keep(
        ".terraform.d",
        "Terraform",
        "the plugin directory; only the CLI config file moves (see `.terraformrc`)",
    ),
    relocate(
        ".terraformrc",
        "Terraform",
        "TF_CLI_CONFIG_FILE=\"$XDG_CONFIG_HOME/terraform/terraformrc\"",
        None,
    ),
    relocate(
        ".vagrant.d",
        "Vagrant",
        "VAGRANT_HOME=\"$XDG_DATA_HOME/vagrant\"",
        None,
    ),
    relocate(
        ".wine",
        "Wine",
        "WINEPREFIX=\"$XDG_DATA_HOME/wineprefixes/default\"",
        Some("export it for every wine invocation"),
    ),
    // Editors.
    relocate(
        ".direnvrc",
        "direnv",
        "move to $XDG_CONFIG_HOME/direnv/direnvrc",
        Some("direnv reads the XDG path first"),
    ),
    relocate(
        ".emacs",
        "Emacs",
        "move to $XDG_CONFIG_HOME/emacs/init.el",
        Some("Emacs 27.1 or later; the legacy file wins while it exists"),
    ),
    relocate(
        ".emacs.d",
        "Emacs",
        "move to $XDG_CONFIG_HOME/emacs",
        Some("Emacs never creates the directory: make it before the move"),
    ),
    relocate(
        ".vim",
        "Vim",
        "set rtp^=$XDG_CONFIG_HOME/vim",
        Some("move the directory there and add the line to your vimrc"),
    ),
    relocate(
        ".viminfo",
        "Vim",
        "set viminfo+=n$XDG_STATE_HOME/vim/viminfo",
        Some("the directory must exist"),
    ),
    relocate(
        ".vimrc",
        "Vim",
        "move to $XDG_CONFIG_HOME/vim/vimrc",
        Some("`~/.vimrc` still wins while it exists"),
    ),
    // Network clients.
    relocate(
        ".curlrc",
        "curl",
        "CURL_HOME=\"$XDG_CONFIG_HOME/curl\"",
        Some("curl 7.73.0 or later also reads `$XDG_CONFIG_HOME/.curlrc`"),
    ),
    relocate(
        ".wget-hsts",
        "wget",
        "hsts-file = $XDG_STATE_HOME/wget-hsts",
        Some(
            "a `wgetrc` line; write the absolute path, `wgetrc` cannot expand \
             variables",
        ),
    ),
    relocate(
        ".wgetrc",
        "wget",
        "WGETRC=\"$XDG_CONFIG_HOME/wget/wgetrc\"",
        None,
    ),
    // Databases and their shells.
    relocate(
        ".mysql_history",
        "MySQL",
        "MYSQL_HISTFILE=\"$XDG_STATE_HOME/mysql_history\"",
        None,
    ),
    relocate(
        ".pg_service.conf",
        "PostgreSQL",
        "PGSERVICEFILE=\"$XDG_CONFIG_HOME/pg/pg_service.conf\"",
        None,
    ),
    relocate(
        ".pgpass",
        "PostgreSQL",
        "PGPASSFILE=\"$XDG_CONFIG_HOME/pg/pgpass\"",
        None,
    ),
    relocate(
        ".psql_history",
        "PostgreSQL",
        "PSQL_HISTORY=\"$XDG_STATE_HOME/psql_history\"",
        None,
    ),
    relocate(
        ".psqlrc",
        "PostgreSQL",
        "PSQLRC=\"$XDG_CONFIG_HOME/psql/psqlrc\"",
        None,
    ),
    relocate(
        ".rediscli_history",
        "Redis",
        "REDISCLI_HISTFILE=\"$XDG_STATE_HOME/rediscli_history\"",
        None,
    ),
    relocate(
        ".sqlite_history",
        "SQLite",
        "SQLITE_HISTORY=\"$XDG_STATE_HOME/sqlite_history\"",
        None,
    ),
    relocate(
        ".sqliterc",
        "SQLite",
        "move to $XDG_CONFIG_HOME/sqlite3/sqliterc",
        Some("SQLite 3.44.0 or later"),
    ),
    // Desktop, AI tools and the OS.
    relocate(
        ".claude",
        "Claude Code",
        "CLAUDE_CONFIG_DIR=\"$XDG_CONFIG_HOME/claude\"",
        None,
    ),
    relocate(
        ".claude.json",
        "Claude Code",
        "CLAUDE_CONFIG_DIR=\"$XDG_CONFIG_HOME/claude\"",
        None,
    ),
    relocate(
        ".codex",
        "Codex",
        "CODEX_HOME=\"$XDG_CONFIG_HOME/codex\"",
        None,
    ),
    keep(
        ".DS_Store",
        "macOS",
        "Finder writes it in every folder it opens",
    ),
    keep(
        ".Trash",
        "freedesktop",
        "the desktop trash; file managers hardcode it",
    ),
    relocate(
        ".fonts",
        "fontconfig",
        "move to $XDG_DATA_HOME/fonts",
        Some("a legacy location"),
    ),
    relocate(
        ".gtkrc-2.0",
        "GTK 2",
        "GTK2_RC_FILES=\"$XDG_CONFIG_HOME/gtk-2.0/gtkrc\"",
        None,
    ),
    relocate(
        ".icons",
        "freedesktop",
        "move to $XDG_DATA_HOME/icons",
        None,
    ),
    relocate(
        ".themes",
        "freedesktop",
        "move to $XDG_DATA_HOME/themes",
        None,
    ),
    keep(".Xauthority", "X11", "display managers write it here"),
    keep(".xinitrc", "X11", "`startx` reads it from here"),
    keep(".xprofile", "X11", "display managers read it from here"),
    keep(".Xresources", "X11", "`xrdb` loads it from this path"),
    keep(".xsession", "X11", "display managers read it from here"),
];

/// The three directories that are themselves XDG defaults.
const XDG_DEFAULT_DIRS: [&str; 3] = [".cache", ".config", ".local"];

/// Look up the rule for one entry name. An exact match wins over a trailing
/// `*` match.
#[must_use]
pub fn rule_for(name: &str) -> Option<&'static Rule> {
    RULES
        .iter()
        .find(|rule| !rule.path.ends_with('*') && rule.path == name)
        .or_else(|| {
            RULES.iter().find(|rule| {
                rule.path
                    .strip_suffix('*')
                    .is_some_and(|prefix| name.starts_with(prefix))
            })
        })
}

/// What an entry in the audited directory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// A directory.
    Dir,
    /// A regular file.
    File,
    /// A symbolic link, reported as one whatever it points at.
    Symlink,
    /// Anything else, such as a socket or a fifo.
    Other,
}

impl From<&std::fs::FileType> for EntryKind {
    fn from(file_type: &std::fs::FileType) -> Self {
        if file_type.is_symlink() {
            Self::Symlink
        } else if file_type.is_dir() {
            Self::Dir
        } else if file_type.is_file() {
            Self::File
        } else {
            Self::Other
        }
    }
}

/// One entry found in the audited directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// File name, leading dot included.
    pub name: String,
    /// What the entry is.
    pub kind: EntryKind,
    /// The rule that classifies the name, when the table has one.
    pub rule: Option<&'static Rule>,
}

impl Entry {
    /// Whether the entry can be moved; `None` when no rule classifies it.
    #[must_use]
    pub fn verdict(&self) -> Option<Verdict> {
        self.rule.map(|rule| rule.verdict)
    }
}

/// The result of auditing one directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The directory that was audited.
    pub home: PathBuf,
    /// Every dot-entry that is not an XDG default directory, by name.
    pub entries: Vec<Entry>,
}

impl Report {
    /// Entries a documented setting can move.
    pub fn relocatable(&self) -> impl Iterator<Item = &Entry> {
        self.entries
            .iter()
            .filter(|entry| entry.verdict() == Some(Verdict::Relocatable))
    }

    /// Entries whose tool hardcodes their location.
    pub fn fixed(&self) -> impl Iterator<Item = &Entry> {
        self.entries
            .iter()
            .filter(|entry| entry.verdict() == Some(Verdict::Keep))
    }

    /// Dot-entries the rules table does not describe.
    pub fn unknown(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|entry| entry.rule.is_none())
    }
}

/// Audit `home`: list its dot-entries and classify each against [`RULES`].
///
/// Only the directory's own entries are read, through one `read_dir` whose
/// order is replaced by a sort by name, so the result is deterministic. An
/// entry that cannot be stat'ed is skipped.
///
/// # Errors
///
/// Returns [`Error::Io`] when `home` cannot be read.
pub fn audit(home: &Path) -> Result<Report> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(home).map_err(Error::Io)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                tracing::debug!(dir = %home.display(), error = %e, "skipping an unreadable entry");
                continue;
            }
        };
        if !is_audited(&entry.file_name()) {
            continue;
        }
        let kind = match entry.file_type() {
            Ok(file_type) => EntryKind::from(&file_type),
            Err(e) => {
                tracing::debug!(dir = %home.display(), error = %e, "skipping an unstatable entry");
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let rule = rule_for(&name);
        entries.push(Entry { name, kind, rule });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Report {
        home: home.to_path_buf(),
        entries,
    })
}

/// Whether an entry name takes part in the audit: a dot-entry that is not
/// one of the XDG default directories. A name that is not valid UTF-8 still
/// takes part, so nothing in the directory goes unlisted.
fn is_audited(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    name.starts_with('.') && !XDG_DEFAULT_DIRS.contains(&name.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::fs;
    use tempfile::TempDir;

    fn names<'a>(entries: impl Iterator<Item = &'a Entry>) -> Vec<&'a str> {
        entries.map(|entry| entry.name.as_str()).collect()
    }

    #[test]
    fn every_rule_names_one_unique_top_level_dot_entry() {
        let mut seen = HashSet::new();
        for rule in RULES {
            assert!(
                rule.path.starts_with('.'),
                "{} must be a dot-entry",
                rule.path
            );
            assert!(!rule.path.contains('/'), "{} must be top-level", rule.path);
            assert!(seen.insert(rule.path), "{} is listed twice", rule.path);
            let glob = rule.path.strip_suffix('*').unwrap_or(rule.path);
            assert!(
                !glob.contains('*'),
                "{} may only glob at the end",
                rule.path
            );
        }
    }

    #[test]
    fn every_rule_explains_itself() {
        for rule in RULES {
            assert!(!rule.tool.is_empty(), "{} has no tool", rule.path);
            assert!(!rule.fix.is_empty(), "{} has no fix or reason", rule.path);
        }
    }

    #[test]
    fn rule_for_matches_a_name_exactly() {
        let rule = rule_for(".gitconfig").expect(".gitconfig is a known entry");
        assert_eq!(rule.tool, "git");
        assert_eq!(rule.verdict, Verdict::Relocatable);
    }

    #[test]
    fn rule_for_matches_a_trailing_glob() {
        let rule = rule_for(".zcompdump-linux-5.9").expect("a versioned dump is covered");
        assert_eq!(rule.path, ".zcompdump*");
    }

    #[test]
    fn rule_for_ignores_an_unknown_name() {
        assert_eq!(rule_for(".mystery"), None);
        assert_eq!(rule_for("gitconfig"), None);
    }

    fn seeded_home() -> TempDir {
        let home = TempDir::new().expect("temp dir creation should succeed");
        for dir in [".cache", ".cargo", ".config", ".local", "visible-dir"] {
            fs::create_dir(home.path().join(dir)).expect("dir creation should succeed");
        }
        for file in [
            ".bash_history",
            ".gitconfig",
            ".mystery",
            ".ssh",
            ".zcompdump-linux-5.9",
            "visible.txt",
        ] {
            fs::write(home.path().join(file), "x").expect("file creation should succeed");
        }
        home
    }

    #[test]
    fn audit_lists_dot_entries_by_name_and_skips_xdg_defaults_and_visible_entries() {
        let home = seeded_home();
        let report = audit(home.path()).expect("a readable home audits");

        assert_eq!(report.home, home.path());
        assert_eq!(
            names(report.entries.iter()),
            [
                ".bash_history",
                ".cargo",
                ".gitconfig",
                ".mystery",
                ".ssh",
                ".zcompdump-linux-5.9"
            ],
        );
    }

    #[test]
    fn audit_splits_entries_by_verdict() {
        let home = seeded_home();
        let report = audit(home.path()).expect("a readable home audits");

        assert_eq!(
            names(report.relocatable()),
            [
                ".bash_history",
                ".cargo",
                ".gitconfig",
                ".zcompdump-linux-5.9"
            ]
        );
        assert_eq!(names(report.fixed()), [".ssh"]);
        assert_eq!(names(report.unknown()), [".mystery"]);
    }

    #[test]
    fn audit_records_the_kind_of_each_entry() {
        let home = seeded_home();
        let report = audit(home.path()).expect("a readable home audits");
        let kind = |name: &str| {
            report
                .entries
                .iter()
                .find(|entry| entry.name == name)
                .map(|entry| entry.kind)
        };

        assert_eq!(kind(".cargo"), Some(EntryKind::Dir));
        assert_eq!(kind(".gitconfig"), Some(EntryKind::File));
    }

    #[test]
    fn audit_of_an_empty_home_is_empty() {
        let home = TempDir::new().expect("temp dir creation should succeed");
        let report = audit(home.path()).expect("a readable home audits");
        assert_eq!(report.entries, [] as [Entry; 0]);
    }

    #[test]
    fn audit_of_a_missing_home_is_an_error() {
        let home = TempDir::new().expect("temp dir creation should succeed");
        let missing = home.path().join("missing");
        assert!(audit(&missing).is_err());
    }

    #[test]
    fn audit_of_a_file_is_an_error() {
        let home = TempDir::new().expect("temp dir creation should succeed");
        let file = home.path().join("not-a-dir");
        fs::write(&file, "x").expect("file creation should succeed");
        assert!(audit(&file).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn audit_reports_symlinks_without_following_them() {
        use std::os::unix::fs::symlink;

        let home = seeded_home();
        symlink(".cargo", home.path().join(".rustup")).expect("symlink creation should succeed");
        symlink("/nonexistent/target", home.path().join(".viminfo"))
            .expect("symlink creation should succeed");

        let report = audit(home.path()).expect("a readable home audits");
        let kind = |name: &str| {
            report
                .entries
                .iter()
                .find(|entry| entry.name == name)
                .map(|entry| entry.kind)
        };

        assert_eq!(kind(".rustup"), Some(EntryKind::Symlink));
        assert_eq!(kind(".viminfo"), Some(EntryKind::Symlink));
    }

    #[cfg(unix)]
    #[test]
    fn audit_keeps_an_entry_whose_name_is_not_utf8() {
        use std::os::unix::ffi::OsStringExt;

        let home = TempDir::new().expect("temp dir creation should succeed");
        let name = std::ffi::OsString::from_vec(vec![b'.', 0xff, b'x']);
        fs::write(home.path().join(&name), "x").expect("file creation should succeed");

        let report = audit(home.path()).expect("a readable home audits");
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].name, ".\u{fffd}x");
        assert_eq!(report.entries[0].verdict(), None);
    }
}
