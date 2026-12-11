//! Login-shell detection for config hints that hook into an rc file.
//!
//! Which file a shell reads for interactive sessions is a property of the
//! host, not of the registry. The registry therefore lists one hook per
//! shell, and [`LoginShell::retarget_offers`] keeps the one that applies
//! once the host is known. Before that runs, a row may carry a hook for a
//! shell this user never opens.
//!
//! This module reads the environment and nothing else. Filesystem use lives
//! in `hints.rs`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use super::{InstallAction, SetupOffers, Shell};

/// The shell `$SHELL` names, and where its interactive rc lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginShell {
    /// zsh. `zdotdir` is `ZDOTDIR` when it is set to an absolute path; the
    /// rc is then `zdotdir/.zshrc` and `~/.zshrc` is never read.
    Zsh {
        /// `ZDOTDIR`, when it names an absolute path.
        zdotdir: Option<PathBuf>,
    },
    /// bash, whose interactive rc is always `~/.bashrc`.
    Bash,
    /// Any other shell, or none named: no rc hint applies.
    Other,
}

/// Classify a login shell from `$SHELL` and `$ZDOTDIR`.
///
/// The shell is matched by the file name `$SHELL` ends with, so
/// `/opt/homebrew/bin/zsh` and `/bin/zsh-5.9` both count as zsh. A
/// `ZDOTDIR` that is set but not absolute names no fixed file, so the
/// result is [`LoginShell::Other`]: no hook is offered rather than one that
/// lands where the shell may not look.
#[must_use]
pub fn classify(shell: Option<&OsStr>, zdotdir: Option<&OsStr>) -> LoginShell {
    let name = shell.and_then(|shell| Path::new(shell).file_name());
    match name.and_then(OsStr::to_str) {
        Some(name) if name.starts_with("zsh") => {
            let set = zdotdir.is_some_and(|dir| !dir.is_empty());
            match zdotdir.filter(|dir| Path::new(dir).is_absolute()) {
                Some(dir) => LoginShell::Zsh {
                    zdotdir: Some(PathBuf::from(dir)),
                },
                None if set => LoginShell::Other,
                None => LoginShell::Zsh { zdotdir: None },
            }
        }
        Some(name) if name.starts_with("bash") => LoginShell::Bash,
        _ => LoginShell::Other,
    }
}

/// The login shell of the current process.
#[must_use]
pub fn login_shell() -> LoginShell {
    classify(
        std::env::var_os("SHELL").as_deref(),
        std::env::var_os("ZDOTDIR").as_deref(),
    )
}

impl LoginShell {
    /// Keep, in every offered row, only the shell hooks that apply to this
    /// login shell, and point a zsh hook at `$ZDOTDIR/.zshrc` when
    /// `ZDOTDIR` is set. Hints without a shell are left alone.
    pub fn retarget_offers(&self, offers: &mut SetupOffers) {
        for rec in offers
            .bundles
            .iter_mut()
            .flat_map(|bundle| &mut bundle.recommendations)
        {
            self.retarget_actions(&mut rec.actions);
        }
    }

    /// [`Self::retarget_offers`] for one row's actions.
    pub fn retarget_actions(&self, actions: &mut Vec<InstallAction>) {
        actions.retain_mut(|action| {
            let InstallAction::Hint(hint) = action else {
                return true;
            };
            match (hint.shell, self) {
                (Some(Shell::Zsh), Self::Zsh { zdotdir }) => {
                    if let Some(zdotdir) = zdotdir {
                        hint.path = zdotdir.join(".zshrc").to_string_lossy().into_owned();
                    }
                    true
                }
                (Some(Shell::Bash), Self::Bash) | (None, _) => true,
                (Some(_), _) => false,
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::setup_bundles::{OnExists, direnv_hook, sccache_wrapper};

    fn hooks() -> Vec<InstallAction> {
        vec![
            InstallAction::Hint(direnv_hook(Shell::Zsh)),
            InstallAction::Hint(direnv_hook(Shell::Bash)),
        ]
    }

    fn hint_paths(actions: &[InstallAction]) -> Vec<&str> {
        actions
            .iter()
            .map(|action| match action {
                InstallAction::Hint(hint) => hint.path.as_str(),
                other => panic!("expected a hint, found {other:?}"),
            })
            .collect()
    }

    #[test]
    fn classify_reads_the_shell_file_name() {
        for shell in ["/bin/zsh", "/opt/homebrew/bin/zsh", "/bin/zsh-5.9"] {
            assert_eq!(
                classify(Some(OsStr::new(shell)), None),
                LoginShell::Zsh { zdotdir: None },
                "{shell}"
            );
        }
        assert_eq!(
            classify(Some(OsStr::new("/usr/bin/bash")), None),
            LoginShell::Bash
        );
    }

    #[test]
    fn classify_treats_other_or_missing_shells_as_other() {
        for shell in ["/usr/bin/fish", "/bin/sh", ""] {
            assert_eq!(
                classify(Some(OsStr::new(shell)), None),
                LoginShell::Other,
                "{shell}"
            );
        }
        assert_eq!(classify(None, None), LoginShell::Other);
    }

    #[test]
    fn classify_reports_an_absolute_zdotdir() {
        assert_eq!(
            classify(
                Some(OsStr::new("/bin/zsh")),
                Some(OsStr::new("/home/u/.config/zsh"))
            ),
            LoginShell::Zsh {
                zdotdir: Some(PathBuf::from("/home/u/.config/zsh")),
            }
        );
    }

    #[test]
    fn classify_ignores_an_empty_zdotdir() {
        assert_eq!(
            classify(Some(OsStr::new("/bin/zsh")), Some(OsStr::new(""))),
            LoginShell::Zsh { zdotdir: None }
        );
    }

    #[test]
    fn classify_refuses_a_relative_zdotdir() {
        assert_eq!(
            classify(Some(OsStr::new("/bin/zsh")), Some(OsStr::new("config/zsh"))),
            LoginShell::Other
        );
    }

    #[test]
    fn zsh_without_zdotdir_keeps_the_default_rc() {
        let mut actions = hooks();
        LoginShell::Zsh { zdotdir: None }.retarget_actions(&mut actions);
        assert_eq!(hint_paths(&actions), ["~/.zshrc"]);
    }

    #[test]
    fn zsh_with_zdotdir_targets_the_zdotdir_rc() {
        let mut actions = hooks();
        LoginShell::Zsh {
            zdotdir: Some(PathBuf::from("/home/u/.config/zsh")),
        }
        .retarget_actions(&mut actions);
        assert_eq!(hint_paths(&actions), ["/home/u/.config/zsh/.zshrc"]);
    }

    #[test]
    fn bash_keeps_only_the_bash_hook() {
        let mut actions = hooks();
        LoginShell::Bash.retarget_actions(&mut actions);
        assert_eq!(hint_paths(&actions), ["~/.bashrc"]);
    }

    #[test]
    fn an_unknown_shell_drops_every_shell_hook() {
        let mut actions = hooks();
        LoginShell::Other.retarget_actions(&mut actions);
        assert_eq!(hint_paths(&actions), [] as [&str; 0]);
    }

    #[test]
    fn a_hook_keeps_its_shell_and_bytes_when_retargeted() {
        let mut actions = vec![InstallAction::Hint(direnv_hook(Shell::Zsh))];
        LoginShell::Zsh {
            zdotdir: Some(PathBuf::from("/z")),
        }
        .retarget_actions(&mut actions);
        let InstallAction::Hint(hint) = &actions[0] else {
            panic!("the hook survives retargeting");
        };
        assert_eq!(hint.shell, Some(Shell::Zsh));
        assert_eq!(hint.content, "eval \"$(direnv hook zsh)\"");
        assert_eq!(hint.on_exists, OnExists::Skip);
    }

    #[test]
    fn a_hint_without_a_shell_survives_every_shell() {
        for shell in [
            LoginShell::Zsh { zdotdir: None },
            LoginShell::Bash,
            LoginShell::Other,
        ] {
            let mut actions = vec![InstallAction::Hint(sccache_wrapper())];
            shell.retarget_actions(&mut actions);
            assert_eq!(hint_paths(&actions), ["~/.cargo/config.toml"]);
        }
    }
}
