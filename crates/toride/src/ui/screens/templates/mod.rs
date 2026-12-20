//! Hardening-recipes catalogue + user-template content area.
//!
//! Renders inside the dashboard's content region when
//! [`Section::Templates`](crate::data::Section) is the active sidebar section.
//! The catalogue pane is read-only; `Tab` reaches the user-templates pane,
//! where apply / rollback (optionally uninstalling recorded packages) run as
//! write ops.
//!
//! ## What is "live" here
//!
//! The recipe DEFINITIONS are the app feature manifest: a constant menu of
//! toride capabilities (SSH hardening, UFW firewall, fail2ban jail, etc.),
//! like a feature list. Each recipe maps to a real backend capability, and its
//! per-recipe LIVE status is whether the underlying tool is present on THIS
//! host: probed via `which::which(target_binary)`. So the catalogue is
//! legitimate static data (not fake user data) and only the readiness column
//! is live.
//!
//! Layout (Catalogue pane; `Tab` switches to the user-templates pane):
//! 1. Header: `ready/total recipes ready` summary.
//! 2. Recipe cards grouped by category (Hardening / Network / Monitoring /
//!    Backup / Identity / Runtimes): name, status glyph + label, target tool,
//!    difficulty badge, description.

use crossterm::event::{KeyCode, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Paragraph, Wrap},
};

use crate::action::Action;
use crate::templates_data::UserTemplateEntry;
use crate::ui::responsive::truncate_str;
use crate::ui::theme::Palette;
use crate::ui::widgets::render_titled_panel;
use crate::ui::widgets::{ConfirmModal, ConfirmResult};
use crate::user_templates::workflow::Mode;

// ── Presentation types ──────────────────────────────────────────────────────

/// A single recipe catalogue entry with its live installed/available status.
///
/// `status` is `"ready"` when the recipe's `target_tool` binary is present on
/// PATH (probed via `which::which`) and `"available"` otherwise. The recipe
/// DEFINITION (name / category / description / target / difficulty) is constant
/// app data; only `status` is live.
#[derive(Clone, Debug)]
pub struct RecipeEntry {
    /// Human-readable recipe name (e.g. "SSH Hardening").
    pub name: String,
    /// Category label used to group recipes (Hardening / Network / Monitoring /
    /// Backup / Identity / Runtimes).
    pub category: String,
    /// One-line description of what the recipe applies.
    pub description: String,
    /// `"ready"` when the `target_tool` is installed, `"available"` otherwise.
    pub status: String,
    /// The binary name whose presence means this recipe is applicable /
    /// installed on this host (e.g. `"ufw"`, `"fail2ban-client"`).
    pub target_tool: String,
    /// Difficulty label: `"Easy"` | `"Medium"` | `"Hard"`.
    pub difficulty: String,
}

/// A single doctor-style finding. For the Templates section the only findings
/// emitted are INFO-severity notes for recipes whose `target_tool` is missing
/// (id `"templates.missing.<id>"`), so the dashboard's findings stat card and
/// the `SectionOverview::status_label` reflect readiness gaps.
#[derive(Clone, Debug)]
pub struct FindingEntry {
    /// Machine-readable id (e.g. `"templates.missing.ufw"`).
    pub id: String,
    /// Severity as a lowercase string: `"info"` for the templates catalogue
    /// (a missing tool is an opportunity, not a fault).
    pub severity: String,
    /// Short human-readable title.
    pub title: String,
    /// Longer description (may be empty).
    pub detail: String,
    /// Suggested remediation, if any.
    pub fix: Option<String>,
}

// ── TemplatesContent ────────────────────────────────────────────────────────

/// Which pane the Templates section shows: the compiled-in recipe catalogue
/// or the user's TOML templates from `config_dir/toride/templates/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplatesPane {
    /// The compiled-in readiness catalogue.
    Catalogue,
    /// User-authored templates with apply/rollback.
    UserTemplates,
}

/// Which user-template action the confirm modal will run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UtKind {
    /// Apply the captured template end to end.
    Apply(Mode),
    /// Bootstrap missing macOS managers and apply the template in a child process.
    BootstrapApply,
    /// Roll the captured template's last apply back; recorded packages
    /// stay installed.
    Rollback,
    /// Roll back AND uninstall the packages the apply installed.
    RollbackAndUninstall,
}

/// The user-template action awaiting confirmation, bound to the template id
/// captured when the modal opened: a collector refresh replacing the list
/// between open and confirm must not redirect the action to a different
/// template.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UtAction {
    kind: UtKind,
    revision: String,
    template_id: String,
    only_steps: Vec<String>,
}

/// Hardening-recipes catalogue content rendered inside the dashboard content
/// area.
///
/// The catalogue pane is read-only. `Tab` switches to the user-templates
/// pane, where `a` applies and `r` rolls back a template (`R` adds the
/// destructive package uninstall) through
/// [`crate::write_ops::WriteOp`]s the app loop executes off the UI thread.
pub struct TemplatesContent {
    /// Whether the catalogue could be collected at all. `false` means the
    /// section renders a degraded "unavailable" panel instead of the catalogue.
    /// (Today the catalogue is constant app data and the probe is a cheap
    /// `which::which` sweep that cannot fail at construction; `false` is
    /// reserved for a collection-task panic.)
    available: bool,
    /// Live recipe entries (constant definitions + per-recipe `which` status).
    recipes: Vec<RecipeEntry>,
    /// Number of recipes whose target tool is installed (`status == "ready"`).
    ready_count: usize,
    /// Total recipes in the catalogue.
    total_count: usize,
    /// Doctor-style findings (INFO for each recipe whose target is missing).
    findings: Vec<FindingEntry>,
    /// Human-readable reason the backend was unreachable, surfaced in the
    /// degraded panel. Populated only when a collection task panicked.
    unavailable_reason: Option<String>,
    /// Vertical scroll offset over the whole pane.
    scroll: usize,
    /// Which pane is showing.
    pane: TemplatesPane,
    /// User templates from the toride templates directory.
    user_templates: Vec<UserTemplateEntry>,
    /// Selected row over the user-template list.
    ut_sel: usize,
    /// Whether the user-template detail (preview) view is open.
    ut_detail: bool,
    /// Selected step index in detail view for targeted repair (`None` = all).
    ut_step_sel: Option<usize>,
    /// Write ops queued by apply/rollback, drained by the app loop.
    pending_ops: Vec<crate::write_ops::WriteOp>,
    /// Open confirm dialog and the action it would perform.
    confirm: Option<(ConfirmModal, UtAction)>,
    /// Transient notice shown in the user-templates pane (e.g. cancelled action).
    ut_notice: Option<String>,
}

impl Default for TemplatesContent {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplatesContent {
    /// Create a new empty content area.
    #[must_use]
    pub fn new() -> Self {
        Self {
            available: false,
            recipes: Vec::new(),
            ready_count: 0,
            total_count: 0,
            findings: Vec::new(),
            unavailable_reason: None,
            scroll: 0,
            pane: TemplatesPane::Catalogue,
            user_templates: Vec::new(),
            ut_sel: 0,
            ut_detail: false,
            ut_step_sel: None,
            pending_ops: Vec::new(),
            confirm: None,
            ut_notice: None,
        }
    }

    /// Whether the section has a modal open (the apply/rollback confirm).
    #[must_use]
    pub fn has_modal(&self) -> bool {
        self.confirm.is_some()
    }

    // ── Data setters ─────────────────────────────────────────────────────────

    /// Replace the recipe entries and recompute the ready/total counters.
    pub fn set_recipes(&mut self, recipes: Vec<RecipeEntry>) {
        self.total_count = recipes.len();
        self.ready_count = recipes.iter().filter(|r| r.status == "ready").count();
        self.recipes = recipes;
        self.clamp_scroll();
    }

    /// Replace the findings list and clamp scroll.
    pub fn set_findings(&mut self, findings: Vec<FindingEntry>) {
        self.findings = findings;
        self.clamp_scroll();
    }

    /// Set the overall availability flag (false → degraded panel).
    pub fn set_available(&mut self, available: bool) {
        self.available = available;
    }

    /// Set the human-readable reason the backend was unreachable. Cleared
    /// (`None`) whenever availability flips back to `true` so a stale panic
    /// message can't linger after recovery.
    pub fn set_unavailable_reason(&mut self, reason: Option<String>) {
        self.unavailable_reason = if self.available { None } else { reason };
    }

    /// Replace the user-template entries and clamp the selection.
    pub fn set_user_templates(&mut self, entries: Vec<UserTemplateEntry>) {
        let prev_id = self
            .user_templates
            .get(self.ut_sel)
            .and_then(|e| e.result.as_ref().ok())
            .map(|t| t.id.clone());
        self.ut_sel = self.ut_sel.min(entries.len().saturating_sub(1));
        let next_template = entries
            .get(self.ut_sel)
            .and_then(|e| e.result.as_ref().ok());
        let same_template =
            prev_id.is_some() && next_template.map(|t| t.id.as_str()) == prev_id.as_deref();
        if !same_template
            || self
                .ut_step_sel
                .is_some_and(|i| next_template.is_none_or(|t| i >= t.workflow.steps.len()))
        {
            self.ut_step_sel = None;
        }
        self.user_templates = entries;
    }

    /// Drain the write ops queued by apply/rollback.
    pub fn drain_write_ops(&mut self) -> Vec<crate::write_ops::WriteOp> {
        std::mem::take(&mut self.pending_ops)
    }

    /// Re-queue write ops ahead of anything still pending.
    pub fn queue_write_ops_front(&mut self, mut ops: Vec<crate::write_ops::WriteOp>) {
        ops.append(&mut self.pending_ops);
        self.pending_ops = ops;
    }

    // ── Input ────────────────────────────────────────────────────────────────

    /// Handle a key press. Returns `Some(Action)` only for Esc → Back at the
    /// top level; everything else is consumed here.
    pub fn handle_key(&mut self, code: KeyCode) -> Option<Action> {
        if let Some((modal, _)) = self.confirm.as_mut() {
            match modal.handle_key(code) {
                Some(ConfirmResult::Confirmed) => {
                    if let Some((_, action)) = self.confirm.take() {
                        self.run_ut_action(action);
                    }
                }
                Some(ConfirmResult::Cancelled) => self.confirm = None,
                None => {}
            }
            return None;
        }
        if code == KeyCode::Tab {
            self.pane = match self.pane {
                TemplatesPane::Catalogue => TemplatesPane::UserTemplates,
                TemplatesPane::UserTemplates => TemplatesPane::Catalogue,
            };
            self.ut_detail = false;
            self.ut_step_sel = None;
            self.scroll = 0;
            return None;
        }
        if self.pane == TemplatesPane::UserTemplates {
            return self.handle_user_templates_key(code);
        }
        match code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.scroll = self.scroll.saturating_add(1);
                None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.scroll = self.scroll.saturating_sub(1);
                None
            }
            KeyCode::PageDown => {
                self.scroll = self.scroll.saturating_add(8);
                None
            }
            KeyCode::PageUp => {
                self.scroll = self.scroll.saturating_sub(8);
                None
            }
            KeyCode::Esc => Some(Action::Back),
            _ => None,
        }
    }

    fn handle_user_templates_key(&mut self, code: KeyCode) -> Option<Action> {
        let rows = self.user_templates.len();
        if self.ut_detail {
            match code {
                KeyCode::Char('a') => {
                    self.open_confirm(UtKind::Apply(Mode::Apply));
                }
                KeyCode::Char('b') => {
                    self.open_confirm(UtKind::BootstrapApply);
                }
                KeyCode::Char('c') => self.open_confirm(UtKind::Apply(Mode::Resume)),
                KeyCode::Char('H') => self.open_confirm(UtKind::Apply(Mode::Heal)),
                KeyCode::Char('s') => self.cycle_selected_step(),
                KeyCode::Char('r') => {
                    self.open_confirm(UtKind::Rollback);
                }
                KeyCode::Char('R') => {
                    self.open_confirm(UtKind::RollbackAndUninstall);
                }
                KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('h') => {
                    self.ut_detail = false;
                    self.ut_step_sel = None;
                    self.scroll = 0;
                }
                _ => {}
            }
            return None;
        }
        match code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.ut_sel = (self.ut_sel + 1).min(rows.saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.ut_sel = self.ut_sel.saturating_sub(1);
            }
            KeyCode::Enter => {
                if rows > 0 {
                    self.ut_detail = true;
                    self.scroll = 0;
                }
            }
            KeyCode::Char('a') => self.open_confirm(UtKind::Apply(Mode::Apply)),
            KeyCode::Char('c') => self.open_confirm(UtKind::Apply(Mode::Resume)),
            KeyCode::Char('H') => self.open_confirm(UtKind::Apply(Mode::Heal)),
            KeyCode::Char('r') => self.open_confirm(UtKind::Rollback),
            KeyCode::Char('R') => self.open_confirm(UtKind::RollbackAndUninstall),
            KeyCode::Esc => return Some(Action::Back),
            _ => {}
        }
        None
    }

    fn cycle_selected_step(&mut self) {
        let count = self
            .user_templates
            .get(self.ut_sel)
            .and_then(|e| e.result.as_ref().ok())
            .map_or(0, |t| t.workflow.steps.len());
        if count == 0 {
            self.ut_step_sel = None;
            return;
        }
        self.ut_step_sel = match self.ut_step_sel {
            None => Some(0),
            Some(i) if i + 1 < count => Some(i + 1),
            Some(_) => None,
        };
    }

    fn enter_ut_detail(&mut self) {
        if !self.ut_detail {
            self.ut_detail = true;
            self.scroll = 0;
        }
    }

    fn open_confirm(&mut self, kind: UtKind) {
        let Some(entry) = self.user_templates.get(self.ut_sel) else {
            return;
        };
        let Ok(template) = &entry.result else {
            return;
        };
        if kind == UtKind::BootstrapApply {
            if !cfg!(target_os = "macos") {
                self.ut_notice = Some("manager bootstrap is only supported on macOS".to_owned());
                self.enter_ut_detail();
                return;
            }
            if !can_bootstrap_managers(entry) {
                self.ut_notice = Some(
                    "bootstrap requires only 'missing manager ...' blockers".to_owned(),
                );
                self.enter_ut_detail();
                return;
            }
        }
        if let UtKind::Apply(mode) = kind
            && (!entry.blockers.is_empty()
                || (entry.permission_note.is_some() && !self.ut_detail)
                || (mode != Mode::Apply && entry.progress.is_none()))
        {
            self.enter_ut_detail();
            return;
        }
        self.ut_notice = None;
        let only_steps = if kind == UtKind::Apply(Mode::Heal) {
            self.ut_step_sel
                .and_then(|i| template.workflow.steps.get(i))
                .map_or_default(|s| vec![s.key.clone()])
        } else {
            Vec::new()
        };
        let message = confirm_message(kind, template, entry.permission_note.is_some(), &only_steps);
        self.confirm = Some((
            ConfirmModal::new(message.clone()).dimensions(confirm_width(&message), 7),
            UtAction {
                kind,
                revision: template.workflow.revision.clone(),
                template_id: template.id.clone(),
                only_steps,
            },
        ));
    }

    fn run_ut_action(&mut self, action: UtAction) {
        let UtAction {
            kind,
            template_id,
            revision,
            only_steps,
        } = action;
        let Some(entry) = self
            .user_templates
            .iter()
            .find(|e| e.result.as_ref().is_ok_and(|t| t.id == template_id))
        else {
            self.ut_notice = Some(format!(
                "cancelled: template '{template_id}' is no longer available"
            ));
            return;
        };
        let Ok(template) = &entry.result else {
            self.ut_notice = Some(format!("cancelled: template '{template_id}' is invalid"));
            return;
        };
        if template.workflow.revision != revision {
            self.ut_notice = Some(format!(
                "cancelled: template '{template_id}' changed since confirmation opened"
            ));
            return;
        }
        let op = match kind {
            UtKind::Apply(mode) => crate::write_ops::WriteOp::TemplateApply {
                mode,
                template: Box::new(template.clone()),
                only_steps,
            },
            UtKind::BootstrapApply => crate::write_ops::WriteOp::TemplateBootstrapApply {
                template_id: template_id.clone(),
                template_path: entry.path.clone(),
            },
            UtKind::Rollback => crate::write_ops::WriteOp::TemplateRollback {
                template_id: template_id.clone(),
                uninstall_packages: false,
            },
            UtKind::RollbackAndUninstall => crate::write_ops::WriteOp::TemplateRollback {
                template_id: template_id.clone(),
                uninstall_packages: true,
            },
        };
        self.pending_ops.push(op);
    }

    /// Handle a mouse event (scroll wheel only: no click targets).
    pub fn handle_mouse(&mut self, mouse: MouseEvent) -> Option<Action> {
        match mouse.kind {
            MouseEventKind::ScrollDown => {
                self.scroll = self.scroll.saturating_add(1);
                None
            }
            MouseEventKind::ScrollUp => {
                self.scroll = self.scroll.saturating_sub(1);
                None
            }
            _ => None,
        }
    }

    /// Clamp scroll against a (post-layout) max. Called by the render path
    /// once the visible row count is known, since `view` is the only place
    /// that knows the inner pane height.
    fn clamp_scroll_to(&mut self, max_scroll: usize) {
        if self.scroll > max_scroll {
            self.scroll = max_scroll;
        }
    }

    /// Generic clamp after a data setter (defensive: the real clamp happens
    /// at render time once the pane height is known).
    #[expect(
        clippy::unused_self,
        reason = "API symmetry with harden/fail2ban/ufw-kit tabs"
    )]
    fn clamp_scroll(&mut self) {
        // No-op body: scroll is clamped against visible rows during render.
        // Kept for API symmetry with the harden / fail2ban / ufw-kit tabs.
    }

    // ── Rendering ───────────────────────────────────────────────────────────

    /// Render the full templates catalogue area.
    pub fn view(&mut self, frame: &mut Frame, area: Rect, p: Palette) {
        if !self.available {
            self.render_unavailable(frame, area, p);
            return;
        }

        if self.pane == TemplatesPane::UserTemplates {
            self.view_user_templates(frame, area, p);
            return;
        }

        let inner = render_titled_panel(
            frame,
            area,
            p,
            &format!(
                " HARDENING RECIPES · {}/{} recipes ready · {} finding(s) · tab: your templates ",
                self.ready_count,
                self.total_count,
                self.findings.len(),
            ),
            p.accent,
            true,
        );

        if inner.height == 0 {
            return;
        }

        // Build the full content as a Vec<Line> then render only the visible
        // window (mirrors the harden / fail2ban tabs' manual-scroll approach).
        let lines = self.build_lines(p, inner.width);

        let visible = inner.height as usize;
        let max_scroll = lines.len().saturating_sub(visible);
        self.clamp_scroll_to(max_scroll);
        let start = self.scroll.min(max_scroll);

        for (row, line) in lines.iter().skip(start).take(visible).enumerate() {
            let y = inner.y + u16::try_from(row).unwrap_or(u16::MAX);
            if y >= inner.bottom() {
                break;
            }
            let row_area = Rect::new(inner.x, y, inner.width, 1);
            frame.render_widget(Paragraph::new(line.clone()), row_area);
        }
    }

    /// Render the user-templates pane: list or detail, confirm modal last.
    fn view_user_templates(&mut self, frame: &mut Frame, area: Rect, p: Palette) {
        let valid = self
            .user_templates
            .iter()
            .filter(|e| e.result.is_ok())
            .count();
        let inner = render_titled_panel(
            frame,
            area,
            p,
            &format!(
                " YOUR TEMPLATES · {valid}/{} valid · tab: recipes ",
                self.user_templates.len(),
            ),
            p.accent,
            true,
        );
        if inner.height == 0 {
            return;
        }

        let lines = if self.ut_detail {
            self.build_user_detail_lines(p)
        } else {
            self.build_user_list_lines(p)
        };
        let visible = inner.height as usize;
        let max_scroll = lines.len().saturating_sub(visible);
        self.clamp_scroll_to(max_scroll);
        let start = self.scroll.min(max_scroll);

        for (row, line) in lines.iter().skip(start).take(visible).enumerate() {
            let y = inner.y + u16::try_from(row).unwrap_or(u16::MAX);
            if y >= inner.bottom() {
                break;
            }
            let row_area = Rect::new(inner.x, y, inner.width, 1);
            frame.render_widget(Paragraph::new(line.clone()), row_area);
        }

        if let Some((modal, _)) = self.confirm.as_mut() {
            modal.render(frame, p, "Confirm");
        }
    }

    fn build_user_list_lines(&self, p: Palette) -> Vec<Line<'static>> {
        let mut lines = vec![Line::from(Span::styled(
            "enter: detail   a: apply   c: resume   H: heal   r: rollback   R: rollback + uninstall packages",
            Style::new().fg(p.text_muted),
        ))];
        if let Some(notice) = &self.ut_notice {
            lines.push(Line::from(Span::styled(
                notice.clone(),
                Style::new().fg(p.warn),
            )));
        }
        if self.user_templates.is_empty() {
            lines.push(Line::from(Span::styled(
                crate::user_templates::templates_dir().map_or_else(
                    || "  Cannot locate the templates directory".to_owned(),
                    |dir| format!("  Add *.toml files to {}", dir.display()),
                ),
                Style::new().fg(p.text_dim),
            )));
            return lines;
        }
        for (idx, entry) in self.user_templates.iter().enumerate() {
            let selected = idx == self.ut_sel;
            let prefix = if selected { "▸ " } else { "  " };
            let line = match &entry.result {
                Ok(template) => Line::from(vec![
                    Span::styled(prefix.to_string(), Style::new().fg(p.accent)),
                    Span::styled(
                        format!("{:<20}", truncate_str(&template.id, 20)),
                        Style::new().fg(p.text).add_modifier(if selected {
                            Modifier::BOLD
                        } else {
                            Modifier::empty()
                        }),
                    ),
                    Span::styled(
                        truncate_str(&template.name, 28),
                        Style::new().fg(p.text_dim),
                    ),
                    Span::styled(
                        format!(" {} step group(s)", count_step_groups(template)),
                        Style::new().fg(p.text_muted),
                    ),
                ]),
                Err(error) => Line::from(vec![
                    Span::styled(prefix.to_string(), Style::new().fg(p.accent)),
                    Span::styled(
                        format!("{:<20}", truncate_str(&entry_file_name(&entry.path), 20)),
                        Style::new().fg(p.err),
                    ),
                    Span::styled(truncate_str(&error.to_string(), 60), Style::new().fg(p.err)),
                ]),
            };
            lines.push(line);
        }
        lines
    }

    fn build_user_detail_lines(&self, p: Palette) -> Vec<Line<'static>> {
        let Some(entry) = self.user_templates.get(self.ut_sel) else {
            return Vec::new();
        };
        let template = match &entry.result {
            Ok(t) => t,
            Err(error) => {
                let mut lines = vec![
                    Line::from(Span::styled(
                        format!(
                            "{}: template is invalid — fix the file and it reloads on the next sweep",
                            entry_file_name(&entry.path)
                        ),
                        Style::new().fg(p.err),
                    )),
                    Line::from(Span::styled(error.to_string(), Style::new().fg(p.text_dim))),
                ];
                if let Some(notice) = &self.ut_notice {
                    lines.insert(
                        0,
                        Line::from(Span::styled(notice.clone(), Style::new().fg(p.warn))),
                    );
                }
                return lines;
            }
        };
        let mut lines = Vec::new();
        if let Some(notice) = &self.ut_notice {
            lines.push(Line::from(Span::styled(
                notice.clone(),
                Style::new().fg(p.warn),
            )));
        }
        lines.push(Line::from(Span::styled(
            format!("{} — {}", template.name, template.id),
            Style::new().fg(p.text).add_modifier(Modifier::BOLD),
        )));
        if !template.description.is_empty() {
            lines.push(Line::from(Span::styled(
                template.description.clone(),
                Style::new().fg(p.text_dim),
            )));
        }
        lines.push(Line::raw(""));
        let Some(preview) = &entry.preview else {
            let text = match &entry.preview_error {
                Some(err) => format!("preview unavailable: {err}"),
                None => "preview unavailable".to_owned(),
            };
            lines.push(Line::from(Span::styled(text, Style::new().fg(p.warn))));
            return lines;
        };
        lines.extend(workflow_lines(template, entry, self.ut_step_sel, p));
        push_preview_lines(&mut lines, preview, p);
        lines.push(Line::raw(""));
        let footer = if cfg!(target_os = "macos") && can_bootstrap_managers(entry) {
            "b: bootstrap + apply   s: select step   a: apply   c: resume   H: heal   r: rollback last apply   R: rollback + uninstall packages   esc: back"
        } else {
            "s: select step   a: apply   c: resume   H: heal   r: rollback last apply   R: rollback + uninstall packages   esc: back"
        };
        lines.push(Line::from(Span::styled(
            footer,
            Style::new().fg(p.text_muted),
        )));
        lines
    }

    /// Render the degraded state when the catalogue could not be collected.
    ///
    /// `available == false` is reserved today for a collection-task panic
    /// (JoinError): the catalogue is constant app data and the `which` sweep
    /// cannot fail at construction. The reason string is rendered so the
    /// operator sees what actually went wrong instead of guessing.
    fn render_unavailable(&self, frame: &mut Frame, area: Rect, p: Palette) {
        let inner = render_titled_panel(frame, area, p, " HARDENING RECIPES ", p.text_dim, false);
        if inner.height < 2 {
            return;
        }
        let msg = Line::from(vec![
            Span::styled("✦ ", Style::new().fg(p.warn)),
            Span::styled(
                "Recipes unavailable",
                Style::new().fg(p.text).add_modifier(Modifier::BOLD),
            ),
        ]);
        // Prefer the panic reason from the bundle; otherwise a generic message
        // accurate for the pre-first-poll state.
        let detail_text = self
            .unavailable_reason
            .clone()
            .unwrap_or_else(|| "recipe catalogue could not be collected on this host".to_string());
        let detail = Line::from(Span::styled(detail_text, Style::new().fg(p.text_dim)));
        let centered_msg = Rect::new(
            inner.x,
            inner.y + inner.height.saturating_sub(3) / 2,
            inner.width,
            1,
        );
        let centered_detail = Rect::new(
            inner.x,
            inner.y + inner.height.saturating_sub(3) / 2 + 1,
            inner.width,
            1,
        );
        frame.render_widget(Paragraph::new(msg).centered(), centered_msg);
        // Wrap so a long reason wraps within the panel instead of clipping.
        frame.render_widget(
            Paragraph::new(detail).centered().wrap(Wrap { trim: false }),
            centered_detail,
        );
    }

    /// Build the complete content as a flat list of lines (summary header, then
    /// recipe cards grouped by category). Scrolling operates over this list.
    fn build_lines(&self, p: Palette, inner_width: u16) -> Vec<Line<'static>> {
        let mut lines: Vec<Line<'static>> = Vec::new();

        self.push_summary_lines(&mut lines, p);
        lines.push(Line::raw(""));

        if self.recipes.is_empty() {
            lines.push(Line::from(Span::styled(
                "  no recipes in catalogue",
                Style::new().fg(p.text_dim),
            )));
            return lines;
        }

        // Render grouped by category in a stable order.
        let order = [
            "Hardening",
            "Network",
            "Monitoring",
            "Backup",
            "Identity",
            "Runtimes",
        ];
        for category in order {
            let group: Vec<&RecipeEntry> = self
                .recipes
                .iter()
                .filter(|r| r.category == *category)
                .collect();
            if group.is_empty() {
                continue;
            }
            Self::push_category_header(&mut lines, p, category, group.len());
            for recipe in group {
                Self::push_recipe_line(&mut lines, p, recipe, inner_width);
            }
            lines.push(Line::raw(""));
        }

        lines
    }

    fn push_summary_lines(&self, lines: &mut Vec<Line<'static>>, p: Palette) {
        lines.push(Line::from(Span::styled(
            "Readiness",
            Style::new().fg(p.accent).add_modifier(Modifier::BOLD),
        )));

        let (summary_label, summary_color) = if self.total_count == 0 {
            ("—", p.text_dim)
        } else if self.ready_count == self.total_count {
            ("✓ all ready", p.ok)
        } else if self.ready_count == 0 {
            ("! none ready", p.warn)
        } else {
            ("! partial", p.warn)
        };
        lines.push(Line::from(vec![
            Span::styled("  audit    ", Style::new().fg(p.text_muted)),
            Span::styled(
                format!(
                    "{summary_label}  ({}/{})",
                    self.ready_count, self.total_count
                ),
                Style::new().fg(summary_color),
            ),
        ]));

        lines.push(Line::from(vec![
            Span::styled("  hint     ", Style::new().fg(p.text_muted)),
            Span::styled(
                "a recipe is ready when its target tool is installed",
                Style::new().fg(p.text_dim),
            ),
        ]));
    }

    fn push_category_header(
        lines: &mut Vec<Line<'static>>,
        p: Palette,
        category: &str,
        count: usize,
    ) {
        lines.push(Line::from(Span::styled(
            format!("{category} ({count})"),
            Style::new().fg(p.accent).add_modifier(Modifier::BOLD),
        )));
    }

    fn push_recipe_line(
        lines: &mut Vec<Line<'static>>,
        p: Palette,
        recipe: &RecipeEntry,
        inner_width: u16,
    ) {
        // Prefix width: "  "(2) + icon(1) + " "(1) + name(34) + " "(1) + label(9)
        // + " "(1) + target(18) + " "(1) + diff(6) + " "(1) = 75.
        const PREFIX_WIDTH: usize = 75;
        const FALLBACK_DESC: usize = 30;
        let (icon, color, label) = if recipe.status == "ready" {
            ("✓", p.ok, "ready")
        } else {
            ("○", p.warn, "available")
        };
        let (diff_color, diff_label) = difficulty_style(&recipe.difficulty, p);
        let name = truncate_str(&recipe.name, 34);
        let target = truncate_str(&recipe.target_tool, 18);
        let desc_max = if inner_width as usize >= PREFIX_WIDTH {
            let scaled = inner_width as usize - PREFIX_WIDTH;
            if scaled >= 1 { scaled } else { FALLBACK_DESC }
        } else {
            FALLBACK_DESC
        };
        let desc = truncate_str(&recipe.description, desc_max);
        lines.push(Line::from(vec![
            Span::styled(format!("  {icon} "), Style::new().fg(color)),
            Span::styled(
                format!("{name:<34}"),
                Style::new().fg(p.text).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!(" {label:<9}"), Style::new().fg(color)),
            Span::styled(format!(" {target:<18}"), Style::new().fg(p.text_muted)),
            Span::styled(format!(" [{diff_label:<6}]"), Style::new().fg(diff_color)),
            Span::styled(format!(" {desc}"), Style::new().fg(p.text_dim)),
        ]));
    }
}

impl crate::ui::screens::section_overview::SectionOverview for TemplatesContent {
    fn available(&self) -> bool {
        self.available
    }

    fn status_label(&self) -> &'static str {
        // A missing tool is an opportunity (info), not a fault, so a catalogue
        // with un-ready recipes is "active" rather than "degraded". Only a true
        // offline (collection panic) reads as "offline".
        crate::ui::screens::section_overview::status_label_for(
            self.available,
            // Promote info findings to "degraded" only when NONE are ready:
            // otherwise the catalogue is genuinely usable. status_label_for
            // already treats any warning+ as degraded; our findings are all
            // "info", so a partially-ready catalogue reads "active", matching
            // the readiness audit summary in the panel.
            self.findings.iter().map(|f| f.severity.as_str()),
        )
    }

    fn detail(&self) -> Option<String> {
        if !self.available {
            return None;
        }
        Some(format!(
            "{}/{} recipes ready",
            self.ready_count, self.total_count
        ))
    }

    fn findings_count(&self) -> usize {
        // Count recipes whose target tool is missing: that is the actionable
        // readiness gap the operator cares about, surfaced as INFO findings.
        self.recipes.iter().filter(|r| r.status != "ready").count()
    }
}

/// Map a difficulty label to a (color, label) pair.
fn difficulty_style(difficulty: &str, p: Palette) -> (ratatui::style::Color, &str) {
    match difficulty {
        "Easy" => (p.ok, "Easy"),
        "Medium" => (p.warn, "Med"),
        "Hard" => (p.err, "Hard"),
        _ => (p.text_dim, "—"),
    }
}

fn entry_file_name(path: &str) -> String {
    std::path::Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_owned()
}

fn confirm_message(
    kind: UtKind,
    template: &crate::user_templates::UserTemplate,
    needs_sudo_note: bool,
    only_steps: &[String],
) -> String {
    match kind {
        UtKind::BootstrapApply => format!(
            "bootstrap missing macOS managers and apply '{}'? may request desktop authorization",
            template.id
        ),
        UtKind::Apply(mode) => {
            let verb = match mode {
                Mode::Apply => "apply",
                Mode::Resume => "resume",
                Mode::Heal => {
                    if only_steps.is_empty() {
                        "repair pinned executables and resume"
                    } else {
                        "repair selected step"
                    }
                }
            };
            let mut message = if only_steps.is_empty() {
                format!("{verb} template '{}'?", template.id)
            } else {
                format!("{verb} '{}' in template '{}'?", only_steps[0], template.id)
            };
            if template.workflow.steps.iter().any(|s| s.health.is_some()) {
                message.push_str(" checks commands");
            }
            if !template.sshd.is_empty() {
                message.push_str(" edits /etc/ssh/sshd_config (privileged)");
            }
            if !template.packages.is_empty() {
                message.push_str(" installs packages");
            }
            if !template.rules.is_empty() || !template.presets.is_empty() {
                message.push_str(" changes firewall");
            }
            if !template.files.is_empty() {
                message.push_str(" writes files");
            }
            if !template.services.is_empty() {
                message.push_str(" manages services");
            }
            if needs_sudo_note {
                message.push_str(" (needs sudo -n)");
            }
            message
        }
        UtKind::Rollback => format!(
            "roll back template '{}'? deletes its rules, undoes services; \
             packages stay installed",
            template.id
        ),
        UtKind::RollbackAndUninstall => {
            let count = template.packages.len();
            format!(
                "roll back template '{}' AND uninstall its {} package(s)? \
                 deletes its rules, undoes services, uninstalls the packages",
                template.id, count
            )
        }
    }
}

fn push_preview_lines(
    lines: &mut Vec<Line<'static>>,
    preview: &crate::user_templates::TemplatePreview,
    p: Palette,
) {
    for warning in &preview.warnings {
        lines.push(Line::from(Span::styled(
            format!("! {warning}"),
            Style::new().fg(p.warn),
        )));
    }
    for package in &preview.packages {
        let text = match &package.plan {
            Ok(summary) => format!("install {} — {summary}", package.name),
            Err(reason) => format!("install {} — REFUSED: {reason}", package.name),
        };
        lines.push(Line::from(Span::styled(
            truncate_str(&text, 110),
            Style::new().fg(p.text),
        )));
    }
    for rule in &preview.firewall {
        lines.push(Line::from(Span::styled(
            truncate_str(rule, 110),
            Style::new().fg(p.text),
        )));
    }
    for step in &preview.sshd {
        lines.push(Line::from(Span::styled(
            truncate_str(&format!("sshd: {step}"), 110),
            Style::new().fg(p.text),
        )));
    }
    for file in &preview.files {
        lines.push(Line::from(Span::styled(
            format!("write {} (skip if exists)", file.path),
            Style::new().fg(p.text),
        )));
    }
    for service in &preview.services {
        lines.push(Line::from(Span::styled(
            format!("service: {service}"),
            Style::new().fg(p.text),
        )));
    }
    for step in &preview.manual {
        lines.push(Line::from(Span::styled(
            format!("manual: {step}"),
            Style::new().fg(p.text_dim),
        )));
    }
}

fn can_bootstrap_managers(entry: &UserTemplateEntry) -> bool {
    !entry.blockers.is_empty()
        && entry
            .blockers
            .iter()
            .all(|b| b.starts_with("missing manager "))
}

fn workflow_lines(
    t: &crate::user_templates::UserTemplate,
    entry: &UserTemplateEntry,
    selected_step: Option<usize>,
    p: Palette,
) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for blocker in &entry.blockers {
        lines.push(Line::from(Span::styled(
            format!("Blocked: {blocker}"),
            Style::new().fg(p.err),
        )));
    }
    if let Some(note) = &entry.permission_note {
        lines.push(Line::from(Span::styled(
            format!("Permission: {note}"),
            Style::new().fg(p.warn),
        )));
    }
    if let Some(progress) = &entry.progress {
        for (idx, step) in t.workflow.steps.iter().enumerate() {
            let marker = if selected_step == Some(idx) {
                "▸ "
            } else {
                "  "
            };
            if let Some(report) = progress.steps.get(&step.key) {
                let version = report.version.as_deref().unwrap_or("unknown");
                lines.push(Line::from(format!(
                    "{marker}{}  {:?}  attempts {}  version {version}",
                    step.key, report.status, report.attempts
                )));
                let prev = progress
                    .history
                    .iter()
                    .rev()
                    .find(|event| {
                        event.key == step.key
                            && event.report.status
                                == crate::user_templates::workflow::Status::Complete
                            && event.report.version.is_some()
                            && event.report.version != report.version
                    })
                    .and_then(|event| event.report.version.as_deref());
                if let Some(hint) =
                    crate::user_templates::exec::recovery::repair_hint(report.status, prev)
                {
                    lines.push(Line::from(Span::styled(
                        format!("    {hint}"),
                        Style::new().fg(p.text_dim),
                    )));
                }
            } else {
                lines.push(Line::from(format!("{marker}{}  pending", step.key)));
            }
        }
    } else if let Some(step) = selected_step.and_then(|i| t.workflow.steps.get(i)) {
        lines.push(Line::from(Span::styled(
            format!("Selected step: {}", step.key),
            Style::new().fg(p.accent),
        )));
    }
    for step in &t.workflow.steps {
        if !step.needs.is_empty() {
            lines.push(Line::from(format!(
                "{} requires {}",
                step.key,
                step.needs.join(", ")
            )));
        }
        if let Some(check) = &step.health {
            lines.push(Line::from(format!(
                "{} check {:?} ({}s)",
                step.key,
                check.check,
                check.timeout.unwrap_or(3)
            )));
        }
    }
    lines
}

/// Confirm-modal width fitting the whole message on one line (the widget
/// renders a single message row and clips the rest); clamped so long ids
/// cannot exceed the pane. Modal clamps to the terminal at render time.
fn confirm_width(message: &str) -> u16 {
    let needed = u16::try_from(message.chars().count()).unwrap_or(u16::MAX);
    needed.saturating_add(4).clamp(44, 120)
}

/// Number of populated step groups on a template (for the list column).
fn count_step_groups(template: &crate::user_templates::UserTemplate) -> usize {
    usize::from(!template.packages.is_empty())
        + usize::from(!(template.rules.is_empty() && template.presets.is_empty()))
        + usize::from(!template.sshd.is_empty())
        + usize::from(!template.files.is_empty())
        + usize::from(!template.services.is_empty())
        + usize::from(!template.manual.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::screens::section_overview::SectionOverview;
    use crate::ui::theme::CHARM;
    use ratatui::{Terminal, backend::TestBackend};

    fn sample_recipes() -> Vec<RecipeEntry> {
        vec![
            RecipeEntry {
                name: "SSH Hardening".into(),
                category: "Hardening".into(),
                description: "Lock down sshd config".into(),
                status: "ready".into(),
                target_tool: "ssh".into(),
                difficulty: "Medium".into(),
            },
            RecipeEntry {
                name: "UFW Default-Deny Firewall".into(),
                category: "Network".into(),
                description: "Default-deny incoming".into(),
                status: "available".into(),
                target_tool: "ufw".into(),
                difficulty: "Easy".into(),
            },
            RecipeEntry {
                name: "fail2ban sshd jail".into(),
                category: "Hardening".into(),
                description: "Brute-force protection for sshd".into(),
                status: "ready".into(),
                target_tool: "fail2ban-client".into(),
                difficulty: "Easy".into(),
            },
            RecipeEntry {
                name: "Restic Backup".into(),
                category: "Backup".into(),
                description: "Encrypted incremental backups".into(),
                status: "available".into(),
                target_tool: "restic".into(),
                difficulty: "Medium".into(),
            },
        ]
    }

    fn sample_findings() -> Vec<FindingEntry> {
        // Ids mirror the templates catalogue convention
        // (`templates.missing.<id>`), dot-separated.
        vec![
            FindingEntry {
                id: "templates.missing.ufw".into(),
                severity: "info".into(),
                title: "UFW Default-Deny Firewall target tool not installed".into(),
                detail: String::new(),
                fix: Some("apt install ufw".into()),
            },
            FindingEntry {
                id: "templates.missing.restic".into(),
                severity: "info".into(),
                title: "Restic Backup target tool not installed".into(),
                detail: String::new(),
                fix: None,
            },
        ]
    }

    /// The `FindingEntry::id` doc-comment promises dot-separated ids in the
    /// `templates.missing.<id>` form. Pin that contract.
    #[test]
    fn finding_id_format_matches_templates_convention() {
        for f in sample_findings() {
            assert!(
                f.id.starts_with("templates.missing."),
                "id '{}' must start with 'templates.missing.'",
                f.id
            );
            assert!(f.id.contains('.'), "id '{}' must be dot-separated", f.id);
        }
    }

    /// Render a content area to a string (snapshot pattern from harden/fail2ban).
    fn render_to_string(content: &mut TemplatesContent, w: u16, h: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| content.view(f, f.area(), CHARM)).unwrap();
        terminal.backend().to_string()
    }

    #[test]
    fn new_is_unavailable_and_empty() {
        let c = TemplatesContent::new();
        assert!(!c.available);
        assert!(c.recipes.is_empty());
        assert_eq!(c.ready_count, 0);
        assert_eq!(c.total_count, 0);
        assert!(c.findings.is_empty());
        assert!(!c.has_modal());
    }

    #[test]
    fn default_matches_new() {
        let from_new = TemplatesContent::new();
        let from_default = TemplatesContent::default();
        assert_eq!(from_new.available, from_default.available);
        assert_eq!(from_new.total_count, from_default.total_count);
    }

    #[test]
    fn render_unavailable_when_not_available() {
        let mut c = TemplatesContent::new();
        let out = render_to_string(&mut c, 100, 24);
        assert!(out.contains("Recipes unavailable"), "degraded panel: {out}");
    }

    #[test]
    fn render_unavailable_at_degenerate_height_does_not_panic() {
        let mut c = TemplatesContent::new();
        c.set_unavailable_reason(Some("spawn_blocking panicked".into()));
        // 20x5: below the saturating_sub(3) threshold once the titled panel's
        // border/insets are accounted for. The render path wraps the reason,
        // so assert the leading token appears rather than the full string.
        let out = render_to_string(&mut c, 20, 5);
        assert!(
            out.contains("spawn_blocking"),
            "unavailable reason should surface: {out}"
        );
    }

    #[test]
    fn render_unavailable_skips_message_at_degenerate_inner_height() {
        let mut c = TemplatesContent::new();
        c.set_unavailable_reason(Some("spawn_blocking panicked".into()));
        // Area height 1 → border consumes the only row → inner.height == 0.
        let out_h1 = render_to_string(&mut c, 40, 1);
        assert!(
            !out_h1.contains("Recipes unavailable"),
            "inner.height == 0 must early-return: {out_h1}"
        );
        // Area height 2 → inner.height == 1, still below the `< 2` threshold.
        let out_h2 = render_to_string(&mut c, 40, 2);
        assert!(
            !out_h2.contains("Recipes unavailable"),
            "inner.height == 1 must early-return: {out_h2}"
        );
    }

    #[test]
    fn render_summary_with_ready_total() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.set_recipes(sample_recipes());
        let out = render_to_string(&mut c, 130, 30);
        assert!(out.contains("Readiness"), "summary header: {out}");
        assert!(out.contains("2/4"), "ready/total summary: {out}");
        assert!(out.contains("! partial"), "partial summary label: {out}");
    }

    #[test]
    fn render_recipe_cards_grouped_by_category() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.set_recipes(sample_recipes());
        let out = render_to_string(&mut c, 140, 36);
        // Category headers.
        assert!(out.contains("Hardening (2)"), "hardening group: {out}");
        assert!(out.contains("Network (1)"), "network group: {out}");
        assert!(out.contains("Backup (1)"), "backup group: {out}");
        // Recipe names + status glyphs.
        assert!(out.contains("SSH Hardening"), "ssh recipe name: {out}");
        assert!(
            out.contains("UFW Default-Deny Firewall"),
            "ufw recipe name: {out}"
        );
    }

    #[test]
    fn render_recipe_target_and_difficulty() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.set_recipes(sample_recipes());
        let out = render_to_string(&mut c, 140, 36);
        assert!(out.contains("fail2ban-client"), "target tool: {out}");
        assert!(out.contains("Easy"), "difficulty badge: {out}");
    }

    #[test]
    fn set_recipes_recomputes_counters() {
        let mut c = TemplatesContent::new();
        c.set_recipes(sample_recipes());
        assert_eq!(c.total_count, 4);
        assert_eq!(c.ready_count, 2);
        // Findings_count is derived from recipes whose target is missing.
        assert_eq!(c.findings_count(), 2);
    }

    #[test]
    fn scroll_down_consumed_and_returns_none() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        assert!(c.handle_key(KeyCode::Down).is_none());
        assert_eq!(c.scroll, 1);
    }

    #[test]
    fn scroll_up_at_zero_stays_zero() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.handle_key(KeyCode::Up);
        assert_eq!(c.scroll, 0);
    }

    #[test]
    fn page_down_advances_by_eight() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.handle_key(KeyCode::PageDown);
        assert_eq!(c.scroll, 8);
    }

    #[test]
    fn esc_returns_back_action() {
        let mut c = TemplatesContent::new();
        assert_eq!(c.handle_key(KeyCode::Esc), Some(Action::Back));
    }

    #[test]
    fn mouse_scroll_wheel_adjusts_scroll() {
        let mut c = TemplatesContent::new();
        let down = MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 0,
            row: 0,
            modifiers: crossterm::event::KeyModifiers::empty(),
        };
        c.handle_mouse(down);
        assert_eq!(c.scroll, 1);
    }

    #[test]
    fn tiny_terminal_does_not_panic() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.set_recipes(sample_recipes());
        c.set_findings(sample_findings());
        // 20x5: well below comfortable, must not panic.
        let _ = render_to_string(&mut c, 20, 5);
    }

    #[test]
    fn empty_states_render_without_panic() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        let out = render_to_string(&mut c, 100, 30);
        assert!(
            out.contains("no recipes in catalogue"),
            "empty recipes: {out}"
        );
    }

    #[test]
    fn section_overview_active_when_available() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.set_recipes(sample_recipes());
        assert!(c.available());
        assert_eq!(c.status_label(), "active");
        assert_eq!(
            c.detail().as_deref(),
            Some("2/4 recipes ready"),
            "detail: {:?}",
            c.detail()
        );
        assert_eq!(c.findings_count(), 2);
    }

    #[test]
    fn section_overview_offline_when_unavailable() {
        let c = TemplatesContent::new();
        assert!(!c.available());
        assert_eq!(c.status_label(), "offline");
        assert!(c.detail().is_none());
    }

    #[test]
    fn set_unavailable_reason_clears_when_available() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.set_unavailable_reason(Some("stale".into()));
        // Cleared because available is true.
        assert!(c.unavailable_reason.is_none());
    }

    // ── Confirm-modal targeting (F5 contract) ───────────────────────────────
    //
    // Apply/rollback confirms capture the TEMPLATE ID at modal-open: a
    // collector refresh replacing the list must not redirect the confirmed
    // action to whatever now sits at the selection index.

    fn ut_entry(id: &str) -> UserTemplateEntry {
        let text = format!(
            "template = \"1\"\nid = \"{id}\"\nname = \"n\"\n[[manual]]\ninstructions = \"x\"\n"
        );
        UserTemplateEntry {
            path: format!("{id}.toml"),
            result: crate::user_templates::parse_template(std::path::Path::new("t.toml"), &text),
            preview: None,
            preview_error: None,
            needs_live_ranges: false,
            blockers: Vec::new(),
            permission_note: None,
            progress: None,
        }
    }

    #[test]
    fn chrome_template_allows_keyboard_confirmation() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        let mut entry = ut_entry("google-chrome");
        entry.result = crate::user_templates::parse_template(
            std::path::Path::new("google-chrome.toml"),
            include_str!("../../../../../../docs/examples/google-chrome.toml"),
        );
        c.set_user_templates(vec![entry]);
        c.handle_key(KeyCode::Char('a'));
        let out = render_to_string(&mut c, 140, 30);
        assert!(out.contains("installs packages"));
        assert!(!out.contains("changes firewall"));
        c.handle_key(KeyCode::Right);
        assert!(c.confirm.is_some());
        c.handle_key(KeyCode::Enter);
        assert!(matches!(
            c.drain_write_ops().first(),
            Some(crate::write_ops::WriteOp::TemplateApply { .. })
        ));
    }

    #[test]
    fn template_apply_confirm_targets_id_captured_at_open() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        c.set_user_templates(vec![ut_entry("alpha"), ut_entry("beta")]);
        c.handle_key(KeyCode::Char('a'));
        assert!(c.confirm.is_some());

        // The collector refresh reverses the list under the open modal.
        c.set_user_templates(vec![ut_entry("beta"), ut_entry("alpha")]);

        c.handle_key(KeyCode::Char('y'));
        match c.drain_write_ops().first() {
            Some(crate::write_ops::WriteOp::TemplateApply { template, .. }) => {
                assert_eq!(template.id, "alpha");
            }
            other => panic!("expected the captured apply op, got {other:?}"),
        }
    }

    #[test]
    fn template_confirm_drops_when_template_vanished() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        c.set_user_templates(vec![ut_entry("alpha"), ut_entry("beta")]);
        c.handle_key(KeyCode::Char('r'));
        assert!(c.confirm.is_some());

        c.set_user_templates(vec![ut_entry("beta")]);

        c.handle_key(KeyCode::Char('y'));
        assert!(c.confirm.is_none());
        assert!(c.drain_write_ops().is_empty(), "no target, no op");
    }

    // ── [[sshd]] steps in the user-templates pane ───────────────────────────

    fn ut_entry_with_sshd(id: &str) -> UserTemplateEntry {
        let text = format!(
            "template = \"1\"\nid = \"{id}\"\nname = \"n\"\n[[sshd]]\ndirective = \"PasswordAuthentication\"\nvalue = \"no\"\n"
        );
        UserTemplateEntry {
            path: format!("{id}.toml"),
            result: crate::user_templates::parse_template(std::path::Path::new("t.toml"), &text),
            preview: None,
            preview_error: None,
            needs_live_ranges: false,
            blockers: Vec::new(),
            permission_note: None,
            progress: None,
        }
    }

    #[test]
    fn step_group_count_includes_sshd_steps() {
        let template = ut_entry_with_sshd("hardened").result.unwrap();
        assert_eq!(count_step_groups(&template), 1);
        assert_eq!(count_step_groups(&ut_entry("plain").result.unwrap()), 1);
    }

    #[test]
    fn apply_confirm_names_sshd_config_for_sshd_templates() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        c.set_user_templates(vec![ut_entry_with_sshd("hardened")]);
        c.handle_key(KeyCode::Char('a'));
        assert!(c.confirm.is_some());
        let out = render_to_string(&mut c, 140, 30);
        assert!(
            out.contains("edits /etc/ssh/sshd_config"),
            "the apply confirm must disclose the privileged sshd edit: {out}"
        );
    }

    #[test]
    fn user_detail_renders_sshd_preview_lines() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        let mut entry = ut_entry_with_sshd("hardened");
        entry.preview = Some(crate::user_templates::TemplatePreview {
            packages: Vec::new(),
            firewall: Vec::new(),
            sshd: vec!["set PasswordAuthentication = \"no\"".to_string()],
            files: Vec::new(),
            services: Vec::new(),
            manual: Vec::new(),
            warnings: Vec::new(),
        });
        c.set_user_templates(vec![entry]);
        c.handle_key(KeyCode::Enter);
        let out = render_to_string(&mut c, 100, 30);
        assert!(
            out.contains("sshd: set PasswordAuthentication = \"no\""),
            "detail must show the exact directive change: {out}"
        );
    }

    // ── rollback package uninstall (shift-R) ─────────────────────────────

    fn ut_entry_with_package(id: &str) -> UserTemplateEntry {
        let text = format!(
            "template = \"1\"\nid = \"{id}\"\nname = \"n\"\n[[packages]]\nname = \"hello-fake\"\nmethod = \"cargo\"\n"
        );
        UserTemplateEntry {
            path: format!("{id}.toml"),
            result: crate::user_templates::parse_template(std::path::Path::new("t.toml"), &text),
            preview: None,
            preview_error: None,
            needs_live_ranges: false,
            blockers: Vec::new(),
            permission_note: None,
            progress: None,
        }
    }

    #[test]
    fn rollback_confirm_states_packages_stay_installed() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        c.set_user_templates(vec![ut_entry_with_package("keep")]);
        c.handle_key(KeyCode::Char('r'));
        assert!(c.confirm.is_some());
        let out = render_to_string(&mut c, 140, 30);
        assert!(
            out.contains("packages stay installed"),
            "the plain rollback confirm must state the package fate: {out}"
        );
        c.handle_key(KeyCode::Char('y'));
        match c.drain_write_ops().first() {
            Some(crate::write_ops::WriteOp::TemplateRollback {
                template_id,
                uninstall_packages,
            }) => {
                assert_eq!(template_id, "keep");
                assert!(!uninstall_packages);
            }
            other => panic!("expected the plain rollback op, got {other:?}"),
        }
    }

    #[test]
    fn rollback_uninstall_confirm_discloses_packages_and_captures_id_at_open() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        c.set_user_templates(vec![
            ut_entry_with_package("keep"),
            ut_entry_with_package("beta"),
        ]);
        c.handle_key(KeyCode::Char('R'));
        assert!(c.confirm.is_some());
        let out = render_to_string(&mut c, 140, 30);
        assert!(
            out.contains("uninstall"),
            "the uninstall confirm must state packages will be removed: {out}"
        );

        // The collector refresh reverses the list under the open modal: the
        // confirmed op must still target the id captured at open (F5).
        c.set_user_templates(vec![
            ut_entry_with_package("beta"),
            ut_entry_with_package("keep"),
        ]);
        c.handle_key(KeyCode::Char('y'));
        match c.drain_write_ops().first() {
            Some(crate::write_ops::WriteOp::TemplateRollback {
                template_id,
                uninstall_packages,
            }) => {
                assert_eq!(template_id, "keep");
                assert!(uninstall_packages);
            }
            other => panic!("expected the uninstall rollback op, got {other:?}"),
        }
    }

    #[test]
    fn user_detail_advertises_the_uninstall_hotkey() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        let mut entry = ut_entry_with_package("keep");
        entry.preview = Some(crate::user_templates::TemplatePreview {
            packages: Vec::new(),
            firewall: Vec::new(),
            sshd: Vec::new(),
            files: Vec::new(),
            services: Vec::new(),
            manual: Vec::new(),
            warnings: Vec::new(),
        });
        c.set_user_templates(vec![entry]);
        c.handle_key(KeyCode::Enter);
        let out = render_to_string(&mut c, 120, 30);
        assert!(
            out.contains("R: rollback + uninstall packages"),
            "the detail footer must advertise shift-R: {out}"
        );
    }

    #[test]
    fn permission_note_renders_in_detail_and_gates_quick_apply() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        let mut entry = ut_entry_with_sshd("hardened");
        entry.permission_note = Some("privileged steps need noninteractive sudo access".into());
        entry.preview = Some(crate::user_templates::TemplatePreview {
            packages: Vec::new(),
            firewall: Vec::new(),
            sshd: Vec::new(),
            files: Vec::new(),
            services: Vec::new(),
            manual: Vec::new(),
            warnings: Vec::new(),
        });
        c.set_user_templates(vec![entry]);
        c.handle_key(KeyCode::Char('a'));
        assert!(c.confirm.is_none());
        assert!(c.ut_detail);
        let out = render_to_string(&mut c, 120, 30);
        assert!(out.contains("Permission: privileged steps need noninteractive sudo access"));
    }

    #[test]
    fn step_selection_targets_single_step_on_heal() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        let mut entry = ut_entry_with_package("demo");
        let template = entry.result.as_ref().unwrap();
        let key = template.workflow.steps[0].key.clone();
        let mut steps = std::collections::BTreeMap::new();
        steps.insert(
            key.clone(),
            crate::user_templates::workflow::Report {
                status: crate::user_templates::workflow::Status::Unhealthy,
                attempts: 2,
                time: 100,
                version: Some("1.1.0".into()),
            },
        );
        entry.progress = Some(crate::user_templates::workflow::Journal {
            revision: template.workflow.revision.clone(),
            steps,
            history: vec![crate::user_templates::workflow::Event {
                key: key.clone(),
                report: crate::user_templates::workflow::Report {
                    status: crate::user_templates::workflow::Status::Complete,
                    attempts: 1,
                    time: 90,
                    version: Some("1.0.0".into()),
                },
            }],
        });
        entry.preview = Some(crate::user_templates::TemplatePreview {
            packages: Vec::new(),
            firewall: Vec::new(),
            sshd: Vec::new(),
            files: Vec::new(),
            services: Vec::new(),
            manual: Vec::new(),
            warnings: Vec::new(),
        });
        c.set_user_templates(vec![entry]);
        c.handle_key(KeyCode::Enter);
        c.handle_key(KeyCode::Char('s'));
        let out = render_to_string(&mut c, 120, 30);
        assert!(out.contains("attempts 2"));
        assert!(out.contains("version 1.1.0"));
        assert!(out.contains("previous successful version 1.0.0"));
        c.handle_key(KeyCode::Char('H'));
        c.handle_key(KeyCode::Char('y'));
        match c.drain_write_ops().first() {
            Some(crate::write_ops::WriteOp::TemplateApply {
                mode: Mode::Heal,
                only_steps,
                ..
            }) => {
                assert_eq!(only_steps, &vec![key]);
            }
            other => panic!("expected targeted heal op, got {other:?}"),
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bootstrap_confirm_queues_bootstrap_apply_op_for_missing_managers() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.pane = TemplatesPane::UserTemplates;
        let mut entry = ut_entry_with_package("cargo-tool");
        entry.blockers = vec!["missing manager cargo on PATH".into()];
        entry.preview = Some(crate::user_templates::TemplatePreview {
            packages: Vec::new(),
            firewall: Vec::new(),
            sshd: Vec::new(),
            files: Vec::new(),
            services: Vec::new(),
            manual: Vec::new(),
            warnings: Vec::new(),
        });
        c.set_user_templates(vec![entry]);
        c.handle_key(KeyCode::Enter);
        let out = render_to_string(&mut c, 140, 30);
        assert!(out.contains("b: bootstrap + apply"));
        c.handle_key(KeyCode::Char('b'));
        assert!(c.confirm.is_some());
        c.handle_key(KeyCode::Char('y'));
        match c.drain_write_ops().first() {
            Some(crate::write_ops::WriteOp::TemplateBootstrapApply { template_id, .. }) => {
                assert_eq!(template_id, "cargo-tool");
            }
            other => panic!("expected bootstrap apply op, got {other:?}"),
        }
    }

    // ── Full-screen insta snapshots ─────────────────────────────────────────
    //
    // Pin the full rendered output at fixed terminal sizes, mirroring the
    // harden snapshot tests so a layout regression (column widths, category
    // grouping, status glyphs, difficulty badges, empty-state text) cannot
    // slip past the contains-assertions silently.

    #[test]
    fn templates_content_snapshot_140x36() {
        let mut c = TemplatesContent::new();
        c.set_available(true);
        c.set_recipes(sample_recipes());
        c.set_findings(sample_findings());
        let out = render_to_string(&mut c, 140, 36);
        insta::assert_snapshot!("templates_content_140x36", out);
    }

    #[test]
    fn templates_content_snapshot_unavailable_100x24() {
        let mut c = TemplatesContent::new();
        c.set_unavailable_reason(Some("templates data collection panicked: boom".into()));
        let out = render_to_string(&mut c, 100, 24);
        insta::assert_snapshot!("templates_content_unavailable_100x24", out);
    }
}
