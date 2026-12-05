//! UFW firewall management content area.
//!
//! Renders inside the dashboard's content region when
//! [`Section::Firewall`](crate::data::Section) is the active sidebar section.
//! The Status pane is read-only; `Tab` reaches the Managed pane (delete
//! managed rules) and the Presets pane (apply presets), both queued as
//! write ops.
//!
//! Layout (Status / Managed / Presets panes):
//! 1. Status panel: active badge, default policies, logging level, version.
//! 2. Rules table: parsed UFW rules (number, action, direction, raw text).
//! 3. Doctor findings: grouped by severity (Critical > Important > Warning > Info > Ok).

use crossterm::event::{KeyCode, MouseEvent, MouseEventKind};
use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::{Paragraph, Wrap},
};

use crate::action::Action;
use crate::ui::responsive::truncate_str;
use crate::ui::theme::Palette;
use crate::ui::widgets::render_titled_panel;

// ── Presentation types ──────────────────────────────────────────────────────

/// A single parsed UFW rule row.
#[derive(Clone, Debug)]
pub struct RuleEntry {
    /// Rule number from `ufw status numbered` (if available).
    pub number: Option<u32>,
    /// Action as a lowercase string: "allow" | "deny" | "reject" | "limit" | "(unknown)".
    pub action: String,
    /// Direction as a lowercase string: "in" | "out" | "routed" | "(unknown)".
    pub direction: String,
    /// Whether this is an IPv6 rule.
    pub ipv6: bool,
    /// Whether this is a route (forwarding) rule.
    pub is_route: bool,
    /// The rule comment, when one is set (`toride:`/`preset:` namespaces are
    /// managed rules the Firewall pane can delete).
    pub comment: Option<String>,
    /// The raw rule text (canonical UFW output).
    pub raw: String,
}

/// A single doctor finding.
#[derive(Clone, Debug)]
pub struct FindingEntry {
    /// Machine-readable colon-separated id (e.g. "bin:ufw:missing").
    pub id: String,
    /// Severity as a lowercase string: "ok" | "info" | "warning" | "important" | "critical".
    pub severity: String,
    /// Short human-readable title.
    pub title: String,
    /// Longer description (may be empty).
    pub detail: String,
    /// Suggested remediation, if any.
    pub fix: Option<String>,
}

// ── FirewallContent ─────────────────────────────────────────────────────────

/// Which pane the Firewall section shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallPane {
    /// Live status + rules (the original read-only view).
    Status,
    /// Managed rules (`toride:`/`preset:` comments) with delete.
    Managed,
    /// Preset apply, including the Cloudflare lockdown flows.
    Presets,
}

/// The firewall action awaiting confirmation. The delete target is the
/// captured comment (not a list position): a collector refresh between
/// opening the modal and confirming must not redirect the delete.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FwAction {
    /// Delete every rule whose comment contains this captured comment.
    DeleteManaged(String),
    /// Apply the preset at this position in the static presets list.
    ApplyPreset(usize),
}

/// One selectable entry in the Presets pane.
struct PresetOption {
    /// Display name.
    name: &'static str,
    /// One-line description.
    description: String,
    /// The built rules (empty for the live Cloudflare presets, which resolve
    /// their ranges at apply time).
    rules: Vec<ufw_kit::RuleSpec>,
    /// The live Cloudflare presets route through their dedicated op.
    cloudflare: Option<CloudflareKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloudflareKind {
    /// Port 22 scoped to Cloudflare ranges + admin CIDRs / tunnel claim.
    SshLockdown,
    /// 80/443 scoped to Cloudflare ranges.
    Proxy,
}

/// UFW firewall management content rendered inside the dashboard content area.
///
/// The Status pane stays read-only; `Tab` reaches the Managed pane (delete
/// managed rules) and the Presets pane (apply presets), both queued as
/// [`crate::write_ops::WriteOp`]s the app loop executes off the UI thread.
pub struct FirewallContent {
    /// Whether the UFW backend was reachable at all (binary present, status
    /// queryable). `false` means the section renders a degraded "unavailable"
    /// panel instead of live data.
    available: bool,
    /// Whether UFW is active (running).
    active: bool,
    /// Default incoming policy label (e.g. "deny").
    default_incoming: Option<String>,
    /// Default outgoing policy label (e.g. "allow").
    default_outgoing: Option<String>,
    /// Default routed policy label (e.g. "deny" / "reject"). `None` when routed
    /// is off: UFW verbose prints "disabled" but the parser maps it to `None`,
    /// so the panel surfaces "(unset)" rather than a string.
    default_routed: Option<String>,
    /// Current logging level label (e.g. "low").
    logging_level: Option<String>,
    /// Detected UFW version, if any.
    version: Option<String>,
    /// Parsed rules.
    rules: Vec<RuleEntry>,
    /// Doctor findings.
    findings: Vec<FindingEntry>,
    /// Human-readable reason the backend was unreachable, surfaced in the
    /// degraded panel. Populated only when a collection task panicked.
    unavailable_reason: Option<String>,
    /// Vertical scroll offset over the whole pane.
    scroll: usize,
    /// Which pane is showing.
    pane: FirewallPane,
    /// Selected row over the managed-rules list.
    mgmt_sel: usize,
    /// Selected row over the presets list.
    preset_sel: usize,
    /// Write ops queued by delete/apply, drained by the app loop.
    pending_ops: Vec<crate::write_ops::WriteOp>,
    /// Open confirm dialog and the action it would perform.
    confirm: Option<(crate::ui::widgets::ConfirmModal, FwAction)>,
    /// The Cloudflare SSH lockdown form (admin CIDRs + tunnel claim).
    cf_form: Option<crate::ui::widgets::FormModal>,
    /// The action behind the open Cloudflare form (always SSH lockdown).
    cf_form_kind: Option<CloudflareKind>,
}

impl Default for FirewallContent {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallContent {
    /// Create a new empty content area.
    #[must_use]
    pub fn new() -> Self {
        Self {
            available: false,
            active: false,
            default_incoming: None,
            default_outgoing: None,
            default_routed: None,
            logging_level: None,
            version: None,
            rules: Vec::new(),
            findings: Vec::new(),
            unavailable_reason: None,
            scroll: 0,
            pane: FirewallPane::Status,
            mgmt_sel: 0,
            preset_sel: 0,
            pending_ops: Vec::new(),
            confirm: None,
            cf_form: None,
            cf_form_kind: None,
        }
    }

    /// Whether the section has a modal open (confirm or Cloudflare form).
    #[must_use]
    pub fn has_modal(&self) -> bool {
        self.confirm.is_some() || self.cf_form.is_some()
    }

    // ── Data setters ─────────────────────────────────────────────────────────

    /// Replace status fields (drives the status panel).
    pub fn set_status(
        &mut self,
        active: bool,
        default_incoming: Option<String>,
        default_outgoing: Option<String>,
        default_routed: Option<String>,
        logging_level: Option<String>,
        version: Option<String>,
    ) {
        self.active = active;
        self.default_incoming = default_incoming;
        self.default_outgoing = default_outgoing;
        self.default_routed = default_routed;
        self.logging_level = logging_level;
        self.version = version;
    }

    /// Replace the rules list and clamp scroll.
    pub fn set_rules(&mut self, rules: Vec<RuleEntry>) {
        self.rules = rules;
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

    /// Whether UFW is active (running), surfaced as the sidebar badge for the
    /// Firewall section. `None` when the backend is unreachable
    /// (`available == false`) so the badge stays honestly empty.
    #[must_use]
    pub fn is_active(&self) -> Option<bool> {
        if self.available {
            Some(self.active)
        } else {
            None
        }
    }

    /// Set the human-readable reason the backend was unreachable. Cleared
    /// (`None`) whenever availability flips back to `true` so a stale panic
    /// message can't linger after recovery.
    pub fn set_unavailable_reason(&mut self, reason: Option<String>) {
        self.unavailable_reason = if self.available { None } else { reason };
    }

    /// Rules carrying a managed comment namespace (`toride:` or `preset:`).
    #[must_use]
    pub fn managed_rules(&self) -> Vec<(usize, &RuleEntry)> {
        self.rules
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.comment
                    .as_deref()
                    .is_some_and(|c| c.starts_with("toride:") || c.starts_with("preset:"))
            })
            .collect()
    }

    /// Drain the write ops queued by delete/apply.
    pub fn drain_write_ops(&mut self) -> Vec<crate::write_ops::WriteOp> {
        std::mem::take(&mut self.pending_ops)
    }

    /// Re-queue write ops ahead of anything still pending.
    pub fn queue_write_ops_front(&mut self, mut ops: Vec<crate::write_ops::WriteOp>) {
        ops.append(&mut self.pending_ops);
        self.pending_ops = ops;
    }

    /// The presets pane's selectable entries (static presets plus the two
    /// live Cloudflare flows).
    #[must_use]
    fn preset_options() -> Vec<PresetOption> {
        let mut options: Vec<PresetOption> = ufw_kit::presets::all_default_presets()
            .into_iter()
            .map(|preset| PresetOption {
                name: preset.name,
                description: preset.description,
                rules: preset.rules,
                cloudflare: None,
            })
            .collect();
        options.push(PresetOption {
            name: "Cloudflare SSH Lockdown (live ranges)",
            description: "Allow inbound SSH (22/tcp) ONLY from Cloudflare ranges plus \
                the admin CIDRs you enter (or an explicit tunnel claim). Reach SSH \
                through Cloudflare or an admin CIDR, or you will be locked out."
                .to_string(),
            rules: Vec::new(),
            cloudflare: Some(CloudflareKind::SshLockdown),
        });
        options.push(PresetOption {
            name: "Cloudflare Proxy (live ranges)",
            description: "Allow HTTP/HTTPS only from live Cloudflare ranges. The origin \
                must sit behind Cloudflare's proxy."
                .to_string(),
            rules: Vec::new(),
            cloudflare: Some(CloudflareKind::Proxy),
        });
        options
    }

    // ── Input ────────────────────────────────────────────────────────────────

    /// Handle a key press. Returns `Some(Action)` only for Esc → Back;
    /// everything else is consumed here.
    pub fn handle_key(&mut self, code: KeyCode) -> Option<Action> {
        use crate::ui::widgets::{ConfirmResult, FormResult};

        if self.cf_form.is_some() {
            if let Some(form) = self.cf_form.as_mut() {
                match form.handle_key(code) {
                    FormResult::Submitted => self.submit_cloudflare_form(),
                    FormResult::Cancelled => {
                        self.cf_form = None;
                        self.cf_form_kind = None;
                    }
                    FormResult::Pending => {}
                }
            }
            return None;
        }
        if let Some((modal, _)) = self.confirm.as_mut() {
            match modal.handle_key(code) {
                Some(ConfirmResult::Confirmed) => {
                    if let Some((_, action)) = self.confirm.take() {
                        self.run_fw_action(action);
                    }
                }
                Some(ConfirmResult::Cancelled) | None => self.confirm = None,
            }
            return None;
        }
        if code == KeyCode::Tab {
            self.pane = match self.pane {
                FirewallPane::Status => FirewallPane::Managed,
                FirewallPane::Managed => FirewallPane::Presets,
                FirewallPane::Presets => FirewallPane::Status,
            };
            return None;
        }
        match self.pane {
            FirewallPane::Status => self.handle_status_key(code),
            FirewallPane::Managed => self.handle_managed_key(code),
            FirewallPane::Presets => self.handle_presets_key(code),
        }
    }

    fn handle_status_key(&mut self, code: KeyCode) -> Option<Action> {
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

    fn handle_managed_key(&mut self, code: KeyCode) -> Option<Action> {
        let rows = self.managed_rules().len();
        match code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.mgmt_sel = (self.mgmt_sel + 1).min(rows.saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.mgmt_sel = self.mgmt_sel.saturating_sub(1);
            }
            KeyCode::Char('d') => {
                let comment = self
                    .managed_rules()
                    .into_iter()
                    .nth(self.mgmt_sel)
                    .and_then(|(_, rule)| rule.comment.clone());
                if let Some(comment) = comment {
                    let modal = crate::ui::widgets::ConfirmModal::new(
                        "delete this managed rule? (removes every rule sharing its comment)",
                    );
                    self.confirm = Some((modal, FwAction::DeleteManaged(comment)));
                }
            }
            KeyCode::Esc => return Some(Action::Back),
            _ => {}
        }
        None
    }

    fn handle_presets_key(&mut self, code: KeyCode) -> Option<Action> {
        let rows = Self::preset_options().len();
        match code {
            KeyCode::Down | KeyCode::Char('j') => {
                self.preset_sel = (self.preset_sel + 1).min(rows.saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.preset_sel = self.preset_sel.saturating_sub(1);
            }
            KeyCode::Char('a') => {
                if rows > 0 {
                    self.open_apply(self.preset_sel);
                }
            }
            KeyCode::Esc => return Some(Action::Back),
            _ => {}
        }
        None
    }

    fn open_apply(&mut self, idx: usize) {
        let options = Self::preset_options();
        let Some(option) = options.get(idx) else {
            return;
        };
        match option.cloudflare {
            Some(CloudflareKind::SshLockdown) => {
                self.cf_form = Some(
                    crate::ui::widgets::FormModal::new(56)
                        .text_field(
                            crate::ui::widgets::TextInput::new("admin CIDRs (comma-separated)", 34)
                                .placeholder("203.0.113.7/32, 198.51.100.0/24"),
                        )
                        .select_field(crate::ui::widgets::Dropdown::new(
                            "SSH arrives via Cloudflare?",
                            vec!["no", "yes"],
                            12,
                        )),
                );
                self.cf_form_kind = Some(CloudflareKind::SshLockdown);
            }
            Some(CloudflareKind::Proxy) => {
                let modal = crate::ui::widgets::ConfirmModal::new(format!(
                    "apply '{}'? fetches live Cloudflare ranges and ensures its rules",
                    option.name
                ));
                self.confirm = Some((modal, FwAction::ApplyPreset(idx)));
            }
            None => {
                let modal = crate::ui::widgets::ConfirmModal::new(format!(
                    "apply preset '{}'? ({} rule(s) ensured, backup taken first)",
                    option.name,
                    option.rules.len()
                ));
                self.confirm = Some((modal, FwAction::ApplyPreset(idx)));
            }
        }
    }

    /// Validate and submit the Cloudflare SSH lockdown form. Invalid input
    /// keeps the form open with the error inline on the CIDR field; only a
    /// valid submission closes it and queues the op.
    fn submit_cloudflare_form(&mut self) {
        let Some(form) = self.cf_form.as_mut() else {
            return;
        };
        // Field 0 is the CIDR text field; the tunnel claim is select field 1.
        let tunnel = form.select_value(1).is_some_and(|value| value == "yes");

        let mut admin = Vec::new();
        let mut invalid = Vec::new();
        if let Some(raw) = form.text_value(0) {
            for token in raw.split([',', ' ']).filter(|t| !t.trim().is_empty()) {
                match token.parse::<ipnet::IpNet>() {
                    Ok(net) => admin.push(net),
                    Err(_) => invalid.push(token.to_string()),
                }
            }
        }
        if !invalid.is_empty() {
            form.set_field_error(
                0,
                &format!(
                    "not a CIDR: {} (use e.g. 203.0.113.7/32)",
                    invalid.join(", ")
                ),
            );
            return;
        }
        if admin.is_empty() && !tunnel {
            form.set_field_error(
                0,
                "an SSH lockdown without admin CIDRs locks you out; add CIDRs \
                 or claim the tunnel",
            );
            return;
        }
        self.cf_form.take();
        self.cf_form_kind = None;
        self.pending_ops
            .push(crate::write_ops::WriteOp::CloudflareSsh {
                admin,
                include_proxy: false,
                label: "Cloudflare SSH lockdown".to_string(),
            });
    }

    fn run_fw_action(&mut self, action: FwAction) {
        match action {
            FwAction::DeleteManaged(comment) => {
                self.pending_ops
                    .push(crate::write_ops::WriteOp::FirewallDeleteRules {
                        comments: vec![comment],
                        label: "delete managed rule".to_string(),
                    });
            }
            FwAction::ApplyPreset(idx) => {
                let options = Self::preset_options();
                let Some(option) = options.get(idx) else {
                    return;
                };
                match option.cloudflare {
                    Some(CloudflareKind::SshLockdown) => {}
                    Some(CloudflareKind::Proxy) => {
                        self.pending_ops
                            .push(crate::write_ops::WriteOp::CloudflareProxy {
                                label: "Cloudflare proxy".to_string(),
                            });
                    }
                    None => {
                        let rules = option
                            .rules
                            .iter()
                            .map(|spec| (spec.comment.clone().unwrap_or_default(), spec.clone()))
                            .collect();
                        self.pending_ops
                            .push(crate::write_ops::WriteOp::FirewallRules {
                                rules,
                                wipe_prefixes: Vec::new(),
                                label: option.name.to_string(),
                            });
                    }
                }
            }
        }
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
        reason = "API symmetry with other scrollable panes"
    )]
    fn clamp_scroll(&mut self) {
        // No-op body: scroll is clamped against visible rows during render.
        // Kept for API symmetry with SSH / fail2ban tabs (which clamp on set).
    }

    // ── Rendering ───────────────────────────────────────────────────────────

    /// Render the full firewall content area.
    pub fn view(&mut self, frame: &mut Frame, area: Rect, p: Palette) {
        if !self.available {
            self.render_unavailable(frame, area, p);
            return;
        }

        match self.pane {
            FirewallPane::Status => self.view_status(frame, area, p),
            FirewallPane::Managed => self.view_managed(frame, area, p),
            FirewallPane::Presets => self.view_presets(frame, area, p),
        }
    }

    fn view_status(&mut self, frame: &mut Frame, area: Rect, p: Palette) {
        let inner = render_titled_panel(
            frame,
            area,
            p,
            &format!(
                " UFW · {} rule(s) · {} finding(s) · tab: manage ",
                self.rules.len(),
                self.findings.len(),
            ),
            p.accent,
            true,
        );

        if inner.height == 0 {
            return;
        }

        // Build the full content as a Vec<Line> then render only the visible
        // window (mirrors the SSH / fail2ban tabs' manual-scroll approach).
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

    fn view_managed(&mut self, frame: &mut Frame, area: Rect, p: Palette) {
        let managed = self.managed_rules();
        let inner = render_titled_panel(
            frame,
            area,
            p,
            &format!(" UFW MANAGED RULES · {} · tab: presets ", managed.len()),
            p.accent,
            true,
        );
        if inner.height == 0 {
            return;
        }

        let mut lines = vec![Line::from(Span::styled(
            "d: delete selected rule set",
            Style::new().fg(p.text_muted),
        ))];
        if managed.is_empty() {
            lines.push(Line::from(Span::styled(
                "  no managed rules — templates and presets stamp toride:/preset: comments",
                Style::new().fg(p.text_dim),
            )));
        }
        for (idx, (_, rule)) in managed.iter().enumerate() {
            let selected = idx == self.mgmt_sel;
            let prefix = if selected { "▸ " } else { "  " };
            lines.push(Line::from(vec![
                Span::styled(prefix.to_string(), Style::new().fg(p.accent)),
                Span::styled(
                    format!(
                        "{:<28}",
                        truncate_str(rule.comment.as_deref().unwrap_or("?"), 28)
                    ),
                    Style::new().fg(p.text).add_modifier(if selected {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    }),
                ),
                Span::styled(
                    truncate_str(&rule.raw, (inner.width as usize).saturating_sub(32)),
                    Style::new().fg(p.text_dim),
                ),
            ]));
        }

        let visible = inner.height as usize;
        let max_scroll = lines.len().saturating_sub(visible);
        self.clamp_scroll_to(max_scroll);
        let start = self.scroll.min(max_scroll);
        for (row, line) in lines.iter().skip(start).take(visible).enumerate() {
            let y = inner.y + u16::try_from(row).unwrap_or(u16::MAX);
            if y >= inner.bottom() {
                break;
            }
            frame.render_widget(
                Paragraph::new(line.clone()),
                Rect::new(inner.x, y, inner.width, 1),
            );
        }

        if let Some((modal, _)) = self.confirm.as_mut() {
            modal.render(frame, p, "Confirm");
        }
    }

    fn view_presets(&mut self, frame: &mut Frame, area: Rect, p: Palette) {
        let options = Self::preset_options();
        let inner = render_titled_panel(
            frame,
            area,
            p,
            " UFW PRESETS · a: apply · tab: status ",
            p.accent,
            true,
        );
        if inner.height == 0 {
            return;
        }

        let mut lines = vec![Line::from(Span::styled(
            "a: apply (backup + idempotent ensure)",
            Style::new().fg(p.text_muted),
        ))];
        for (idx, option) in options.iter().enumerate() {
            let selected = idx == self.preset_sel;
            let prefix = if selected { "▸ " } else { "  " };
            let name_color = if option.cloudflare.is_some() {
                p.info
            } else {
                p.text
            };
            lines.push(Line::from(vec![
                Span::styled(prefix.to_string(), Style::new().fg(p.accent)),
                Span::styled(
                    format!("{:<40}", truncate_str(option.name, 40)),
                    Style::new().fg(name_color).add_modifier(if selected {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    }),
                ),
            ]));
            if selected {
                lines.push(Line::from(Span::styled(
                    format!(
                        "    {}",
                        truncate_str(
                            &option.description,
                            (inner.width as usize).saturating_sub(6)
                        )
                    ),
                    Style::new().fg(p.text_dim),
                )));
            }
        }

        let visible = inner.height as usize;
        let max_scroll = lines.len().saturating_sub(visible);
        self.clamp_scroll_to(max_scroll);
        let start = self.scroll.min(max_scroll);
        for (row, line) in lines.iter().skip(start).take(visible).enumerate() {
            let y = inner.y + u16::try_from(row).unwrap_or(u16::MAX);
            if y >= inner.bottom() {
                break;
            }
            frame.render_widget(
                Paragraph::new(line.clone()),
                Rect::new(inner.x, y, inner.width, 1),
            );
        }

        if let Some((modal, _)) = self.confirm.as_mut() {
            modal.render(frame, p, "Confirm");
        }
        if let Some(form) = self.cf_form.as_mut() {
            // Sized from the form (worst case: an error row per field) so a
            // validation error never clips the fields or buttons.
            form.render_in_modal(
                frame,
                p,
                "Cloudflare SSH lockdown",
                64,
                form.max_height().saturating_add(2),
            );
        }
    }

    /// Render the degraded state when UFW is unavailable on this host.
    ///
    /// `available == false` is only ever set when a collection task returned an
    /// empty bundle, which today happens when the `spawn_blocking` task PANICS
    /// (`JoinError`) or when `Ufw::system()` construction failed entirely (the
    /// spawn returned `Err`). A missing `ufw` binary instead surfaces as a
    /// Critical doctor finding, which keeps `available == true` so the operator
    /// sees the findings panel. The reason string is surfaced here so the
    /// operator can see what actually went wrong; when no reason is known we
    /// fall back to a generic, accurate message.
    fn render_unavailable(&self, frame: &mut Frame, area: Rect, p: Palette) {
        let inner = render_titled_panel(frame, area, p, " UFW ", p.text_dim, false);
        // Mirror the available-path guard in `view()`: on a degenerate panel
        // (border + insets → inner.height == 0, or a 1-row inner area), the
        // centering math below would paint on/outside the panel border. Bail
        // out before computing y-offsets so the unavailable branch is symmetric
        // with the available branch's early return.
        if inner.height < 2 {
            return;
        }
        let msg = Line::from(vec![
            Span::styled("✦ ", Style::new().fg(p.warn)),
            Span::styled(
                "UFW unavailable",
                Style::new().fg(p.text).add_modifier(Modifier::BOLD),
            ),
        ]);
        // Prefer the panic/construction reason from the bundle; otherwise a
        // generic message accurate for both the panic case and the pre-first-poll state.
        let detail_text = self
            .unavailable_reason
            .clone()
            .unwrap_or_else(|| "UFW data could not be collected on this host".to_string());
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

    /// Build the complete content as a flat list of lines (status, rules,
    /// findings). Scrolling operates over this list. `inner_width` is the
    /// post-layout pane width, threaded in so the rules row can scale its raw
    /// text truncation to the viewport instead of a fixed 50-column cap.
    fn build_lines(&self, p: Palette, inner_width: u16) -> Vec<Line<'static>> {
        let mut lines: Vec<Line<'static>> = Vec::new();

        self.push_status_lines(&mut lines, p);
        lines.push(Line::raw(""));
        self.push_rules_lines(&mut lines, p, inner_width);
        lines.push(Line::raw(""));
        self.push_findings_lines(&mut lines, p);

        lines
    }

    fn push_status_lines(&self, lines: &mut Vec<Line<'static>>, p: Palette) {
        lines.push(Line::from(Span::styled(
            "Status",
            Style::new().fg(p.accent).add_modifier(Modifier::BOLD),
        )));

        // Active badge.
        let (active_label, active_color) = if self.active {
            ("● active", p.ok)
        } else {
            ("○ inactive", p.err)
        };
        lines.push(Line::from(vec![
            Span::styled("  state    ", Style::new().fg(p.text_muted)),
            Span::styled(active_label, Style::new().fg(active_color)),
        ]));

        // Default policies.
        lines.push(Line::from(vec![
            Span::styled("  in       ", Style::new().fg(p.text_muted)),
            Span::styled(
                self.default_incoming
                    .clone()
                    .unwrap_or_else(|| "(unset)".into()),
                Style::new().fg(p.text),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("  out      ", Style::new().fg(p.text_muted)),
            Span::styled(
                self.default_outgoing
                    .clone()
                    .unwrap_or_else(|| "(unset)".into()),
                Style::new().fg(p.text),
            ),
        ]));
        lines.push(Line::from(vec![
            Span::styled("  routed   ", Style::new().fg(p.text_muted)),
            Span::styled(
                self.default_routed
                    .clone()
                    .unwrap_or_else(|| "(unset)".into()),
                Style::new().fg(p.text),
            ),
        ]));

        // Logging level.
        lines.push(Line::from(vec![
            Span::styled("  logging  ", Style::new().fg(p.text_muted)),
            Span::styled(
                self.logging_level
                    .clone()
                    .unwrap_or_else(|| "(unset)".into()),
                Style::new().fg(p.text),
            ),
        ]));

        // Version.
        let version = self.version.clone().unwrap_or_else(|| "(unknown)".into());
        lines.push(Line::from(vec![
            Span::styled("  version  ", Style::new().fg(p.text_muted)),
            Span::styled(version, Style::new().fg(p.text)),
        ]));
    }

    fn push_rules_lines(&self, lines: &mut Vec<Line<'static>>, p: Palette, inner_width: u16) {
        // Fixed-width prefix for every rule row:
        //   "  " (2) + num(6) + action(6) + " "(1) + dir(3) + " "(1) = 19 cols.
        // The raw column fills the remainder, scaled to the viewport so wider
        // terminals reveal more of the raw text and narrower ones clip less
        // abruptly. Falls back to a 50-col cap when the pane is degenerate or
        // narrower than the prefix (saturating, never panics).
        const PREFIX_WIDTH: usize = 19;
        const FALLBACK_RAW: usize = 50;
        let header = format!("Rules ({})", self.rules.len());
        lines.push(Line::from(Span::styled(
            header,
            Style::new().fg(p.accent).add_modifier(Modifier::BOLD),
        )));

        if self.rules.is_empty() {
            lines.push(Line::from(Span::styled(
                "  no rules configured",
                Style::new().fg(p.text_dim),
            )));
            return;
        }

        let raw_max = if inner_width as usize >= PREFIX_WIDTH {
            let scaled = inner_width as usize - PREFIX_WIDTH;
            if scaled >= 1 { scaled } else { FALLBACK_RAW }
        } else {
            FALLBACK_RAW
        };

        for rule in &self.rules {
            let action_color = match rule.action.as_str() {
                "allow" => p.ok,
                "deny" | "reject" => p.err,
                "limit" => p.warn,
                _ => p.text_dim,
            };
            let num = rule.number.map(|n| format!("[{n}] ")).unwrap_or_default();
            let num = truncate_str(&num, 6);
            let action = format!("{:<6}", rule.action);
            let dir = format!("{:<3}", rule.direction);
            let raw = truncate_str(&rule.raw, raw_max);
            lines.push(Line::from(vec![
                Span::styled(format!("  {num}"), Style::new().fg(p.text_dim)),
                Span::styled(
                    action,
                    Style::new().fg(action_color).add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!(" {dir} "), Style::new().fg(p.text_muted)),
                Span::styled(raw, Style::new().fg(p.text)),
            ]));
        }
    }

    fn push_findings_lines(&self, lines: &mut Vec<Line<'static>>, p: Palette) {
        // Group by severity: Critical > Important > Warning > Info > Ok.
        const ORDER: &[&str] = &["critical", "important", "warning", "info", "ok"];
        crate::ui::screens::findings::push_findings_grouped(
            lines,
            p,
            &self.findings,
            ORDER,
            crate::ui::screens::findings::severity_style_with_important_err,
            crate::ui::screens::findings::FindingWidths::TITLE_60,
        );
    }
}

impl crate::ui::screens::section_overview::SectionOverview for FirewallContent {
    fn available(&self) -> bool {
        self.available
    }

    fn status_label(&self) -> &'static str {
        crate::ui::screens::section_overview::status_label_for(
            self.available,
            self.findings.iter().map(|f| f.severity.as_str()),
        )
    }

    fn detail(&self) -> Option<String> {
        if !self.available {
            return None;
        }
        Some(format!(
            "{} · {} rule(s)",
            if self.active { "active" } else { "inactive" },
            self.rules.len()
        ))
    }

    fn findings_count(&self) -> usize {
        self.findings.len()
    }
}

impl crate::ui::screens::findings::Finding for FindingEntry {
    fn severity(&self) -> &str {
        &self.severity
    }
    fn title(&self) -> &str {
        &self.title
    }
    fn detail(&self) -> Option<&str> {
        Some(&self.detail)
    }
    fn fix(&self) -> Option<&str> {
        self.fix.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::theme::CHARM;
    use ratatui::{Terminal, backend::TestBackend};

    fn sample_rules() -> Vec<RuleEntry> {
        vec![
            RuleEntry {
                number: Some(1),
                action: "allow".into(),
                direction: "in".into(),
                ipv6: false,
                is_route: false,
                comment: Some("toride:tpl:web-base:0".into()),
                raw: "22/tcp ALLOW IN Anywhere".into(),
            },
            RuleEntry {
                number: Some(2),
                action: "deny".into(),
                direction: "out".into(),
                ipv6: true,
                is_route: false,
                comment: None,
                raw: "53/udp DENY OUT Anywhere (v6)".into(),
            },
        ]
    }

    fn sample_findings() -> Vec<FindingEntry> {
        // Ids mirror the real ufw-kit backend (`crates/ufw-kit/src/doctor.rs`):
        // colon-separated, `bin:<tool>:<state>`. Keep these in sync so the
        // doc-comment contract on `FindingEntry::id` is exercised by fixtures.
        vec![
            FindingEntry {
                id: "bin:ufw:exists".into(),
                severity: "ok".into(),
                title: "UFW binary found".into(),
                detail: "The ufw binary is available on this system.".into(),
                fix: None,
            },
            FindingEntry {
                id: "bin:ufw:version-fail".into(),
                severity: "warning".into(),
                title: "Could not read UFW version".into(),
                detail: String::new(),
                fix: Some("Install ufw: sudo apt install ufw".into()),
            },
        ]
    }

    /// The `FindingEntry::id` doc-comment promises colon-separated ids that
    /// mirror the ufw-kit backend (`crates/ufw-kit/src/doctor.rs`). Pin that
    /// contract so a future edit that reverts to dot-separated ids (or drifts
    /// the fixture away from production data) fails loudly.
    #[test]
    fn finding_id_format_matches_ufw_kit_backend() {
        // Must be colon-separated, three fields: `<scope>:<tool>:<state>`.
        for f in sample_findings() {
            let parts: Vec<&str> = f.id.split(':').collect();
            assert_eq!(
                parts.len(),
                3,
                "id '{}' must be colon-separated with exactly 3 fields (got {})",
                f.id,
                parts.len()
            );
            assert!(
                !f.id.contains('.'),
                "id '{}' must NOT be dot-separated (backend emits colons)",
                f.id
            );
        }
        // Spot-check the exact real-backend ids are present in the fixture so a
        // silent rename in `doctor.rs` surfaces here too.
        let findings = sample_findings();
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(
            ids.contains(&"bin:ufw:exists"),
            "missing bin:ufw:exists: {ids:?}"
        );
        assert!(
            ids.contains(&"bin:ufw:version-fail"),
            "missing bin:ufw:version-fail: {ids:?}"
        );
    }

    /// Render a content area to a string (snapshot pattern from ssh `keys_tab.rs`).
    fn render_to_string(content: &mut FirewallContent, w: u16, h: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| content.view(f, f.area(), CHARM)).unwrap();
        terminal.backend().to_string()
    }

    #[test]
    fn new_is_unavailable_and_empty() {
        let c = FirewallContent::new();
        assert!(!c.available);
        assert!(c.rules.is_empty());
        assert!(c.findings.is_empty());
        assert!(!c.has_modal());
    }

    #[test]
    fn default_matches_new() {
        let from_new = FirewallContent::new();
        let from_default = FirewallContent::default();
        assert_eq!(from_new.available, from_default.available);
    }

    #[test]
    fn render_unavailable_when_not_available() {
        let mut c = FirewallContent::new();
        let out = render_to_string(&mut c, 100, 24);
        assert!(out.contains("UFW unavailable"), "degraded panel: {out}");
    }

    /// Lock the degraded-path centering arithmetic
    /// (`inner.height.saturating_sub(3) / 2`) against degenerate terminal
    /// heights. The arithmetic is saturating and will not panic, but it was
    /// previously only exercised at 100x24: this mirrors
    /// `tiny_terminal_does_not_panic` for the `available = false` branch,
    /// guarding the unavailable panel at heights 0/1/2 where the centering
    /// math underflows. Also confirms an `unavailable_reason` is surfaced.
    #[test]
    fn render_unavailable_at_degenerate_height_does_not_panic() {
        let mut c = FirewallContent::new();
        c.set_unavailable_reason(Some("spawn_blocking panicked".into()));
        // 20x5: below the saturating_sub(3) threshold for heights 0/1/2 once
        // the titled panel's border/insets are accounted for. The render path
        // wraps the reason within the panel (`Wrap { trim: false }`), so on a
        // 20-col terminal a long reason wraps across rows: assert the leading
        // token appears rather than the full (possibly-wrapped) string.
        let out = render_to_string(&mut c, 20, 5);
        assert!(
            out.contains("spawn_blocking"),
            "unavailable reason should surface: {out}"
        );
    }

    /// Pin the no-overflow property of `render_unavailable` at area heights
    /// 1 and 2: where `render_titled_panel`'s border + insets collapse
    /// `inner.height` to 0 or 1. Before the `inner.height < 2` guard was
    /// added, the centering math (`inner.y + saturating_sub(3)/2`) would
    /// compute y-offsets that landed on or below the bottom border row,
    /// letting the message Paragraphs paint outside the panel (an asymmetry
    /// with `view()`, which early-returns on `inner.height == 0`). With the
    /// guard, the unavailable branch must early-return identically and emit
    /// neither the "UFW unavailable" header nor the reason detail.
    #[test]
    fn render_unavailable_skips_message_at_degenerate_inner_height() {
        let mut c = FirewallContent::new();
        c.set_unavailable_reason(Some("spawn_blocking panicked".into()));

        // Area height 1 → border consumes the only row → inner.height == 0.
        let out_h1 = render_to_string(&mut c, 40, 1);
        assert!(
            !out_h1.contains("UFW unavailable"),
            "inner.height == 0 must early-return before painting the header: {out_h1}"
        );
        assert!(
            !out_h1.contains("spawn_blocking"),
            "inner.height == 0 must early-return before painting the reason: {out_h1}"
        );

        // Area height 2 → one border row + one inner row → inner.height == 1.
        // Still below the `< 2` threshold, so the message must be skipped.
        let out_h2 = render_to_string(&mut c, 40, 2);
        assert!(
            !out_h2.contains("UFW unavailable"),
            "inner.height == 1 must early-return (cannot fit msg + detail): {out_h2}"
        );
        assert!(
            !out_h2.contains("spawn_blocking"),
            "inner.height == 1 must early-return before painting the reason: {out_h2}"
        );
    }

    #[test]
    fn render_status_panel() {
        // Realistic values only: the convert layer's `policy_to_string`
        // yields "allow"/"deny"/"reject" (never "disabled"). Routed-off maps
        // to `None`, surfaced as "(unset)": see that case below.
        let mut c = FirewallContent::new();
        c.set_available(true);
        c.set_status(
            true,
            Some("deny".into()),
            Some("allow".into()),
            Some("reject".into()),
            Some("low".into()),
            Some("ufw 0.36.1".into()),
        );
        let out = render_to_string(&mut c, 100, 30);
        assert!(out.contains("active"), "active badge: {out}");
        assert!(out.contains("deny"), "incoming policy: {out}");
        assert!(out.contains("allow"), "outgoing policy: {out}");
        assert!(out.contains("reject"), "routed policy: {out}");
        assert!(out.contains("low"), "logging level: {out}");
        assert!(out.contains("ufw 0.36.1"), "version: {out}");
    }

    #[test]
    fn render_status_panel_routed_off_surfaces_unset() {
        // Edge case: routed-off. UFW verbose prints "disabled" for this state,
        // but the convert layer maps it to `None` (default_routed is parsed as
        // Option<Policy>). The panel must therefore surface "(unset)" rather
        // than the misleading "disabled" string the backend never emits.
        let mut c = FirewallContent::new();
        c.set_available(true);
        c.set_status(
            true,
            Some("deny".into()),
            Some("allow".into()),
            None,
            Some("low".into()),
            Some("ufw 0.36.1".into()),
        );
        let out = render_to_string(&mut c, 100, 30);
        assert!(
            out.contains("(unset)"),
            "routed-off should surface '(unset)', not 'disabled': {out}"
        );
        assert!(
            !out.contains("disabled"),
            "routed-off must NOT surface 'disabled' (parser never emits it): {out}"
        );
    }

    #[test]
    fn render_rules_table() {
        let mut c = FirewallContent::new();
        c.set_available(true);
        c.set_rules(sample_rules());
        let out = render_to_string(&mut c, 110, 36);
        assert!(out.contains("22/tcp"), "rule raw text: {out}");
        assert!(out.contains("53/udp"), "second rule raw: {out}");
    }

    #[test]
    fn render_findings_grouped_by_severity() {
        let mut c = FirewallContent::new();
        c.set_available(true);
        c.set_findings(sample_findings());
        let out = render_to_string(&mut c, 110, 40);
        assert!(out.contains("WARNING"), "severity group header: {out}");
        assert!(
            out.contains("Could not read UFW version"),
            "finding title: {out}"
        );
        assert!(out.contains("Install ufw"), "fix hint: {out}");
    }

    #[test]
    fn scroll_down_consumed_and_returns_none() {
        let mut c = FirewallContent::new();
        c.set_available(true);
        assert!(c.handle_key(KeyCode::Down).is_none());
        assert_eq!(c.scroll, 1);
    }

    #[test]
    fn scroll_up_at_zero_stays_zero() {
        let mut c = FirewallContent::new();
        c.set_available(true);
        c.handle_key(KeyCode::Up);
        assert_eq!(c.scroll, 0);
    }

    #[test]
    fn esc_returns_back_action() {
        let mut c = FirewallContent::new();
        assert_eq!(c.handle_key(KeyCode::Esc), Some(Action::Back));
    }

    #[test]
    fn mouse_scroll_wheel_adjusts_scroll() {
        let mut c = FirewallContent::new();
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
        let mut c = FirewallContent::new();
        c.set_available(true);
        c.set_rules(sample_rules());
        c.set_findings(sample_findings());
        // 20x5: well below comfortable, must not panic.
        let _ = render_to_string(&mut c, 20, 5);
    }

    #[test]
    fn set_findings_replaces_and_keeps_scroll_finite() {
        let mut c = FirewallContent::new();
        c.scroll = 1_000_000;
        c.set_findings(sample_findings());
        // After a render the scroll is clamped to the visible window.
        let _ = render_to_string(&mut c, 100, 30);
        // scroll may still be large (no rows to show against) but must not
        // overflow; the important property is the render did not panic.
    }

    #[test]
    fn empty_states_render_without_panic() {
        let mut c = FirewallContent::new();
        c.set_available(true);
        let out = render_to_string(&mut c, 100, 30);
        assert!(out.contains("no rules configured"), "empty rules: {out}");
        assert!(out.contains("no findings"), "empty findings: {out}");
    }

    // ── Cloudflare form validation (F4 contract) ────────────────────────────
    //
    // Invalid submissions must stay visible: the form stays open with the
    // error inline on the CIDR field, and no op is queued.

    fn cf_form_fixture(admin: &str, tunnel_yes: bool) -> crate::ui::widgets::FormModal {
        crate::ui::widgets::FormModal::new(56)
            .text_field(
                crate::ui::widgets::TextInput::new("admin CIDRs (comma-separated)", 34)
                    .value(admin),
            )
            .select_field(
                crate::ui::widgets::Dropdown::new(
                    "SSH arrives via Cloudflare?",
                    vec!["no", "yes"],
                    12,
                )
                .selected(usize::from(tunnel_yes)),
            )
    }

    #[test]
    fn cloudflare_form_rejects_invalid_cidr_without_closing() {
        let mut c = FirewallContent::new();
        c.set_available(true);
        c.pane = FirewallPane::Presets;
        c.cf_form = Some(cf_form_fixture("203.0.113.0/24, oops", false));
        c.cf_form_kind = Some(CloudflareKind::SshLockdown);
        c.submit_cloudflare_form();
        assert!(c.cf_form.is_some(), "invalid input keeps the form open");
        assert!(c.pending_ops.is_empty(), "no op may queue on invalid input");
        // The error must actually render inside the pane.
        let out = render_to_string(&mut c, 100, 30);
        assert!(out.contains("not a CIDR"), "inline error visible: {out}");
    }

    #[test]
    fn cloudflare_form_requires_admin_cidrs_or_tunnel_claim() {
        let mut c = FirewallContent::new();
        c.cf_form = Some(cf_form_fixture("", false));
        c.cf_form_kind = Some(CloudflareKind::SshLockdown);
        c.submit_cloudflare_form();
        assert!(c.cf_form.is_some(), "empty form stays open with the error");
        assert!(c.pending_ops.is_empty());
    }

    #[test]
    fn cloudflare_form_accepts_tunnel_claim_without_cidrs() {
        let mut c = FirewallContent::new();
        c.cf_form = Some(cf_form_fixture("", true));
        c.cf_form_kind = Some(CloudflareKind::SshLockdown);
        c.submit_cloudflare_form();
        assert!(c.cf_form.is_none());
        assert_eq!(c.pending_ops.len(), 1);
    }

    #[test]
    fn cloudflare_form_accepts_valid_admin_cidrs() {
        let mut c = FirewallContent::new();
        c.cf_form = Some(cf_form_fixture("203.0.113.0/24, 198.51.100.0/24", false));
        c.cf_form_kind = Some(CloudflareKind::SshLockdown);
        c.submit_cloudflare_form();
        assert!(c.cf_form.is_none());
        assert_eq!(c.pending_ops.len(), 1);
    }

    // ── Confirm-modal targeting (F5 contract) ───────────────────────────────
    //
    // The delete confirm captures the COMMENT at modal-open: a collector
    // refresh swapping the rules list in the window must not redirect the
    // confirmed delete to whatever now sits at that index.

    #[test]
    fn managed_delete_confirm_targets_comment_captured_at_open() {
        let mut c = FirewallContent::new();
        c.set_available(true);
        c.pane = FirewallPane::Managed;
        c.set_rules(sample_rules());
        c.handle_key(KeyCode::Char('d'));
        assert!(c.confirm.is_some());

        let mut swapped = sample_rules();
        swapped[0].comment = Some("toride:tpl:other:0".into());
        c.set_rules(swapped);

        c.handle_key(KeyCode::Char('y'));
        match c.drain_write_ops().first() {
            Some(crate::write_ops::WriteOp::FirewallDeleteRules { comments, .. }) => {
                assert_eq!(comments, &["toride:tpl:web-base:0".to_string()]);
            }
            other => panic!("expected the captured delete op, got {other:?}"),
        }
    }

    // ── Full-screen insta snapshots ─────────────────────────────────────────
    //
    // The contains-assertions above cover the documented contracts (badges,
    // policy labels, severity headers, fix hints), but a pixel-level layout
    // regression in the panel (column widths, severity-group indentation,
    // empty-state text, the titled-panel header counters) would slip past them
    // silently. These insta snapshots pin the full rendered output at fixed
    // terminal sizes, mirroring the welcome/help/dashboard snapshot tests in
    // `ui/screens/mod.rs` and bringing ufw-kit in line with the codebase-wide
    // insta convention documented in CLAUDE.md. Snapshots live alongside this
    // file in `screens/ufw_kit/mod.rs.snap`.

    #[test]
    fn firewall_content_snapshot_110x40() {
        let mut c = FirewallContent::new();
        c.set_available(true);
        c.set_status(
            true,
            Some("deny".into()),
            Some("allow".into()),
            Some("reject".into()),
            Some("low".into()),
            Some("ufw 0.36.1".into()),
        );
        c.set_rules(sample_rules());
        c.set_findings(sample_findings());
        let out = render_to_string(&mut c, 110, 40);
        insta::assert_snapshot!("firewall_content_110x40", out);
    }

    #[test]
    fn firewall_content_snapshot_unavailable_100x24() {
        let mut c = FirewallContent::new();
        c.set_unavailable_reason(Some("spawn_blocking panicked: JoinError".into()));
        let out = render_to_string(&mut c, 100, 24);
        insta::assert_snapshot!("firewall_content_unavailable_100x24", out);
    }
}
