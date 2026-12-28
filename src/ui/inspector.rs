use super::{
    i18n::*,
    telemetry::{TelemetryHistory, pill_button},
    theme::*,
};
use crate::{
    actions::{ActionKind, PlannedAction},
    audit::{Verdict, VerdictTone},
    model::{AuditEntry, AutostartKind, Lang, TrustStatus},
};
use eframe::egui::*;
use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingConfirm {
    pub entry_id: String,
    pub plan: PlannedAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectorEvent {
    TriggerDeepScan,
    RequestConfirm(ActionKind),
    CancelConfirm,
    ExecuteConfirm,
    ToggleTrust,
    SaveNote(String),
    RevealInFinder,
    OpenLoginItems,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionAvailability {
    pub can_stop: bool,
    pub can_remove_autostart: bool,
    pub use_login_items_button: bool,
    pub can_reveal: bool,
}

#[rustfmt::skip]
pub fn action_availability(entry: &AuditEntry) -> ActionAvailability {
    use AutostartKind::*;
    let allowed = !entry.is_apple_system;
    let can_remove_autostart = allowed && entry.autostart.iter().any(|item|
        matches!(item.kind, LaunchDaemon | LaunchAgent) && item.plist_path.is_some());
    ActionAvailability {
        can_stop: allowed && entry.pid.is_some(),
        can_remove_autostart,
        use_login_items_button: allowed && !can_remove_autostart && entry.autostart.iter().any(|item|
            matches!(item.kind, SmAppService | LoginItem)),
        can_reveal: !entry.binary.is_empty() || entry.autostart.iter().any(|item| item.plist_path.is_some()),
    }
}

#[rustfmt::skip]
pub fn trust_key(entry: &AuditEntry) -> String {
    entry.autostart.iter().map(|item| &item.label).find(|label| !label.is_empty())
        .unwrap_or(&entry.id).clone()
}

const ACTION_SEPARATOR_HEIGHT: f32 = 6.0;
const ACTION_ROW_HEIGHT: f32 = 25.0;
const ACTION_ROW_GAP: f32 = 6.0;

#[allow(clippy::too_many_arguments)]
#[rustfmt::skip]
pub fn render_inspector(ui: &mut Ui, p: &Palette, lang: Lang, entry: Option<&AuditEntry>, verdict: Option<&Verdict>, history: &TelemetryHistory, deep_scan: bool, is_trusted: bool, note_draft: &mut String, pending_confirm: Option<&PendingConfirm>) -> Option<InspectorEvent> {
    let l = labels(lang);
    let subtitle = entry.map(|e| match e.pid {
        Some(pid) => format!("PID {pid} · {}", e.user),
        None => format!("{} · {}", l.stopped, e.user),
    });
    btop_panel(ui, p, "4", l.inspector, subtitle.as_deref().unwrap_or("—"), false, |ui| {
        let height = ui.available_height().max(0.0);
        let Some(e) = entry else {
            ui.allocate_ui_with_layout(vec2(ui.available_width(), height), Layout::centered_and_justified(Direction::TopDown), |ui| {
                ui.label(text(l.no_selection, 11.0, p.dim));
            });
            return None;
        };
        let locked = e.user == "root" && !deep_scan;
        let availability = action_availability(e);
        let pending = pending_confirm.filter(|pending| pending.entry_id == e.id);
        let confirm_state = ui.id().with("visible-confirmation");
        let confirm_key = pending.map(|pending| (confirm_state.with(&e.id), pending.plan.kind));
        let opened = ui.data_mut(|data| {
            let previous = data.get_temp::<(Id, ActionKind)>(confirm_state);
            if previous != confirm_key {
                match confirm_key {
                    Some(key) => data.insert_temp(confirm_state, key),
                    None => data.remove::<(Id, ActionKind)>(confirm_state),
                }
            }
            previous != confirm_key
        });
        ScrollArea::vertical().id_salt("inspector-scroll").max_height(height).auto_shrink([false, false]).animated(false).show(ui, |ui| {
            let mut event = None;
            ui.spacing_mut().item_spacing = vec2(8.0, 9.0);
            let bottom = ui.next_widget_position().y + height;
            header(ui, p, l, e, is_trusted);
            if let Some(verdict) = verdict { verdict_box(ui, p, verdict); }
            if locked && e.pid.is_some() && root_notice(ui, p, l) { event = Some(InspectorEvent::TriggerDeepScan); }
            attribution(ui, p, l, e, locked);
            if e.pid.is_some() { sparkline(ui, p, l, e, history, locked); }
            if is_trusted {
                right_row(ui, 20.0, |ui| {
                    if ui.button(l.save_note).clicked() {
                        event = Some(InspectorEvent::SaveNote(note_draft.clone()));
                    }
                    ui.add(TextEdit::singleline(note_draft).hint_text(l.user_note).desired_width(ui.available_width()));
                });
            }
            if let Some(pending) = pending {
                let card = confirmation(ui, p, l, &pending.plan, availability);
                if opened && !ui.clip_rect().contains_rect(card.response.rect) {
                    card.response.scroll_to_me(Some(Align::BOTTOM));
                    ui.ctx().request_discard("show inspector confirmation");
                }
                event = card.inner.or(event);
            }
            let action_height = ACTION_SEPARATOR_HEIGHT + ui.spacing().item_spacing.y
                + 2.0 * ACTION_ROW_HEIGHT + ACTION_ROW_GAP;
            let slack = bottom - ui.next_widget_position().y - action_height;
            if slack > 0.0 { ui.add_space(slack); }
            actions(ui, p, l, availability, is_trusted).or(event)
        }).inner
    })
}

fn text(value: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(value).monospace().size(size).color(color)
}

fn card() -> Frame {
    Frame::new()
        .corner_radius(5)
        .inner_margin(Margin::symmetric(8, 7))
}

fn right_row<R>(ui: &mut Ui, height: f32, add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), height),
        Layout::right_to_left(Align::Center),
        add,
    )
}

#[rustfmt::skip]
fn header(ui: &mut Ui, p: &Palette, l: Labels, e: &AuditEntry, is_trusted: bool) {
    let (badge, color) = match (e.is_apple_system, is_trusted, e.trust) {
        (true, _, _) | (_, _, TrustStatus::Apple) => (l.apple, p.blue),
        (_, true, _) | (_, _, TrustStatus::Ok) => (l.trusted, p.green),
        (_, _, TrustStatus::New) => (l.new, p.amber),
        (_, _, TrustStatus::Orphan) => (l.orphan_badge, p.red),
        (_, _, TrustStatus::Root) => (l.root, p.purple),
        (_, _, TrustStatus::Stopped) => (l.stopped_badge, p.dim),
    };
    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
        Frame::new().corner_radius(4).fill(color.gamma_multiply(0.18))
            .inner_margin(Margin::symmetric(6, 2)).show(ui, |ui| {
                ui.label(text(badge.to_uppercase(), 9.5, color).strong());
            });
        ui.with_layout(Layout::top_down(Align::Min), |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(text(&e.name, 13.0, p.text).strong());
            let state = if e.pid.is_some() { l.running } else { l.stopped };
            let startup = if e.autostart.is_empty() { l.manual_start } else { l.starts_automatically };
            ui.label(text(format!("{state} · {startup}"), 10.0, p.dim));
        });
    });
    ui.separator();
}

#[rustfmt::skip]
fn verdict_box(ui: &mut Ui, p: &Palette, verdict: &Verdict) {
    let color = match verdict.tone { VerdictTone::Info => p.cyan, VerdictTone::Warn => p.amber, VerdictTone::Danger => p.red };
    let rect = card().fill(p.panel_alt).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(&verdict.text).font(FontId::proportional(11.0)).color(p.text));
    }).response.rect;
    let stripe = Rect::from_min_max(rect.left_top(), pos2(rect.left() + 2.0, rect.bottom()));
    ui.painter().rect_filled(stripe, 1, color);
}

#[rustfmt::skip]
fn root_notice(ui: &mut Ui, p: &Palette, l: Labels) -> bool {
    let banner = card().fill(p.purple.gamma_multiply(0.08)).show(ui, |ui| {
        right_row(ui, 20.0, |ui| {
            let clicked = styled_button(ui, p, l.enable_deep_scan, Some(p.purple), true, Vec2::ZERO).clicked();
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.label(text(format!("◆ {}", l.locked_root), 10.5, p.purple));
            });
            clicked
        }).inner
    });
    let r = banner.response.rect.shrink(0.5);
    let path = [r.left_top(), r.right_top(), r.right_bottom(), r.left_bottom(), r.left_top()];
    ui.painter().extend(Shape::dashed_line(&path, Stroke::new(1.0, p.purple.gamma_multiply(0.5)), 4.0, 3.0));
    banner.inner
}

#[rustfmt::skip]
fn attribution(ui: &mut Ui, p: &Palette, l: Labels, e: &AuditEntry, locked: bool) {
    let mut startup = String::new();
    for item in &e.autostart {
        let kind = match item.kind {
            AutostartKind::SmAppService => "SMAppService",
            AutostartKind::LoginItem => l.login_items,
            AutostartKind::Cron => "Cron",
            AutostartKind::LaunchDaemon => "LaunchDaemon",
            AutostartKind::LaunchAgent => "LaunchAgent",
            AutostartKind::None => continue,
        };
        if !startup.is_empty() { startup.push('\n'); }
        if let Some(path) = &item.plist_path { let _ = write!(startup, "{}", path.display()); }
        else { startup.push_str(kind); }
    }
    let mut ports = String::new();
    if !locked {
        for port in &e.ports {
            if !ports.is_empty() { ports.push_str(", "); }
            if port.addr.contains(':') && !port.addr.starts_with('[') {
                let _ = write!(ports, "[{}]:{}", port.addr, port.port);
            } else { let _ = write!(ports, "{}:{}", port.addr, port.port); }
        }
    }
    let presented = |ui: &mut Ui, key, value: &str, color| {
        ui.horizontal_top(|ui| {
            ui.add_sized(vec2(74.0, 0.0), Label::new(text(key, 10.5, p.dim)).halign(Align::Min));
            let mut job = text::LayoutJob::simple(value.into(), FontId::monospace(10.5), color, ui.available_width());
            job.wrap.break_anywhere = true;
            ui.add(Label::new(job).wrap());
        });
    };
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 4.0);
        presented(ui, l.binary, if e.binary.is_empty() { "—" } else { &e.binary }, p.text);
        presented(ui, l.signer, e.signer.as_deref().filter(|s| !s.is_empty()).unwrap_or(l.unsigned), p.text);
        presented(ui, l.autostart, if startup.is_empty() { l.none } else { &startup }, p.text);
        let (value, color) = if locked { (l.deep_scan_required, p.purple) }
            else if ports.is_empty() { (l.not_listening, p.dim) } else { (ports.as_str(), p.text) };
        presented(ui, l.ports, value, color);
    });
}

#[rustfmt::skip]
fn sparkline(ui: &mut Ui, p: &Palette, l: Labels, e: &AuditEntry, history: &TelemetryHistory, locked: bool) {
    card().fill(Color32::from_black_alpha(56)).stroke(Stroke::new(1.0, p.border)).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        right_row(ui, 12.0, |ui| {
            let rate = if locked { l.traffic_hidden.into() }
                else { format!("↓ {} · ↑ {}", fmt_rate(e.rx_kbps), fmt_rate(e.tx_kbps)) };
            ui.label(text(rate, 9.5, if locked { p.purple } else { p.cyan }));
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| ui.label(text(l.process_traffic, 9.5, p.dim)));
        });
        let (r, painter) = ui.allocate_painter(vec2(ui.available_width(), 36.0), Sense::hover());
        let r = r.rect;
        if locked {
            let mid = [r.left_center(), r.right_center()];
            painter.extend(Shape::dashed_line(&mid, Stroke::new(1.0, p.purple), 4.0, 4.0));
            return;
        }
        let live_rate = (positive(e.rx_kbps) + positive(e.tx_kbps)).min(f64::MAX);
        let samples = history.per_entry.get(&e.id).filter(|samples| !samples.is_empty());
        let count = samples.map_or(1, |samples| samples.len());
        let rates = || samples.into_iter().flatten().copied().chain((samples.is_none()).then_some(live_rate)).map(positive);
        let peak = rates().fold(20.0, f64::max);
        let point = |x, rate| pos2(x, r.bottom() - 3.0 - (rate / peak) as f32 * (r.height() - 6.0));
        let step = r.width() / count.saturating_sub(1).max(1) as f32;
        let mut points = Vec::with_capacity(count.max(2));
        points.extend(rates().enumerate().map(|(i, rate)| point(r.left() + step * i as f32, rate)));
        if let [only] = points.as_slice() { points.push(pos2(r.right(), only.y)); }
        // A strip of quads fills the area under the trace, including non-convex peaks.
        let mut fill = Mesh::default();
        let shade = p.cyan.gamma_multiply(0.14);
        for (i, &pos) in points.iter().enumerate() {
            fill.colored_vertex(pos, shade);
            fill.colored_vertex(pos2(pos.x, r.bottom()), shade);
            if i != 0 {
                let n = 2 * i as u32;
                fill.add_triangle(n - 2, n - 1, n);
                fill.add_triangle(n, n - 1, n + 1);
            }
        }
        painter.add(Shape::mesh(fill));
        painter.add(Shape::line(points, Stroke::new(1.6, p.cyan)));
    });
}

fn styled_button(
    ui: &mut Ui,
    p: &Palette,
    label: impl Into<String>,
    accent: Option<Color32>,
    enabled: bool,
    min_size: Vec2,
) -> Response {
    let (color, fill, hover) = match (enabled, accent) {
        (true, Some(accent)) => (
            accent,
            accent.gamma_multiply(0.14),
            accent.gamma_multiply(0.24),
        ),
        (true, None) => (p.text, p.panel_alt, Color32::from_white_alpha(20)),
        (false, _) => (p.dim, p.panel_alt, p.panel_alt),
    };
    let button = Button::new(text(label, 10.5, color).strong())
        .wrap()
        .min_size(min_size);
    pill_button(ui, button, 7, fill, hover, enabled)
}

#[rustfmt::skip]
fn confirmation(ui: &mut Ui, p: &Palette, l: Labels, plan: &PlannedAction, a: ActionAvailability) -> InnerResponse<Option<InspectorEvent>> {
    let (title, enabled) = match plan.kind {
        ActionKind::StopProcess => (l.confirm_stop, a.can_stop),
        ActionKind::RemoveAutostart => (l.confirm_remove, a.can_remove_autostart),
        ActionKind::OpenLoginItems => (l.login_items, a.use_login_items_button),
        ActionKind::RevealInFinder => (l.finder, a.can_reveal),
    };
    card().corner_radius(7).fill(p.red.gamma_multiply(0.08)).stroke(Stroke::new(1.0, p.red.gamma_multiply(0.32))).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        ui.label(text(title, 10.5, p.text).strong());
        Frame::new().fill(Color32::from_black_alpha(89)).corner_radius(3).inner_margin(Margin::symmetric(6, 4)).show(ui, |ui| {
            ScrollArea::vertical().id_salt("confirmation-preview").max_height(56.0)
                .min_scrolled_height(0.0).auto_shrink([false, true]).show(ui, |ui| {
                let preview = format!("$ {}", plan.preview_summary());
                let mut job = text::LayoutJob::simple(preview, FontId::monospace(9.5), p.amber, ui.available_width());
                job.wrap.break_anywhere = true;
                ui.add(Label::new(job).wrap());
            });
        });
        right_row(ui, 18.0, |ui| {
            let execute = styled_button(ui, p, l.execute, Some(p.red), enabled, Vec2::ZERO).clicked();
            let cancel = styled_button(ui, p, l.cancel, None, true, Vec2::ZERO).clicked();
            if execute { Some(InspectorEvent::ExecuteConfirm) }
            else if cancel { Some(InspectorEvent::CancelConfirm) } else { None }
        }).inner
    })
}

#[rustfmt::skip]
fn actions(ui: &mut Ui, p: &Palette, l: Labels, a: ActionAvailability, trusted: bool) -> Option<InspectorEvent> {
    use InspectorEvent::*;
    let autostart = if a.use_login_items_button {
        ("↗", l.login_items, Some(p.amber), true, OpenLoginItems)
    } else {
        ("−", l.remove_autostart, Some(p.amber), a.can_remove_autostart, RequestConfirm(ActionKind::RemoveAutostart))
    };
    let mut event = None;
    ui.add(Separator::default().spacing(ACTION_SEPARATOR_HEIGHT));
    ui.spacing_mut().item_spacing = vec2(6.0, ACTION_ROW_GAP);
    for row in [
        [("×", l.stop, Some(p.red), a.can_stop, RequestConfirm(ActionKind::StopProcess)), autostart],
        [("✓", if trusted { l.untrust } else { l.trust }, Some(p.green), true, ToggleTrust),
         ("↗", l.finder, None, a.can_reveal, RevealInFinder)],
    ] {
        ui.horizontal(|ui| {
            let width = ((ui.available_width() - ui.spacing().item_spacing.x) / 2.0).max(0.0);
            for (icon, label, accent, enabled, action) in row {
                let size = vec2(width, ACTION_ROW_HEIGHT);
                if styled_button(ui, p, format!("{icon} {label}"), accent, enabled, size).clicked() {
                    event = Some(action);
                }
            }
        });
    }
    event
}
