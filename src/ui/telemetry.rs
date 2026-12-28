use super::{i18n::*, theme::*};
use crate::model::{FilterTab, InterfaceBadge, Lang, Snapshot, ThemeId};
use eframe::egui::*;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet, VecDeque},
    time::Duration,
};
#[derive(Debug, Default)]
pub struct TelemetryHistory {
    pub rx_kbps: VecDeque<f64>,
    pub tx_kbps: VecDeque<f64>,
    pub session_rx_bytes: u64,
    pub session_tx_bytes: u64,
    pub per_entry: HashMap<String, VecDeque<f64>>,
}
#[rustfmt::skip]
impl TelemetryHistory {
    pub fn push_snapshot(&mut self, snapshot: &Snapshot, dt_secs: f64) {
        for (rate, samples, bytes) in [
            (snapshot.telemetry.rx_kbps, &mut self.rx_kbps, &mut self.session_rx_bytes),
            (snapshot.telemetry.tx_kbps, &mut self.tx_kbps, &mut self.session_tx_bytes),
        ] {
            let rate = positive(rate);
            push(samples, rate, 48);
            *bytes = bytes.saturating_add((rate * positive(dt_secs) * 1024.0).round() as u64);
        }
        let live: HashSet<_> = snapshot.entries.iter().map(|entry| entry.id.as_str()).collect();
        self.per_entry.retain(|id, _| live.contains(id.as_str()));
        for entry in &snapshot.entries {
            let rate = (positive(entry.rx_kbps) + positive(entry.tx_kbps)).min(f64::MAX);
            match self.per_entry.get_mut(&entry.id) {
                Some(samples) => push(samples, rate, 16),
                None => push(self.per_entry.entry(entry.id.clone()).or_default(), rate, 16),
            }
        }
    }
}
#[rustfmt::skip]
fn push(samples: &mut VecDeque<f64>, value: f64, limit: usize) {
    if samples.len() == limit { samples.pop_front(); }
    samples.push_back(value);
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HeaderActions {
    pub show_apple_system: bool,
    pub lang: Lang,
    pub theme: ThemeId,
    pub paused: bool,
    pub deep_scan_clicked: bool,
}
pub(super) fn pill_button(
    ui: &mut Ui,
    button: Button<'_>,
    radius: u8,
    fill: Color32,
    hover: Color32,
    enabled: bool,
) -> Response {
    ui.scope(|ui| {
        let visuals = ui.visuals_mut();
        let widgets = &mut visuals.widgets;
        for (state, fill) in [
            (&mut widgets.inactive, fill),
            (&mut widgets.hovered, hover),
            (&mut widgets.active, hover),
        ] {
            state.bg_stroke = Stroke::NONE;
            state.weak_bg_fill = fill;
            state.expansion = 0.0;
        }
        let button = button.corner_radius(radius).stroke(Stroke::NONE);
        if enabled {
            ui.add(button)
        } else {
            // The caller supplies muted colors; do not dim them a second time.
            visuals.disabled_alpha = 1.0;
            ui.add_enabled(false, button.fill(fill))
        }
    })
    .inner
}

fn segment<T: Copy + PartialEq>(ui: &mut Ui, p: &Palette, value: &mut T, choice: T, name: &str) {
    let (label, fill, hover) = if *value == choice {
        (
            RichText::new(name).color(p.text).strong(),
            p.sel_bg,
            p.sel_bg,
        )
    } else {
        (
            RichText::new(name).color(p.dim),
            Color32::TRANSPARENT,
            Color32::from_white_alpha(12),
        )
    };
    if pill_button(ui, Button::new(label), 5, fill, hover, true).clicked() {
        *value = choice;
    }
}

#[allow(clippy::too_many_arguments)]
#[rustfmt::skip]
pub fn render_header(ui: &mut Ui, p: &Palette, snapshot: &Snapshot, show_apple_system: bool, lang: Lang, theme: ThemeId, paused: bool, deep_scan_remaining: Option<Duration>) -> HeaderActions {
    let l = labels(lang);
    let mut actions = HeaderActions { show_apple_system, lang, theme, paused, deep_scan_clicked: false };
    let neutral_hover = Color32::from_white_alpha(20);
    let left = |ui: &mut Ui| {
        ui.label(RichText::new("◈").color(p.cyan));
        ui.label(RichText::new("MACPULSE").strong());
        ui.label(RichText::new("v0.1").color(p.dim));
        ui.add_space(10.0 - ui.spacing().item_spacing.x);
        let apple = if show_apple_system { l.apple_shown } else { l.apple_hidden };
        let pill = Button::new(format!("[S] {apple} {}", snapshot.telemetry.hidden_apple_count))
            .wrap_mode(TextWrapMode::Extend);
        actions.show_apple_system ^= pill_button(ui, pill, 7, p.panel_alt, neutral_hover, true).clicked();
    };
    let right = |ui: &mut Ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        ui.style_mut().wrap_mode = Some(TextWrapMode::Extend);
        // Right-to-left placement keeps Deep Scan flush with the right edge.
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let (text, color) = if let Some(rem) = deep_scan_remaining {
                let base = match lang { Lang::Ru => "Сканирование", Lang::En => "Deep Scan" };
                let secs = rem.as_secs();
                (Cow::Owned(format!("● {} {}:{:02}", base, secs / 60, secs % 60)), p.green)
            } else {
                (Cow::Borrowed(l.deep_scan), p.amber)
            };
            let scan = Button::new(RichText::new(text).size(11.0).color(color).strong());
            actions.deep_scan_clicked = pill_button(ui, scan, 7, color.gamma_multiply(0.14), color.gamma_multiply(0.24), true).clicked();
            let pause = Button::new(if paused { l.resume } else { l.pause });
            actions.paused ^= pill_button(ui, pause, 7, p.panel_alt, neutral_hover, true).clicked();
        });
        let segments = Frame::new().fill(p.panel).stroke(Stroke::new(1.0, Color32::from_white_alpha(14)))
            .corner_radius(7).inner_margin(Margin::symmetric(3, 2));
        segments.show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 3.0;
            for (choice, name) in [(ThemeId::Mono, "Mono"), (ThemeId::Gruvbox, "Gruvbox"), (ThemeId::Tokyo, "Tokyo")] {
                segment(ui, p, &mut actions.theme, choice, name);
            }
        });
        segments.show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 3.0;
            for (choice, name) in [(Lang::En, "EN"), (Lang::Ru, "RU")] {
                segment(ui, p, &mut actions.lang, choice, name);
            }
        });
    };
    let row_height = 26.0;
    if ui.available_width() >= 920.0 {
        containers::Sides::new().height(row_height).spacing(10.0).show(ui, left, right);
    } else {
        ui.horizontal_wrapped(left);
        ui.allocate_ui_with_layout(
            vec2(ui.available_width(), row_height),
            Layout::right_to_left(Align::Center).with_main_wrap(true),
            right,
        );
    }
    ui.separator();
    actions
}
#[derive(Debug, Clone, Copy, Default)]
pub struct HygieneCounts {
    pub unknown: usize,
    pub orphan: usize,
    pub ports: usize,
    pub autostart: usize,
}
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TelemetryAction {
    pub filter_tab: Option<FilterTab>,
    pub clicked_interface: Option<String>,
}

#[allow(clippy::too_many_arguments)]
#[rustfmt::skip]
pub fn render_telemetry_strip(ui: &mut Ui, p: &Palette, lang: Lang, snapshot: &Snapshot, history: &TelemetryHistory, host_ram_gb: f64, deep_scan: bool, counts: HygieneCounts, active_interface: Option<&str>) -> TelemetryAction {
    let l = labels(lang);
    let t = &snapshot.telemetry;
    let mut clicked_interface = None;
    let left = |ui: &mut Ui| btop_panel(ui, p, "1", l.net_title, if deep_scan { l.root_mode } else { l.user_mode }, false, |ui| {
        ui.set_min_height(96.0);
        clicked_interface = split(ui, 345.0, (ui.available_width() - 225.0).max(120.0), |ui| chart(ui, p, history), |ui| {
            ui.spacing_mut().interact_size.y = 16.0;
            ui.spacing_mut().item_spacing.y = 2.0;
            stat(ui, p, "▼ RX", &fmt_rate(t.rx_kbps), p.cyan);
            stat(ui, p, "▲ TX", &fmt_rate(t.tx_kbps), p.purple);
            stat(ui, p, l.session, &format!("↓ {} · ↑ {}", fmt_bytes(history.session_rx_bytes), fmt_bytes(history.session_tx_bytes)), p.text);
            interface_chips(ui, p, lang, snapshot, active_interface)
        });
    });
    let right = |ui: &mut Ui| btop_panel(ui, p, "2", l.hygiene_title, l.hygiene_sub, false, |ui| {
        ui.set_min_height(96.0);
        split(ui, 280.0, (ui.available_width() - 146.0).max(0.0), |ui| {
            let cpu = positive(t.non_system_cpu_percent);
            let ram = positive(t.non_system_ram_mb) / 1024.0;
            let host = positive(host_ram_gb);
            let ports = t.external_port_count;
            for (name, value, fraction, from, to) in [
                (l.cpu_non_system, format!("{cpu:.1}%"), cpu / 100.0, p.cyan, p.green),
                (l.ram_non_system, format!("{ram:.1} / {host} GB"), if host > 0.0 { ram / host } else { 0.0 }, p.blue, p.purple),
                (l.external_ports, format!("{ports} {}", l.open), ports as f64 / 9.0, p.amber, p.amber),
            ] {
                stat(ui, p, name, &value, to);
                let (track, _) = ui.allocate_exact_size(vec2(ui.available_width(), 7.0), Sense::hover());
                ui.painter().rect_filled(track, 3, Color32::from_white_alpha(15));
                let end = pos2(track.left() + track.width() * fraction.clamp(0.0, 1.0) as f32, track.bottom());
                gradient(ui.painter(), Rect::from_min_max(track.min, end), [from, to, to, from]);
            }
        }, |ui| Grid::new("hygiene-cards").spacing([5.0, 5.0]).show(ui, |ui| {
            let mut selected = None;
            for (i, (tab, text, count, color)) in [(FilterTab::Unknown, l.unknown, counts.unknown, p.amber), (FilterTab::Orphan, l.orphan, counts.orphan, p.red), (FilterTab::Ports, l.ports, counts.ports, p.cyan), (FilterTab::Autostart, l.autostart_short, counts.autostart, p.purple)].into_iter().enumerate() {
                let (rect, hit) = ui.allocate_exact_size(vec2(65.5, 35.5), Sense::click());
                let paint = ui.painter();
                paint.rect(rect, 4, p.panel_alt, Stroke::new(1.0, if hit.hovered() || hit.has_focus() { p.border_hi } else { p.border }), StrokeKind::Inside);
                paint.text(rect.min + vec2(6.0, 3.0), Align2::LEFT_TOP, count, FontId::monospace(14.0), color);
                paint.text(rect.min + vec2(6.0, 21.0), Align2::LEFT_TOP, text.to_uppercase(), FontId::monospace(9.0), p.dim);
                if hit.clicked() { selected = Some(tab); }
                if i % 2 == 1 { ui.end_row(); }
            }
            selected
        }).inner)
    });
    ui.add_space(8.0);
    let filter_tab = split(ui, 680.0, (ui.available_width() - 10.0) * (1.15 / 2.15), left, right);
    TelemetryAction { filter_tab, clicked_interface }
}

fn usable_ipv4(addr: &str) -> bool {
    addr.contains('.') && !addr.starts_with("127.") && !addr.starts_with("169.254.")
}

fn interface_owners<'a>(snapshot: &'a Snapshot, name: &str) -> impl Iterator<Item = &'a str> {
    snapshot
        .entries
        .iter()
        .filter(move |entry| entry.interfaces.iter().any(|iface| iface == name))
        .map(|entry| entry.name.as_str())
}

pub fn select_visible_interfaces(snapshot: &Snapshot) -> Vec<&InterfaceBadge> {
    let mut interfaces = Vec::new();
    let mut has_active = false;
    for prefix in ["en", "utun"] {
        for iface in &snapshot.telemetry.interfaces {
            if !iface.name.starts_with(prefix) {
                continue;
            }
            let active = iface.addresses.iter().any(|addr| usable_ipv4(addr))
                || !iface.peers.is_empty()
                || interface_owners(snapshot, &iface.name).next().is_some();
            if active && !has_active {
                interfaces.clear();
                has_active = true;
            }
            if active || !has_active {
                interfaces.push(iface);
            }
        }
    }
    let mut seen = HashSet::new();
    interfaces.retain(|iface| seen.insert(iface.name.as_str()));
    interfaces
}

pub fn interface_tooltip(
    lang: Lang,
    iface: &InterfaceBadge,
    snapshot: &Snapshot,
    active: bool,
) -> String {
    let mut tooltip = iface.name.clone();
    if let Some(addr) = iface
        .addresses
        .iter()
        .find(|addr| usable_ipv4(addr))
        .or_else(|| iface.addresses.first())
    {
        tooltip.push_str(": ");
        tooltip.push_str(addr);
    }
    if let Some(peer) = iface.peers.first() {
        tooltip.push_str(" → ");
        tooltip.push_str(peer);
    }
    let owner_label = match lang {
        Lang::Ru => "\nВладелец: ",
        Lang::En => "\nOwner: ",
    };
    let mut seen = HashSet::new();
    for owner in interface_owners(snapshot, &iface.name) {
        if seen.insert(owner) {
            tooltip.push_str(if seen.len() == 1 { owner_label } else { ", " });
            tooltip.push_str(owner);
        }
    }
    tooltip.push_str(match (lang, active) {
        (Lang::Ru, false) => "\nКлик — фильтр в таблице",
        (Lang::Ru, true) => "\nКлик — сбросить фильтр",
        (Lang::En, false) => "\nClick to filter table",
        (Lang::En, true) => "\nClick to clear filter",
    });
    tooltip
}

fn interface_chips(
    ui: &mut Ui,
    p: &Palette,
    lang: Lang,
    snapshot: &Snapshot,
    active_interface: Option<&str>,
) -> Option<String> {
    let interfaces = select_visible_interfaces(snapshot);
    if interfaces.is_empty() {
        return None;
    }
    const MAX_CHIPS: usize = 6;
    let visible = if interfaces.len() > MAX_CHIPS {
        MAX_CHIPS - 1
    } else {
        interfaces.len()
    };
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(4.0, 4.0);
        let mut clicked = None;
        for iface in &interfaces[..visible] {
            let color = if iface.name.starts_with("en") {
                p.cyan
            } else {
                p.purple
            };
            let active =
                active_interface.is_some_and(|name| name.eq_ignore_ascii_case(&iface.name));
            let hit = paint_chip(ui, iface.name.clone(), color, Sense::click(), active);
            if hit.clicked() {
                clicked = Some(iface.name.clone());
            }
            if hit.hovered() {
                hit.on_hover_text(interface_tooltip(lang, iface, snapshot, active));
            }
        }
        if interfaces.len() > visible {
            paint_chip(
                ui,
                format!("+{}", interfaces.len() - visible),
                p.dim,
                Sense::hover(),
                false,
            );
        }
        clicked
    })
    .inner
}

fn paint_chip(ui: &mut Ui, text: String, color: Color32, sense: Sense, active: bool) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(text, FontId::monospace(9.5), color);
    let (rect, hit) = ui.allocate_exact_size(vec2(galley.size().x + 10.0, 16.0), sense);
    let highlighted = active || (sense.senses_click() && (hit.hovered() || hit.has_focus()));
    let (fill, border) = if highlighted {
        (0.18, 0.75)
    } else {
        (0.08, 0.45)
    };
    let painter = ui.painter();
    painter.rect(
        rect,
        3,
        color.gamma_multiply(fill),
        Stroke::new(1.0, color.gamma_multiply(border)),
        StrokeKind::Inside,
    );
    let pos = pos2(rect.left() + 5.0, rect.center().y - galley.size().y / 2.0);
    painter.galley(pos, galley, color);
    hit
}

#[rustfmt::skip]
fn split<R>(ui: &mut Ui, breakpoint: f32, width: f32, left: impl FnOnce(&mut Ui), right: impl FnOnce(&mut Ui) -> R) -> R {
    if ui.available_width() < breakpoint {
        left(ui);
        ui.add_space(8.0);
        return right(ui);
    }
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        ui.vertical(|ui| { ui.set_width(width); left(ui); });
        ui.vertical(|ui| { ui.set_width(ui.available_width()); right(ui) }).inner
    }).inner
}
#[rustfmt::skip]
fn stat(ui: &mut Ui, p: &Palette, name: &str, value: &str, color: Color32) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(name).color(p.dim).size(10.5));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| ui.label(RichText::new(value).color(color).size(10.5)));
    });
}
#[rustfmt::skip]
fn chart(ui: &mut Ui, p: &Palette, history: &TelemetryHistory) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 76.0), Sense::hover());
    let paint = ui.painter_at(r);
    let mid = (r.top() + r.height() * 0.56).round();
    paint.rect_filled(r, 4, Color32::from_black_alpha(56));
    paint.hline(r.x_range(), mid, Stroke::new(1.0, Color32::from_white_alpha(20)));
    let step = r.width() / 48.0;
    for (samples, floor, span, sign, base, tip) in [
        (&history.rx_kbps, 1200.0, mid - r.top(), -1.0, p.cyan, p.green),
        (&history.tx_kbps, 300.0, r.bottom() - mid, 1.0, p.purple, p.amber),
    ] {
        let peak = samples.iter().copied().fold(floor, f64::max);
        for (i, rate) in samples.iter().enumerate() {
            let x = r.right() - (samples.len() - i) as f32 * step;
            let height = ((rate / peak) as f32 * (span - 6.0)).max(1.5);
            let end = base.lerp_to_gamma(tip, height / (span - 4.0));
            let (top, bottom) = if sign < 0.0 { (end, base) } else { (base, end) };
            let bar = Rect::from_two_pos(pos2(x, mid), pos2(x + (step - 1.5).clamp(step / 2.0, step), mid + sign * height));
            gradient(&paint, bar, [top, top, bottom, bottom]);
        }
    }
}
#[rustfmt::skip]
fn gradient(paint: &Painter, rect: Rect, colors: [Color32; 4]) {
    let mut mesh = Mesh::default();
    for (point, color) in [rect.left_top(), rect.right_top(), rect.right_bottom(), rect.left_bottom()].into_iter().zip(colors) {
        mesh.colored_vertex(point, color);
    }
    mesh.indices.extend([0, 1, 2, 0, 2, 3]);
    paint.add(mesh);
}
