use super::{i18n::*, theme::*};
use crate::model::{FilterTab, Lang, Snapshot, ThemeId};
use eframe::egui::*;
use std::collections::{HashMap, HashSet, VecDeque};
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
#[allow(clippy::too_many_arguments)]
#[rustfmt::skip]
pub fn render_header(ui: &mut Ui, p: &Palette, snapshot: &Snapshot, show_apple_system: bool, lang: Lang, theme: ThemeId, paused: bool, deep_scan: bool) -> HeaderActions {
    let l = labels(lang);
    let mut actions = HeaderActions { show_apple_system, lang, theme, paused, deep_scan_clicked: false };
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("◈").color(p.cyan));
        ui.label(RichText::new("MACPULSE").strong());
        ui.label(RichText::new("v0.1").color(p.dim));
        let apple = if show_apple_system { l.apple_shown } else { l.apple_hidden };
        actions.show_apple_system ^= ui.button(format!("[S] {apple} {}", snapshot.telemetry.hidden_apple_count)).clicked();
        for (choice, name) in [(Lang::Ru, "RU"), (Lang::En, "EN")] {
            ui.selectable_value(&mut actions.lang, choice, name);
        }
        for (choice, name) in [(ThemeId::Tokyo, "Tokyo"), (ThemeId::Gruvbox, "Gruvbox"), (ThemeId::Mono, "Mono")] {
            ui.selectable_value(&mut actions.theme, choice, name);
        }
        actions.paused ^= ui.button(if paused { l.resume } else { l.pause }).clicked();
        let (text, color) = if deep_scan { (l.deep_active, p.green) } else { (l.deep_scan, p.amber) };
        actions.deep_scan_clicked = ui.add(Button::new(RichText::new(text).size(11.0).color(color).strong()).fill(color.gamma_multiply(0.12)).stroke(Stroke::new(1.0, color))).clicked();
    });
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
#[allow(clippy::too_many_arguments)]
#[rustfmt::skip]
pub fn render_telemetry_strip(ui: &mut Ui, p: &Palette, lang: Lang, snapshot: &Snapshot, history: &TelemetryHistory, host_ram_gb: f64, deep_scan: bool, counts: HygieneCounts) -> Option<FilterTab> {
    let l = labels(lang);
    let t = &snapshot.telemetry;
    let left = |ui: &mut Ui| btop_panel(ui, p, "1", l.net_title, if deep_scan { l.root_mode } else { l.user_mode }, false, |ui| {
        ui.set_min_height(88.0);
        split(ui, 280.0, (ui.available_width() - 160.0).max(0.0), |ui| chart(ui, p, history), |ui| {
            stat(ui, p, "▼ RX", &fmt_rate(t.rx_kbps), p.cyan);
            stat(ui, p, "▲ TX", &fmt_rate(t.tx_kbps), p.purple);
            stat(ui, p, l.session, &format!("↓ {} · ↑ {}", fmt_bytes(history.session_rx_bytes), fmt_bytes(history.session_tx_bytes)), p.text);
            ui.horizontal_wrapped(|ui| for iface in &t.interfaces {
                let color = if iface.name.starts_with("en") { p.cyan } else if iface.name.starts_with("utun") { p.purple } else { continue };
                Frame::new().fill(color.gamma_multiply(0.08)).stroke(Stroke::new(1.0, color.gamma_multiply(0.45))).corner_radius(3).inner_margin(Margin::symmetric(5, 1)).show(ui, |ui| ui.label(RichText::new(&iface.name).color(color).size(9.5)));
            });
        });
    });
    let right = |ui: &mut Ui| btop_panel(ui, p, "2", l.hygiene_title, l.hygiene_sub, false, |ui| {
        ui.set_min_height(88.0);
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
    split(ui, 680.0, (ui.available_width() - 10.0) * (1.15 / 2.15), left, right)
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
