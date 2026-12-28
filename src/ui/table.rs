use super::{i18n::*, telemetry::HygieneCounts, theme::*};
use crate::model::{AuditEntry, FilterTab, Lang, ListeningPort, Snapshot, SourceTag, TrustStatus};
use eframe::egui::*;
use std::{
    borrow::Cow,
    cmp::Ordering,
    collections::{HashMap, HashSet, hash_map::Entry},
    sync::Arc,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Traffic,
    Cpu,
    Ram,
    Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDir {
    Desc,
    Asc,
}

pub fn matches_filter(entry: &AuditEntry, filter: FilterTab, deep_scan: bool) -> bool {
    match filter {
        FilterTab::All => true,
        FilterTab::Unknown => {
            entry.trust == TrustStatus::New || (entry.trust == TrustStatus::Root && !deep_scan)
        }
        FilterTab::Ports => !entry.ports.is_empty(),
        FilterTab::Autostart => !entry.autostart.is_empty(),
        FilterTab::Orphan => entry.trust == TrustStatus::Orphan,
    }
}

fn lowercase(text: &str) -> Cow<'_, str> {
    if !text.is_ascii() {
        Cow::Owned(text.to_lowercase())
    } else if text.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(text.to_ascii_lowercase())
    } else {
        Cow::Borrowed(text)
    }
}

#[rustfmt::skip]
fn matches_lowercase_query(entry: &AuditEntry, query: &str) -> bool {
    let contains = |text: &str| lowercase(text).contains(query);
    query.is_empty()
        || [&entry.name, &entry.binary, &entry.user].into_iter().any(|s| contains(s))
        || entry.interfaces.iter().any(|s| contains(s))
        || entry.ports.iter().any(|port| contains(&format!("{}:{}", port.addr, port.port)))
        || entry.autostart.iter().any(|item| contains(&item.label)
            || item.plist_path.as_deref().is_some_and(|path| contains(&path.to_string_lossy())))
}

pub fn matches_query(entry: &AuditEntry, query: &str) -> bool {
    matches_lowercase_query(entry, &lowercase(query.trim()))
}

#[rustfmt::skip]
pub fn compute_counts(snapshot: &Snapshot, show_apple_system: bool, deep_scan: bool) -> (usize, HygieneCounts) {
    let mut counts = HygieneCounts::default();
    let mut all = 0;
    for entry in snapshot.visible_entries(show_apple_system) {
        all += 1;
        counts.unknown += usize::from(matches_filter(entry, FilterTab::Unknown, deep_scan));
        counts.ports += usize::from(matches_filter(entry, FilterTab::Ports, deep_scan));
        counts.autostart += usize::from(matches_filter(entry, FilterTab::Autostart, deep_scan));
        counts.orphan += usize::from(matches_filter(entry, FilterTab::Orphan, deep_scan));
    }
    (all, counts)
}

fn non_nan(n: f64) -> f64 {
    if n.is_nan() { 0.0 } else { n }
}

#[rustfmt::skip]
pub fn filtered_entries<'a>(
    snapshot: &'a Snapshot, show_apple_system: bool, filter: FilterTab, query: &str,
    deep_scan: bool, sort_col: SortColumn, sort_dir: SortDir,
) -> (Vec<&'a AuditEntry>, usize) {
    let (mut entries, hidden) = filter_entries(snapshot, show_apple_system, filter, query, deep_scan);
    entries.sort_unstable_by(|a, b| TableRow::Single(a).compare(&TableRow::Single(b), sort_col, sort_dir));
    (entries, hidden)
}

#[rustfmt::skip]
pub(super) fn filter_entries<'a>(
    snapshot: &'a Snapshot, show_apple_system: bool, filter: FilterTab, query: &str, deep_scan: bool,
) -> (Vec<&'a AuditEntry>, usize) {
    let query = lowercase(query.trim());
    let mut visible = Vec::new();
    let mut hidden = 0;
    for entry in &snapshot.entries {
        let is_hidden = !show_apple_system && entry.is_apple_system;
        if (is_hidden && query.is_empty()) || !matches_filter(entry, filter, deep_scan)
            || !matches_lowercase_query(entry, &query) { continue; }
        if is_hidden { hidden += 1; } else { visible.push(entry); }
    }
    (visible, hidden)
}

#[derive(Debug)]
pub struct ProcessGroup<'a> {
    pub key: String,
    pub primary: &'a AuditEntry,
    pub count: usize,
    pub expanded: bool,
    pub rx_kbps: f64,
    pub tx_kbps: f64,
    pub cpu_percent: f64,
    pub ram_mb: f64,
    pub representative_port: Option<&'a ListeningPort>,
    pub representative_interface: Option<&'a str>,
    pub locked: bool,
}

#[derive(Debug)]
#[rustfmt::skip]
pub enum TableRow<'a> {
    Single(&'a AuditEntry),
    Group(ProcessGroup<'a>),
    Child { entry: &'a AuditEntry, group_key: Arc<str> },
}

#[rustfmt::skip]
impl<'a> TableRow<'a> {
    pub fn entry(&self) -> &'a AuditEntry {
        match self { Self::Single(entry) | Self::Child { entry, .. } => entry, Self::Group(group) => group.primary }
    }

    pub(super) fn is_child(&self) -> bool { matches!(self, Self::Child { .. }) }

    fn metrics(&self) -> [f64; 4] {
        if let Self::Group(g) = self { [g.rx_kbps, g.tx_kbps, g.cpu_percent, g.ram_mb] }
        else { let e = self.entry(); [e.rx_kbps, e.tx_kbps, e.cpu_percent, e.ram_mb] }
    }

    fn compare(&self, other: &Self, col: SortColumn, dir: SortDir) -> Ordering {
        let (a, b) = (self.entry(), other.entry());
        let value = |row: &Self| {
            let [rx, tx, cpu, ram] = row.metrics();
            non_nan(match col { SortColumn::Traffic => rx + tx, SortColumn::Cpu => cpu, _ => ram })
        };
        b.pid.is_some().cmp(&a.pid.is_some()).then_with(|| {
            let cmp = if col == SortColumn::Name { a.name.cmp(&b.name) } else { value(self).total_cmp(&value(other)) };
            if dir == SortDir::Desc { cmp.reverse() } else { cmp }
        }).then_with(|| a.id.cmp(&b.id))
    }
}

#[rustfmt::skip]
pub fn build_table_rows<'a>(
    entries: &[&'a AuditEntry], expanded_groups: &HashSet<String>,
    sort_col: SortColumn, sort_dir: SortDir, deep_scan: bool,
) -> Vec<TableRow<'a>> {
    let mut groups = HashMap::new();
    let mut top = Vec::new();
    for &entry in entries {
        if entry.pid.is_none() || entry.trust == TrustStatus::Orphan {
            top.push((TableRow::Single(entry), Vec::new()));
            continue;
        }
        let identity = if entry.binary.is_empty() { &entry.name } else { &entry.binary };
        match groups.entry((identity, &entry.user, entry.is_apple_system)) {
            Entry::Vacant(slot) => { slot.insert((entry, Vec::new())); }
            Entry::Occupied(mut slot) => {
                let (first, members) = slot.get_mut();
                if members.is_empty() { members.push(*first); }
                members.push(entry);
            }
        }
    }
    let compare = |a: &TableRow<'_>, b: &TableRow<'_>| a.compare(b, sort_col, sort_dir);
    let mut child_count = 0;
    for ((identity, user, apple), (first, mut members)) in groups {
        if members.is_empty() {
            top.push((TableRow::Single(first), members));
            continue;
        }
        members.sort_unstable_by(|a, b| compare(&TableRow::Single(a), &TableRow::Single(b)));
        let Some(&primary) = members.first() else { continue; };
        // Length-prefix the identity so separators inside paths or names cannot collide.
        let key = format!("{apple}:{}:{identity}{user}", identity.len());
        let expanded = expanded_groups.contains(&key);
        let mut totals = [0.0; 4];
        for &member in &members {
            for (total, value) in totals.iter_mut().zip(TableRow::Single(member).metrics()) {
                *total += non_nan(value);
            }
        }
        let [rx_kbps, tx_kbps, cpu_percent, ram_mb] = totals;
        let mut ports = members.iter().flat_map(|e| &e.ports);
        let first_port = ports.next();
        let representative_port = first_port.filter(|port| port.external)
            .or_else(|| ports.find(|port| port.external)).or(first_port);
        let representative_interface = members.iter().flat_map(|e| &e.interfaces)
            .find(|iface| !iface.is_empty()).map(String::as_str);
        let group = ProcessGroup { key, primary, count: members.len(), expanded, rx_kbps, tx_kbps, cpu_percent, ram_mb,
            representative_port, representative_interface, locked: user == "root" && !deep_scan };
        if expanded { child_count += members.len(); } else { members.clear(); }
        top.push((TableRow::Group(group), members));
    }
    top.sort_unstable_by(|(a, _), (b, _)| compare(a, b));
    let mut rows = Vec::with_capacity(top.len() + child_count);
    for (row, members) in top {
        let group_key = match &row {
            TableRow::Group(group) if group.expanded => Some(Arc::<str>::from(group.key.as_str())),
            _ => None,
        };
        rows.push(row);
        if let Some(group_key) = group_key {
            rows.extend(members.into_iter().map(|entry| TableRow::Child { entry, group_key: Arc::clone(&group_key) }));
        }
    }
    rows
}

pub(super) const SEARCH_ID: &str = "macpulse-search";

#[allow(clippy::too_many_arguments)]
#[rustfmt::skip]
pub fn render_filter_bar(
    ui: &mut Ui, p: &Palette, lang: Lang, active_filter: FilterTab, all_count: usize,
    counts: HygieneCounts, search_query: &mut String, focus_search: bool,
) -> FilterTab {
    let l = labels(lang);
    let mut active = active_filter;
    let tabs = [
        (FilterTab::All, l.all, all_count, None),
        (FilterTab::Unknown, l.unknown, counts.unknown, Some(p.amber)),
        (FilterTab::Ports, l.listen, counts.ports, None),
        (FilterTab::Autostart, l.autostart, counts.autostart, None),
        (FilterTab::Orphan, l.leftovers, counts.orphan, Some(p.red)),
    ].map(|(tab, name, count, accent)| {
        let title = ui.painter().layout_no_wrap(name.into(), FontId::monospace(10.5), Color32::PLACEHOLDER);
        let count = ui.painter().layout_no_wrap(count.to_string(), FontId::monospace(9.5), Color32::PLACEHOLDER);
        (tab, title, count, accent)
    });
    let tabs_width = tabs.iter().map(|(_, title, count, _)| title.size().x + count.size().x + 29.0).sum::<f32>() + 20.0;
    let render_tabs = |ui: &mut Ui| ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        for (tab, title, count, accent) in tabs {
            let (id, r) = ui.allocate_space(vec2(title.size().x + count.size().x + 29.0, 24.0));
            let response = ui.interact(r, id, Sense::click());
            if response.clicked() { active = tab; }
            let (fill, stroke) = if active == tab { (p.sel_bg, p.sel_border) }
                else if response.hovered() || response.has_focus() { (p.panel, p.border_hi) } else { (p.panel, p.border) };
            let text = if active == tab || response.hovered() { p.text } else { p.dim };
            let paint = ui.painter();
            paint.rect(r, 5, fill, Stroke::new(1.0, stroke), StrokeKind::Inside);
            let start = r.left() + 8.0;
            let badge = Rect::from_min_size(pos2(start + title.size().x + 5.0, r.center().y - count.size().y / 2.0), count.size() + vec2(8.0, 0.0));
            paint.galley(pos2(start, r.center().y - title.size().y / 2.0), title, text);
            paint.rect_filled(badge, 3, accent.map_or(Color32::from_white_alpha(20), |c| tint(c, 56)));
            paint.galley(badge.min + vec2(4.0, 0.0), count, accent.unwrap_or(text));
        }
    });
    let mut search = |ui: &mut Ui| ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        let width = ui.available_width().min(200.0);
        let r = ui.add(TextEdit::singleline(search_query).id(Id::new(SEARCH_ID)).font(FontId::monospace(11.0))
            .hint_text(l.search).desired_width(width).margin(Margin { left: 22, right: 8, top: 4, bottom: 4 })
            .background_color(p.panel));
        if focus_search { r.request_focus(); }
        if r.has_focus() || focus_search {
            ui.painter().rect_stroke(r.rect, 5, Stroke::new(1.0, p.cyan), StrokeKind::Inside);
        }
        ui.painter().text(r.rect.left_center() + vec2(7.0, 0.0), Align2::LEFT_CENTER, "/", FontId::monospace(10.5), p.dim);
    });
    if ui.available_width() >= tabs_width + 148.0 {
        ui.horizontal(|ui| { render_tabs(ui); search(ui); });
    } else { render_tabs(ui); search(ui); }
    ui.add_space(6.0);
    active
}

pub struct TableOutcome {
    pub selected_id: Option<String>,
    pub toggled_group: Option<String>,
    pub(super) selected_group: Option<String>,
    pub sort_col: SortColumn,
    pub sort_dir: SortDir,
    pub reveal_apple_clicked: bool,
}

const ROW_HEIGHT: f32 = 27.0;

#[allow(clippy::too_many_arguments)]
#[rustfmt::skip]
pub fn render_process_table(
    ui: &mut Ui, p: &Palette, lang: Lang, entries: &[&AuditEntry], expanded_groups: &HashSet<String>, selected_id: Option<&str>,
    deep_scan: bool, sort_col: SortColumn, sort_dir: SortDir, hidden_apple_matches: usize, follow_selection: bool,
) -> TableOutcome {
    let rows = build_table_rows(entries, expanded_groups, sort_col, sort_dir, deep_scan);
    let selected = rows.iter().position(|row| Some(row.entry().id.as_str()) == selected_id);
    render_table_rows(ui, p, lang, &rows, selected, deep_scan, sort_col, sort_dir, hidden_apple_matches, follow_selection)
}

#[allow(clippy::too_many_arguments)]
#[rustfmt::skip]
pub(super) fn render_table_rows(
    ui: &mut Ui, p: &Palette, lang: Lang, rows: &[TableRow<'_>], selected: Option<usize>,
    deep_scan: bool, sort_col: SortColumn, sort_dir: SortDir, hidden_apple_matches: usize, follow_selection: bool,
) -> TableOutcome {
    let l = labels(lang);
    let captions = [(l.process, Some(SortColumn::Name)), (l.port, None),
        (l.traffic, Some(SortColumn::Traffic)), (l.cpu, Some(SortColumn::Cpu)), (l.ram, Some(SortColumn::Ram))];
    let by = match sort_col { SortColumn::Name => l.process, SortColumn::Traffic => l.traffic, SortColumn::Cpu => l.cpu, SortColumn::Ram => l.ram };
    let arrow = if sort_dir == SortDir::Desc { '↓' } else { '↑' };
    let subtitle = format!("{}: {by} {arrow}", l.sort);
    let mut selected = selected.or_else(|| (!rows.is_empty()).then_some(0));
    let mut outcome = TableOutcome { selected_id: None, selected_group: None, toggled_group: None,
        sort_col, sort_dir, reveal_apple_clicked: false };
    btop_panel(ui, p, "3", l.table_title, &subtitle, true, |ui| {
        let scroll = &mut ui.spacing_mut().scroll;
        scroll.floating = true;
        scroll.bar_width = 5.0;
        ui.add_space(2.0);
        let (header, _) = ui.allocate_exact_size(vec2(ui.available_width(), 23.0), Sense::hover());
        for (i, ((caption, column), cell)) in captions.into_iter().zip(cells(header)).enumerate() {
            let response = column.map(|col| (col, ui.interact(cell, ui.id().with(col as u8), Sense::click())));
            let mut color = p.dim;
            if let Some((col, r)) = response {
                if r.clicked() {
                    outcome.sort_col = col;
                    outcome.sort_dir = if col == sort_col && sort_dir == SortDir::Desc { SortDir::Asc } else { SortDir::Desc };
                }
                if r.hovered() || r.has_focus() || col == outcome.sort_col { color = p.text; }
            }
            text(ui.painter(), cell, caption.to_uppercase(), 9.5, color, i >= 2);
        }
        ui.painter().hline(header.x_range(), header.bottom(), Stroke::new(1.0, p.border));
        ui.spacing_mut().item_spacing.y = 0.0;
        let hint_height = if hidden_apple_matches > 0 { 32.0 } else { 0.0 };
        let height = (ui.available_height() - hint_height).max(0.0);
        ScrollArea::vertical().max_height(height).auto_shrink([false, false]).show_rows(ui, ROW_HEIGHT, rows.len(), |ui, range| {
            if follow_selection && let Some(i) = selected {
                let pos = ui.next_widget_position() + vec2(0.0, (i as f32 - range.start as f32) * ROW_HEIGHT);
                ui.scroll_to_rect(Rect::from_min_size(pos, vec2(1.0, ROW_HEIGHT)), None);
            }
            let start = range.start;
            for (offset, row) in rows[range].iter().enumerate() {
                let i = start + offset;
                let (_, r) = ui.allocate_space(vec2(header.width(), ROW_HEIGHT));
                let id = match row {
                    TableRow::Group(group) => ui.id().with(("group", &group.key)),
                    _ => ui.id().with(("process", &row.entry().id)),
                };
                let response = ui.interact(r, id, Sense::click());
                if response.clicked() {
                    selected = Some(i);
                    if let TableRow::Group(group) = row { outcome.toggled_group = Some(group.key.clone()); }
                }
                draw_row(ui.painter(), p, r, row, lang, deep_scan, selected == Some(i), response.hovered());
            }
        });
        if hidden_apple_matches > 0 {
            let message = match lang {
                Lang::Ru => format!("Найдено ещё {hidden_apple_matches} среди скрытых системных — показать"),
                Lang::En => format!("{hidden_apple_matches} more matches in hidden Apple system items — show"),
            };
            ui.add_space(4.0);
            outcome.reveal_apple_clicked = ui.add(Button::new(RichText::new(message).monospace().size(10.5).color(p.dim)).wrap().frame(false)).clicked();
        }
    });
    if let Some(row) = selected.and_then(|i| rows.get(i)) {
        outcome.selected_id = Some(row.entry().id.clone());
        if let TableRow::Group(group) = row { outcome.selected_group = Some(group.key.clone()); }
    }
    outcome
}

fn cells(row: Rect) -> [Rect; 5] {
    let edges = [0.0, 0.32, 0.56, 0.75, 0.84, 1.0].map(|f| row.left() + f * row.width());
    std::array::from_fn(|i| Rect::from_x_y_ranges(edges[i]..=edges[i + 1], row.y_range()))
}

fn tint(color: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
}

#[rustfmt::skip]
fn galley(paint: &Painter, value: impl Into<String>, size: f32, color: Color32, width: f32) -> std::sync::Arc<Galley> {
    let mut job = text::LayoutJob::simple_singleline(value.into(), FontId::monospace(size), color);
    job.wrap.max_width = width.max(0.0);
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    paint.layout_job(job)
}

#[rustfmt::skip]
fn text(paint: &Painter, r: Rect, value: impl Into<String>, size: f32, color: Color32, right: bool) {
    let r = r.shrink2(vec2(6.0, 0.0));
    if r.width() <= 0.0 { return; }
    let g = galley(paint, value, size, color, r.width());
    let x = if right { r.right() - g.size().x } else { r.left() };
    paint.with_clip_rect(r).galley(pos2(x, r.center().y - g.size().y / 2.0), g, color);
}

#[rustfmt::skip]
fn pill(paint: &Painter, r: Rect, g: std::sync::Arc<Galley>, color: Color32, pad: f32, fill: Color32, stroke: Stroke) -> Rect {
    let paint = paint.with_clip_rect(r);
    let pos = pos2(r.left() + pad, r.center().y - g.size().y / 2.0);
    let badge = Rect::from_min_size(pos, g.size()).expand2(vec2(pad, 1.0));
    paint.rect(badge, 3, fill, stroke, StrokeKind::Inside);
    paint.galley(pos, g, color);
    badge
}

#[allow(clippy::too_many_arguments)]
#[rustfmt::skip]
fn draw_row(paint: &Painter, p: &Palette, row: Rect, item: &TableRow<'_>, lang: Lang, deep_scan: bool, selected: bool, hovered: bool) {
    if selected {
        paint.rect_filled(row, 0, p.sel_bg);
        paint.rect_filled(Rect::from_min_size(row.min, vec2(2.0, row.height())), 0, p.sel_border);
    } else if hovered { paint.rect_filled(row, 0, Color32::from_white_alpha(9)); }
    paint.hline(row.x_range(), row.bottom(), Stroke::new(1.0, Color32::from_white_alpha(9)));
    let [mut name, mut network, traffic, cpu, mut ram] = cells(row);
    let e = item.entry();
    let group = if let TableRow::Group(group) = item { Some(group) } else { None };
    let child = item.is_child();
    let running = e.pid.is_some();
    let locked = group.map_or(running && e.user == "root" && !deep_scan, |g| g.locked);
    let [rx, tx, cpu_percent, ram_mb] = item.metrics();
    let fade = |c: Color32| if running { c } else { c.gamma_multiply(0.5) };
    let status = match (e.trust, running) {
        (TrustStatus::Orphan, _) => p.red, (_, false) => p.dim, (TrustStatus::Apple, _) => p.blue,
        (TrustStatus::Ok, _) => p.green, (TrustStatus::New, _) => p.amber,
        (TrustStatus::Root, _) => p.purple, (TrustStatus::Stopped, _) => p.dim,
    };
    if let Some(group) = group {
        text(paint, Rect::from_min_size(name.min, vec2(22.0, name.height())),
            if group.expanded { "▾" } else { "▸" }, 11.0, p.dim, false);
        name.min.x += 14.0;
    }
    if child { name.min.x += 14.0 + 19.0 + 16.0; } else {
        paint.with_clip_rect(name).circle_filled(name.left_center() + vec2(9.5, 0.0), 3.5, fade(status));
        name.min.x += 19.0;
    }
    let source = if e.trust == TrustStatus::Orphan { Some(SourceTag::Orphan) }
        else if e.is_apple_system { Some(SourceTag::Apple) } else { e.sources.first().copied() };
    let (tag, color) = match source {
        Some(SourceTag::App) => ("APP", p.dim), Some(SourceTag::Daemon) => ("DAEMON", p.purple),
        Some(SourceTag::Tun) => ("TUN", p.cyan), Some(SourceTag::Port) => ("PORT", p.dim),
        Some(SourceTag::Apple) => ("APPLE", p.dim), Some(SourceTag::Cron) => ("CRON", p.dim),
        Some(SourceTag::Orphan) => (if lang == Lang::Ru { "ХВОСТ" } else { "ORPHAN" }, p.red), None => ("", p.dim),
    };
    if name.width() > 0.0 {
        let paint = paint.with_clip_rect(name);
        let tag_g = (!tag.is_empty() && !child).then(|| galley(&paint, tag, 9.0, fade(color), name.width()));
        let count = group.map(|g| galley(&paint, format!("×{}", g.count), 9.0, p.dim, name.width()));
        let badge_width = |g: &Arc<Galley>| g.size().x + 14.0;
        let reserved = tag_g.as_ref().map_or(0.0, badge_width) + count.as_ref().map_or(0.0, badge_width);
        let label = if let (true, Some(pid)) = (child, e.pid) { Cow::Owned(format!("└ PID {pid}")) }
            else { Cow::Borrowed(e.name.as_str()) };
        let g = galley(&paint, label, 11.0, fade(p.text), (name.width() - reserved - 6.0).min(145.0));
        let size = g.size();
        paint.galley(pos2(name.left(), name.center().y - size.y / 2.0), g, fade(p.text));
        name.min.x += size.x + 6.0;
        if let Some(count) = count {
            name.min.x = pill(&paint, name, count, p.dim, 4.0, tint(p.dim, 32), Stroke::NONE).right() + 6.0;
        }
        if let Some(tag_g) = tag_g {
            pill(&paint, name, tag_g, fade(color), 4.0, Color32::TRANSPARENT, Stroke::new(1.0, fade(tint(color, 103))));
        }
    }
    let (port, iface) = if let Some(group) = group { (group.representative_port, group.representative_interface) }
        else { (e.ports.iter().find(|port| port.external).or_else(|| e.ports.first()), e.interfaces.first().map(String::as_str)) };
    let iface = iface.unwrap_or("—");
    let hide_traffic = locked && matches!(item, TableRow::Single(_));
    let root_badge = locked && (hide_traffic || port.is_none());
    let (net, color, fill, border) = if root_badge {
        (format!("root · {iface}"), p.purple, tint(p.purple, 26), Stroke::new(1.0, tint(p.purple, 103)))
    } else if let Some(port) = port {
        let color = if port.external { p.amber } else { p.dim };
        (format!("{}:{}", port.addr, port.port), color, tint(color, if port.external { 41 } else { 12 }), Stroke::new(1.0, tint(color, 102)))
    } else { (iface.into(), p.dim, Color32::TRANSPARENT, Stroke::NONE) };
    network = network.shrink2(vec2(6.0, 0.0));
    if network.width() > 10.0 {
        let g = galley(paint, net, 10.0, fade(color), network.width() - 10.0);
        let badge = pill(paint, network, g, fade(color), 5.0, fade(fill), if root_badge { Stroke::NONE } else { border });
        if root_badge {
            let b = badge.shrink(0.5);
            let outline = [b.left_top(), b.right_top(), b.right_bottom(), b.left_bottom(), b.left_top()];
            paint.with_clip_rect(network).extend(Shape::dashed_line(&outline, border, 3.0, 2.0));
        }
    }
    let rate = if hide_traffic { "root".into() } else { fmt_compact_rate(rx, tx) };
    text(paint, traffic, rate, 11.0, fade(if locked { p.purple } else if rx > 200.0 { p.cyan } else { p.text }), true);
    text(paint, cpu, if running { format!("{:.1}%", positive(cpu_percent)) } else { "—".into() }, 11.0,
        if !running { p.dim } else if cpu_percent > 5.0 { p.amber } else { p.green }, true);
    let mb = if running { positive(ram_mb) } else { 0.0 };
    if ram.width() >= 65.0 {
        let bar = Rect::from_center_size(ram.right_center() - vec2(20.0, 0.0), vec2(28.0, 4.0));
        paint.rect_filled(bar, 2, fade(Color32::from_white_alpha(20)));
        paint.rect_filled(Rect::from_min_size(bar.min, vec2(bar.width() * (mb / 1250.0).min(1.0) as f32, bar.height())), 2, p.blue);
        ram.max.x = bar.left() + 1.0;
    }
    text(paint, ram, if running { format!("{mb:.0}M") } else { "—".into() }, 11.0, fade(p.text), true);
}
