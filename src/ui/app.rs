use super::{i18n::labels, inspector::*, table::*, telemetry::*, theme::*};
#[rustfmt::skip]
use crate::{
    actions::{ActionKind, DeepScanData, PlannedAction, apply_deep_scan, execute_action, execute_action_with_session, plan_action, run_deep_scan_session},
    audit::{VerdictTone, apply_audit, build_verdict, detect_orphan, installed_app_names, store::*},
    collect::{Collector, proc_net::NetTracker}, model::{AuditEntry, FilterTab, Lang, Snapshot, ThemeId, TrustStatus},
    session::{DEFAULT_TTL, DeepScanSession},
};
use eframe::{egui::*, icon_data::IconDataExt};
#[rustfmt::skip]
use std::{collections::HashSet, io, path::{Path, PathBuf}, process::Command, sync::{Arc, Mutex, PoisonError, TryLockError, atomic::{AtomicBool, Ordering::Relaxed}, mpsc}, thread, time::{Duration, Instant}};

const SCREENSHOT_TIMEOUT_SECS: f64 = 10.0;
const SCREENSHOT_SETTLE_FRAMES: u8 = 2;

fn should_request_screenshot(
    has_snapshot: bool,
    settle_frames: u8,
    elapsed_secs: f64,
    already_requested: bool,
) -> bool {
    !already_requested
        && settle_frames >= SCREENSHOT_SETTLE_FRAMES
        && (has_snapshot || elapsed_secs >= SCREENSHOT_TIMEOUT_SECS)
}

pub fn step_selection(ids: &[String], current: Option<&str>, delta: isize) -> Option<String> {
    let current = current.and_then(|id| ids.iter().position(|row| row == id));
    step_index(ids.len(), current, delta).map(|i| ids[i].clone())
}

fn step_index(len: usize, current: Option<usize>, delta: isize) -> Option<usize> {
    let last = len.checked_sub(1)?;
    Some(current.map_or(0, |i| i.saturating_add_signed(delta).min(last)))
}

enum Update {
    HostRam(f64),
    DeepStarted(Result<(DeepScanSession, DeepScanData), String>),
    Deep(Result<DeepScanData, String>),
    Action {
        result: Result<String, String>,
        used_session: bool,
    },
}

#[rustfmt::skip]
struct Background {
    snapshots: mpsc::Receiver<(Snapshot, Vec<String>)>, refresh: mpsc::SyncSender<()>, pause: Arc<AtomicBool>,
    updates: mpsc::Receiver<Update>, send: mpsc::Sender<Update>, ctx: Context,
    last_tick: Option<Instant>, action_busy: bool,
}

#[rustfmt::skip]
impl Background {
    fn start(ctx: Context) -> Self {
        let (send_snapshot, snapshots) = mpsc::sync_channel(1);
        let (send, updates) = mpsc::channel();
        let (refresh, wake) = mpsc::sync_channel(1);
        let pause = Arc::new(AtomicBool::new(false));
        let (ctx_worker, host, paused) = (ctx.clone(), send.clone(), Arc::clone(&pause));
        thread::spawn(move || {
            let ram = Command::new("/usr/sbin/sysctl").args(["-n", "hw.memsize"]).output().ok()
                .and_then(|o| std::str::from_utf8(&o.stdout).ok()?.trim().parse::<f64>().ok()).unwrap_or_default();
            if host.send(Update::HostRam(ram / 1024_f64.powi(3))).is_err() { return; }
            ctx_worker.request_repaint();
            let (mut collector, mut manual) = (Collector::default(), true);
            loop {
                let tick = Instant::now();
                if manual || !paused.load(Relaxed) {
                    if send_snapshot.send((collector.collect(), installed_app_names(Path::new("/Applications")))).is_err() { break; }
                    ctx_worker.request_repaint();
                }
                manual = match wake.recv_timeout(Duration::from_secs(1).saturating_sub(tick.elapsed())) {
                    Ok(()) => true,
                    Err(mpsc::RecvTimeoutError::Timeout) => false,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
            }
        });
        Self { snapshots, updates, send, refresh, pause, ctx, last_tick: None, action_busy: false }
    }
    fn run(&self, task: impl FnOnce() -> Update + Send + 'static) {
        let (send, ctx) = (self.send.clone(), self.ctx.clone());
        thread::spawn(move || { if send.send(task()).is_ok() { ctx.request_repaint(); } });
    }
}

#[rustfmt::skip]
pub struct MacPulseApp {
    pub state: AppState,
    state_path: PathBuf, quarantine_dir: PathBuf,
    snapshot: Snapshot, history: TelemetryHistory, installed_apps: Vec<String>, host_ram_gb: f64,
    active_filter: FilterTab, search_query: String, focus_search: bool, show_apple_system: bool, paused: bool,
    deep_scan: bool, deep_scan_busy: bool, deep_scan_data: Option<DeepScanData>,
    deep_scan_session: Option<Arc<Mutex<DeepScanSession>>>, deep_scan_deadline: Option<Instant>,
    sort_col: SortColumn, sort_dir: SortDir,
    expanded_groups: HashSet<String>, selected_group: Option<String>,
    pub selected_id: Option<String>,
    note_draft: String,
    pub pending_confirm: Option<PendingConfirm>,
    pub toast: (String, VerdictTone),
    pub screenshot: Option<PathBuf>,
    screenshot_settle_frames: u8,
    screenshot_requested: bool,
    background: Option<Background>,
    base_snapshot: Option<Snapshot>, applied_theme: Option<ThemeId>,
}

#[rustfmt::skip]
impl MacPulseApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts(&cc.egui_ctx);
        let state_path = default_state_path();
        let home = std::env::var_os("HOME").filter(|h| !h.is_empty()).map_or_else(|| PathBuf::from("."), PathBuf::from);
        let mut app = Self::for_test(Snapshot::default(), load_state(&state_path), state_path, home.join(".macpulse-quarantine"));
        app.background = Some(Background::start(cc.egui_ctx.clone())); app
    }
    pub fn for_test(snapshot: Snapshot, state: AppState, state_path: PathBuf, quarantine_dir: PathBuf) -> Self {
        let mut app = Self {
            state, state_path, quarantine_dir, snapshot, history: TelemetryHistory::default(), installed_apps: Vec::new(),
            host_ram_gb: 0.0, active_filter: FilterTab::All, search_query: String::new(), focus_search: false,
            show_apple_system: false, paused: false, deep_scan: false, deep_scan_busy: false, deep_scan_data: None,
            deep_scan_session: None, deep_scan_deadline: None,
            sort_col: SortColumn::Traffic, sort_dir: SortDir::Desc, selected_id: None, note_draft: String::new(),
            expanded_groups: HashSet::new(), selected_group: None,
            pending_confirm: None, toast: (String::new(), VerdictTone::Info), background: None, screenshot: None,
            screenshot_settle_frames: 0, screenshot_requested: false,
            base_snapshot: None, applied_theme: None,
        };
        app.audit(); app
    }
    pub fn toggle_lang(&mut self) {
        self.state.lang = if self.state.lang == Lang::Ru { Lang::En } else { Lang::Ru };
        self.toast.0.clear(); self.persist();
    }
    pub fn set_theme(&mut self, theme: ThemeId) { if self.state.theme != theme { self.state.theme = theme; self.persist(); } }
    fn persist(&mut self) {
        if let Err(err) = save_state(&self.state_path, &self.state) { self.error("Не удалось сохранить настройки", "Could not save settings", &err.to_string()); }
    }
    fn tr<'a>(&self, ru: &'a str, en: &'a str) -> &'a str { if self.state.lang == Lang::Ru { ru } else { en } }
    fn error(&mut self, ru: &str, en: &str, detail: &str) { self.toast = (format!("{}: {detail}", self.tr(ru, en)), VerdictTone::Danger); }
    fn status(&mut self, ru: &str, en: &str) { self.toast = (self.tr(ru, en).into(), VerdictTone::Info); }
    fn footer_text(&self, hint: &'static str) -> &str {
        if !self.toast.0.is_empty() { &self.toast.0 }
        else if self.selected_id.is_none() { hint }
        else { "" }
    }
    fn schedule_screenshot(&mut self, ctx: &Context) {
        if self.screenshot.is_none() || self.screenshot_requested || ctx.current_pass_index() != 0 { return; }
        let has_snapshot = self.background.as_ref().is_some_and(|bg| bg.last_tick.is_some());
        let elapsed_secs = ctx.input(|i| i.time);
        if should_request_screenshot(has_snapshot, self.screenshot_settle_frames, elapsed_secs, self.screenshot_requested) {
            self.screenshot_requested = true;
            ctx.send_viewport_cmd(ViewportCommand::Screenshot(UserData::default()));
            ctx.request_repaint();
        } else if has_snapshot || elapsed_secs >= SCREENSHOT_TIMEOUT_SECS {
            self.screenshot_settle_frames += 1;
            ctx.request_repaint();
        } else {
            ctx.request_repaint_after(Duration::from_secs_f64(SCREENSHOT_TIMEOUT_SECS - elapsed_secs));
        }
    }
    fn refresh(&self) { if let Some(bg) = &self.background { let _ = bg.refresh.try_send(()); } }
    fn refresh_deep_scan(&mut self) {
        if let (Some(bg), Some(session)) = (&self.background, &self.deep_scan_session)
            && !self.deep_scan_busy && !bg.action_busy
        {
            self.deep_scan_busy = true;
            let session = Arc::clone(session);
            bg.run(move || Update::Deep(with_deep_scan_session(&session, run_deep_scan_session)));
        }
    }
    fn entry(&self) -> Option<&AuditEntry> { let id = self.selected_id.as_deref()?; self.snapshot.entries.iter().find(|e| e.id == id) }
    fn trust_keys(entry: &AuditEntry) -> impl Iterator<Item = &str> { std::iter::once(entry.id.as_str()).chain(entry.autostart.iter().map(|item| item.label.as_str())) }
    fn note<'a>(&'a self, entry: &'a AuditEntry) -> Option<&'a Option<String>> { Self::trust_keys(entry).find_map(|key| self.state.trusted.get(key)) }

    fn audit(&mut self) {
        let trusted = &self.state.trusted;
        for entry in &mut self.snapshot.entries {
            if entry.trust == TrustStatus::Ok && !Self::trust_keys(entry).any(|key| trusted.contains_key(key)) {
                entry.trust = match (entry.pid, entry.user.as_str()) { (None, _) => TrustStatus::Stopped, (Some(_), "root") => TrustStatus::Root, _ => TrustStatus::New };
            }
        }
        apply_audit(&mut self.snapshot, trusted, Path::exists, &self.installed_apps);
    }
    fn select(&mut self, id: Option<String>) {
        if self.selected_id == id { return; }
        (self.selected_id, self.pending_confirm) = (id, None);
        self.note_draft = self.entry().and_then(|e| self.note(e)).and_then(Clone::clone).unwrap_or_default();
    }
    fn plan(&mut self, kind: ActionKind) -> Option<PlannedAction> {
        plan_action(self.entry()?, kind, &self.quarantine_dir)
            .inspect_err(|err| self.error("Действие недоступно", "Action unavailable", err)).ok()
    }
    fn execute(&mut self, plan: PlannedAction) {
        let session = if plan.requires_admin && self.deep_scan_remaining().is_some() {
            self.deep_scan_session.clone()
        } else {
            None
        };
        if let Some(bg) = &mut self.background {
            bg.action_busy = true;
            bg.run(move || {
                let result = if let Some(session) = &session {
                    with_deep_scan_session(session, |guard| execute_action_with_session(&plan, guard))
                } else {
                    execute_action(&plan)
                };
                Update::Action { result, used_session: session.is_some() }
            });
        }
    }
    pub fn apply_inspector_event(&mut self, event: InspectorEvent) {
        use InspectorEvent::*;
        match event {
            ExecuteConfirm | RevealInFinder | OpenLoginItems if self.deep_scan_busy || self.background.as_ref().is_some_and(|bg| bg.action_busy) =>
                self.status("Дождитесь завершения текущей операции", "Wait for the current operation to finish"),
            TriggerDeepScan => self.toggle_deep_scan(),
            CancelConfirm => self.pending_confirm = None,
            RequestConfirm(kind) => self.pending_confirm = self.plan(kind).zip(self.selected_id.clone())
                .map(|(plan, entry_id)| PendingConfirm { entry_id, plan }),
            ExecuteConfirm => {
                if let Some(pending) = self.pending_confirm.take() && self.selected_id.as_deref() == Some(&pending.entry_id)
                    && self.plan(pending.plan.kind).as_ref() == Some(&pending.plan) { self.execute(pending.plan); }
            }
            RevealInFinder | OpenLoginItems => {
                let kind = if event == RevealInFinder { ActionKind::RevealInFinder } else { ActionKind::OpenLoginItems };
                if let Some(plan) = self.plan(kind) { self.execute(plan); }
            }
            ToggleTrust | SaveNote(_) => {
                let Some(entry) = self.snapshot.entries.iter().find(|e| Some(e.id.as_str()) == self.selected_id.as_deref() && !e.is_apple_system) else { return; };
                let trusted_key = Self::trust_keys(entry).find(|key| self.state.trusted.contains_key(*key));
                if let SaveNote(note) = event {
                    let Some(key) = trusted_key else { return; };
                    self.note_draft.clone_from(&note); self.state.trusted.insert(key.into(), Some(note));
                } else if trusted_key.is_some() {
                    for key in Self::trust_keys(entry) { self.state.trusted.remove(key); }
                    self.note_draft.clear();
                } else { self.state.trusted.insert(trust_key(entry), None); }
                self.audit(); self.status("Сохранено", "Saved"); self.persist();
            }
        }
    }
    fn toggle_deep_scan(&mut self) {
        if self.deep_scan {
            self.close_deep_scan(false);
        } else if let Some(bg) = &self.background && !self.deep_scan_busy && !bg.action_busy {
            self.deep_scan_busy = true;
            bg.run(|| Update::DeepStarted(DeepScanSession::start(DEFAULT_TTL).and_then(|mut session| {
                let data = run_deep_scan_session(&mut session)?;
                Ok((session, data))
            })));
            self.status("Запрошено сканирование", "Deep Scan requested");
        }
    }
    fn close_deep_scan(&mut self, expired: bool) {
        if let Some(session) = self.deep_scan_session.take() && let Ok(mut guard) = session.try_lock() {
            guard.close();
        }
        // If a task holds the lock, dropping its last Arc closes the helper when it returns.
        self.deep_scan_deadline = None;
        (self.deep_scan, self.deep_scan_data) = (false, None);
        if let Some(base) = self.base_snapshot.take() { self.snapshot = base; self.audit(); }
        if expired {
            self.status("Сессия сканирования истекла", "Deep Scan session expired");
        } else {
            self.status("Сканирование отключено", "Deep Scan off");
        }
    }
    fn deep_scan_remaining(&mut self) -> Option<Duration> {
        let session = self.deep_scan_session.as_ref()?;
        let remaining = match session.try_lock() {
            Ok(guard) if !guard.is_expired() => guard.remaining(),
            Ok(_) | Err(TryLockError::Poisoned(_)) => Duration::ZERO,
            // Never wait on a privileged request just to paint the header.
            Err(TryLockError::WouldBlock) => self.deep_scan_deadline?.saturating_duration_since(Instant::now()),
        };
        if remaining.is_zero() {
            self.close_deep_scan(true);
            None
        } else {
            Some(remaining)
        }
    }
    fn session_error(&mut self, ru: &str, en: &str, err: &str) {
        if self.deep_scan_session.is_some() {
            if self.deep_scan_remaining().is_none() { return; }
            if session_disconnected(err) { self.close_deep_scan(false); }
        }
        self.error(ru, en, err);
    }
    fn replace_deep_scan_data(&mut self, data: DeepScanData) {
        if let Some(base) = self.base_snapshot.take() { self.snapshot = base; }
        // A one-shot counter sample cannot produce rates; retain only the metadata.
        self.deep_scan_data = Some(DeepScanData { bytes_by_pid: Default::default(), ..data });
        self.merge_deep_scan();
    }
    fn merge_deep_scan(&mut self) {
        if let Some(data) = &self.deep_scan_data {
            self.base_snapshot = Some(self.snapshot.clone());
            apply_deep_scan(&mut self.snapshot, data, &mut NetTracker::default(), 0.0);
        }
        self.audit();
    }
    fn drain(&mut self) {
        while let Some(update) = self.background.as_ref().and_then(|bg| bg.updates.try_recv().ok()) {
            match update {
                Update::HostRam(ram) => self.host_ram_gb = ram,
                Update::DeepStarted(result) => {
                    self.deep_scan_busy = false;
                    match result {
                        Ok((session, data)) => {
                            self.deep_scan_deadline = Some(Instant::now() + session.remaining());
                            self.deep_scan_session = Some(Arc::new(Mutex::new(session)));
                            self.deep_scan = true;
                            self.replace_deep_scan_data(data);
                            self.status("Сканирование активно (5:00)", "Deep Scan active (5:00)");
                        }
                        Err(err) => self.error("Сканирование не выполнено", "Deep Scan failed", &err),
                    }
                }
                Update::Deep(result) => {
                    self.deep_scan_busy = false;
                    if self.deep_scan_session.is_none() { continue; }
                    match result {
                        Ok(data) => {
                            self.replace_deep_scan_data(data);
                            self.status("Данные сканирования обновлены", "Deep Scan refreshed");
                        }
                        Err(err) => self.session_error("Сканирование не выполнено", "Deep Scan failed", &err),
                    }
                }
                Update::Action { result, used_session } => {
                    if let Some(bg) = &mut self.background { bg.action_busy = false; }
                    match result {
                        Ok(_) => { self.status("Действие выполнено", "Action complete"); self.refresh(); }
                        Err(err) if used_session => self.session_error("Действие не выполнено", "Action failed", &err),
                        Err(err) => self.error("Действие не выполнено", "Action failed", &err),
                    }
                }
            }
        }
        while let Some(bg) = &mut self.background {
            let Ok((snapshot, apps)) = bg.snapshots.try_recv() else { break; };
            let dt = bg.last_tick.replace(Instant::now()).map_or(0.0, |then| then.elapsed().as_secs_f64());
            (self.snapshot, self.installed_apps) = (snapshot, apps);
            self.merge_deep_scan(); self.history.push_snapshot(&self.snapshot, dt);
        }
    }
    fn render_table(&mut self, ui: &mut Ui, p: &Palette, lang: Lang, delta: isize, disclosure: Option<Key>) {
        let (entries, hidden) = filter_entries(&self.snapshot, self.show_apple_system, self.active_filter, &self.search_query, self.deep_scan);
        let build = |expanded: &HashSet<String>| build_table_rows(&entries, expanded, self.sort_col, self.sort_dir, self.deep_scan);
        let mut rows = build(&self.expanded_groups);
        // The header and its primary PID share an Inspector ID, not a row position.
        let current = self.selected_group.as_ref().and_then(|key| rows.iter().position(|row|
            matches!(row, TableRow::Group(group) if &group.key == key)))
            .or_else(|| rows.iter().rposition(|row| Some(row.entry().id.as_str()) == self.selected_id.as_deref()));
        let mut selected = step_index(rows.len(), current, delta);
        let mut changed = false;
        if let Some(i) = selected {
            match (disclosure, &rows[i]) {
                (Some(Key::ArrowRight), TableRow::Group(group)) if !group.expanded => {
                    changed = self.expanded_groups.insert(group.key.clone());
                }
                (Some(Key::ArrowLeft), TableRow::Group(group)) if group.expanded => {
                    changed = self.expanded_groups.remove(&group.key);
                }
                (Some(Key::ArrowLeft), TableRow::Child { group_key, .. }) => {
                    selected = rows[..i].iter().rposition(|row| matches!(row, TableRow::Group(_)));
                    changed = self.expanded_groups.remove(group_key.as_ref());
                }
                _ => {}
            }
        }
        // Toggling only changes rows after the selected header.
        if changed { rows = build(&self.expanded_groups); }
        let outcome = render_table_rows(ui, p, lang, &rows, selected, self.deep_scan, self.sort_col, self.sort_dir, hidden, delta != 0 || changed);
        self.selected_group = outcome.selected_group;
        if let Some(key) = outcome.toggled_group {
            if !self.expanded_groups.remove(&key) { self.expanded_groups.insert(key); }
            ui.ctx().request_repaint();
        }
        if self.selected_id != outcome.selected_id {
            self.select(outcome.selected_id);
            ui.ctx().request_repaint();
        }
        (self.sort_col, self.sort_dir) = (outcome.sort_col, outcome.sort_dir);
        self.show_apple_system |= outcome.reveal_apple_clicked;
    }
    fn hotkeys(&mut self, ctx: &Context) -> (isize, Option<Key>) {
        let focus = ctx.memory(|m| m.focused());
        let key = |k| ctx.input_mut(|i| i.consume_key(Modifiers::NONE, k));
        if key(Key::Escape) {
            if self.pending_confirm.take().is_none() && focus == Some(Id::new(SEARCH_ID)) { ctx.memory_mut(|m| m.surrender_focus(Id::new(SEARCH_ID))); }
            return (0, None);
        }
        if focus.is_some_and(|id| id == Id::new(SEARCH_ID) || TextEdit::load_state(ctx, id).is_some()) { return (0, None); }
        if key(Key::Slash) { self.focus_search = true; }
        if key(Key::K) { self.apply_inspector_event(InspectorEvent::RequestConfirm(ActionKind::StopProcess)); }
        if key(Key::A) { self.apply_inspector_event(InspectorEvent::RequestConfirm(ActionKind::RemoveAutostart)); }
        if key(Key::T) { self.apply_inspector_event(InspectorEvent::ToggleTrust); }
        if key(Key::D) { self.toggle_deep_scan(); }
        if key(Key::S) { self.show_apple_system ^= true; }
        if key(Key::R) {
            self.refresh();
            self.refresh_deep_scan();
            self.status("Запрошено обновление", "Refresh requested");
        }
        if key(Key::L) { self.toggle_lang(); }
        let delta = isize::from(key(Key::ArrowDown)) - isize::from(key(Key::ArrowUp));
        let disclosure = [Key::ArrowRight, Key::ArrowLeft].into_iter().find(|&arrow| key(arrow));
        (delta, disclosure)
    }

    fn render_filters(&mut self, ui: &mut Ui, p: &Palette, lang: Lang) {
        let (all, counts) = compute_counts(&self.snapshot, self.show_apple_system, self.deep_scan);
        let query = self.search_query.trim();
        let active_interface = (!query.is_empty()).then_some(query);
        let telemetry_action = render_telemetry_strip(ui, p, lang, &self.snapshot, &self.history, self.host_ram_gb, self.deep_scan, counts, active_interface);
        if let Some(tab) = telemetry_action.filter_tab { self.active_filter = tab; }
        if let Some(iface) = telemetry_action.clicked_interface {
            if query.eq_ignore_ascii_case(&iface) {
                self.search_query.clear();
            } else {
                self.search_query = iface;
                self.active_filter = FilterTab::All;
            }
        }
        self.active_filter = render_filter_bar(ui, p, lang, self.active_filter, all, counts, &mut self.search_query, std::mem::take(&mut self.focus_search));
    }
}

fn session_disconnected(err: &str) -> bool {
    // The session client returns stringified read/write failures and parses EOF as JSON.
    if err.starts_with("EOF while parsing ") {
        return true;
    }
    let Some(errno) = err
        .strip_suffix(')')
        .and_then(|err| err.rsplit_once(" (os error "))
        .and_then(|(_, errno)| errno.parse().ok())
    else {
        return false;
    };
    let error = io::Error::from_raw_os_error(errno);
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::NotConnected
    ) && error.to_string() == err
}

fn with_deep_scan_session<T>(
    session: &Mutex<DeepScanSession>,
    operation: impl FnOnce(&mut DeepScanSession) -> Result<T, String>,
) -> Result<T, String> {
    operation(&mut *session.lock().map_err(|err| err.to_string())?)
}

impl Drop for MacPulseApp {
    fn drop(&mut self) {
        if let Some(session) = self.deep_scan_session.take() {
            session
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .close();
        }
    }
}

#[cfg(test)]
#[path = "../../tests/support/app_regressions.rs"]
mod regressions;

#[cfg(test)]
#[test]
fn interface_click_replaces_search_and_clears_a_matching_query() {
    let mut snapshot = Snapshot::default();
    snapshot
        .telemetry
        .interfaces
        .push(crate::model::InterfaceBadge {
            name: "utun6".into(),
            addresses: vec!["10.8.0.2".into()],
            peers: vec![],
        });
    let mut app = MacPulseApp::for_test(
        snapshot,
        AppState::default(),
        PathBuf::new(),
        PathBuf::new(),
    );
    let ctx = Context::default();
    let p = Palette::for_theme(ThemeId::Tokyo);
    let frame = |app: &mut MacPulseApp, events| {
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1148.0, 500.0))),
                events,
                ..Default::default()
            },
            |ctx| {
                CentralPanel::default().show(ctx, |ui| app.render_filters(ui, &p, Lang::En));
            },
        )
    };
    for (query, tab, expected_query, expected_tab) in [
        ("other", FilterTab::Ports, "utun6", FilterTab::All),
        (" UTUN6 ", FilterTab::Ports, "", FilterTab::Ports),
    ] {
        app.search_query = query.into();
        app.active_filter = tab;
        let output = frame(&mut app, vec![]);
        let pos = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                Shape::Text(text) if text.galley.text() == "utun6" => {
                    Some(text.pos + text.galley.size() / 2.0)
                }
                _ => None,
            })
            .expect("painted interface chip");
        let click = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        frame(&mut app, vec![Event::PointerMoved(pos), click(true)]);
        frame(&mut app, vec![click(false)]);
        assert_eq!(app.search_query, expected_query);
        assert_eq!(app.active_filter, expected_tab);
    }
}

#[cfg(test)]
#[test]
#[rustfmt::skip]
fn group_keyboard_navigation_selects_visible_rows_and_respects_text_focus() {
    let entries = [("a", "orca", 1), ("b", "orca", 2), ("c", "orbstack", 3)].map(|(id, name, pid)|
        AuditEntry { id: id.into(), name: name.into(), pid: Some(pid), ..Default::default() });
    let mut app = MacPulseApp::for_test(Snapshot { entries: entries.into(), ..Default::default() },
        AppState::default(), PathBuf::new(), PathBuf::new());
    let ctx = Context::default();
    let p = Palette::for_theme(ThemeId::Tokyo);
    for (key, focus_search, expected, expanded, header) in [
        (None, false, "a", false, true),
        (Some(Key::ArrowDown), false, "c", false, false),
        (Some(Key::ArrowUp), false, "a", false, true),
        (None, true, "a", false, true),
        (Some(Key::ArrowRight), true, "a", false, true),
        (Some(Key::Escape), false, "a", false, true),
        (Some(Key::ArrowRight), false, "a", true, true),
        (Some(Key::ArrowLeft), false, "a", false, true),
        (Some(Key::ArrowRight), false, "a", true, true),
        (Some(Key::ArrowDown), false, "a", true, false),
        (Some(Key::ArrowDown), false, "b", true, false),
        (Some(Key::ArrowLeft), false, "a", false, true),
    ] {
        let events = key.into_iter().map(|key| Event::Key { key, physical_key: None,
            pressed: true, repeat: false, modifiers: Modifiers::NONE }).collect();
        let _ = ctx.run(RawInput { events, ..Default::default() }, |ctx| {
            let (delta, disclosure) = app.hotkeys(ctx);
            CentralPanel::default().show(ctx, |ui| {
                let edit = ui.add(TextEdit::singleline(&mut app.search_query).id(Id::new(SEARCH_ID)));
                if focus_search { edit.request_focus(); }
                app.render_table(ui, &p, Lang::En, delta, disclosure);
            });
        });
        assert_eq!(app.selected_id.as_deref(), Some(expected), "{key:?}");
        assert_eq!(!app.expanded_groups.is_empty(), expanded, "{key:?}");
        assert_eq!(app.selected_group.is_some(), header, "{key:?}");
    }
}
#[rustfmt::skip]
impl eframe::App for MacPulseApp {
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        self.drain();
        if let Some(path) = &self.screenshot
            && let Some(image) = ctx.input(|i| i.events.iter().find_map(|e| if let Event::Screenshot { image, .. } = e { Some(Arc::clone(image)) } else { None }))
        {
            let png = IconData { width: image.width() as u32, height: image.height() as u32, rgba: image.pixels.iter().flat_map(|c| c.to_array()).collect() };
            if let Err(err) = png.to_png_bytes().and_then(|bytes| std::fs::write(path, bytes).map_err(|err| err.to_string())) {
                eprintln!("{}: {err}", path.display()); std::process::exit(1);
            }
            self.screenshot = None;
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        let (delta, disclosure) = self.hotkeys(ctx);
        let deep_scan_remaining = self.deep_scan_remaining();
        if deep_scan_remaining.is_some() { ctx.request_repaint_after(Duration::from_secs(1)); }
        let theme = self.state.theme;
        if self.applied_theme != Some(theme) { apply_theme(ctx, theme); self.applied_theme = Some(theme); }
        let (p, lang) = (Palette::for_theme(theme), self.state.lang);
        let l = labels(lang);
        TopBottomPanel::bottom("keys").frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(16, 8))).show(ctx, |ui| {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                for hint in [l.key_select, l.key_search, l.key_stop, l.key_autostart, l.key_trust, l.key_deep_scan, l.key_system, l.key_refresh, l.key_language] {
                    let (key, caption) = hint.split_at(hint.find(' ').unwrap_or(hint.len()));
                    let mut job = text::LayoutJob::default();
                    for (text, color) in [(key, p.cyan), (caption, p.dim)] { job.append(text, 0.0, TextFormat { font_id: FontId::monospace(10.0), color, ..Default::default() }); }
                    ui.label(job);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let color = match self.toast.1 { VerdictTone::Info => p.green, VerdictTone::Warn => p.amber, VerdictTone::Danger => p.red };
                    let text = self.footer_text(l.footer_hint);
                    ui.add(Label::new(RichText::new(text).size(10.0).color(color)).truncate()).on_hover_text(text);
                });
            });
        });
        CentralPanel::default().frame(Frame::new().fill(p.bg).inner_margin(16)).show(ctx, |ui| {
            let header = render_header(ui, &p, &self.snapshot, self.show_apple_system, lang, theme, self.paused, deep_scan_remaining);
            self.show_apple_system = header.show_apple_system;
            if header.lang != lang { self.toggle_lang(); }
            if header.theme != theme { self.set_theme(header.theme); ctx.request_repaint(); }
            if header.paused != self.paused {
                self.paused = header.paused;
                if let Some(bg) = &self.background { bg.pause.store(self.paused, Relaxed); }
                if !self.paused { self.refresh(); }
            }
            if header.deep_scan_clicked { self.toggle_deep_scan(); }
            ui.add_space(6.0);
            self.render_filters(ui, &p, lang);
            let (left, height) = ((ui.available_width() - 10.0) * 0.6, ui.available_height());
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.vertical(|ui| {
                    ui.set_width(left); ui.set_height(height);
                    self.render_table(ui, &p, lang, delta, disclosure);
                });
                let entry = self.selected_id.as_deref().and_then(|id| self.snapshot.entries.iter().find(|e| e.id == id));
                let note = entry.and_then(|e| self.note(e));
                let trusted = note.is_some();
                let verdict = entry.map(|e| build_verdict(e, lang, self.deep_scan, note.and_then(Option::as_deref),
                    (e.trust == TrustStatus::Orphan).then(|| detect_orphan(e, Path::exists, &self.installed_apps)).flatten()));
                let event = ui.vertical(|ui| {
                    ui.set_width(ui.available_width()); ui.set_height(height);
                    render_inspector(ui, &p, lang, entry, verdict.as_ref(), &self.history, self.deep_scan, trusted, &mut self.note_draft, self.pending_confirm.as_ref())
                }).inner;
                if let Some(event) = event { self.apply_inspector_event(event); }
            });
        });
        self.schedule_screenshot(ctx);
    }
}
