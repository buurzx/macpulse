use super::*;
use crate::{
    actions::parse_deep_scan_output,
    model::{AutostartItem, AutostartKind},
};

struct Harness {
    app: MacPulseApp,
    snapshots: mpsc::Sender<(Snapshot, Vec<String>)>,
}

impl Harness {
    fn new(snapshot: Snapshot) -> Self {
        let mut app = MacPulseApp::for_test(
            snapshot,
            AppState::default(),
            PathBuf::new(),
            PathBuf::new(),
        );
        let (snapshots, receive_snapshot) = mpsc::channel();
        let (send, updates) = mpsc::channel();
        let (refresh, _) = mpsc::sync_channel(1);
        app.background = Some(Background {
            snapshots: receive_snapshot,
            updates,
            send,
            refresh,
            pause: Arc::new(AtomicBool::new(false)),
            ctx: Context::default(),
            last_tick: None,
            action_busy: false,
        });
        Self { app, snapshots }
    }

    fn tick(&mut self, snapshot: Snapshot, apps: Vec<String>) {
        self.snapshots.send((snapshot, apps)).unwrap();
        self.app.drain();
    }
}

#[test]
fn screenshot_waits_for_data_or_timeout_and_two_frames_without_resending() {
    assert!(should_request_screenshot(true, 2, 1.5, false));
    assert!(should_request_screenshot(false, 2, 10.0, false));
    assert!(!should_request_screenshot(false, 2, 2.5, false));
    assert!(!should_request_screenshot(true, 1, 1.5, false));
    assert!(!should_request_screenshot(true, 2, 1.5, true));
}

#[test]
fn footer_hint_is_only_shown_without_a_selection_or_toast() {
    let mut app = Harness::new(root_snapshot(0.0, 0.0)).app;
    for lang in [Lang::Ru, Lang::En] {
        let hint = labels(lang).footer_hint;
        app.selected_id = None;
        app.toast.0.clear();
        assert_eq!(app.footer_text(hint), hint);
        app.selected_id = Some("pid:23".into());
        assert_eq!(app.footer_text(hint), "");

        app.toast = ("Status".into(), VerdictTone::Warn);
        assert_eq!(app.footer_text(hint), "Status");
        app.selected_id = None;
        assert_eq!(app.footer_text(hint), "Status");
    }
}

#[test]
fn a_fresh_inventory_reclassifies_a_leftover_after_install_and_removal() {
    let mut harness = Harness::new(Snapshot::default());
    for (apps, trust) in [
        (vec![], TrustStatus::Orphan),
        (vec!["fixtureproduct".into()], TrustStatus::Stopped),
        (vec![], TrustStatus::Orphan),
    ] {
        harness.tick(
            Snapshot {
                entries: vec![AuditEntry {
                    trust: TrustStatus::Stopped,
                    autostart: vec![AutostartItem {
                        kind: AutostartKind::LaunchAgent,
                        label: "fixture/FixtureProduct.app/Contents/MacOS/Helper".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
            apps,
        );
        assert_eq!(harness.app.snapshot.entries[0].trust, trust);
    }
}

#[test]
fn a_busy_operation_keeps_the_confirmation_and_explains_the_wait() {
    let mut harness = Harness::new(root_snapshot(0.0, 0.0));
    let app = &mut harness.app;
    app.selected_id = Some("pid:23".into());
    app.apply_inspector_event(InspectorEvent::RequestConfirm(ActionKind::StopProcess));
    let pending = app.pending_confirm.clone().unwrap();
    for (lang, scanning, action, message) in [
        (
            Lang::Ru,
            true,
            false,
            "Дождитесь завершения текущей операции",
        ),
        (
            Lang::En,
            false,
            true,
            "Wait for the current operation to finish",
        ),
    ] {
        app.state.lang = lang;
        app.deep_scan_busy = scanning;
        app.background.as_mut().unwrap().action_busy = action;
        app.apply_inspector_event(InspectorEvent::ExecuteConfirm);
        assert_eq!(app.pending_confirm.as_ref(), Some(&pending));
        assert_eq!(app.toast.0, message);
    }
}

fn root_snapshot(rx_kbps: f64, tx_kbps: f64) -> Snapshot {
    Snapshot {
        entries: vec![AuditEntry {
            id: "pid:23".into(),
            pid: Some(23),
            user: "root".into(),
            rx_kbps,
            tx_kbps,
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn deep_scan_enriches_live_ticks_without_replacing_root_rates_or_history() {
    let mut harness = Harness::new(root_snapshot(5.0, 2.0));
    let data = parse_deep_scan_output(
        "===LSOF===\ndaemon 23 root 1u IPv4 0x123 0t0 TCP *:8080 (LISTEN)\n\
         ===NETTOP===\ndaemon.23,4096,8192,",
    );
    harness
        .app
        .background
        .as_ref()
        .unwrap()
        .send
        .send(Update::Deep(Ok(data)))
        .unwrap();
    harness.app.drain();
    assert_eq!(harness.app.snapshot.entries[0].rx_kbps, 5.0);
    for (rx, tx) in [(7.0, 3.0), (11.0, 2.0)] {
        harness.tick(root_snapshot(rx, tx), vec![]);
        let root = &harness.app.snapshot.entries[0];
        assert_eq!(root.ports[0].port, 8080);
        assert_eq!((root.rx_kbps, root.tx_kbps), (rx, tx));
    }
    assert_eq!(harness.app.history.per_entry["pid:23"], [10.0, 13.0]);
}
