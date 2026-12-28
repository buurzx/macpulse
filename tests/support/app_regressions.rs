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
        .send(Update::DeepStarted(Ok((
            DeepScanSession::start_local_for_test(DEFAULT_TTL).unwrap(),
            data,
        ))))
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

#[test]
fn refresh_reuses_the_session_after_a_command_error_and_replaces_the_overlay() {
    let mut base = root_snapshot(7.0, 3.0);
    // This PID cannot belong to a live macOS process in the refresh results.
    base.entries[0].pid = Some(2_000_000_000);
    let mut harness = Harness::new(base.clone());
    let session = DeepScanSession::start_local_for_test(DEFAULT_TTL).unwrap();
    let data = parse_deep_scan_output(
        "===LSOF===\ndaemon 2000000000 root 1u IPv4 0x123 0t0 TCP *:8080 (LISTEN)\n",
    );
    let send = harness.app.background.as_ref().unwrap().send.clone();
    send.send(Update::DeepStarted(Ok((session, data)))).unwrap();
    harness.tick(base, vec![]);
    let app = &mut harness.app;
    app.state.lang = Lang::En;
    assert_eq!(app.snapshot.entries[0].ports[0].port, 8080);
    let session = Arc::clone(app.deep_scan_session.as_ref().unwrap());
    let result = with_deep_scan_session(&session, |guard| {
        guard.kill_pid(2_000_000_000).map(|()| String::new())
    });
    let err = result.as_ref().unwrap_err();
    assert_eq!(err, "Unknown or protected process");
    send.send(Update::Action {
        result,
        used_session: true,
    })
    .unwrap();
    app.drain();
    assert_eq!(app.toast.0, "Action failed: Unknown or protected process");
    assert!(app.deep_scan);
    assert_eq!(app.snapshot.entries[0].ports[0].port, 8080);

    let ctx = Context::default();
    let _ = ctx.run(
        RawInput {
            events: vec![Event::Key {
                key: Key::R,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
            ..Default::default()
        },
        |ctx| {
            app.hotkeys(ctx);
        },
    );
    let update = app
        .background
        .as_ref()
        .unwrap()
        .updates
        .recv_timeout(Duration::from_secs(15))
        .expect("refresh result from the local helper");
    send.send(update).unwrap();
    app.drain();
    assert!(app.snapshot.entries[0].ports.is_empty());
    assert!(app.deep_scan);

    app.toggle_deep_scan();
    assert!(session.lock().unwrap().is_expired());
    assert!(!app.deep_scan);
    assert_eq!(app.snapshot.entries[0].rx_kbps, 7.0);
    assert!(app.snapshot.entries[0].ports.is_empty());

    send.send(Update::Deep(Ok(DeepScanData::default())))
        .unwrap();
    app.drain();
    assert!(app.deep_scan_data.is_none());
}

#[test]
fn lost_helper_connection_clears_the_overlay_and_reports_the_error() {
    let eof = serde_json::from_slice::<serde_json::Value>(b"")
        .unwrap_err()
        .to_string();
    let broken_pipe = io::Error::from_raw_os_error(32).to_string(); // Darwin EPIPE.
    for (update, message) in [
        (
            Update::Deep(Err(eof.clone())),
            format!("Deep Scan failed: {eof}"),
        ),
        (
            Update::Action {
                result: Err(broken_pipe.clone()),
                used_session: true,
            },
            format!("Action failed: {broken_pipe}"),
        ),
    ] {
        let mut harness = Harness::new(root_snapshot(5.0, 2.0));
        let session = DeepScanSession::start_local_for_test(DEFAULT_TTL).unwrap();
        let data = parse_deep_scan_output(
            "===LSOF===\ndaemon 23 root 1u IPv4 0x123 0t0 TCP *:8080 (LISTEN)\n",
        );
        let app = &mut harness.app;
        app.state.lang = Lang::En;
        let send = app.background.as_ref().unwrap().send.clone();
        send.send(Update::DeepStarted(Ok((session, data)))).unwrap();
        app.drain();
        assert_eq!(app.snapshot.entries[0].ports[0].port, 8080);

        send.send(update).unwrap();
        app.drain();
        assert!(!app.deep_scan);
        assert!(app.deep_scan_session.is_none());
        assert!(app.snapshot.entries[0].ports.is_empty());
        assert_eq!(app.toast, (message, VerdictTone::Danger));
    }
}

#[test]
fn expired_session_clears_the_overlay_and_reports_expiry_in_both_languages() {
    for (lang, message) in [
        (Lang::Ru, "Сессия сканирования истекла"),
        (Lang::En, "Deep Scan session expired"),
    ] {
        let mut harness = Harness::new(root_snapshot(5.0, 2.0));
        let session = DeepScanSession::start_local_for_test(Duration::from_millis(150)).unwrap();
        thread::sleep(session.remaining() + Duration::from_millis(20));
        let data = parse_deep_scan_output(
            "===LSOF===\ndaemon 23 root 1u IPv4 0x123 0t0 TCP *:8080 (LISTEN)\n",
        );
        let app = &mut harness.app;
        app.state.lang = lang;
        app.background
            .as_ref()
            .unwrap()
            .send
            .send(Update::DeepStarted(Ok((session, data))))
            .unwrap();
        app.drain();
        assert_eq!(app.snapshot.entries[0].ports[0].port, 8080);

        assert_eq!(app.deep_scan_remaining(), None);
        assert!(!app.deep_scan);
        assert!(app.deep_scan_session.is_none());
        assert!(app.deep_scan_data.is_none());
        assert!(app.snapshot.entries[0].ports.is_empty());
        assert_eq!(app.toast, (message.into(), VerdictTone::Info));
    }
}

#[test]
fn dropping_the_app_closes_the_session_even_with_another_owner() {
    let mut app = Harness::new(Snapshot::default()).app;
    let session = Arc::new(Mutex::new(
        DeepScanSession::start_local_for_test(DEFAULT_TTL).unwrap(),
    ));
    app.deep_scan_session = Some(Arc::clone(&session));
    drop(app);
    assert!(session.lock().unwrap().is_expired());
}
