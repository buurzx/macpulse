use macpulse::{
    actions::ActionKind,
    audit::{
        VerdictTone,
        store::{AppState, load_state},
    },
    model::{AuditEntry, AutostartItem, AutostartKind, Lang, Snapshot, ThemeId},
    ui::{
        app::{MacPulseApp, step_selection},
        inspector::InspectorEvent,
    },
};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "macpulse-wiring-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create test directory: {err}"),
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(dir: &TempDir, apple: bool) -> MacPulseApp {
    let id = String::from("pid:42");
    let snapshot = Snapshot {
        entries: vec![AuditEntry {
            id: id.clone(),
            name: "Fixture".into(),
            pid: Some(42),
            is_apple_system: apple,
            autostart: vec![AutostartItem {
                label: "test.fixture".into(),
                kind: AutostartKind::LaunchAgent,
                plist_path: Some(dir.0.join("fixture.plist")),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut app = MacPulseApp::for_test(
        snapshot,
        AppState::default(),
        dir.0.join("state.json"),
        dir.0.join("quarantine"),
    );
    app.selected_id = Some(id);
    app
}

#[test]
fn selection_follows_visible_order_and_clamps() {
    let ids = ["z", "a", "m"].map(str::to_owned);
    for (current, delta, expected) in [
        (None, 1, "z"),
        (Some("hidden"), -1, "z"),
        (Some("z"), 1, "a"),
        (Some("m"), -1, "a"),
        (Some("a"), isize::MIN, "z"),
        (Some("a"), isize::MAX, "m"),
        (Some("m"), 1, "m"),
        (Some("z"), -1, "z"),
    ] {
        assert_eq!(
            step_selection(&ids, current, delta).as_deref(),
            Some(expected)
        );
    }
    assert_eq!(step_selection(&[], None, 1), None);
}

#[test]
fn trust_note_language_and_theme_persist() {
    let dir = TempDir::new();
    let path = dir.0.join("state.json");
    let mut app = fixture(&dir, false);
    app.apply_inspector_event(InspectorEvent::ToggleTrust);
    assert_eq!(load_state(&path).trusted.get("test.fixture"), Some(&None));
    app.apply_inspector_event(InspectorEvent::SaveNote("Моя заметка".into()));
    assert_eq!(
        load_state(&path).trusted["test.fixture"].as_deref(),
        Some("Моя заметка")
    );
    for lang in [Lang::En, Lang::Ru] {
        app.toggle_lang();
        assert_eq!(app.state.lang, lang);
        assert_eq!(load_state(&path).lang, lang);
    }
    app.set_theme(ThemeId::Gruvbox);
    assert_eq!(load_state(&path).theme, ThemeId::Gruvbox);
    app.apply_inspector_event(InspectorEvent::ToggleTrust);
    assert!(!load_state(&path).trusted.contains_key("test.fixture"));
}

#[test]
fn stop_confirmation_previews_the_action_and_can_be_canceled() {
    let dir = TempDir::new();
    let mut app = fixture(&dir, false);
    app.apply_inspector_event(InspectorEvent::RequestConfirm(ActionKind::StopProcess));
    let pending = app.pending_confirm.as_ref().expect("stop confirmation");
    assert_eq!(pending.entry_id, "pid:42");
    assert_eq!(pending.plan.display_cmd, "kill -TERM 42");
    app.apply_inspector_event(InspectorEvent::CancelConfirm);
    assert!(app.pending_confirm.is_none());
}

#[test]
fn apple_items_refuse_both_destructive_actions() {
    let dir = TempDir::new();
    let mut app = fixture(&dir, true);
    for kind in [ActionKind::StopProcess, ActionKind::RemoveAutostart] {
        app.toast.0.clear();
        app.apply_inspector_event(InspectorEvent::RequestConfirm(kind));
        assert!(app.pending_confirm.is_none());
        assert!(!app.toast.0.is_empty());
        assert_eq!(app.toast.1, VerdictTone::Danger);
    }
}
