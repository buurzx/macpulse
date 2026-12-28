use macpulse::{
    actions::{
        ActionKind::{OpenLoginItems, RemoveAutostart, RevealInFinder, StopProcess},
        DeepScanData, apply_deep_scan, escape_applescript_string, escape_posix_single,
        execute_action_with_session, parse_deep_scan_output, plan_action,
    },
    audit::store::{AppState, load_state, save_state},
    collect::proc_net::NetTracker,
    model::{
        AuditEntry, AutostartItem, AutostartKind, Lang, ListeningPort, Snapshot, SourceTag, ThemeId,
    },
    session::{DEFAULT_TTL, DeepScanSession},
};
use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("macpulse-actions-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn state_round_trips_and_replaces_existing_file() {
    let dir = TempDir::new();
    let path = dir.0.join("config/macpulse/state.json");
    let mut state = AppState {
        lang: Lang::En,
        theme: ThemeId::Gruvbox,
        trusted: [
            ("pid:23".into(), Some("Мой VPN".into())),
            ("local.daemon".into(), None),
        ]
        .into(),
    };
    save_state(&path, &state).unwrap();
    assert_eq!(load_state(&path), state);
    state.trusted.remove("pid:23");
    save_state(&path, &state).unwrap();
    assert_eq!(load_state(&path), state);
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn missing_or_corrupt_state_defaults() {
    let dir = TempDir::new();
    let path = dir.0.join("state.json");
    assert_eq!(load_state(&path), AppState::default());
    fs::write(&path, b"{\"lang\":\"En\", \xff").unwrap();
    assert_eq!(load_state(&path), AppState::default());
}

#[test]
fn stop_plans_user_and_root_signals() {
    for (user, admin, cmd) in [
        ("alice", false, "kill -TERM 23"),
        ("root", true, "sudo kill -TERM 23"),
    ] {
        let entry = AuditEntry {
            user: user.into(),
            pid: Some(23),
            ..Default::default()
        };
        let plan = plan_action(&entry, StopProcess, Path::new("/quarantine")).unwrap();
        assert_eq!(plan.kind, StopProcess);
        assert_eq!(plan.pid, Some(23));
        assert_eq!(plan.requires_admin, admin);
        assert_eq!(plan.display_cmd, cmd);
    }
}

#[test]
fn admin_stop_process_uses_session_and_sends_sigterm() {
    let mut session = DeepScanSession::start_local_for_test(DEFAULT_TTL).unwrap();
    let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let entry = AuditEntry {
        user: "root".into(),
        pid: Some(child.id()),
        ..Default::default()
    };
    let plan = plan_action(&entry, StopProcess, Path::new("/quarantine")).unwrap();
    assert!(plan.requires_admin);

    let result = execute_action_with_session(&plan, &mut session);
    let status = (0..100).find_map(|_| {
        thread::sleep(Duration::from_millis(10));
        child.try_wait().unwrap()
    });
    if status.is_none() {
        let _ = child.kill();
        child.wait().unwrap();
    }

    assert_eq!(result.unwrap(), "");
    assert_eq!(status.and_then(|status| status.signal()), Some(15));
}

#[test]
fn autostart_plans_quarantine_for_classic_jobs_and_settings_for_modern_items() {
    use AutostartKind::{LaunchAgent, LaunchDaemon, LoginItem, SmAppService};
    let quarantine = Path::new("/Users/alice/.macpulse-quarantine");
    let file = "local test'$(id).plist";
    for (kind, dir, admin) in [
        (LaunchDaemon, "/Library/LaunchDaemons", true),
        (LaunchAgent, "/Library/LaunchAgents", true),
        (LaunchAgent, "/Users/alice/Library/LaunchAgents", false),
    ] {
        let path = Path::new(dir).join(file);
        let entry = AuditEntry {
            autostart: vec![AutostartItem {
                kind,
                label: "local.test".into(),
                plist_path: Some(path.clone()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let plan = plan_action(&entry, RemoveAutostart, quarantine).unwrap();
        assert_eq!(plan.kind, RemoveAutostart);
        assert_eq!(plan.requires_admin, admin);
        assert_eq!(plan.target_path.as_deref(), Some(path.as_path()));
        assert_eq!(plan.quarantine_dest, Some(quarantine.join(file)));
        assert_eq!(plan.plist_label.as_deref(), Some("local.test"));
        let domain = if kind == LaunchDaemon {
            "system"
        } else {
            "gui"
        };
        let sudo = if admin { "sudo " } else { "" };
        assert_eq!(
            plan.preview_summary(),
            format!(
                "{sudo}launchctl bootout {domain}/local.test\n{sudo}mv '{dir}/local test'\\''$(id).plist' '/Users/alice/.macpulse-quarantine'"
            )
        );
        let mode = if admin { "admin" } else { "user" };
        assert!(
            plan.display_cmd
                .contains(&format!("'local.test' {domain} {mode} "))
        );
        assert!(
            plan.display_cmd
                .contains("'/Users/alice/.macpulse-quarantine' 'local.test'")
        );
        assert!(plan.display_cmd.contains(&format!(
            "'/{}/local test'\\''$(id).plist'",
            dir.trim_start_matches('/')
        )));
    }
    for kind in [SmAppService, LoginItem] {
        let entry = AuditEntry {
            autostart: vec![AutostartItem {
                kind,
                ..Default::default()
            }],
            ..Default::default()
        };
        let plan = plan_action(&entry, RemoveAutostart, quarantine).unwrap();
        assert_eq!(plan.kind, OpenLoginItems);
        assert!(!plan.requires_admin);
        assert_eq!(
            plan.display_cmd,
            "open x-apple.systempreferences:com.apple.LoginItems-Settings.extension"
        );
    }
}

#[test]
fn quarantine_preview_summarizes_the_daemon_without_exposing_the_driver() {
    let entry = AuditEntry {
        autostart: vec![AutostartItem {
            kind: AutostartKind::LaunchDaemon,
            label: "org.openvpn.helper".into(),
            plist_path: Some("/Library/LaunchDaemons/org.openvpn.helper.plist".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let plan = plan_action(
        &entry,
        RemoveAutostart,
        Path::new("/Users/alice/.quarantine"),
    )
    .unwrap();
    let preview = plan.preview_summary();
    assert!(preview.contains("sudo launchctl bootout system/org.openvpn.helper"));
    assert!(preview.contains("mv '/Library/LaunchDaemons/org.openvpn.helper.plist'"));
    assert!(preview.lines().count() <= 2);
    for marker in [
        "fiddle/import",
        "APPLESCRIPT",
        "MACPULSE_DRIVER",
        "QuarantineDirectory",
    ] {
        assert!(
            !preview.contains(marker),
            "unexpected driver marker: {marker}"
        );
    }
}

#[test]
fn quarantine_refuses_protected_sources_and_a_modified_preview() {
    use macpulse::actions::execute_action;

    let mut entry = AuditEntry {
        autostart: vec![AutostartItem {
            kind: AutostartKind::LaunchDaemon,
            label: "local.test".into(),
            plist_path: Some("/System/Library/LaunchDaemons/local.test.plist".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    let dir = Path::new("/Users/alice/.macpulse-quarantine");
    assert!(plan_action(&entry, RemoveAutostart, dir).is_err());
    entry.autostart[0].plist_path = Some("/Library/LaunchDaemons/local.test.plist".into());
    entry.autostart[0].label = "com.apple.example".into();
    assert!(plan_action(&entry, RemoveAutostart, dir).is_err());
    entry.autostart[0].label = "local.test".into();

    let mut plan = plan_action(&entry, RemoveAutostart, dir).unwrap();
    plan.display_cmd = "exit 0".into();
    assert!(
        execute_action(&plan)
            .unwrap_err()
            .contains("preview changed")
    );

    let mut session = DeepScanSession::start_local_for_test(DEFAULT_TTL).unwrap();
    assert!(plan.requires_admin);
    assert!(
        execute_action_with_session(&plan, &mut session)
            .unwrap_err()
            .contains("preview changed")
    );
}

#[test]
fn reveal_prefers_binary_then_first_plist() {
    let mut entry = AuditEntry {
        binary: "/Users/alice/My Tools/example".into(),
        autostart: vec![
            AutostartItem::default(),
            AutostartItem {
                plist_path: Some("/Library/LaunchAgents/example.plist".into()),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let quarantine = Path::new("/quarantine");
    let plan = plan_action(&entry, RevealInFinder, quarantine).unwrap();
    assert_eq!(plan.display_cmd, "open -R '/Users/alice/My Tools/example'");
    entry.binary.clear();
    let plan = plan_action(&entry, RevealInFinder, quarantine).unwrap();
    assert_eq!(
        plan.display_cmd,
        "open -R '/Library/LaunchAgents/example.plist'"
    );
}

#[test]
fn protected_or_missing_targets_cannot_be_planned() {
    let quarantine = Path::new("/quarantine");
    let apple = AuditEntry {
        is_apple_system: true,
        pid: Some(23),
        autostart: vec![AutostartItem {
            kind: AutostartKind::LaunchDaemon,
            plist_path: Some("/System/Library/LaunchDaemons/com.apple.example.plist".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    for kind in [StopProcess, RemoveAutostart] {
        assert!(plan_action(&apple, kind, quarantine).is_err());
        assert!(plan_action(&AuditEntry::default(), kind, quarantine).is_err());
    }
    let process_group = AuditEntry {
        pid: Some(0),
        ..Default::default()
    };
    assert!(plan_action(&process_group, StopProcess, quarantine).is_err());
}

#[test]
fn shell_and_applescript_quotes_keep_payload_literal() {
    let payload = r#"space 'double" back\slash $(touch /tmp/not-run)"#;
    assert_eq!(
        escape_posix_single(payload),
        r#"'space '\''double" back\slash $(touch /tmp/not-run)'"#
    );
    assert_eq!(
        escape_applescript_string(payload),
        r#""space 'double\" back\\slash $(touch /tmp/not-run)""#
    );
    assert_eq!(escape_applescript_string("a\nb\rc"), r#""a\nb\rc""#);
}

#[test]
fn deep_scan_merges_root_sockets_and_tracks_root_traffic() {
    let stdout = "===LSOF===\n\
        daemon 23 root 1u IPv4 0x123 0t0 TCP 127.0.0.1:8080 (LISTEN)\n\
        daemon 23 root 2u IPv6 0x456 0t0 TCP *:8443 (LISTEN)\n\
        daemon 23 root 3u IPv4 0x789 0t0 TCP *:8443 (LISTEN)\n\
        daemon 24 alice 1u IPv4 0xabc 0t0 TCP *:9999 (LISTEN)\n\
        ===NETTOP===\n\
        daemon.23,2048,8192,\n\
        daemon.24,65536,65536,\n\
        ===UDP===\n\
        daemon 23 root 4u IPv4 0xabc 0t0 UDP *:5353\n\
        daemon 23 root 5u IPv6 0xabd 0t0 UDP *:5353\n\
        daemon 23 root 6u IPv4 0xabe 0t0 UDP 127.0.0.1:5533->8.8.8.8:53\n\
        ===LAUNCHCTL===\n\
        services = {\n\
            23 - local.daemon\n\
            0 17 local.stopped\n\
            0 (pe) local.pending\n\
        }\n\
        endpoints = {\n\
            24 0 not.a.service\n\
        }";
    let data = parse_deep_scan_output(stdout);
    assert_eq!(data.ports_by_pid[&23].len(), 4);
    assert_eq!(data.ports_by_pid[&23][3].port, 5533);
    assert!(!data.ports_by_pid[&23][3].external);
    assert_eq!(data.system_jobs["local.daemon"].pid, Some(23));
    assert_eq!(data.system_jobs["local.stopped"].pid, None);
    assert_eq!(data.system_jobs["local.stopped"].exit_code, Some(17));
    assert_eq!(data.system_jobs["local.pending"].exit_code, None);
    assert!(!data.system_jobs.contains_key("not.a.service"));
    assert_eq!(data.bytes_by_pid[&23], (2048, 8192));
    let mut snapshot = Snapshot {
        entries: vec![
            AuditEntry {
                user: "root".into(),
                pid: Some(23),
                ports: vec![ListeningPort {
                    addr: "127.0.0.1".into(),
                    port: 8080,
                    external: false,
                }],
                ..Default::default()
            },
            AuditEntry {
                user: "alice".into(),
                pid: Some(24),
                rx_kbps: 7.0,
                ..Default::default()
            },
            AuditEntry {
                autostart: vec![AutostartItem {
                    label: "local.stopped".into(),
                    kind: AutostartKind::LaunchDaemon,
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let mut tracker = NetTracker::default();
    apply_deep_scan(&mut snapshot, &data, &mut tracker, 1.0);
    let second = parse_deep_scan_output("===NETTOP===\ndaemon.23,4096,12288,");
    apply_deep_scan(&mut snapshot, &second, &mut tracker, 2.0);
    let root = &snapshot.entries[0];
    assert_eq!(root.ports, data.ports_by_pid[&23]);
    assert_eq!(root.sources, [SourceTag::Daemon, SourceTag::Port]);
    assert_eq!(root.autostart[0].label, "local.daemon");
    assert_eq!((root.rx_kbps, root.tx_kbps), (1.0, 2.0));
    assert!(snapshot.entries[1].ports.is_empty());
    assert_eq!(snapshot.entries[1].rx_kbps, 7.0);
    assert_eq!(snapshot.entries[2].autostart[0].last_exit_code, Some(17));
    assert_eq!(snapshot.telemetry.external_port_count, 2);
}

#[test]
fn deep_scan_keeps_available_results_when_collectors_return_no_rows() {
    let data = parse_deep_scan_output(
        "===LSOF===\n\
        daemon 23 root 1u IPv4 0x123 0t0 TCP *:8080 (LISTEN)\n\
        ===NETTOP===\n\n===LAUNCHCTL===\n\n===UDP===\n\
        daemon 23 root 2u IPv6 0x456 0t0 UDP [::]:5353",
    );
    assert_eq!(
        data.ports_by_pid[&23]
            .iter()
            .map(|port| port.port)
            .collect::<Vec<_>>(),
        [8080, 5353]
    );
    assert!(data.bytes_by_pid.is_empty());
    assert!(data.system_jobs.is_empty());
}

#[test]
fn deep_scan_ignores_empty_and_malformed_output() {
    for stdout in [
        "",
        "daemon.23,123,456",
        "===LSOF===\r\nnot a socket\r\n===NETTOP===\r\nno-pid,123,456\r\n===UDP===\r\nnot a socket\r\n===LAUNCHCTL===\r\nservices = {\r\nbad row\r\n}\r\n",
    ] {
        assert_eq!(parse_deep_scan_output(stdout), DeepScanData::default());
    }
}
