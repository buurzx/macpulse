use macpulse::{
    audit::{
        OrphanReason::{MissingApp, MissingBinary},
        VerdictTone::{Danger, Info, Warn},
        apply_audit, build_verdict, detect_orphan,
        dict::lookup_description,
        installed_app_names,
    },
    model::{
        AuditEntry, AutostartItem, AutostartKind, EntryKind, Lang, ListeningPort, Snapshot,
        SourceTag, TrustStatus,
    },
};
use std::{collections::HashMap, path::Path};

fn launch_job(label: &str, program: &str) -> AuditEntry {
    AuditEntry {
        id: format!("launchd:{label}"),
        kind: EntryKind::Daemon,
        sources: vec![SourceTag::Daemon],
        autostart: vec![AutostartItem {
            kind: AutostartKind::LaunchDaemon,
            label: label.into(),
            program: program.into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn missing_warp_binary_takes_priority_over_missing_app_and_lan_exposure() {
    let mut entry = launch_job(
        "com.cloudflare.warp",
        "/Library/Application Support/Cloudflare WARP/warp-svc",
    );
    // The second job has a missing binary; the first has an existing helper but no app.
    let mut helper = entry.autostart[0].clone();
    helper.program = "/opt/cloudflare/helper".into();
    entry.autostart[0].kind = AutostartKind::LaunchAgent;
    entry.autostart[0].keep_alive = true;
    entry.autostart.insert(0, helper);
    entry.ports.push(ListeningPort {
        addr: "*".into(),
        port: 8080,
        external: true,
    });
    let reason = detect_orphan(
        &entry,
        |path| path == Path::new("/opt/cloudflare/helper"),
        &[],
    );
    assert_eq!(reason, Some(MissingBinary));
    for (lang, expected) in [
        (Lang::Ru, "файл автозапуска отсутствует"),
        (Lang::En, "executable is missing"),
    ] {
        let verdict = build_verdict(&entry, lang, false, None, reason);
        assert_eq!(verdict.tone, Danger);
        assert!(verdict.text.contains(expected));
        assert!(verdict.text.contains("KeepAlive"));
    }
}

#[test]
fn vpn_helpers_are_orphans_only_when_stopped_and_their_apps_are_absent() {
    for (label, program, app) in [
        (
            "cisco.vpnagentd",
            "/opt/cisco/vpnagentd",
            "Cisco Secure Client",
        ),
        (
            "tunnelblickd",
            "/Library/Frameworks/Tunnelblick.framework/Helpers/tunnelblickd",
            "TUNNELBLICK",
        ),
        (
            "openvpn",
            "/Library/Frameworks/OpenVPN.framework/Helpers/openvpn",
            "oPeNvPn Connect",
        ),
    ] {
        let mut entry = launch_job(label, program);
        assert_eq!(
            detect_orphan(&entry, |_| true, &[]),
            Some(MissingApp),
            "{label}"
        );
        for (lang, expected) in [
            (Lang::Ru, "связанное приложение не найдено"),
            (Lang::En, "associated app was not found"),
        ] {
            let verdict = build_verdict(&entry, lang, false, None, Some(MissingApp));
            assert_eq!(verdict.tone, Danger);
            assert!(verdict.text.contains(expected));
        }
        assert_eq!(
            detect_orphan(&entry, |_| true, &[app.into()]),
            None,
            "{label}"
        );
        entry.pid = Some(42);
        assert_eq!(detect_orphan(&entry, |_| true, &[]), None, "{label}");
        assert_eq!(
            detect_orphan(&entry, |_| false, &[]),
            Some(MissingBinary),
            "{label}"
        );
    }
}

#[test]
fn nested_package_paths_and_dotted_labels_identify_installed_apps() {
    let package = "/opt/homebrew/opt/openvpn/sbin/openvpn";
    for (label, program) in [
        ("homebrew.mxcl.openvpn", package),
        ("local.generic", "/opt/homebrew/opt/openvpn/libexec/worker"),
        ("net.vendor.OpenVPN.helper", "/opt/vendor/bin/worker"),
    ] {
        let entry = launch_job(label, program);
        assert_eq!(
            detect_orphan(&entry, |_| true, &["OpenVPN Connect".into()]),
            None,
            "{label}: {program}"
        );
        assert_eq!(
            detect_orphan(
                &entry,
                |_| true,
                &["OpenVPNish Connect".into(), "System Helper".into()]
            ),
            Some(MissingApp),
            "{label}: {program}"
        );
    }

    let entry = launch_job("homebrew.mxcl.openvpn", "/usr/local/bin/openvpn");
    assert_eq!(detect_orphan(&entry, |_| true, &[]), None);
}

#[test]
fn executable_basename_and_product_first_labels_identify_installed_apps() {
    let binary = "/opt/homebrew/bin/openvpn";
    for (label, program) in [
        ("openvpn", binary),
        ("local.generic", binary),
        ("OpenVPN", "/opt/vendor/bin/helper"),
        ("OpenVPN.agent", "/opt/vendor/bin/helper"),
    ] {
        let entry = launch_job(label, program);
        assert_eq!(
            detect_orphan(&entry, |_| true, &["OpenVPN Connect".into()]),
            None,
            "{label}: {program}"
        );
        assert_eq!(
            detect_orphan(
                &entry,
                |_| true,
                &["OpenVPNish Connect".into(), "System Helper".into()]
            ),
            Some(MissingApp),
            "{label}: {program}"
        );
    }

    let entry = launch_job("net.vendor.agent", "/opt/vendor/bin/helper");
    assert_eq!(
        detect_orphan(
            &entry,
            |_| true,
            &["Net Tools".into(), "System Helper".into()]
        ),
        Some(MissingApp)
    );
}

#[test]
fn launch_labels_can_point_to_helpers_or_deleted_bundles() {
    let path = "/Applications/Acme Tool.app/Contents/Library/LaunchServices/helper";
    let bundle = Path::new("/Applications/Acme Tool.app");
    let entry = launch_job(path, "/usr/local/bin/acme-tool");
    assert_eq!(
        detect_orphan(&entry, |path| path != bundle, &[]),
        Some(MissingApp)
    );
    assert_eq!(
        detect_orphan(&entry, |path| path != bundle, &["ACME TOOL".into()]),
        None
    );
    assert_eq!(detect_orphan(&entry, |_| true, &[]), None);

    let entry = launch_job("/Library/Application Support/Acme Tool/helper", "");
    assert_eq!(detect_orphan(&entry, |_| true, &[]), Some(MissingApp));
    assert_eq!(
        detect_orphan(&entry, |_| true, &["Acme Toolbar".into()]),
        Some(MissingApp)
    );
    let entry = launch_job("com.acme.app", "");
    assert_eq!(detect_orphan(&entry, |_| false, &[]), None);
}

#[test]
fn apple_and_non_launchd_entries_are_not_orphans() {
    let mut apple = launch_job("com.apple.test", "/opt/test/missing");
    apple.is_apple_system = true;
    assert_eq!(
        detect_orphan(&apple, |_| panic!("Apple paths must not be checked"), &[]),
        None
    );
    let mut cron = launch_job("third-party", "/opt/test/missing");
    cron.autostart[0].kind = AutostartKind::Cron;
    assert_eq!(detect_orphan(&cron, |_| false, &[]), None);
    let mut snapshot = Snapshot {
        entries: vec![apple, cron],
        ..Default::default()
    };
    let trusted = HashMap::from([(snapshot.entries[0].id.clone(), None)]);
    apply_audit(&mut snapshot, &trusted, |_| false, &[]);
    assert_eq!(snapshot.entries[0].trust, TrustStatus::Apple);
    assert_eq!(snapshot.entries[0].kind, EntryKind::Daemon);
    assert_eq!(snapshot.entries[1].trust, TrustStatus::New);
}

#[test]
fn audit_honors_trusted_ids_and_labels_and_tags_leftovers_once() {
    let mut by_id = launch_job("id-match", "/opt/test/missing");
    by_id.trust = TrustStatus::Orphan;
    let mut by_label = launch_job("first-label", "/opt/test/missing");
    by_label.autostart.push(AutostartItem {
        label: "second-label".into(),
        ..Default::default()
    });
    let note = "Keep this helper for my VPN";
    let trusted = HashMap::from([
        (by_id.id.clone(), Some(note.into())),
        ("second-label".into(), None),
    ]);
    let mut snapshot = Snapshot {
        entries: vec![
            by_id,
            by_label,
            launch_job("untrusted", "/opt/test/missing"),
        ],
        ..Default::default()
    };
    apply_audit(&mut snapshot, &trusted, |_| false, &[]);
    apply_audit(&mut snapshot, &trusted, |_| false, &[]);
    let [first, second, leftover] = snapshot.entries.as_slice() else {
        panic!("expected three audited entries")
    };
    for entry in [first, second] {
        assert_eq!(entry.trust, TrustStatus::Ok);
        assert!(!entry.sources.contains(&SourceTag::Orphan));
    }
    let verdict = build_verdict(
        first,
        Lang::En,
        false,
        trusted[&first.id].as_deref(),
        Some(MissingBinary),
    );
    assert_eq!(verdict.tone, Info);
    assert!(verdict.text.contains(note));
    assert_eq!(leftover.trust, TrustStatus::Orphan);
    assert_eq!(leftover.kind, EntryKind::Orphan);
    assert_eq!(leftover.sources, [SourceTag::Daemon, SourceTag::Orphan]);
}

#[test]
fn reauditing_clears_orphan_kind_and_tag_after_trusting_or_restoring_a_job() {
    let mut trusted_job = launch_job("com.acme.helper", "/usr/local/bin/first");
    trusted_job.sources.push(SourceTag::Port);
    let mut running_job = launch_job("com.acme.worker", "/usr/local/bin/second");
    running_job.pid = Some(42);
    running_job.user = "root".into();
    let mut snapshot = Snapshot {
        entries: vec![
            trusted_job,
            running_job,
            launch_job("com.acme.task", "/usr/local/bin/third"),
        ],
        ..Default::default()
    };
    apply_audit(&mut snapshot, &HashMap::new(), |_| false, &[]);
    for entry in &snapshot.entries {
        assert_eq!(entry.trust, TrustStatus::Orphan);
        assert_eq!(entry.kind, EntryKind::Orphan);
        assert!(entry.sources.contains(&SourceTag::Orphan));
    }

    let trusted = HashMap::from([(snapshot.entries[0].autostart[0].label.clone(), None)]);
    apply_audit(
        &mut snapshot,
        &trusted,
        |path| path != Path::new("/usr/local/bin/first"),
        &[],
    );
    let [first, second, third] = snapshot.entries.as_slice() else {
        panic!("expected three audited entries")
    };
    assert_eq!(first.trust, TrustStatus::Ok);
    assert_eq!(first.sources, [SourceTag::Daemon, SourceTag::Port]);
    assert_eq!(second.trust, TrustStatus::Root);
    assert_eq!(third.trust, TrustStatus::Stopped);
    for entry in [first, second, third] {
        assert_eq!(entry.kind, EntryKind::Daemon);
        assert!(!entry.sources.contains(&SourceTag::Orphan));
    }
}

#[test]
fn lan_and_root_socket_warnings_keep_user_context() {
    let mut entry = launch_job("wireguard-go", "/opt/homebrew/bin/wireguard-go");
    entry.name = "wireguard-go".into();
    entry.binary = entry.autostart[0].program.clone();
    entry.pid = Some(42);
    entry.user = "root".into();
    entry.signer = Some("Example Developer".into());
    entry.interfaces = vec!["en0".into(), "utun4".into()];
    entry.ports = vec![
        ListeningPort {
            addr: "[::1]".into(),
            port: 51820,
            external: false,
        },
        ListeningPort {
            addr: "*".into(),
            port: 8080,
            external: true,
        },
    ];
    let note = Some("Personal VPN");
    for (lang, expected) in [(Lang::Ru, "локальной сети"), (Lang::En, "LAN")] {
        let verdict = build_verdict(&entry, lang, false, note, None);
        assert_eq!(verdict.tone, Warn);
        for detail in [expected, "*:8080", "Personal VPN", "WireGuard"] {
            assert!(verdict.text.contains(detail));
        }
        assert!(!verdict.text.contains("Deep Scan"));
        assert_eq!(build_verdict(&entry, lang, true, note, None).tone, Warn);
    }
    entry.ports.pop();
    for lang in [Lang::Ru, Lang::En] {
        let verdict = build_verdict(&entry, lang, false, note, None);
        assert_eq!(verdict.tone, Warn);
        assert!(verdict.text.contains("Deep Scan"));
        assert!(verdict.text.contains("Personal VPN"));
        let verdict = build_verdict(&entry, lang, true, note, None);
        assert_eq!(verdict.tone, Info);
        for detail in [
            "Example Developer",
            "Homebrew",
            "[::1]:51820",
            "utun4",
            "Personal VPN",
        ] {
            assert!(verdict.text.contains(detail), "missing {detail}");
        }
        assert!(!verdict.text.contains("Deep Scan"));
    }
}

#[test]
fn dictionary_matches_name_basename_and_launch_label_case_insensitively() {
    for name in ["WIREGUARD-GO", "Sing-Box", "ORBStack", "OrCa", "Python"] {
        let entry = AuditEntry {
            name: name.into(),
            ..Default::default()
        };
        let ru = lookup_description(&entry, Lang::Ru).expect(name);
        let en = lookup_description(&entry, Lang::En).expect(name);
        assert!(!ru.trim().is_empty() && !en.trim().is_empty());
        assert_ne!(ru, en);
    }
    let mut entry = launch_job("Com.CloudFlare.WARP.daemon", "/usr/local/bin/unlisted");
    assert!(
        lookup_description(&entry, Lang::En).is_some_and(|text| text.contains("Cloudflare WARP"))
    );
    entry.autostart.clear();
    entry.binary = "/opt/homebrew/bin/RUST-Analyzer".into();
    assert!(
        lookup_description(&entry, Lang::En)
            .is_some_and(|text| text.contains("Rust language server"))
    );
}

#[test]
fn unknown_entries_and_missing_applications_directory_are_handled() {
    let entry = AuditEntry {
        name: "node-helper-unlisted".into(),
        binary: "/opt/unlisted".into(),
        ..Default::default()
    };
    for (lang, expected) in [
        (Lang::Ru, "путь к исполняемому файлу"),
        (Lang::En, "executable path"),
    ] {
        assert_eq!(lookup_description(&entry, lang), None);
        let verdict = build_verdict(&entry, lang, false, None, None);
        assert_eq!(verdict.tone, Info);
        assert!(verdict.text.contains(expected));
    }
    let project = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(installed_app_names(&project.join("Cargo.toml/Applications")).is_empty());
}
