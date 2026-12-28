use std::{collections::HashMap, fs, path::Path};

use macpulse::{
    collect::{launchd::*, merge_snapshot, merge_snapshot_with_tunnels, proc_net::*},
    model::{AutostartKind, EntryKind, Snapshot, SourceTag, TrustStatus},
};

const TELEGRAM: &str = "/Applications/Telegram Lite.app/Contents/MacOS/Telegram Lite";
const PS: &str = "42 1 pavel 3.5 8192 /Applications/Telegram Lite.app/Contents/MacOS/Telegram Lite /Applications/Telegram Lite.app/Contents/MacOS/Telegram Lite --flag\n\
                 43 1 root 1.0 4096 /usr/libexec/trustd /usr/libexec/trustd --agent\n\
                 44 1 root 2.0 16384 /opt/homebrew/bin/wireguard-go wireguard-go utun6\n\
                 45 1 root 0.1 1024 com.apple.example\n\
                 46 1 root 0.1 1024 /opt/com.apple.example";
const LSOF: &[u8] = b"COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nservice 44 root 10u IPv4 0x1 0t0 TCP *:8080 (LISTEN)\nservice 44 root 11u IPv6 0x2 0t0 TCP [::]:9222 (LISTEN)\nservice 44 root 12u IPv4 0x3 0t0 TCP 127.0.0.1:4319 (LISTEN)\nservice 44 root 13u IPv6 0x4 0t0 TCP [::1]:4320 (LISTEN)\nservice 44 root 14u IPv4 0x5 0t0 TCP 0.0.0.0:4321 (LISTEN)\nservice 44 root 10u IPv4 0x1 0t0 TCP *:8080 (LISTEN)";
const IFCONFIG: &[u8] = b"en0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.1.5 netmask 0xffffff00\n\tstatus: active\nen1: flags=8863<UP,RUNNING> mtu 1500\n\tstatus: inactive\nutun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\nutun6: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\tinet 10.8.0.2 --> 10.8.0.1 netmask 0xffffffff\n\tinet6 fe80::42%utun6 prefixlen 64 scopeid 0x18\nlo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000";
const TICK1: &[u8] =
    b",bytes_in,bytes_out,\nwireguard-go.44,1024,2048,\nTelegram Lite.42,512,1024,";
const TICK2: &[u8] = b",bytes_in,bytes_out,\nwireguard-go.44,3072,6144,\nTelegram Lite.42,1024,3072,\nnew.77,1000,1000,";
const WIREGUARD: &[u8] = br#"<?xml version="1.0"?><plist version="1.0"><dict>
    <key>Label</key><string>org.wireguard.tunnel</string>
    <key>ProgramArguments</key><array><string>/opt/homebrew/bin/wireguard-go</string><string>utun6</string></array>
    <key>KeepAlive</key><dict><key>NetworkState</key><true/></dict>
    <key>RunAtLoad</key><true/>
</dict></plist>"#;
const CLOUDFLARE: &[u8] = br#"<?xml version="1.0"?><plist version="1.0"><dict>
    <key>Label</key><string>com.cloudflare.cloudflared</string>
    <key>Program</key><string>/opt/homebrew/bin/cloudflared</string>
</dict></plist>"#;
const BTM: &[u8] = b"#1:\n    UUID: aaa\n    Identifier: com.vendor.agent\n    Type: agent (0x8)\n    Executable Path: /opt/vendor/agent\n#2:\n    UUID: bbb\n    Identifier: com.vendor.app\n    Type: app (0x2)\n#3:\n    UUID: ccc\n    Identifier: com.vendor.login\n    Type: login item (0x4)";

#[test]
fn ps_preserves_paths_arguments_and_lossy_text() {
    let rows = parse_ps(PS.as_bytes());
    assert_eq!(rows[0].binary, TELEGRAM);
    assert_eq!(rows[0].args, format!("{TELEGRAM} --flag"));
    assert!(!rows[0].is_apple_system);
    assert!(rows[1].is_apple_system);
    assert!(!rows[2].is_apple_system);
    assert!(rows[3].is_apple_system);
    assert!(!rows[4].is_apple_system);
    let rows = parse_ps(b"91 1 user 0.1 1024 /opt/bad\xff\n");
    assert_eq!(rows[0].binary, "/opt/bad\u{fffd}");
    let bare = format!("42 1 pavel 0.5 2048 {TELEGRAM}");
    assert_eq!(parse_ps(bare.as_bytes())[0].binary, TELEGRAM);
}

#[test]
fn headerless_ps_accepts_a_distinct_argv0_after_comm() {
    let rows = parse_ps(b"42 1 user 0.1 1024 /opt/bin/service custom-name --flag");
    assert_eq!(rows[0].binary, "/opt/bin/service");
    assert_eq!(rows[0].args, "custom-name --flag");
}

#[cfg(target_os = "macos")]
#[test]
fn darwin_ps_resolves_long_executable_path_independently_of_argv0() {
    const CHILD: &str = "MACPULSE_PS_FIXTURE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink()).unwrap();
        return;
    }
    use std::{
        os::unix::process::CommandExt,
        process::{Command, Stdio},
    };

    let dir = TempDir::new();
    let bundle = dir.0.join("Space Dir Bundle/Contents/MacOS");
    fs::create_dir_all(&bundle).unwrap();
    let binary = bundle.join("Fixture App");
    fs::copy(std::env::current_exe().unwrap(), &binary).unwrap();
    let test = "darwin_ps_resolves_long_executable_path_independently_of_argv0";
    let mut child = Command::new(&binary)
        .arg0("custom-name")
        .args(["--exact", test])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let rows = processes();
    // Closing stdin lets the fixture finish without signaling the child.
    let status = child.wait().unwrap();
    assert!(status.success(), "fixture exited with {status}");
    let row = rows.iter().find(|row| row.pid == Some(pid)).unwrap();
    assert_eq!(Path::new(&row.binary), binary.canonicalize().unwrap());
    assert_eq!(row.args, format!("custom-name --exact {test}"));
}

#[test]
fn socket_addresses_and_interface_state() {
    let ports = parse_lsof(LSOF);
    let bindings: Vec<_> = ports[&44]
        .iter()
        .map(|p| (p.addr.as_str(), p.port, p.external))
        .collect();
    assert_eq!(
        bindings,
        [
            ("*", 8080, true),
            ("[::]", 9222, true),
            ("127.0.0.1", 4319, false),
            ("[::1]", 4320, false),
            ("0.0.0.0", 4321, true)
        ]
    );
    let badges = parse_ifconfig(IFCONFIG);
    assert_eq!(
        badges
            .iter()
            .map(|badge| badge.name.as_str())
            .collect::<Vec<_>>(),
        ["en0", "utun6"]
    );
    assert_eq!(badges[1].addresses, ["10.8.0.2", "fe80::42%utun6"]);
    assert_eq!(badges[1].peers, ["10.8.0.1"]);
}

#[test]
fn traffic_deltas_resets_and_invalid_intervals() {
    let csv = b"12:34:56.123,\"Monitor, App.88\",\"1024\",2048,";
    assert_eq!(parse_nettop(csv), HashMap::from([(88, (1024, 2048))]));
    let mut tracker = NetTracker::default();
    assert_eq!(tracker.update(parse_nettop(TICK1), 1.0)[&44], (0.0, 0.0));
    let rates = tracker.update(parse_nettop(TICK2), 2.0);
    assert_eq!(rates[&44], (1.0, 2.0));
    assert_eq!(rates[&77], (0.0, 0.0));
    let reset = tracker.update(parse_nettop(b"wireguard-go.44,1,8192,"), 1.0);
    assert_eq!(reset[&44], (0.0, 2.0));
    for dt in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        tracker.update(parse_nettop(TICK1), 1.0);
        assert_eq!(tracker.update(parse_nettop(TICK2), dt)[&44], (0.0, 0.0));
    }
}

#[test]
fn merge_preserves_autostarts_and_counts_each_process_once() {
    let daemon =
        |xml, path| parse_plist(xml, Path::new(path), AutostartKind::LaunchDaemon).unwrap();
    let wg = daemon(
        WIREGUARD,
        "/Library/LaunchDaemons/org.wireguard.tunnel.plist",
    );
    assert!(wg.keep_alive && wg.run_at_load);
    let mut items = vec![
        wg.clone(),
        wg,
        daemon(
            CLOUDFLARE,
            "/Library/LaunchDaemons/com.cloudflare.cloudflared.plist",
        ),
    ];
    items.extend(parse_btm(BTM));
    items.extend(parse_crontab(b"MAILTO=root\n# comment\n*/5 0-23 * jan,Feb mon-fri /opt/jobs/backup --quiet\n@reboot /opt/jobs/start\n@reboot /opt/jobs/start"));
    let launch = parse_launchctl(
        b"PID\tStatus\tLabel\n44\t0\torg.wireguard.tunnel\n-\t-9\tcom.cloudflare.cloudflared",
    );
    let mut tracker = NetTracker::default();
    tracker.update(parse_nettop(TICK1), 1.0);
    let rates = tracker.update(parse_nettop(TICK2), 2.0);
    let mut ps = parse_ps(PS.as_bytes());
    ps.push(ps[2].clone());
    let snapshot = merge_snapshot(
        ps,
        parse_lsof(LSOF),
        parse_ifconfig(IFCONFIG),
        items,
        &launch,
        &rates,
    );
    let running = snapshot
        .entries
        .iter()
        .find(|row| row.pid == Some(44))
        .unwrap();
    assert_eq!(running.kind, EntryKind::Daemon);
    assert_eq!(running.trust, TrustStatus::Root);
    assert_eq!(running.user, "root");
    assert_eq!(running.autostart.len(), 1);
    assert_eq!(running.autostart[0].last_exit_code, Some(0));
    assert_eq!(running.interfaces, ["en0", "utun6"]);
    assert!(running.sources.contains(&SourceTag::Tun));
    let stopped = snapshot
        .entries
        .iter()
        .find(|row| row.name == "cloudflared")
        .unwrap();
    assert_eq!(stopped.pid, None);
    assert_eq!(stopped.trust, TrustStatus::Stopped);
    assert_eq!(stopped.autostart[0].last_exit_code, Some(-9));
    assert_eq!(stopped.autostart[0].kind, AutostartKind::LaunchDaemon);
    let cron: Vec<_> = snapshot
        .entries
        .iter()
        .filter(|row| row.sources.contains(&SourceTag::Cron))
        .collect();
    assert_eq!(cron.len(), 2);
    assert_eq!(
        cron[0].autostart[0].schedule.as_deref(),
        Some("*/5 0-23 * jan,Feb mon-fri")
    );
    assert!(snapshot.entries.iter().any(|row| {
        row.autostart.iter().any(|item| {
            item.kind == AutostartKind::SmAppService && item.label == "com.vendor.agent"
        })
    }));
    assert!(snapshot.entries.iter().any(|row| {
        row.autostart
            .iter()
            .any(|item| item.kind == AutostartKind::LoginItem && item.label == "com.vendor.login")
    }));
    assert!(
        !snapshot
            .entries
            .iter()
            .any(|row| row.name == "com.vendor.app")
    );
    let t = &snapshot.telemetry;
    assert!((t.non_system_cpu_percent - 5.6).abs() < 1e-10);
    assert_eq!(t.non_system_ram_mb, 25.0);
    assert_eq!((t.rx_kbps, t.tx_kbps), (1.25, 3.0));
    assert_eq!(t.external_port_count, 3);
    assert_eq!(t.hidden_apple_count, 2);
    assert_eq!(t.interfaces[1].name, "utun6");
    assert!(!snapshot.visible_entries(false).any(|e| e.name == "trustd"));
    assert!(snapshot.visible_entries(true).any(|e| e.name == "trustd"));
    let decoded: Snapshot =
        serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    assert_eq!(decoded.telemetry.interfaces, t.interfaces);
}

#[test]
fn wireguard_socket_attributes_dynamic_tunnel_but_not_an_explicit_other_tunnel() {
    let dir = TempDir::new();
    assert!(wireguard_tunnels(&dir.0.join("missing")).is_empty());
    for name in ["utun6.sock", "utun.sock", "en0.sock", "utun4.sock.old"] {
        fs::write(dir.0.join(name), b"").unwrap();
    }
    let tunnels = wireguard_tunnels(&dir.0);
    assert_eq!(tunnels, ["utun6"]);
    assert!(wireguard_tunnels(&dir.0.join("utun6.sock")).is_empty());
    let ps = parse_ps(
        b"44 1 root 0.1 100 /opt/bin/wireguard-go wireguard-go utun\n\
          45 1 root 0.1 100 /opt/bin/wireguard-go wireguard-go utun4\n\
          46 1 root 0.1 100 /opt/bin/other other utun",
    );
    let stopped = parse_plist(
        WIREGUARD,
        Path::new("wg.plist"),
        AutostartKind::LaunchDaemon,
    )
    .unwrap();
    let status = parse_launchctl(b"- 0 org.wireguard.tunnel");
    let snapshot = merge_snapshot_with_tunnels(
        ps,
        HashMap::new(),
        parse_ifconfig(IFCONFIG),
        vec![stopped],
        &status,
        &Rates::new(),
        &tunnels,
    );

    let [dynamic, explicit, other, stopped] = snapshot.entries.as_slice() else {
        panic!("expected three running processes and one stopped daemon");
    };
    assert_eq!(dynamic.interfaces, ["utun6"]);
    assert!(dynamic.sources.contains(&SourceTag::Tun));
    assert!(explicit.interfaces.is_empty());
    assert!(other.interfaces.is_empty());
    assert_eq!(stopped.trust, TrustStatus::Stopped);
    assert!(stopped.interfaces.is_empty());
    assert!(!stopped.sources.contains(&SourceTag::Tun));

    fs::write(dir.0.join("utun2.sock"), b"").unwrap();
    assert_eq!(wireguard_tunnels(&dir.0), ["utun2", "utun6"]);
}

#[test]
fn lan_attribution_requires_activity_or_a_direct_bind() {
    let ps = parse_ps(
        b"40 1 user 0.1 100 /opt/bin/listener\n\
          41 1 user 0.1 100 /opt/bin/receiver\n\
          42 1 user 0.1 100 /opt/bin/database\n\
          43 1 user 0.1 100 /opt/bin/ip6\n\
          44 1 user 0.1 100 /opt/bin/tunnel",
    );
    let interfaces = parse_ifconfig(
        b"en0: flags=1<UP>\n\tinet 192.168.1.42\n\
          en1: flags=1<UP>\n\tinet 169.254.1.2\n\tinet6 fd00::42\n\
          en2: flags=1<UP>\n\tinet 127.0.0.1\n\
          utun6: flags=1<UP>\n\tinet6 fd01::42\n\
          utun6: flags=1<UP>\n\tinet6 fd01::42",
    );
    let ports = parse_lsof(
        b"listener 40 user 3u IPv4 0x1 0t0 TCP *:8080 (LISTEN)\n\
          database 42 user 3u IPv4 0x1 0t0 TCP 127.0.0.1:5432 (LISTEN)\n\
          ip6 43 user 3u IPv6 0x1 0t0 TCP [fd00::42]:443 (LISTEN)\n\
          tunnel 44 user 3u IPv6 0x1 0t0 TCP [fd01::42]:443 (LISTEN)",
    );
    let snapshot = merge_snapshot(
        ps,
        ports,
        interfaces,
        vec![],
        &HashMap::new(),
        &Rates::from([(41, (12.0, 0.0))]),
    );

    let [listener, receiver, database, ip6, tunnel] = snapshot.entries.as_slice() else {
        panic!("expected five running processes");
    };
    for row in [listener, receiver] {
        assert_eq!(row.interfaces, ["en0"]);
        assert!(!row.sources.contains(&SourceTag::Tun));
    }
    assert_eq!(database.interfaces, ["en2"]);
    assert_eq!(ip6.interfaces, ["en0", "en1"]);
    assert_eq!(tunnel.interfaces, ["en0", "utun6"]);
    assert!(tunnel.sources.contains(&SourceTag::Tun));
}

#[test]
fn absent_launchctl_status_only_matches_unambiguous_program_and_args() {
    let item = parse_plist(
        WIREGUARD,
        Path::new("wg.plist"),
        AutostartKind::LaunchDaemon,
    )
    .unwrap();
    let ps = parse_ps(b"44 1 root 0.1 100 /opt/homebrew/bin/wireguard-go wireguard-go utun6\n45 1 user 0.2 200 /opt/homebrew/bin/wireguard-go wireguard-go utun60");
    let snapshot = merge_snapshot(
        ps.clone(),
        HashMap::new(),
        parse_ifconfig(IFCONFIG),
        vec![item.clone()],
        &HashMap::new(),
        &HashMap::new(),
    );
    assert_eq!(
        snapshot.entries[0].autostart[0].label,
        "org.wireguard.tunnel"
    );
    assert!(snapshot.entries[1].autostart.is_empty());
    assert!(snapshot.entries[1].interfaces.is_empty());
    let stopped = parse_launchctl(b"- 78 org.wireguard.tunnel");
    let snapshot = merge_snapshot(
        ps,
        HashMap::new(),
        vec![],
        vec![item],
        &stopped,
        &HashMap::new(),
    );
    assert_eq!(snapshot.entries[2].pid, None);
    assert_eq!(snapshot.entries[2].autostart[0].last_exit_code, Some(78));
}

#[test]
fn program_only_plist_does_not_match_an_invocation_with_arguments() {
    let mut item = parse_plist(
        CLOUDFLARE,
        Path::new("service.plist"),
        AutostartKind::LaunchDaemon,
    )
    .unwrap();
    item.program = "/opt/bin/service".into();
    for (command, expected_pid) in [("service --manual", None), ("service", Some(42))] {
        let line = format!("42 1 user 0.1 1024 /opt/bin/service {command}");
        let snapshot = merge_snapshot(
            parse_ps(line.as_bytes()),
            HashMap::new(),
            vec![],
            vec![item.clone()],
            &HashMap::new(),
            &HashMap::new(),
        );
        let job = snapshot
            .entries
            .iter()
            .find(|row| !row.autostart.is_empty())
            .unwrap();
        assert_eq!(job.pid, expected_pid);
        if expected_pid.is_none() {
            assert_eq!(job.trust, TrustStatus::Stopped);
            assert!(
                snapshot
                    .entries
                    .iter()
                    .any(|row| row.pid == Some(42) && row.autostart.is_empty())
            );
        }
    }
}

#[test]
fn launch_labels_classify_apple_without_a_plist_and_preserve_third_party() {
    use macpulse::model::AutostartItem;
    let ps = b"10 1 user 1 1024 /usr/bin/example example\n\
               11 1 user 2 2048 /usr/bin/other other\n\
               12 1 user 4 4096 /opt/bin/vendor vendor";
    let status =
        parse_launchctl(b"10 0 a.vendor.alias\n10 0 com.apple.example\n12 0 com.apple.vendor");
    let items = ["a.vendor.other", "com.apple.other"].map(|label| AutostartItem {
        kind: AutostartKind::LaunchAgent,
        label: label.into(),
        program: "/usr/bin/other".into(),
        ..Default::default()
    });
    let snapshot = merge_snapshot(
        parse_ps(ps),
        HashMap::new(),
        vec![],
        items.into(),
        &status,
        &HashMap::new(),
    );
    assert!(snapshot.entries[0].autostart.is_empty());
    assert_eq!(snapshot.entries[1].autostart[0].label, "a.vendor.other");
    assert_eq!(snapshot.entries[1].autostart.len(), 2);
    assert_eq!(snapshot.entries[0].trust, TrustStatus::Apple);
    assert_eq!(snapshot.entries[1].trust, TrustStatus::Apple);
    assert!(!snapshot.entries[2].is_apple_system);
    assert_eq!(snapshot.telemetry.hidden_apple_count, 2);
    assert_eq!(snapshot.telemetry.non_system_cpu_percent, 4.0);
    assert_eq!(snapshot.telemetry.non_system_ram_mb, 4.0);
    assert_eq!(
        snapshot
            .visible_entries(false)
            .map(|row| row.pid)
            .collect::<Vec<_>>(),
        [Some(12)]
    );
}

#[test]
fn partial_ps_keeps_launchctl_and_unattributed_traffic_in_totals() {
    let item = parse_plist(
        CLOUDFLARE,
        Path::new("cloudflared.plist"),
        AutostartKind::LaunchDaemon,
    )
    .unwrap();
    let status = parse_launchctl(b"43 0 com.cloudflare.cloudflared\n43 0 com.cloudflare.alias");
    let ps = parse_ps(b"42 1 user 0.1 1024 /opt/bin/service");
    let rates = HashMap::from([(42, (1.0, 2.0)), (43, (4.0, 8.0)), (44, (16.0, 32.0))]);
    let snapshot = merge_snapshot(ps, HashMap::new(), vec![], vec![item], &status, &rates);
    assert_eq!(
        snapshot
            .entries
            .iter()
            .map(|row| (row.pid, row.rx_kbps, row.tx_kbps))
            .collect::<Vec<_>>(),
        [(Some(42), 1.0, 2.0), (Some(43), 4.0, 8.0),]
    );
    assert_eq!(snapshot.telemetry.rx_kbps, 21.0);
    assert_eq!(snapshot.telemetry.tx_kbps, 42.0);
}

#[test]
fn malformed_and_truncated_output_is_ignored() {
    for bytes in [b"".as_slice(), b"\xff", b"\n"] {
        assert!(parse_ps(bytes).is_empty());
        assert!(parse_lsof(bytes).is_empty());
        assert!(parse_nettop(bytes).is_empty());
        assert!(parse_ifconfig(bytes).is_empty());
        assert!(parse_launchctl(bytes).is_empty());
        assert!(parse_crontab(bytes).is_empty());
        assert!(parse_btm(bytes).is_empty());
    }
    let ps = b"42 1 user NaN 12 /bad\n42 1 user 0.3 12\n7 0 root 0 32 /sbin/launchd";
    assert_eq!(
        parse_ps(ps).iter().map(|p| p.pid).collect::<Vec<_>>(),
        [Some(7)]
    );
    assert!(
        parse_lsof(
            b"x 7\nx 7 u 3u IPv4 0x1 0t0 TCP *:65536 (LISTEN)\nx 7 u 3u IPv4 0x1 0t0 TCP *:80"
        )
        .is_empty()
    );
    assert_eq!(
        parse_nettop(b"one.7,1\nbad.X,3,4\nok.8,5,6"),
        HashMap::from([(8, (5, 6))])
    );
    assert!(
        parse_ifconfig(b"\tinet 10.0.0.9\nutun1: flags=1<UP>\n\tinet6\n\tinet garbage").is_empty()
    );
    assert_eq!(
        parse_launchctl(b"PID Status Label\n? 0 bad\n3 0\n- x invalid\n7 -3 correct"),
        HashMap::from([(
            "correct".into(),
            LaunchStatus {
                pid: Some(7),
                exit_code: -3
            }
        )])
    );
    assert!(parse_crontab(b"no crontab for pavel\npermission denied\n* * * *\n* * * * *\n@reboot\n61 * * * * cmd\n*/0 * * * * cmd").is_empty());
    assert!(parse_btm(b"Operation not permitted\n#1:\nType: agent (0x8)").is_empty());
    assert_eq!(parse_signer(b"Identifier=test\nTeamIdentifier=ABCD\nAuthority=Developer ID Application: Example\nAuthority=Apple Root CA").as_deref(), Some("Developer ID Application: Example"));
    assert_eq!(
        parse_signer(b"TeamIdentifier=ABCD").as_deref(),
        Some("ABCD")
    );
    assert_eq!(parse_signer(b"TeamIdentifier=not set\n"), None);
}

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "macpulse-collect-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn scanning_skips_corrupt_plist_files_and_reads_mtime() {
    let corrupt = b"<?xml version=\"1.0\"?><plist><dict><key>Label</key>";
    assert!(parse_plist(corrupt, Path::new("bad.plist"), AutostartKind::LaunchDaemon).is_none());
    let temp = TempDir::new();
    let dir = &temp.0;
    fs::write(dir.join("bad.plist"), corrupt).unwrap();
    fs::write(dir.join("good.plist"), WIREGUARD).unwrap();
    fs::write(dir.join("other.txt"), WIREGUARD).unwrap();
    let files = scan_plists(dir, AutostartKind::LaunchDaemon);
    assert_eq!(files.len(), 1);
    assert_eq!(
        files[0].plist_path.as_deref(),
        Some(dir.join("good.plist").as_path())
    );
    let (year, month) = files[0]
        .modified_ym
        .as_deref()
        .unwrap()
        .split_once('-')
        .unwrap();
    assert!(year.parse::<u16>().is_ok_and(|y| y >= 1970));
    assert!(month.parse::<u8>().is_ok_and(|m| (1..=12).contains(&m)));
}
