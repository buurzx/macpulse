use std::collections::HashSet;

use eframe::egui::{self, Event, Modifiers, PointerButton, Pos2, Rect, Shape, vec2};
use macpulse::{
    model::{
        AuditEntry, AutostartItem, FilterTab, Lang, ListeningPort, Snapshot, ThemeId, TrustStatus,
    },
    ui::{table::*, telemetry::HygieneCounts, theme::Palette},
};

fn entry(id: &str, trust: TrustStatus) -> AuditEntry {
    AuditEntry {
        id: id.into(),
        name: id.into(),
        trust,
        pid: Some(1),
        is_apple_system: trust == TrustStatus::Apple,
        ..AuditEntry::default()
    }
}

fn port() -> ListeningPort {
    ListeningPort {
        addr: "*".into(),
        port: 8080,
        external: true,
    }
}

#[test]
fn filters_and_counts_respect_apple_visibility_and_deep_scan() {
    use FilterTab::*;
    use TrustStatus as T;
    let mut new = entry("new", T::New);
    new.ports.push(port());
    let root = entry("root", T::Root);
    let mut orphan = entry("orphan", T::Orphan);
    orphan.autostart.push(AutostartItem::default());
    let mut apple = entry("apple", T::Apple);
    apple.ports.push(port());
    apple.autostart.push(AutostartItem::default());
    let snapshot = Snapshot {
        entries: vec![new, root, orphan, apple],
        ..Snapshot::default()
    };
    let tabs = [All, Unknown, Ports, Autostart, Orphan];
    for (e, locked, unlocked) in [
        (
            &snapshot.entries[0],
            [true, true, true, false, false],
            [true, true, true, false, false],
        ),
        (
            &snapshot.entries[1],
            [true, true, false, false, false],
            [true, false, false, false, false],
        ),
        (
            &snapshot.entries[2],
            [true, false, false, true, true],
            [true, false, false, true, true],
        ),
        (
            &snapshot.entries[3],
            [true, false, true, true, false],
            [true, false, true, true, false],
        ),
    ] {
        assert_eq!(tabs.map(|tab| matches_filter(e, tab, false)), locked);
        assert_eq!(tabs.map(|tab| matches_filter(e, tab, true)), unlocked);
    }
    for (show, deep_scan, expected) in [
        (false, false, (3, 2, 1, 1, 1)),
        (false, true, (3, 1, 1, 1, 1)),
        (true, false, (4, 2, 2, 2, 1)),
        (true, true, (4, 1, 2, 2, 1)),
    ] {
        let (all, counts) = compute_counts(&snapshot, show, deep_scan);
        assert_eq!(
            (
                all,
                counts.unknown,
                counts.ports,
                counts.autostart,
                counts.orphan
            ),
            expected
        );
    }
}

#[test]
fn query_matches_every_field_without_case_or_outer_whitespace() {
    let e = AuditEntry {
        name: "Сервер Python".into(),
        binary: "/opt/bin/httpd".into(),
        user: "Operator".into(),
        ports: vec![
            port(),
            ListeningPort {
                addr: "[FE80::1]".into(),
                port: 8443,
                external: true,
            },
        ],
        interfaces: vec!["utun6".into()],
        autostart: vec![AutostartItem {
            label: "dev.web.service".into(),
            plist_path: Some("/Library/LaunchAgents/server.plist".into()),
            ..AutostartItem::default()
        }],
        ..AuditEntry::default()
    };
    for q in [
        " \t",
        "  PYTHON\t",
        "сЕРВЕР",
        "BIN/HTTPD",
        "ERATOR",
        "8080",
        "*:80",
        "[fe80::1]:8443",
        "UtUn6",
        "WEB.SERVICE",
        "LAUNCHAGENTS/SERVER.PLIST",
    ] {
        assert!(matches_query(&e, q), "expected a match for {q:?}");
    }
    for q in ["8081", "utun7", "python operator"] {
        assert!(!matches_query(&e, q), "unexpected match for {q:?}");
    }
}

#[test]
fn sort_prioritizes_running_then_column_and_stable_id_ties_in_both_directions() {
    let mut snapshot = Snapshot::default();
    for (id, name, pid, rx, tx, cpu, ram) in [
        ("b2", "Gamma", Some(2), 8.0, 5.0, 1.0, 30.0),
        ("z", "Zulu", None, 100.0, 10.0, 100.0, 100.0),
        ("c", "Alpha", Some(3), 9.0, 1.0, 3.0, 20.0),
        ("b1", "Gamma", Some(4), 8.0, 5.0, 1.0, 30.0),
        ("a", "Beta", Some(1), 2.0, 3.0, 2.0, 10.0),
        ("y", "Aardvark", None, 0.0, 1.0, 0.0, 0.0),
    ] {
        snapshot.entries.push(AuditEntry {
            id: id.into(),
            name: name.into(),
            pid,
            rx_kbps: rx,
            tx_kbps: tx,
            cpu_percent: cpu,
            ram_mb: ram,
            ..AuditEntry::default()
        });
    }
    use SortColumn::*;
    for (column, desc, asc) in [
        (
            Traffic,
            ["b1", "b2", "c", "a", "z", "y"],
            ["a", "c", "b1", "b2", "y", "z"],
        ),
        (
            Cpu,
            ["c", "a", "b1", "b2", "z", "y"],
            ["b1", "b2", "a", "c", "y", "z"],
        ),
        (
            Ram,
            ["b1", "b2", "c", "a", "z", "y"],
            ["a", "c", "b1", "b2", "y", "z"],
        ),
        (
            Name,
            ["b1", "b2", "a", "c", "z", "y"],
            ["c", "a", "b1", "b2", "y", "z"],
        ),
    ] {
        for (dir, expected) in [(SortDir::Desc, desc), (SortDir::Asc, asc)] {
            let (rows, hidden) =
                filtered_entries(&snapshot, false, FilterTab::All, "", false, column, dir);
            let ids: Vec<_> = rows.iter().map(|e| e.id.as_str()).collect();
            assert_eq!(ids, expected, "{column:?} {dir:?}");
            assert_eq!(hidden, 0);
        }
    }
}

#[test]
fn smart_search_counts_hidden_apple_matches_only_when_query_and_filter_match() {
    let apple = entry("mDNSResponder", TrustStatus::Apple);
    let mut other = entry("Test mDNSResponder", TrustStatus::New);
    other.ports.push(port());
    let empty = Snapshot::default();
    let snapshot = Snapshot {
        entries: vec![apple, other],
        ..Snapshot::default()
    };
    for (source, show, filter, query, expected, expected_hidden) in [
        (&empty, false, FilterTab::All, "mdns", vec![], 0),
        (&snapshot, false, FilterTab::All, "absent", vec![], 0),
        (
            &snapshot,
            false,
            FilterTab::All,
            " mDNSResponder ",
            vec!["Test mDNSResponder"],
            1,
        ),
        (
            &snapshot,
            false,
            FilterTab::Ports,
            "mdns",
            vec!["Test mDNSResponder"],
            0,
        ),
        (
            &snapshot,
            false,
            FilterTab::All,
            " \t ",
            vec!["Test mDNSResponder"],
            0,
        ),
        (
            &snapshot,
            true,
            FilterTab::All,
            "mdns",
            vec!["Test mDNSResponder", "mDNSResponder"],
            0,
        ),
    ] {
        let (entries, hidden) = filtered_entries(
            source,
            show,
            filter,
            query,
            false,
            SortColumn::Name,
            SortDir::Asc,
        );
        assert_eq!(hidden, expected_hidden);
        assert_eq!(
            entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            expected
        );
    }
}

#[test]
fn nan_metrics_sort_as_zero_with_id_tie_breaks() {
    let mut snapshot = Snapshot::default();
    for (id, value) in [("c", 0.0), ("b", f64::NAN), ("a", 1.0)] {
        snapshot.entries.push(AuditEntry {
            cpu_percent: value,
            ram_mb: value,
            rx_kbps: value,
            tx_kbps: value,
            ..entry(id, TrustStatus::New)
        });
    }
    for column in [SortColumn::Traffic, SortColumn::Cpu, SortColumn::Ram] {
        for (dir, expected) in [
            (SortDir::Asc, ["b", "c", "a"]),
            (SortDir::Desc, ["a", "b", "c"]),
        ] {
            let (entries, _) =
                filtered_entries(&snapshot, true, FilterTab::All, "", false, column, dir);
            assert_eq!(
                entries.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
                expected
            );
        }
    }
}

fn painted_center(output: &egui::FullOutput, text: &str) -> Pos2 {
    output
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            Shape::Text(shape) if shape.galley.text() == text => {
                Some(shape.pos + shape.galley.size() / 2.0)
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing painted label: {text}"))
}

#[test]
fn locked_root_row_uses_text_for_network_and_traffic() {
    let ctx = egui::Context::default();
    let p = Palette::for_theme(ThemeId::Tokyo);
    let root = AuditEntry {
        user: "root".into(),
        interfaces: vec!["en0".into()],
        ..entry("Service", TrustStatus::Root)
    };
    let output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(680.0, 480.0))),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_process_table(
                    ui,
                    &p,
                    Lang::En,
                    &[&root],
                    &HashSet::new(),
                    None,
                    false,
                    SortColumn::Traffic,
                    SortDir::Desc,
                    0,
                    false,
                );
            });
        },
    );
    assert!(painted_center(&output, "root · en0").x < painted_center(&output, "root").x);
    for shape in &output.shapes {
        if let Shape::Text(text) = &shape.shape {
            assert!(!text.galley.text().contains(['🔒', '⏹', '🗑', '📂', '⚙']));
        }
    }
}

#[test]
fn retina_filter_bar_and_table_dispatch_interactions() {
    for lang in [Lang::En, Lang::Ru] {
        let ctx = egui::Context::default();
        let p = Palette::for_theme(ThemeId::Tokyo);
        let a = entry("Alpha", TrustStatus::New);
        let b = entry("Beta", TrustStatus::Ok);
        let mut query = String::new();
        let mut filter = FilterTab::All;
        let mut selected = None;
        let mut sort = (SortColumn::Traffic, SortDir::Desc);
        let mut reveal = false;
        let mut frame = |events, focus| {
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(900.0, 600.0))),
                events,
                ..egui::RawInput::default()
            };
            input
                .viewports
                .entry(egui::ViewportId::ROOT)
                .or_default()
                .native_pixels_per_point = Some(2.0);
            ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    filter = render_filter_bar(
                        ui,
                        &p,
                        lang,
                        filter,
                        2,
                        HygieneCounts {
                            unknown: 1,
                            ..HygieneCounts::default()
                        },
                        &mut query,
                        focus,
                    );
                    let outcome = render_process_table(
                        ui,
                        &p,
                        lang,
                        &[&a, &b],
                        &HashSet::new(),
                        selected.as_deref(),
                        false,
                        sort.0,
                        sort.1,
                        1,
                        false,
                    );
                    selected = outcome.selected_id;
                    sort = (outcome.sort_col, outcome.sort_dir);
                    reveal |= outcome.reveal_apple_clicked;
                });
            })
        };
        let painted = frame(vec![], true);
        assert_eq!(painted.pixels_per_point, 2.0);
        let _ = frame(vec![Event::Text("mdns".into())], false);
        let mut click = |pos| {
            for pressed in [true, false] {
                let _ = frame(
                    vec![
                        Event::PointerMoved(pos),
                        Event::PointerButton {
                            pos,
                            button: PointerButton::Primary,
                            pressed,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    false,
                );
            }
        };
        click(painted_center(
            &painted,
            if lang == Lang::Ru {
                "Новые / ?"
            } else {
                "New / ?"
            },
        ));
        click(painted_center(&painted, "Beta"));
        click(painted_center(&painted, "CPU"));
        click(painted_center(&painted, "CPU"));
        click(painted_center(
            &painted,
            if lang == Lang::Ru {
                "Найдено ещё 1 среди скрытых системных — показать"
            } else {
                "1 more matches in hidden Apple system items — show"
            },
        ));
        assert_eq!(query, "mdns");
        assert_eq!(filter, FilterTab::Unknown);
        assert_eq!(selected.as_deref(), Some("Beta"));
        assert_eq!(sort, (SortColumn::Cpu, SortDir::Asc));
        assert!(reveal);
    }
}

fn duplicate_processes() -> [AuditEntry; 4] {
    let mut duplicates =
        [("a", 10412, 1.0), ("b", 10413, 2.0), ("c", 10414, 3.0)].map(|(id, pid, cpu)| {
            AuditEntry {
                name: "worker-runtime".into(),
                binary: "/opt/bin/worker-runtime".into(),
                user: "alex".into(),
                pid: Some(pid),
                rx_kbps: cpu * 10.0,
                tx_kbps: cpu,
                cpu_percent: cpu,
                ram_mb: cpu * 10.0,
                ..entry(id, TrustStatus::New)
            }
        });
    duplicates[0].ports.push(ListeningPort {
        port: 6768,
        ..port()
    });
    duplicates[0].tx_kbps = f64::NAN;
    duplicates[1].interfaces = vec!["en0".into()];
    duplicates[2].interfaces = vec![String::new()];
    duplicates[2].ports.push(ListeningPort {
        addr: "127.0.0.1".into(),
        port: 9000,
        external: false,
    });
    let [a, b, c] = duplicates;
    let other = AuditEntry {
        rx_kbps: 40.0,
        cpu_percent: 4.0,
        ram_mb: 40.0,
        ..entry("orbstack", TrustStatus::Ok)
    };
    [a, b, c, other]
}

#[test]
fn duplicates_sort_by_aggregate_and_expand_in_member_order() {
    let [a, b, c, other] = duplicate_processes();
    let entries = [&other, &a, &c, &b];
    let mut expanded = HashSet::new();
    for column in [SortColumn::Traffic, SortColumn::Cpu, SortColumn::Ram] {
        let rows = build_table_rows(&entries, &expanded, column, SortDir::Desc, false);
        let [TableRow::Group(group), TableRow::Single(single)] = rows.as_slice() else {
            panic!("expected aggregate to outrank orbstack, got {rows:?}");
        };
        assert_eq!(single.id, "orbstack");
        assert_eq!(group.primary.id, "c");
        assert_eq!(group.count, 3);
        assert!(!group.expanded);
        assert_eq!((group.ram_mb, group.cpu_percent), (60.0, 6.0));
        assert_eq!((group.rx_kbps, group.tx_kbps), (60.0, 5.0));
        let port = group.representative_port.unwrap();
        assert_eq!(
            (port.addr.as_str(), port.port, port.external),
            ("*", 6768, true)
        );
        assert_eq!(group.representative_interface, Some("en0"));
    }

    let rows = build_table_rows(&entries, &expanded, SortColumn::Ram, SortDir::Desc, false);
    let TableRow::Group(group) = &rows[0] else {
        panic!("missing group");
    };
    let key = group.key.clone();
    expanded.insert(key.clone());
    let rows = build_table_rows(
        &[&b, &a, &other, &c],
        &expanded,
        SortColumn::Ram,
        SortDir::Asc,
        false,
    );
    let [
        TableRow::Single(single),
        TableRow::Group(group),
        children @ ..,
    ] = rows.as_slice()
    else {
        panic!("expected ascending aggregate ordering, got {rows:?}");
    };
    assert_eq!(single.id, "orbstack");
    assert_eq!(group.primary.id, "a");
    assert!(group.expanded);
    assert_eq!(group.key, key);
    let ids: Vec<_> = children
        .iter()
        .map(|child| match child {
            TableRow::Child { entry, group_key } if group_key.as_ref() == key => entry.id.as_str(),
            _ => panic!("expected a child of {key}"),
        })
        .collect();
    assert_eq!(ids, ["a", "b", "c"]);
}

#[test]
fn grouping_isolates_users_apple_stopped_and_running_orphans() {
    let [a, mut b, _, _] = duplicate_processes();
    let differences: [fn(&mut AuditEntry); 5] = [
        |e| e.user = "root".into(),
        |e| e.is_apple_system = true,
        |e| e.pid = None,
        |e| e.trust = TrustStatus::Orphan,
        |e| e.binary = "/other/worker-runtime".into(),
    ];
    for change in differences {
        let mut candidate = b.clone();
        change(&mut candidate);
        let rows = build_table_rows(
            &[&candidate, &a],
            &HashSet::new(),
            SortColumn::Cpu,
            SortDir::Asc,
            false,
        );
        assert!(matches!(
            rows.as_slice(),
            [TableRow::Single(_), TableRow::Single(_)]
        ));
    }
    let mut a = a;
    a.trust = TrustStatus::Orphan;
    b.trust = TrustStatus::Orphan;
    let rows = build_table_rows(
        &[&a, &b],
        &HashSet::new(),
        SortColumn::Name,
        SortDir::Desc,
        false,
    );
    assert!(matches!(
        rows.as_slice(),
        [TableRow::Single(_), TableRow::Single(_)]
    ));
}

#[test]
fn name_fallback_root_lock_and_ties_are_stable() {
    let [mut a, mut b, c, _] = duplicate_processes();
    for member in [&mut a, &mut b] {
        member.binary.clear();
        member.user = "root".into();
    }
    a.ports.clear();
    b.ports.push(ListeningPort {
        addr: "127.0.0.1".into(),
        port: 9001,
        external: false,
    });
    for deep_scan in [false, true] {
        let rows = build_table_rows(
            &[&b, &c, &a],
            &HashSet::new(),
            SortColumn::Name,
            SortDir::Desc,
            deep_scan,
        );
        let [TableRow::Group(group), TableRow::Single(single)] = rows.as_slice() else {
            panic!("expected same-name fallback group and separate binary, got {rows:?}");
        };
        assert_eq!(group.primary.id, "a");
        assert_eq!(group.locked, !deep_scan);
        assert_eq!(group.representative_port.unwrap().port, 9001);
        assert_eq!(single.id, "c");
    }
}

#[test]
fn group_header_toggles_and_child_click_selects_exact_pid_at_retina_scale() {
    for lang in [Lang::En, Lang::Ru] {
        let ctx = egui::Context::default();
        let p = Palette::for_theme(ThemeId::Tokyo);
        let processes = duplicate_processes();
        let entries = processes.each_ref();
        let frame = |events, expanded: &HashSet<String>| {
            let mut outcome = None;
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(680.0, 480.0))),
                events,
                ..Default::default()
            };
            input
                .viewports
                .entry(egui::ViewportId::ROOT)
                .or_default()
                .native_pixels_per_point = Some(2.0);
            let output = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    outcome = Some(render_process_table(
                        ui,
                        &p,
                        lang,
                        &entries,
                        expanded,
                        Some("orbstack"),
                        false,
                        SortColumn::Cpu,
                        SortDir::Desc,
                        0,
                        false,
                    ));
                });
            });
            (output, outcome.unwrap())
        };
        let click = |pos, expanded: &HashSet<String>| {
            let input = |pressed| {
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed,
                        modifiers: Modifiers::NONE,
                    },
                ]
            };
            let _ = frame(input(true), expanded);
            frame(input(false), expanded).1
        };
        let mut expanded = HashSet::new();
        let (collapsed, _) = frame(vec![], &expanded);
        assert_eq!(collapsed.pixels_per_point, 2.0);
        let chevron = painted_center(&collapsed, "▸");
        let name = painted_center(&collapsed, "worker-runtime");
        assert!(chevron.x < name.x && name.x < painted_center(&collapsed, "×3").x);
        let result = click(painted_center(&collapsed, "*:6768"), &expanded);
        let rows = build_table_rows(&entries, &expanded, SortColumn::Cpu, SortDir::Desc, false);
        let TableRow::Group(group) = &rows[0] else {
            panic!("missing group");
        };
        assert_eq!(result.selected_id.as_deref(), Some("c"));
        assert_eq!(result.toggled_group.as_deref(), Some(group.key.as_str()));
        expanded.insert(group.key.clone());
        let (open, _) = frame(vec![], &expanded);
        let child = painted_center(&open, "└ PID 10412");
        assert!(child.y > painted_center(&open, "▾").y);
        let result = click(child, &expanded);
        assert_eq!(result.selected_id.as_deref(), Some("a"));
        assert_eq!(result.toggled_group, None);
        let result = click(painted_center(&open, "▾"), &expanded);
        assert_eq!(result.selected_id.as_deref(), Some("c"));
        assert_eq!(result.toggled_group.as_deref(), Some(group.key.as_str()));
    }
}
