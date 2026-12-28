use std::time::Duration;

use eframe::egui::{self, Color32};
use macpulse::{
    model::{AuditEntry, FilterTab, InterfaceBadge, Lang, Snapshot, SystemTelemetry, ThemeId},
    ui::{
        i18n::{fmt_bytes, fmt_compact_rate, fmt_rate, labels},
        telemetry::{
            HeaderActions, HygieneCounts, TelemetryAction, TelemetryHistory, interface_tooltip,
            render_header, render_telemetry_strip, select_visible_interfaces,
        },
        theme::{Palette, apply_theme, btop_panel, install_fonts},
    },
};

#[test]
#[rustfmt::skip]
fn reference_palettes() {
    for (theme, expected, alpha) in [
        (ThemeId::Tokyo, [0x0c0f17u32, 0x111622, 0x151b2b, 0x25304a, 0x415889, 0xc8d3f5, 0x637094, 0x7dcfff, 0x9ece6a, 0xe0af68, 0xf7768e, 0xbb9af7, 0x7aa2f7, 0x7aa2f7], 41),
        (ThemeId::Gruvbox, [0x141617, 0x1b1e1f, 0x232728, 0x3a3735, 0x7c6f64, 0xebdbb2, 0x8b8072, 0x83a598, 0xb8bb26, 0xfabd2f, 0xfb4934, 0xd3869b, 0x8ec07c, 0xfabd2f], 36),
        (ThemeId::Mono, [0x090b0d, 0x0e1114, 0x14191f, 0x252c35, 0x546273, 0xe2e8f0, 0x64748b, 0x38bdf8, 0x4ade80, 0xfbbf24, 0xf87171, 0xa78bfa, 0x94a3b8, 0x38bdf8], 36),
    ] {
        let p = Palette::for_theme(theme);
        let actual = [p.bg, p.panel, p.panel_alt, p.border, p.border_hi, p.text, p.dim, p.cyan, p.green, p.amber, p.red, p.purple, p.blue, p.sel_border];
        for (color, hex) in actual.into_iter().zip(expected) {
            let [_, r, g, b] = hex.to_be_bytes();
            assert_eq!(color, Color32::from_rgb(r, g, b), "{theme:?}: #{hex:06x}");
        }
        let [r, g, b, _] = p.sel_border.to_array();
        assert_eq!(p.sel_bg, Color32::from_rgba_unmultiplied(r, g, b, alpha));
    }
}

#[test]
fn labels_are_localized_across_the_shell() {
    let (ru, en) = (labels(Lang::Ru), labels(Lang::En));
    for (ru, en) in [
        (ru.apple_hidden, en.apple_hidden),
        (ru.deep_scan, en.deep_scan),
        (ru.net_title, en.net_title),
        (ru.hygiene_title, en.hygiene_title),
        (ru.unknown, en.unknown),
        (ru.listen, en.listen),
        (ru.process, en.process),
        (ru.inspector, en.inspector),
        (ru.confirm_stop, en.confirm_stop),
        (ru.remove_autostart, en.remove_autostart),
        (ru.key_search, en.key_search),
    ] {
        assert!(ru.chars().any(|c| ('А'..='я').contains(&c)));
        assert!(en.chars().any(|c| c.is_ascii_alphabetic()));
        assert_ne!(ru, en);
    }
}

#[test]
fn deep_scan_labels_do_not_use_lock_emojis() {
    for lang in [Lang::Ru, Lang::En] {
        let l = labels(lang);
        for text in [
            l.deep_scan,
            l.deep_active,
            l.deep_scan_required,
            l.traffic_hidden,
        ] {
            assert!(!text.contains(['🔒', '🔓']), "{lang:?}: {text}");
        }
    }
}

fn retina_input(width: f32, events: Vec<egui::Event>) -> egui::RawInput {
    let mut input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(width, 500.0),
        )),
        events,
        ..Default::default()
    };
    input
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .native_pixels_per_point = Some(2.0);
    input
}

fn painted_text(output: &egui::FullOutput) -> impl Iterator<Item = &egui::epaint::TextShape> {
    output.shapes.iter().filter_map(|s| match &s.shape {
        egui::Shape::Text(text) => Some(text),
        _ => None,
    })
}

fn text_rect(output: &egui::FullOutput, caption: &str) -> egui::Rect {
    let text = painted_text(output)
        .find(|text| text.galley.text() == caption)
        .unwrap_or_else(|| panic!("missing painted text: {caption}"));
    text.galley.rect.translate(text.pos.to_vec2())
}

#[test]
fn desktop_header_stays_on_one_row_and_routes_controls() {
    use egui::{Event, Modifiers, PointerButton};

    for lang in [Lang::Ru, Lang::En] {
        let ctx = egui::Context::default();
        let theme = ThemeId::Tokyo;
        let palette = Palette::for_theme(theme);
        install_fonts(&ctx);
        apply_theme(&ctx, theme);
        let mut snapshot = Snapshot::default();
        snapshot.telemetry.hidden_apple_count = 148;
        let frame = |width, events, remaining| {
            let mut height = 0.0;
            let mut actions = Default::default();
            let output = ctx.run(retina_input(width, events), |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::NONE)
                    .show(ctx, |ui| {
                        let top = ui.next_widget_position().y;
                        actions = render_header(
                            ui, &palette, &snapshot, false, lang, theme, false, remaining,
                        );
                        height = ui.next_widget_position().y - top;
                    });
            });
            (output, height, actions)
        };
        let l = labels(lang);
        let apple = format!("[S] {} 148", l.apple_hidden);
        let captions = [
            "v0.1",
            &apple,
            "RU",
            "EN",
            "Tokyo",
            "Gruvbox",
            "Mono",
            l.pause,
            l.deep_scan,
        ];
        for width in [920.0, 1148.0] {
            let (output, height, _) = frame(width, vec![], None);
            assert!(height <= 44.0, "{lang:?} at {width}: {height}px");
            let rects = captions.map(|text| text_rect(&output, text));
            assert!(
                rects
                    .windows(2)
                    .all(|pair| pair[0].right() < pair[1].left())
            );
            assert!(
                rects
                    .iter()
                    .all(|rect| rect.y_range().contains(rects[0].center().y))
            );
            assert!(rects[8].right() > width - 12.0, "{lang:?} at {width}");
        }

        let (narrow, height, _) = frame(828.0, vec![], None);
        assert!(height <= 68.0, "{lang:?} at 828: {height}px");
        assert!(text_rect(&narrow, l.deep_scan).top() > text_rect(&narrow, &apple).bottom());
        assert!(captions.iter().all(|caption| {
            let rect = text_rect(&narrow, caption);
            rect.left() >= 0.0 && rect.right() <= 828.0
        }));

        let (active, _, _) = frame(920.0, vec![], Some(Duration::from_secs(292)));
        let countdown = match lang {
            Lang::Ru => "● Сканирование 4:52",
            Lang::En => "● Deep Scan 4:52",
        };
        assert!(text_rect(&active, countdown).right() > 908.0);
        assert!(!painted_text(&active).any(|text| text.galley.text() == l.deep_scan));

        let (output, _, initial) = frame(1148.0, vec![], None);
        let other_lang = if lang == Lang::Ru { Lang::En } else { Lang::Ru };
        let other_label = if lang == Lang::Ru { "EN" } else { "RU" };
        for (caption, expected) in [
            (
                apple.as_str(),
                HeaderActions {
                    show_apple_system: true,
                    ..initial
                },
            ),
            (
                other_label,
                HeaderActions {
                    lang: other_lang,
                    ..initial
                },
            ),
            (
                "Gruvbox",
                HeaderActions {
                    theme: ThemeId::Gruvbox,
                    ..initial
                },
            ),
            (
                l.pause,
                HeaderActions {
                    paused: true,
                    ..initial
                },
            ),
            (
                l.deep_scan,
                HeaderActions {
                    deep_scan_clicked: true,
                    ..initial
                },
            ),
        ] {
            let pos = text_rect(&output, caption).center();
            let button = |pressed| Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            frame(1148.0, vec![Event::PointerMoved(pos), button(true)], None);
            assert_eq!(
                frame(1148.0, vec![button(false)], None).2,
                expected,
                "{caption}"
            );
        }
    }
}

#[test]
fn seven_interfaces_keep_the_retina_telemetry_strip_compact() {
    let ctx = egui::Context::default();
    let palette = Palette::for_theme(ThemeId::Tokyo);
    install_fonts(&ctx);
    apply_theme(&ctx, ThemeId::Tokyo);
    let mut snapshot = snapshot(1454.0, 184.0);
    for (lang, rx_bytes, totals, names, expected) in [
        (
            Lang::Ru,
            5_000_000,
            "↓ 4.8 MB · ↑ 4.6 MB",
            &["utun0", "utun1", "utun2", "en0", "utun3", "utun4", "utun6"][..],
            ["en0", "utun0", "utun1", "utun2", "utun3", "+2"],
        ),
        (
            Lang::Ru,
            13_000_000,
            "↓ 12.4 MB · ↑ 4.6 MB",
            &[
                "utun0", "utun1", "en1", "en0", "utun1", "lo0", "utun2", "utun3",
            ][..],
            ["en1", "en0", "utun0", "utun1", "utun2", "utun3"],
        ),
        (
            Lang::En,
            13_000_000,
            "↓ 12.4 MB · ↑ 4.6 MB",
            &["utun0", "utun1", "utun2", "en0", "utun3", "utun4", "utun6"][..],
            ["en0", "utun0", "utun1", "utun2", "utun3", "+2"],
        ),
    ] {
        let history = TelemetryHistory {
            session_rx_bytes: rx_bytes,
            session_tx_bytes: 4_800_000,
            ..Default::default()
        };
        snapshot.telemetry.interfaces = names
            .iter()
            .map(|&name| InterfaceBadge {
                name: name.into(),
                addresses: vec![],
                peers: vec![],
            })
            .collect();
        let mut height = 0.0;
        let output = ctx.run(retina_input(1148.0, vec![]), |ctx| {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ctx, |ui| {
                    let top = ui.next_widget_position().y;
                    render_telemetry_strip(
                        ui,
                        &palette,
                        lang,
                        &snapshot,
                        &history,
                        16.0,
                        false,
                        HygieneCounts::default(),
                        None,
                    );
                    height = ui.next_widget_position().y - top;
                });
        });
        assert!(height <= 145.0, "strip height: {height}px");
        let chips: Vec<_> = painted_text(&output)
            .filter(|text| {
                let name = text.galley.text();
                name.starts_with("en")
                    || name.starts_with("utun")
                    || name.starts_with('+')
                    || name == "lo0"
            })
            .map(|text| {
                let name = text.galley.text();
                assert_eq!(text.galley.rows.len(), 1, "{name}");
                name
            })
            .collect();
        assert_eq!(chips, expected);
        assert!(
            text_rect(&output, labels(lang).session).right() < text_rect(&output, totals).left()
        );

        let panels: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Rect(panel)
                    if panel.fill == palette.panel && panel.rect.width() > 300.0 =>
                {
                    Some(panel.rect)
                }
                _ => None,
            })
            .collect();
        let [net, hygiene] = panels.as_slice() else {
            panic!("expected two telemetry panels: {panels:?}");
        };
        assert!((net.bottom() - hygiene.bottom()).abs() <= 1.0, "{panels:?}");
    }
}

fn interface(name: &str, addresses: &[&str], peers: &[&str]) -> InterfaceBadge {
    InterfaceBadge {
        name: name.into(),
        addresses: addresses.iter().map(|&addr| addr.into()).collect(),
        peers: peers.iter().map(|&peer| peer.into()).collect(),
    }
}

fn tunnel_snapshot() -> Snapshot {
    let mut snapshot = snapshot(0.0, 0.0);
    snapshot.telemetry.interfaces = vec![
        interface("utun0", &["fe80::1"], &[]),
        interface("utun1", &[], &[]),
        interface("utun6", &["10.8.0.2"], &["10.8.0.1"]),
        interface("en0", &["192.168.1.10"], &[]),
    ];
    snapshot.entries[0].name = "wireguard-go".into();
    snapshot.entries[0].interfaces = vec!["utun6".into()];
    snapshot
}

#[test]
fn meaningful_interfaces_hide_empty_system_tunnels() {
    let mut snapshot = tunnel_snapshot();
    let names = |snapshot: &Snapshot| {
        select_visible_interfaces(snapshot)
            .into_iter()
            .map(|iface| iface.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&snapshot), ["en0", "utun6"]);

    snapshot.telemetry.interfaces.extend([
        interface("en1", &["169.254.1.2", "127.0.0.1"], &[]),
        interface("utun6", &[], &[]),
        interface("utun7", &[], &["10.9.0.1"]),
        interface("utun8", &[], &[]),
        interface("lo0", &["10.0.0.1"], &[]),
    ]);
    snapshot.entries[0].interfaces.push("utun8".into());
    assert_eq!(names(&snapshot), ["en0", "utun6", "utun7", "utun8"]);
}

#[test]
fn interface_tooltip_shows_address_peer_and_unique_owners_in_both_languages() {
    let mut snapshot = tunnel_snapshot();
    snapshot.entries.push(snapshot.entries[0].clone());
    let tunnel = &snapshot.telemetry.interfaces[2];
    assert_eq!(
        interface_tooltip(Lang::En, tunnel, &snapshot, false),
        "utun6: 10.8.0.2 → 10.8.0.1\nOwner: wireguard-go\nClick to filter table"
    );
    assert_eq!(
        interface_tooltip(Lang::Ru, tunnel, &snapshot, true),
        "utun6: 10.8.0.2 → 10.8.0.1\nВладелец: wireguard-go\nКлик — сбросить фильтр"
    );
    assert_eq!(
        interface_tooltip(Lang::En, &snapshot.telemetry.interfaces[1], &snapshot, true),
        "utun1\nClick to clear filter"
    );
}

#[test]
fn clicking_interface_chip_reports_the_interface() {
    use egui::{Event, Modifiers, PointerButton};

    let ctx = egui::Context::default();
    let palette = Palette::for_theme(ThemeId::Tokyo);
    let snapshot = tunnel_snapshot();
    let history = TelemetryHistory::default();
    for width in [1148.0, 640.0] {
        let frame = |events| {
            let mut action = TelemetryAction::default();
            let output = ctx.run(retina_input(width, events), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    action = render_telemetry_strip(
                        ui,
                        &palette,
                        Lang::En,
                        &snapshot,
                        &history,
                        16.0,
                        false,
                        HygieneCounts::default(),
                        Some("UTUN6"),
                    );
                });
            });
            assert_eq!(output.pixels_per_point, 2.0);
            (output, action)
        };
        let (output, _) = frame(vec![]);
        assert!(!painted_text(&output).any(|text| matches!(text.galley.text(), "utun0" | "utun1")));
        let pos = text_rect(&output, "utun6").center();
        let click = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        frame(vec![Event::PointerMoved(pos), click(true)]);
        assert_eq!(
            frame(vec![click(false)]).1,
            TelemetryAction {
                filter_tab: None,
                clicked_interface: Some("utun6".into()),
            }
        );
    }
}

#[test]
fn panel_legend_does_not_paint_a_decorative_number() {
    let ctx = egui::Context::default();
    let p = Palette::for_theme(ThemeId::Tokyo);
    let output = ctx.run(retina_input(500.0, vec![]), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            btop_panel(ui, &p, "1", "NET", "", false, |_| {});
            btop_panel(ui, &p, "1", "NET", "", false, |ui| ui.set_min_width(200.0));
        });
    });
    assert!(painted_text(&output).any(|text| text.galley.text() == "NET"));
    assert!(!painted_text(&output).any(|text| text.galley.text() == "[1]"));
}

#[test]
fn units_and_invalid_rates() {
    for invalid in [0.0, -5.0, f64::NAN, f64::INFINITY] {
        assert_eq!(fmt_rate(invalid), "0 B/s");
        assert_eq!(fmt_compact_rate(invalid, -1.0), "—");
        assert_eq!(fmt_compact_rate(invalid, 65.0), "↓0K ↑65K");
    }
    assert_eq!(fmt_rate(184.0), "184 KB/s");
    assert_eq!(fmt_rate(1454.0), "1.42 MB/s");
    assert_eq!(fmt_rate(1_572_864.0), "1.50 GB/s");
    assert_eq!(fmt_compact_rate(840.0, 65.0), "↓840K ↑65K");
    assert_eq!(fmt_compact_rate(1434.0, 92.0), "↓1.4M ↑92K");
    assert_eq!(fmt_bytes(0), "0 B");
    assert_eq!(fmt_bytes(1536), "1.5 KB");
    assert_eq!(fmt_bytes(2 << 20), "2.0 MB");
    assert_eq!(fmt_bytes(3 << 30), "3.0 GB");
}

fn snapshot(rx: f64, tx: f64) -> Snapshot {
    Snapshot {
        entries: vec![AuditEntry {
            id: "daemon".into(),
            rx_kbps: rx,
            tx_kbps: tx,
            ..Default::default()
        }],
        telemetry: SystemTelemetry {
            rx_kbps: rx,
            tx_kbps: tx,
            ..Default::default()
        },
    }
}

#[test]
fn history_retains_recent_samples_but_counts_the_entire_session() {
    let mut history = TelemetryHistory::default();
    for i in 1..=64 {
        history.push_snapshot(&snapshot(f64::from(i), 2.0 * f64::from(i)), 0.5);
    }
    assert!(history.rx_kbps.iter().copied().eq((17..=64).map(f64::from)));
    assert!(
        history
            .tx_kbps
            .iter()
            .copied()
            .eq((17..=64).map(|i| f64::from(i * 2)))
    );
    assert!(
        history.per_entry["daemon"]
            .iter()
            .copied()
            .eq((49..=64).map(|i| f64::from(i * 3)))
    );
    assert_eq!(history.session_rx_bytes, 2080 * 512);
    assert_eq!(history.session_tx_bytes, 2080 * 1024);
}

#[test]
fn reused_pid_starts_fresh_after_disappearing_from_the_snapshot() {
    let mut history = TelemetryHistory::default();
    let mut snapshot = snapshot(1.0, 2.0);
    snapshot.entries[0].id = "pid:73".into();
    snapshot.entries.push(AuditEntry {
        id: "pid:84".into(),
        rx_kbps: 4.0,
        ..Default::default()
    });
    history.push_snapshot(&snapshot, 1.0);
    assert_eq!(history.per_entry["pid:73"], [3.0]);

    let mut replacement = snapshot.entries.remove(0);
    history.push_snapshot(&snapshot, 1.0);
    assert!(!history.per_entry.contains_key("pid:73"));

    replacement.rx_kbps = 10.0;
    snapshot.entries.push(replacement);
    history.push_snapshot(&snapshot, 1.0);
    assert_eq!(history.per_entry["pid:73"], [12.0]);
    assert_eq!(history.per_entry["pid:84"], [4.0, 4.0, 4.0]);
}

#[test]
fn invalid_inputs_do_not_corrupt_session_totals() {
    let mut history = TelemetryHistory::default();
    history.push_snapshot(&snapshot(2.0, 4.0), 0.25);
    for (rx, tx) in [(f64::NAN, -5.0), (-5.0, f64::INFINITY)] {
        history.push_snapshot(&snapshot(rx, tx), 1.0);
        assert_eq!(history.rx_kbps.back(), Some(&0.0));
        assert_eq!(history.tx_kbps.back(), Some(&0.0));
        assert_eq!(history.per_entry["daemon"].back(), Some(&0.0));
    }
    for dt in [0.0, -1.0, f64::NAN, f64::INFINITY] {
        history.push_snapshot(&snapshot(10.0, 20.0), dt);
    }
    assert_eq!(
        (history.session_rx_bytes, history.session_tx_bytes),
        (512, 1024)
    );
    history.push_snapshot(&snapshot(f64::MAX, f64::MAX), 1.0);
    assert_eq!(
        (history.session_rx_bytes, history.session_tx_bytes),
        (u64::MAX, u64::MAX)
    );
    assert_eq!(history.per_entry["daemon"].back(), Some(&f64::MAX));
}

#[test]
fn retina_strip_paints_live_rates_and_routes_all_hygiene_cards() {
    use egui::{Event, Modifiers, PointerButton, vec2};
    let ctx = egui::Context::default();
    let palette = Palette::for_theme(ThemeId::Tokyo);
    install_fonts(&ctx);
    apply_theme(&ctx, ThemeId::Tokyo);
    let snapshot = snapshot(1454.0, 184.0);
    let mut history = TelemetryHistory::default();
    history.push_snapshot(&snapshot, 1.0);
    let frame = |events| {
        let mut clicked = TelemetryAction::default();
        let output = ctx.run(retina_input(1080.0, events), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_header(
                    ui,
                    &palette,
                    &snapshot,
                    false,
                    Lang::Ru,
                    ThemeId::Tokyo,
                    false,
                    None,
                );
                clicked = render_telemetry_strip(
                    ui,
                    &palette,
                    Lang::Ru,
                    &snapshot,
                    &history,
                    16.0,
                    false,
                    HygieneCounts::default(),
                    None,
                );
            });
        });
        assert_eq!(output.pixels_per_point, 2.0);
        (output, clicked)
    };
    frame(vec![]);
    let (output, _) = frame(vec![]);
    let text_pos = |needle: &str| {
        painted_text(&output)
            .find(|text| text.galley.text() == needle)
            .map(|text| text.pos)
            .unwrap_or_else(|| panic!("missing painted text: {needle}"))
    };
    assert!(text_pos("1.42 MB/s").y < text_pos("184 KB/s").y);
    assert!(text_pos("СЕТЬ И ТРАФИК").x < text_pos("НАГРУЗКА И АУДИТ").x);
    let l = labels(Lang::Ru);
    for (caption, tab) in [
        (l.unknown, FilterTab::Unknown),
        (l.orphan, FilterTab::Orphan),
        (l.ports, FilterTab::Ports),
        (l.autostart_short, FilterTab::Autostart),
    ] {
        let pos = text_pos(&caption.to_uppercase()) + vec2(8.0, -8.0);
        let click = |pressed| Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        frame(vec![Event::PointerMoved(pos), click(true)]);
        assert_eq!(frame(vec![click(false)]).1.filter_tab, Some(tab));
    }
}
