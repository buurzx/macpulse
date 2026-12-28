use eframe::egui::{self, Color32};
use macpulse::{
    model::{AuditEntry, FilterTab, Lang, Snapshot, SystemTelemetry, ThemeId},
    ui::{
        i18n::{fmt_bytes, fmt_compact_rate, fmt_rate, labels},
        telemetry::{HygieneCounts, TelemetryHistory, render_header, render_telemetry_strip},
        theme::{Palette, apply_theme, install_fonts},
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
    use egui::{Event, Modifiers, PointerButton, RawInput, Rect, Shape, pos2, vec2};
    let ctx = egui::Context::default();
    let palette = Palette::for_theme(ThemeId::Tokyo);
    install_fonts(&ctx);
    apply_theme(&ctx, ThemeId::Tokyo);
    let snapshot = snapshot(1454.0, 184.0);
    let mut history = TelemetryHistory::default();
    history.push_snapshot(&snapshot, 1.0);
    let frame = |events| {
        let mut input = RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1080.0, 500.0))),
            events,
            ..Default::default()
        };
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .native_pixels_per_point = Some(2.0);
        let mut clicked = None;
        let output = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_header(
                    ui,
                    &palette,
                    &snapshot,
                    false,
                    Lang::Ru,
                    ThemeId::Tokyo,
                    false,
                    false,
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
                );
            });
        });
        assert_eq!(output.pixels_per_point, 2.0);
        (output, clicked)
    };
    frame(vec![]);
    let (output, _) = frame(vec![]);
    let text_pos = |needle: &str| {
        output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                Shape::Text(text) if text.galley.text() == needle => Some(text.pos),
                _ => None,
            })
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
        assert_eq!(frame(vec![click(false)]).1, Some(tab));
    }
}
