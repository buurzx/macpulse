use eframe::egui::{self, Event, Modifiers, PointerButton, Pos2, Rect, Shape, vec2};
use macpulse::{
    actions::{ActionKind, plan_action},
    audit::{Verdict, VerdictTone},
    model::{AuditEntry, AutostartItem, AutostartKind, Lang, ListeningPort, ThemeId, TrustStatus},
    ui::{
        i18n::labels,
        inspector::{
            ActionAvailability, InspectorEvent, PendingConfirm, action_availability,
            render_inspector, trust_key,
        },
        telemetry::TelemetryHistory,
        theme::{Palette, apply_theme, install_fonts},
    },
};
use std::path::Path;

fn startup(kind: AutostartKind, path: Option<&str>, label: &str) -> AutostartItem {
    AutostartItem {
        kind,
        label: label.into(),
        plist_path: path.map(Into::into),
        ..Default::default()
    }
}

#[test]
fn running_user_and_root_have_stop_and_binary_reveal() {
    for user in ["alice", "root"] {
        let entry = AuditEntry {
            user: user.into(),
            pid: Some(35),
            binary: "/opt/bin/test-service".into(),
            ..Default::default()
        };
        assert_eq!(
            action_availability(&entry),
            ActionAvailability {
                can_stop: true,
                can_remove_autostart: false,
                use_login_items_button: false,
                can_reveal: true,
            }
        );
    }
}

#[test]
fn stopped_orphan_can_remove_and_reveal_classic_plist() {
    for kind in [AutostartKind::LaunchDaemon, AutostartKind::LaunchAgent] {
        let entry = AuditEntry {
            trust: TrustStatus::Orphan,
            autostart: vec![
                startup(AutostartKind::LoginItem, None, "modern"),
                startup(kind, Some("/Library/test.plist"), "classic"),
            ],
            ..Default::default()
        };
        assert_eq!(
            action_availability(&entry),
            ActionAvailability {
                can_stop: false,
                can_remove_autostart: true,
                use_login_items_button: false,
                can_reveal: true,
            }
        );
    }
}

#[test]
fn modern_startup_uses_settings_and_missing_paths_cannot_be_revealed() {
    for kind in [AutostartKind::SmAppService, AutostartKind::LoginItem] {
        let entry = AuditEntry {
            autostart: vec![startup(kind, None, "modern")],
            ..Default::default()
        };
        assert_eq!(
            action_availability(&entry),
            ActionAvailability {
                can_stop: false,
                can_remove_autostart: false,
                use_login_items_button: true,
                can_reveal: false,
            }
        );
    }
    let mut entry = AuditEntry {
        autostart: vec![startup(AutostartKind::LaunchAgent, None, "classic")],
        ..Default::default()
    };
    assert!(!action_availability(&entry).can_remove_autostart);
    assert!(!action_availability(&entry).can_reveal);
    entry.autostart[0].kind = AutostartKind::Cron;
    entry.autostart[0].plist_path = Some("/some/startup/file".into());
    assert!(action_availability(&entry).can_reveal);
    assert!(!action_availability(&entry).can_remove_autostart);
}

#[test]
fn apple_is_protected_with_either_autostart_mechanism() {
    for (kind, path) in [
        (AutostartKind::LaunchDaemon, Some("/Library/test.plist")),
        (AutostartKind::SmAppService, None),
    ] {
        let entry = AuditEntry {
            is_apple_system: true,
            pid: Some(35),
            user: "root".into(),
            binary: "/usr/libexec/test-service".into(),
            autostart: vec![startup(kind, path, "com.apple.test")],
            ..Default::default()
        };
        assert_eq!(
            action_availability(&entry),
            ActionAvailability {
                can_stop: false,
                can_remove_autostart: false,
                use_login_items_button: false,
                can_reveal: true,
            }
        );
    }
}

#[test]
fn trust_key_selects_first_nonempty_label_and_falls_back_to_id() {
    let mut entry = AuditEntry {
        id: "process-id".into(),
        autostart: vec![startup(AutostartKind::Cron, None, "")],
        ..Default::default()
    };
    assert_eq!(trust_key(&entry), "process-id");
    entry.autostart.extend([
        startup(AutostartKind::LaunchAgent, None, "first"),
        startup(AutostartKind::LoginItem, None, "second"),
    ]);
    assert_eq!(trust_key(&entry), "first");
}

fn painted_center(output: &egui::FullOutput, text: &str) -> Option<Pos2> {
    output.shapes.iter().find_map(|s| match &s.shape {
        Shape::Text(shape) if shape.galley.text() == text => {
            let center = shape.pos + shape.galley.rect.center().to_vec2();
            s.clip_rect.contains(center).then_some(center)
        }
        _ => None,
    })
}

#[test]
fn long_attribution_values_wrap_within_the_inspector() {
    let binary = format!("/opt/{}", "LongExecutableName".repeat(7));
    let plist = format!(
        "/Library/LaunchAgents/{}.plist",
        "LongLaunchLabel".repeat(8)
    );
    let signer = "Developer ID Application: Example Company, ".repeat(3);
    let entry = AuditEntry {
        name: "Service".into(),
        binary: binary.clone(),
        signer: Some(signer.clone()),
        autostart: vec![startup(AutostartKind::LaunchAgent, Some(&plist), "service")],
        ports: (4100..4110)
            .map(|port| ListeningPort {
                addr: "127.0.0.1".into(),
                port,
                external: false,
            })
            .collect(),
        ..Default::default()
    };
    let ports = (4100..4110)
        .map(|port| format!("127.0.0.1:{port}"))
        .collect::<Vec<_>>()
        .join(", ");
    let ctx = egui::Context::default();
    let palette = Palette::for_theme(ThemeId::Tokyo);
    let mut bounds = Rect::NOTHING;
    let output = ctx.run(
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(320.0, 480.0))),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                bounds = ui.max_rect();
                render_inspector(
                    ui,
                    &palette,
                    Lang::En,
                    Some(&entry),
                    None,
                    &TelemetryHistory::default(),
                    false,
                    false,
                    &mut String::new(),
                    None,
                );
            });
        },
    );
    for value in [binary, signer, plist, ports] {
        let (shape, clip) = output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                Shape::Text(t) if t.galley.text() == value => Some((t, s.clip_rect)),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing attribution: {value}"));
        let rect = shape.galley.rect.translate(shape.pos.to_vec2());
        assert!(shape.galley.rows.len() > 1, "did not wrap: {value}");
        assert!(rect.left() >= bounds.left() + 74.0, "escaped key column");
        assert!(
            bounds.intersect(clip).contains_rect(rect),
            "clipped attribution: {value}: {rect:?}",
        );
    }
}

#[test]
fn quarantine_confirmation_stays_compact_wraps_and_dispatches_both_buttons() {
    use InspectorEvent::*;

    for (lang, width, repeats) in [(Lang::En, 360.0, 0), (Lang::Ru, 300.0, 14)] {
        let l = labels(lang);
        let ctx = egui::Context::default();
        let theme = ThemeId::Tokyo;
        let p = Palette::for_theme(theme);
        apply_theme(&ctx, theme);
        install_fonts(&ctx);
        let path = format!(
            "/Library/LaunchDaemons/org.openvpn.helper{}.plist",
            "LongName".repeat(repeats)
        );
        let entry = AuditEntry {
            id: "org.openvpn.helper".into(),
            name: "OpenVPN".into(),
            user: "root".into(),
            autostart: vec![startup(
                AutostartKind::LaunchDaemon,
                Some(&path),
                "org.openvpn.helper",
            )],
            ..Default::default()
        };
        let pending = PendingConfirm {
            entry_id: entry.id.clone(),
            plan: plan_action(
                &entry,
                ActionKind::RemoveAutostart,
                Path::new("/Users/alice/.macpulse-quarantine"),
            )
            .unwrap(),
        };
        let verdict = Verdict {
            tone: VerdictTone::Warn,
            text: "OpenVPN helper attribution. ".repeat(20),
        };
        let frame = |events| {
            let mut event = None;
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(width, 300.0))),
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
                    event = render_inspector(
                        ui,
                        &p,
                        lang,
                        Some(&entry),
                        Some(&verdict),
                        &TelemetryHistory::default(),
                        false,
                        false,
                        &mut String::new(),
                        Some(&pending),
                    );
                });
            });
            (output, event)
        };
        let (output, _) = frame(vec![]);
        let card = output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                Shape::Rect(shape) if shape.fill == p.red.gamma_multiply(0.08) => Some(shape.rect),
                _ => None,
            })
            .expect("confirmation card");
        assert!(card.height() <= 140.0, "oversized confirmation: {card:?}");
        let preview = output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                Shape::Text(shape)
                    if shape
                        .galley
                        .text()
                        .starts_with("$ sudo launchctl bootout system/org.openvpn.helper") =>
                {
                    Some(shape)
                }
                _ => None,
            })
            .expect("concise command preview");
        let text_rect = preview.galley.rect.translate(preview.pos.to_vec2());
        assert!(text_rect.left() >= card.left() && text_rect.right() <= card.right());
        if repeats > 0 {
            assert!(preview.galley.rows.len() > 2, "long command did not wrap");
        }
        for (caption, expected) in [(l.execute, ExecuteConfirm), (l.cancel, CancelConfirm)] {
            let pos = painted_center(&output, caption).expect("confirmation button is visible");
            assert!(card.contains(pos));
            let button = |pressed| Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            frame(vec![Event::PointerMoved(pos), button(true)]);
            assert_eq!(frame(vec![button(false)]).1, Some(expected));
        }
    }
}

#[test]
fn retina_root_inspector_dispatches_actions_and_scopes_confirmation() {
    use InspectorEvent::*;

    for lang in [Lang::Ru, Lang::En] {
        let l = labels(lang);
        let ctx = egui::Context::default();
        let theme = ThemeId::Tokyo;
        let p = Palette::for_theme(theme);
        apply_theme(&ctx, theme);
        install_fonts(&ctx);
        let entry = AuditEntry {
            id: "root-service".into(),
            name: "Service".into(),
            user: "root".into(),
            pid: Some(35),
            rx_kbps: 20.0,
            tx_kbps: 10.0,
            ports: vec![ListeningPort {
                addr: "::".into(),
                port: 4711,
                external: true,
            }],
            ..Default::default()
        };
        let verdict = Verdict {
            tone: VerdictTone::Warn,
            text: "Service attribution".into(),
        };
        let mut history = TelemetryHistory::default();
        history
            .per_entry
            .insert(entry.id.clone(), [4.0, 40.0, 2.0, 30.0].into());
        let mut note = "Keep this service".to_owned();
        let mut frame =
            |entry: Option<&AuditEntry>, deep_scan, pending: Option<&PendingConfirm>, events| {
                let mut input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(460.0, 480.0))),
                    events,
                    ..Default::default()
                };
                input
                    .viewports
                    .entry(egui::ViewportId::ROOT)
                    .or_default()
                    .native_pixels_per_point = Some(2.0);
                let mut event = None;
                let output = ctx.run(input, |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        event = render_inspector(
                            ui,
                            &p,
                            lang,
                            entry,
                            Some(&verdict),
                            &history,
                            deep_scan,
                            true,
                            &mut note,
                            pending,
                        );
                    });
                });
                (output, event)
            };
        let matching_plan = PendingConfirm {
            entry_id: entry.id.clone(),
            plan: plan_action(&entry, ActionKind::StopProcess, Path::new("/unused")).expect("plan"),
        };
        let other_plan = PendingConfirm {
            entry_id: "different-service".into(),
            ..matching_plan.clone()
        };
        let (empty, _) = frame(None, false, None, vec![]);
        assert!(painted_center(&empty, l.no_selection).is_some());
        let (locked, _) = frame(Some(&entry), false, None, vec![]);
        assert_eq!(locked.pixels_per_point, 2.0);
        assert!(
            painted_center(&locked, l.deep_scan_required).is_some(),
            "locked port attribution missing: {:?}",
            locked
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    Shape::Text(t) => Some((t.galley.text(), t.pos, s.clip_rect)),
                    _ => None,
                })
                .collect::<Vec<_>>(),
        );
        assert!(painted_center(&locked, "[::]:4711").is_none());
        let modern = AuditEntry {
            autostart: vec![startup(AutostartKind::LoginItem, None, "service")],
            ..entry.clone()
        };
        let (login_items, _) = frame(Some(&modern), false, None, vec![]);
        for (output, autostart_label) in [
            (&locked, format!("− {}", l.remove_autostart)),
            (&login_items, format!("↗ {}", l.login_items)),
        ] {
            for shape in &output.shapes {
                if let Shape::Text(text) = &shape.shape {
                    assert!(!text.galley.text().contains(['🔒', '⏹', '🗑', '📂', '⚙']));
                }
            }
            for label in [
                format!("◆ {}", l.locked_root),
                format!("× {}", l.stop),
                autostart_label,
                format!("✓ {}", l.untrust),
                format!("↗ {}", l.finder),
            ] {
                assert!(
                    output.shapes.iter().any(|s| match &s.shape {
                        Shape::Text(t) if t.galley.text() == label => s
                            .clip_rect
                            .contains_rect(t.galley.rect.translate(t.pos.to_vec2())),
                        _ => false,
                    }),
                    "missing or clipped label: {label}"
                );
            }
        }
        let stopped = AuditEntry {
            pid: None,
            ..entry.clone()
        };
        let (stopped, _) = frame(Some(&stopped), false, None, vec![]);
        assert!(painted_center(&stopped, l.deep_scan_required).is_some());
        assert!(painted_center(&stopped, l.enable_deep_scan).is_none());
        assert!(painted_center(&stopped, l.process_traffic).is_none());
        let (live, _) = frame(Some(&entry), true, Some(&other_plan), vec![]);
        assert!(painted_center(&live, l.execute).is_none());
        assert!(painted_center(&live, "[::]:4711").is_some());
        assert!(painted_center(&live, "↓ 20 KB/s · ↑ 10 KB/s").is_some());
        let mut click =
            |entry: &AuditEntry, deep_scan, pending: Option<&PendingConfirm>, label: &str| {
                let (output, _) = frame(Some(entry), deep_scan, pending, vec![]);
                let pos =
                    painted_center(&output, label).unwrap_or_else(|| panic!("missing {label}"));
                let mut event = None;
                for pressed in [true, false] {
                    (_, event) = frame(
                        Some(entry),
                        deep_scan,
                        pending,
                        vec![
                            Event::PointerMoved(pos),
                            Event::PointerButton {
                                pos,
                                button: PointerButton::Primary,
                                pressed,
                                modifiers: Modifiers::NONE,
                            },
                        ],
                    );
                }
                event
            };
        assert_eq!(
            click(&entry, false, None, l.enable_deep_scan),
            Some(TriggerDeepScan)
        );
        assert_eq!(
            click(&entry, true, None, l.save_note),
            Some(SaveNote("Keep this service".into()))
        );
        assert_eq!(
            click(&entry, true, None, &format!("× {}", l.stop)),
            Some(RequestConfirm(ActionKind::StopProcess))
        );
        assert_eq!(
            click(&entry, true, Some(&matching_plan), l.cancel),
            Some(CancelConfirm)
        );
        assert_eq!(
            click(&entry, true, Some(&matching_plan), l.execute),
            Some(ExecuteConfirm)
        );
        let mut apple = entry.clone();
        apple.is_apple_system = true;
        assert_eq!(click(&apple, true, Some(&matching_plan), l.execute), None);
        assert_eq!(click(&apple, true, None, &format!("× {}", l.stop)), None);
        let (drawer, _) = frame(Some(&entry), true, Some(&matching_plan), vec![]);
        assert!(painted_center(&drawer, "$ sudo kill -TERM 35").is_some());
    }
}
