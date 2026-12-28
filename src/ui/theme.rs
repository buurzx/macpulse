use crate::model::ThemeId;
use eframe::egui::*;

macro_rules! palette {
    ($($field:ident),+) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct Palette { $(pub $field: Color32,)+ pub sel_border: Color32, pub sel_bg: Color32 }
        impl Palette {
            pub fn for_theme(theme: ThemeId) -> Self {
                let ([$($field,)+ sel], alpha) = colors(theme);
                Self { $($field: rgb($field, 255),)+ sel_border: rgb(sel, 255), sel_bg: rgb(sel, alpha) }
            }
        }
    };
}
#[rustfmt::skip]
palette!(bg, panel, panel_alt, border, border_hi, text, dim, cyan, green, amber, red, purple, blue);
#[rustfmt::skip]
fn colors(theme: ThemeId) -> ([u32; 14], u8) {
    match theme {
        ThemeId::Tokyo   => ([0x0c0f17, 0x111622, 0x151b2b, 0x25304a, 0x415889, 0xc8d3f5, 0x637094, 0x7dcfff, 0x9ece6a, 0xe0af68, 0xf7768e, 0xbb9af7, 0x7aa2f7, 0x7aa2f7], 41),
        ThemeId::Gruvbox => ([0x141617, 0x1b1e1f, 0x232728, 0x3a3735, 0x7c6f64, 0xebdbb2, 0x8b8072, 0x83a598, 0xb8bb26, 0xfabd2f, 0xfb4934, 0xd3869b, 0x8ec07c, 0xfabd2f], 36),
        ThemeId::Mono    => ([0x090b0d, 0x0e1114, 0x14191f, 0x252c35, 0x546273, 0xe2e8f0, 0x64748b, 0x38bdf8, 0x4ade80, 0xfbbf24, 0xf87171, 0xa78bfa, 0x94a3b8, 0x38bdf8], 36),
    }
}
fn rgb(hex: u32, alpha: u8) -> Color32 {
    let [_, r, g, b] = hex.to_be_bytes();
    Color32::from_rgba_unmultiplied(r, g, b, alpha)
}
#[rustfmt::skip]
pub fn apply_theme(ctx: &Context, theme: ThemeId) {
    let p = Palette::for_theme(theme);
    let mut v = Visuals::dark();
    v.panel_fill = p.bg;
    v.window_fill = p.panel;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.override_text_color = Some(p.text);
    v.selection = style::Selection { bg_fill: p.sel_bg, stroke: Stroke::new(1.0, p.sel_border) };
    v.widgets.inactive.weak_bg_fill = p.panel;
    v.widgets.inactive.bg_stroke = v.window_stroke;
    v.widgets.hovered.weak_bg_fill = p.panel_alt;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.border_hi);
    ctx.style_mut(|style| {
        style.visuals = v;
        style.text_styles.values_mut().for_each(|font| font.family = FontFamily::Monospace);
    });
}
#[rustfmt::skip]
pub fn install_fonts(ctx: &Context) {
    use std::{fs, path::PathBuf};
    const SF_MONO: &str = "/System/Library/Fonts/SFNSMono.ttf";
    const COURIER: &str = "/System/Library/Fonts/Supplemental/Courier New.ttf";
    const ARIAL: &str = "/System/Library/Fonts/Supplemental/Arial.ttf";
    let local = std::env::var_os("HOME").map(|home| PathBuf::from(home).join("Library/Fonts"));
    let mut mono = local.into_iter().flat_map(|dir| [
        dir.join("JetBrainsMonoNerdFont-Regular.ttf"), dir.join("JetBrainsMonoNLNerdFont-Regular.ttf"),
    ]).chain([SF_MONO.into(), COURIER.into()]);
    let mut fonts = FontDefinitions::default();
    for (family, data) in [
        (FontFamily::Monospace, mono.find_map(|path| fs::read(path).ok())),
        (FontFamily::Proportional, [ARIAL, SF_MONO].into_iter().find_map(|path| fs::read(path).ok())),
    ] {
        let Some(data) = data else { continue };
        let name = format!("macpulse-{family:?}");
        fonts.font_data.insert(name.clone(), FontData::from_owned(data).into());
        fonts.families.entry(family).or_default().insert(0, name);
    }
    ctx.set_fonts(fonts);
}
#[rustfmt::skip]
pub fn btop_panel<R>(ui: &mut Ui, p: &Palette, key: &str, title: &str, subtitle: &str, focused: bool, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    let panel = Frame::new().fill(p.panel).corner_radius(6)
        .stroke(Stroke::new(1.0, if focused { p.border_hi } else { p.border }))
        .inner_margin(Margin { top: 12, ..Margin::same(10) }).show(ui, add_contents);
    let rect = panel.response.rect;
    let painter = ui.painter();
    let mut x = rect.left() + 16.0;
    for (text, size, color, right) in [
        (format!("[{key}]"), 10.5, p.cyan, false),
        (title.into(), 10.5, p.blue, false),
        (subtitle.into(), 10.0, p.dim, true),
    ] {
        let galley = painter.layout_no_wrap(text, FontId::monospace(size), color);
        let size = galley.size();
        let left = if right { rect.right() - 16.0 - size.x } else { x };
        if galley.is_empty() || left < x || left + size.x > rect.right() - 6.0 { continue; }
        let pos = pos2(left, rect.top() - size.y / 2.0);
        painter.rect_filled(Rect::from_min_size(pos, size).expand2(vec2(3.0, 0.0)), 0, p.panel);
        painter.galley(pos, galley, color);
        x += size.x + 4.0;
    }
    panel.inner
}
