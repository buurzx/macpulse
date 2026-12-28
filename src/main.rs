use eframe::egui::{IconData, ViewportBuilder};
use macpulse::ui::app::MacPulseApp;

fn decode_icon(bytes: &[u8]) -> Option<IconData> {
    eframe::icon_data::from_png_bytes(bytes).ok()
}

fn load_app_icon() -> Option<IconData> {
    decode_icon(include_bytes!("../assets/icon.png"))
}

#[rustfmt::skip]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let screenshot = if args.next().is_some_and(|arg| arg == "--screenshot") {
        Some(args.next().map(std::path::PathBuf::from).filter(|p| p.extension().is_some_and(|ext| ext == "png"))
            .ok_or("Usage: macpulse --screenshot <path.png>")?)
    } else { None };
    let mut viewport = ViewportBuilder::default()
        .with_inner_size([1180.0, 760.0])
        .with_min_inner_size([860.0, 600.0]);
    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native("MacPulse", options, Box::new(|cc| {
        let mut app = MacPulseApp::new(cc);
        app.screenshot = screenshot; Ok(Box::new(app))
    }))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{decode_icon, load_app_icon};

    #[test]
    fn embedded_icon_decodes_to_rgba() {
        let icon = load_app_icon().expect("embedded app icon should decode");
        assert_eq!(icon.width, 1024);
        assert_eq!(icon.height, 1024);
        assert_eq!(icon.rgba.len(), 1024 * 1024 * 4);
        assert!(icon.rgba.iter().any(|&channel| channel != 0));
    }

    #[test]
    fn invalid_png_returns_none() {
        assert!(decode_icon(b"not a png").is_none());
    }
}
