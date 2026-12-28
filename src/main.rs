use eframe::egui::ViewportBuilder;
use macpulse::ui::app::MacPulseApp;

#[rustfmt::skip]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let screenshot = if args.next().is_some_and(|arg| arg == "--screenshot") {
        Some(args.next().map(std::path::PathBuf::from).filter(|p| p.extension().is_some_and(|ext| ext == "png"))
            .ok_or("Usage: macpulse --screenshot <path.png>")?)
    } else { None };
    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([860.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native("MacPulse", options, Box::new(|cc| {
        let mut app = MacPulseApp::new(cc);
        app.screenshot = screenshot; Ok(Box::new(app))
    }))?;
    Ok(())
}
