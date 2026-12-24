//! Dashboard app. Monitoring, history, and inspection need the macOS bridge; other systems
//! show network activity only.
mod activity;
mod app;
mod fonts;
mod network;
#[cfg(target_os = "macos")]
mod request_preview;
mod ui;
#[cfg(target_os = "macos")]
mod vault;

use eframe::egui;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 720.0])
            .with_min_inner_size([560.0, 480.0]),
        renderer: eframe::Renderer::Wgpu,
        ..Default::default()
    };
    eframe::run_native(
        "mitm-myself",
        options,
        Box::new(|creation| Ok(Box::new(app::Dashboard::new(&creation.egui_ctx)))),
    )
}
