//! Bundled Inter, the icon font, and the system's Korean font.
use crate::ui;
use eframe::egui;

pub fn install(context: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "inter".into(),
        egui::FontData::from_static(include_bytes!("../assets/fonts/Inter-Regular.ttf")).into(),
    );
    fonts.font_data.insert(
        "inter-bold".into(),
        egui::FontData::from_static(include_bytes!("../assets/fonts/Inter-SemiBold.ttf")).into(),
    );
    // Order matters: the icon font also defines ASCII glyphs, so Inter must come first.
    // The bundled Inter files are subsets without private-use glyphs, which belong to icons.
    let mut regular = vec!["inter".to_owned()];
    let mut bold = vec!["inter-bold".to_owned()];
    #[cfg(target_os = "macos")]
    {
        egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
        regular.push("phosphor".into());
        bold.push("phosphor".into());
    }
    if let Some(bytes) = korean_font() {
        fonts
            .font_data
            .insert("korean".into(), egui::FontData::from_owned(bytes).into());
        regular.push("korean".into());
        bold.push("korean".into());
        // Request previews use the monospace family, so it needs the fallback too.
        fonts
            .families
            .entry(egui::FontFamily::Monospace)
            .or_default()
            .push("korean".into());
    }
    fonts
        .families
        .insert(egui::FontFamily::Proportional, regular);
    fonts
        .families
        .insert(egui::FontFamily::Name(ui::theme::BOLD.into()), bold);
    context.set_fonts(fonts);
}

#[cfg(target_os = "macos")]
fn korean_font() -> Option<Vec<u8>> {
    std::fs::read("/System/Library/Fonts/AppleSDGothicNeo.ttc").ok()
}

#[cfg(target_os = "linux")]
fn korean_font() -> Option<Vec<u8>> {
    let output = std::process::Command::new("fc-list")
        .args([":lang=ko", "-f", "%{file}\n"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|path| std::fs::read(path).ok())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn korean_font() -> Option<Vec<u8>> {
    None
}
