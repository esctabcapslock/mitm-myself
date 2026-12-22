//! Charts drawn to one scale: grid, value ticks, hover guide, and tooltip.

use super::components::{legend, swatch};
use super::theme::{palette, Weight as _, GAP};
use eframe::egui::{self, Align2, Color32, FontId, Mesh, Pos2, Rect, Sense, Shape, Stroke, Vec2};

const LEFT: f32 = 60.0;
const BOTTOM: f32 = 22.0;

/// Axis maximum and tick count with round step values (1, 2, or 5 times a power of ten).
fn axis(value: f64) -> (f64, usize) {
    if value <= 0.0 {
        return (1.0, 4);
    }
    let exponent = value.log10().floor() as i32;
    let mut best = (f64::MAX, 4);
    for power in (exponent - 2)..=(exponent + 1) {
        for base in [1.0, 2.0, 5.0] {
            let step = base * 10_f64.powi(power);
            let count = ((value / step).ceil() as usize).max(2);
            if count > 5 {
                continue;
            }
            let max = step * count as f64;
            if max < best.0 - 1e-9 || ((max - best.0).abs() < 1e-9 && count == 4) {
                best = (max, count);
            }
        }
    }
    best
}

/// Number text without trailing zeros, for axis ticks and tooltips.
pub fn plain_number(value: f64) -> String {
    let text = format!("{value:.2}");
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// Draws the grid and axis text. Returns the plot area and the hover response.
fn frame(
    ui: &mut egui::Ui,
    height: f32,
    max: f64,
    ticks: usize,
    format: &dyn Fn(f64) -> String,
    x_labels: (&str, &str),
    description: &str,
) -> (Rect, egui::Response) {
    let colors = palette(ui);
    let (outer, response) = ui.allocate_exact_size(
        Vec2::new(ui.available_width().max(240.0), height),
        Sense::hover(),
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, description));
    let painter = ui.painter_at(outer);
    let font = FontId::proportional(12.0);
    // Size the label gutter to the widest tick so no text is clipped.
    let labels: Vec<String> = (0..=ticks)
        .map(|tick| format(max * f64::from(tick as f32 / ticks as f32)))
        .collect();
    let widest = labels
        .iter()
        .map(|label| {
            painter
                .layout_no_wrap(label.clone(), font.clone(), colors.muted)
                .size()
                .x
        })
        .fold(0.0, f32::max);
    let plot = Rect::from_min_max(
        outer.min + Vec2::new((widest + 14.0).max(LEFT), 8.0),
        outer.max - Vec2::new(0.0, BOTTOM),
    );
    for (tick, label) in labels.into_iter().enumerate() {
        let fraction = tick as f32 / ticks as f32;
        let y = plot.bottom() - fraction * plot.height();
        let alpha = if tick == 0 { 1.0 } else { 0.55 };
        painter.hline(
            plot.x_range(),
            y,
            Stroke::new(1.0, colors.border.gamma_multiply(alpha)),
        );
        painter.text(
            Pos2::new(plot.left() - 10.0, y),
            Align2::RIGHT_CENTER,
            label,
            font.clone(),
            colors.muted,
        );
    }
    painter.text(
        Pos2::new(plot.left(), outer.bottom()),
        Align2::LEFT_BOTTOM,
        x_labels.0,
        font.clone(),
        colors.muted,
    );
    painter.text(
        Pos2::new(plot.right(), outer.bottom()),
        Align2::RIGHT_BOTTOM,
        x_labels.1,
        font,
        colors.muted,
    );
    (plot, response)
}

/// Bar chart with a rounded top, a highlight column on hover, and a tooltip.
#[cfg(target_os = "macos")]
pub fn bars(
    ui: &mut egui::Ui,
    values: &[f64],
    format: &dyn Fn(f64) -> String,
    x_labels: (&str, &str),
    description: &str,
    tip: &dyn Fn(usize) -> String,
) {
    let colors = palette(ui);
    let (max, ticks) = axis(values.iter().copied().fold(0.0, f64::max));
    let (plot, response) = frame(ui, 132.0, max, ticks, format, x_labels, description);
    let painter = ui.painter_at(plot.expand2(Vec2::new(0.0, 2.0)));
    let slot = plot.width() / values.len() as f32;
    let hovered = response
        .hover_pos()
        .filter(|pointer| plot.expand2(Vec2::new(0.0, 8.0)).contains(*pointer))
        .map(|pointer| (((pointer.x - plot.left()) / slot) as usize).min(values.len() - 1));
    let top = egui::CornerRadius {
        nw: 3,
        ne: 3,
        sw: 0,
        se: 0,
    };
    for (index, value) in values.iter().enumerate() {
        let x = plot.left() + slot * index as f32;
        if hovered == Some(index) {
            painter.rect_filled(
                Rect::from_min_max(Pos2::new(x, plot.top()), Pos2::new(x + slot, plot.bottom())),
                0.0,
                colors.accent_soft,
            );
        }
        let height =
            (plot.height() * (*value / max) as f32).max(if *value > 0.0 { 2.0 } else { 0.0 });
        let color = if hovered.is_some_and(|hover| hover != index) {
            colors.series[0].gamma_multiply(0.55)
        } else {
            colors.series[0]
        };
        painter.rect_filled(
            Rect::from_min_max(
                Pos2::new(x + 1.5, plot.bottom() - height),
                Pos2::new(x + slot - 1.5, plot.bottom()),
            ),
            top,
            color,
        );
    }
    if let Some(index) = hovered {
        response.on_hover_text_at_pointer(tip(index));
    }
}

/// One named series for [`area`].
pub struct Series<'a> {
    pub color: Color32,
    pub name: &'a str,
    pub values: &'a [f64],
}

/// Line chart with a soft area fill, a hover guide, and a legend.
/// Samples are right-aligned inside `slots` positions.
pub fn area(
    ui: &mut egui::Ui,
    series: &[Series],
    slots: usize,
    format: &dyn Fn(f64) -> String,
    x_labels: (&str, &str),
    description: &str,
    time_label: &dyn Fn(usize) -> String,
) {
    let colors = palette(ui);
    let peak = series
        .iter()
        .flat_map(|item| item.values.iter().copied())
        .fold(0.0, f64::max);
    let (max, ticks) = axis(peak);
    let (plot, response) = frame(ui, 160.0, max, ticks, format, x_labels, description);
    let painter = ui.painter_at(plot.expand2(Vec2::new(8.0, 8.0)));
    let count = series.first().map_or(0, |item| item.values.len());
    let offset = slots.saturating_sub(count);
    let step = plot.width() / (slots.max(2) - 1) as f32;
    let point = |index: usize, value: f64| {
        Pos2::new(
            plot.left() + (offset + index) as f32 * step,
            plot.bottom() - (value / max) as f32 * plot.height(),
        )
    };
    for item in series {
        let points: Vec<_> = item
            .values
            .iter()
            .enumerate()
            .map(|(index, value)| point(index, *value))
            .collect();
        if points.len() > 1 {
            let mut mesh = Mesh::default();
            let fill = item.color.gamma_multiply(0.14);
            for pair in points.windows(2) {
                let base = mesh.vertices.len() as u32;
                mesh.colored_vertex(pair[0], fill);
                mesh.colored_vertex(pair[1], fill);
                mesh.colored_vertex(
                    Pos2::new(pair[1].x, plot.bottom()),
                    fill.gamma_multiply(0.0),
                );
                mesh.colored_vertex(
                    Pos2::new(pair[0].x, plot.bottom()),
                    fill.gamma_multiply(0.0),
                );
                mesh.add_triangle(base, base + 1, base + 2);
                mesh.add_triangle(base, base + 2, base + 3);
            }
            painter.add(Shape::mesh(mesh));
            painter.add(Shape::line(points, Stroke::new(2.0, item.color)));
        }
    }
    let hovered = response
        .hover_pos()
        .filter(|pointer| count > 0 && plot.expand2(Vec2::new(0.0, 8.0)).contains(*pointer))
        .map(|pointer| {
            let slot = ((pointer.x - plot.left()) / step).round() as isize - offset as isize;
            slot.clamp(0, count as isize - 1) as usize
        });
    if let Some(index) = hovered {
        let x = point(index, 0.0).x;
        painter.vline(
            x,
            plot.y_range(),
            Stroke::new(1.0, colors.muted.gamma_multiply(0.6)),
        );
        for item in series {
            let center = point(index, item.values[index]);
            painter.circle_filled(center, 5.5, colors.tile);
            painter.circle_filled(center, 3.5, item.color);
        }
        response.on_hover_ui_at_pointer(|ui| {
            ui.label(
                egui::RichText::new(time_label(index))
                    .small()
                    .color(colors.muted),
            );
            for item in series {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = GAP;
                    swatch(ui, item.color);
                    ui.label(item.name);
                    ui.label(egui::RichText::new(format(item.values[index])).bold());
                });
            }
        });
    }
    ui.add_space(4.0);
    legend(
        ui,
        &series
            .iter()
            .map(|item| (item.color, item.name))
            .collect::<Vec<_>>(),
    );
}
