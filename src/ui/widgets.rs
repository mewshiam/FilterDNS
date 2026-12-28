use egui::{
    vec2, Align2, Color32, CornerRadius, FontId, Rect, Response, RichText, Sense, Stroke, Ui,
};

use crate::model::scan::{BypassVerdict, TransportStatus};
use crate::ui::theme::Palette;

pub fn verdict_colors(verdict: BypassVerdict, p: &Palette) -> (Color32, Color32) {
    match verdict {
        BypassVerdict::FullBypass => (p.emerald, p.emerald_soft),
        BypassVerdict::SmartDnsBypass => (p.teal, p.teal_soft),
        BypassVerdict::EncryptedOnlyBypass => (p.indigo, p.indigo_soft),
        BypassVerdict::DnsCleanDpiBlocked => (p.amber, p.amber_soft),
        BypassVerdict::Spoofed => (p.rose, p.rose_soft),
        BypassVerdict::Unreachable | BypassVerdict::Pending => (p.text_muted, p.neutral_soft),
    }
}

pub fn verdict_pill(ui: &mut Ui, verdict: BypassVerdict, p: &Palette) -> Response {
    let (fg, bg) = verdict_colors(verdict, p);
    let label = verdict.label();
    let font = FontId::proportional(11.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, fg);
    let desired = vec2(galley.size().x + 28.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(12), bg);
        painter.rect_stroke(
            rect,
            CornerRadius::same(12),
            Stroke::new(1.0_f32, fg.linear_multiply(0.28)),
            egui::StrokeKind::Inside,
        );
        let dot_center = rect.left_center() + vec2(11.0, 0.0);
        painter.circle_filled(dot_center, 3.0, fg);
        painter.galley(
            rect.left_center() + vec2(18.0, -galley.size().y / 2.0),
            galley,
            fg,
        );
    }
    resp
}

pub fn protocol_chip(ui: &mut Ui, label: &str, status: Option<TransportStatus>, p: &Palette) {
    let (fg, bg, stroke_col) = match status {
        Some(TransportStatus::Clean) => (p.emerald, p.emerald_soft, p.emerald.linear_multiply(0.28)),
        Some(TransportStatus::Spoofed) => (p.rose, p.rose_soft, p.rose.linear_multiply(0.3)),
        Some(TransportStatus::Blocked) => (p.text_subtle, p.neutral_soft, Color32::TRANSPARENT),
        Some(TransportStatus::Untested) | None => (p.text_muted.linear_multiply(0.85), Color32::TRANSPARENT, p.input_border),
    };
    let font = FontId::monospace(10.5);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, fg);
    let desired = vec2(galley.size().x + 12.0, 20.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(5), bg);
        if stroke_col != Color32::TRANSPARENT {
            painter.rect_stroke(
                rect,
                CornerRadius::same(5),
                Stroke::new(1.0_f32, stroke_col),
                egui::StrokeKind::Inside,
            );
        }
        painter.galley(rect.center() - galley.size() / 2.0, galley, fg);
    }
}

pub fn latency_bar(ui: &mut Ui, rtt_ms: Option<f64>, p: &Palette) {
    let desired = vec2(108.0, 22.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    match rtt_ms {
        Some(ms) => {
            let color = if ms < 60.0 {
                p.emerald
            } else if ms < 140.0 {
                p.teal
            } else if ms < 240.0 {
                p.amber
            } else {
                p.rose
            };
            let track = Rect::from_min_size(rect.left_center() + vec2(0.0, -2.0), vec2(52.0, 4.0));
            painter.rect_filled(track, CornerRadius::same(2), p.neutral_soft);
            let frac = (ms / 300.0).clamp(0.08, 1.0) as f32;
            let fill = Rect::from_min_size(track.min, vec2(track.width() * frac, 4.0));
            painter.rect_filled(fill, CornerRadius::same(2), color);
            painter.text(
                rect.left_center() + vec2(58.0, 0.0),
                Align2::LEFT_CENTER,
                format!("{ms:.0} ms"),
                FontId::monospace(11.5),
                p.text,
            );
        }
        None => {
            painter.text(
                rect.left_center(),
                Align2::LEFT_CENTER,
                "—",
                FontId::monospace(11.5),
                p.text_subtle,
            );
        }
    }
}

pub fn metric_card(
    ui: &mut Ui,
    title: &str,
    value: &str,
    subtitle: &str,
    accent: Color32,
    p: &Palette,
) {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).size(12.0).color(p.text_muted));
            ui.add_space(4.0);
            ui.label(
                RichText::new(value)
                    .monospace()
                    .size(26.0)
                    .color(accent),
            );
            ui.add_space(2.0);
            ui.label(RichText::new(subtitle).size(11.5).color(p.text_subtle));
        });
}

pub fn status_dot(ui: &mut Ui, color: Color32, radius: f32) {
    let (rect, _) =
        ui.allocate_exact_size(vec2(radius * 2.0 + 2.0, radius * 2.0 + 2.0), Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().circle_filled(rect.center(), radius, color);
    }
}
