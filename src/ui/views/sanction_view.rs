use std::collections::HashMap;

use egui::{vec2, Align2, Color32, CornerRadius, FontId, Rect, RichText, ScrollArea, Sense, Stroke, Ui};
use egui_extras::{Column, TableBuilder};

use crate::model::dns_server::{DnsCategory, DnsServer};
use crate::model::sanction::{
    SanctionCategory, SanctionServerResult, SanctionSiteStatus,
};
use crate::ui::theme::Palette;
use crate::ui::widgets::latency_bar;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SanctionSuiteFilter {
    All,
    DevCloud,
    Ai,
    Gaming,
    DesignTools,
    Custom,
}

impl SanctionSuiteFilter {
    pub const ALL: &'static [SanctionSuiteFilter] = &[
        SanctionSuiteFilter::All,
        SanctionSuiteFilter::DevCloud,
        SanctionSuiteFilter::Ai,
        SanctionSuiteFilter::Gaming,
        SanctionSuiteFilter::DesignTools,
        SanctionSuiteFilter::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            SanctionSuiteFilter::All => "All suites",
            SanctionSuiteFilter::DevCloud => "Dev & cloud",
            SanctionSuiteFilter::Ai => "AI",
            SanctionSuiteFilter::Gaming => "Gaming",
            SanctionSuiteFilter::DesignTools => "Design & tools",
            SanctionSuiteFilter::Custom => "Custom",
        }
    }

    pub fn matches_category(self, cat: SanctionCategory) -> bool {
        match self {
            SanctionSuiteFilter::All => true,
            SanctionSuiteFilter::DevCloud => cat == SanctionCategory::DevCloud,
            SanctionSuiteFilter::Ai => cat == SanctionCategory::Ai,
            SanctionSuiteFilter::Gaming => cat == SanctionCategory::Gaming,
            SanctionSuiteFilter::DesignTools => cat == SanctionCategory::DesignTools,
            SanctionSuiteFilter::Custom => cat == SanctionCategory::Custom,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SanctionSortCol {
    Coverage,
    Latency,
    Name,
}

pub enum SanctionAction {
    None,
    StartScan,
    CancelScan,
    SelectServer(String),
    ApplyBest,
    ApplyPlain(String),
    ApplyDoh(String),
    StartProxyWith(String),
    AddCustomDomain(String),
    RemoveCustomDomain(String),
    ToggleIncludeCustomDns,
}

fn site_status_colors(status: SanctionSiteStatus, p: &Palette) -> (Color32, Color32) {
    match status {
        SanctionSiteStatus::Unblocked => (p.emerald, p.emerald_soft),
        SanctionSiteStatus::GeoBlocked => (p.rose, p.rose_soft),
        SanctionSiteStatus::IspFiltered => (p.amber, p.amber_soft),
        SanctionSiteStatus::ProxyError => (p.indigo, p.indigo_soft),
        SanctionSiteStatus::Unreachable => (p.text_muted, p.neutral_soft),
    }
}

fn routing_pill(ui: &mut Ui, res: Option<&SanctionServerResult>, p: &Palette) {
    let (label, fg, bg) = match res {
        None => ("Pending", p.text_muted, p.neutral_soft),
        Some(r) if r.pending => ("Testing", p.text_muted, p.neutral_soft),
        Some(r) if r.total_count > 0 && r.site_results.iter().all(|s| s.resolved_ip.is_none()) => {
            ("Offline", p.rose, p.rose_soft)
        }
        Some(r) if r.sni_proxy_detected => ("SNI proxy", p.teal, p.teal_soft),
        Some(_) => ("Direct", p.text_muted, p.neutral_soft),
    };
    let font = FontId::proportional(11.0);
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, fg);
    let desired = vec2(galley.size().x + 22.0, 22.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(11), bg);
        painter.rect_stroke(
            rect,
            CornerRadius::same(11),
            Stroke::new(1.0_f32, fg.linear_multiply(0.28)),
            egui::StrokeKind::Inside,
        );
        painter.circle_filled(rect.left_center() + vec2(9.0, 0.0), 2.5, fg);
        painter.galley(
            rect.left_center() + vec2(15.0, -galley.size().y / 2.0),
            galley,
            fg,
        );
    }
}

fn coverage_bar(ui: &mut Ui, res: Option<&SanctionServerResult>, p: &Palette) {
    let desired = vec2(142.0, 22.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    match res {
        Some(r) if !r.pending && r.total_count > 0 => {
            let ratio = r.coverage_ratio().clamp(0.0, 1.0);
            let pct = (ratio * 100.0).round() as u32;
            let color = if ratio >= 0.75 {
                p.emerald
            } else if ratio >= 0.4 {
                p.amber
            } else {
                p.rose
            };
            let track = Rect::from_min_size(rect.left_center() + vec2(0.0, -2.5), vec2(54.0, 5.0));
            painter.rect_filled(track, CornerRadius::same(3), p.neutral_soft);
            if ratio > 0.0 {
                let fill = Rect::from_min_size(track.min, vec2((track.width() * ratio).max(4.0), 5.0));
                painter.rect_filled(fill, CornerRadius::same(3), color);
            }
            painter.text(
                rect.left_center() + vec2(62.0, 0.0),
                Align2::LEFT_CENTER,
                format!("{}/{} ({pct}%)", r.unblocked_count, r.total_count),
                FontId::monospace(11.0),
                p.text,
            );
        }
        _ => {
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

#[allow(clippy::too_many_arguments)]
pub fn show_sanction_view(
    ui: &mut Ui,
    servers: &[DnsServer],
    results: &HashMap<String, SanctionServerResult>,
    scanning: bool,
    completed: usize,
    suite_filter: &mut SanctionSuiteFilter,
    sort_col: &mut SanctionSortCol,
    sort_asc: &mut bool,
    selected_server_id: &Option<String>,
    include_custom_dns: bool,
    custom_domains: &[String],
    custom_input: &mut String,
    target_count: usize,
    palette: &Palette,
) -> SanctionAction {
    let mut action = SanctionAction::None;

    // Fixed-height page header
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 44.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Anti-sanction")
                        .size(22.0)
                        .strong()
                        .color(palette.text),
                );
                ui.label(
                    RichText::new(
                        "Test Smart DNS resolvers against geo-sanctioned dev, AI, gaming, and custom sites",
                    )
                    .size(12.5)
                    .color(palette.text_muted),
                );
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if scanning {
                    let cancel_btn = egui::Button::new(
                        RichText::new("Cancel").size(12.5).color(palette.rose),
                    )
                    .fill(palette.rose_soft)
                    .stroke(Stroke::new(1.0_f32, palette.rose.linear_multiply(0.32)))
                    .corner_radius(CornerRadius::same(8))
                    .min_size(vec2(96.0, 32.0));
                    if ui.add(cancel_btn).clicked() {
                        action = SanctionAction::CancelScan;
                    }
                } else {
                    let scan_btn = egui::Button::new(
                        RichText::new("Test all")
                            .size(12.5)
                            .strong()
                            .color(palette.primary_btn_fg),
                    )
                    .fill(palette.primary_btn_bg)
                    .stroke(Stroke::NONE)
                    .corner_radius(CornerRadius::same(8))
                    .min_size(vec2(96.0, 32.0));
                    if ui.add(scan_btn).clicked() {
                        action = SanctionAction::StartScan;
                    }
                }

                let apply_btn = egui::Button::new(
                    RichText::new("Apply best").size(12.5).color(palette.text),
                )
                .min_size(vec2(92.0, 32.0))
                .corner_radius(CornerRadius::same(8));
                if ui
                    .add(apply_btn)
                    .on_hover_text("Apply resolver with highest unblocked coverage and lowest latency")
                    .clicked()
                {
                    action = SanctionAction::ApplyBest;
                }
            });
        },
    );

    ui.add_space(16.0);

    // Suite & Custom Domain Toolbar Card
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), 30.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    for f in SanctionSuiteFilter::ALL {
                        let active = *suite_filter == *f;
                        let fill = if active {
                            palette.raised
                        } else {
                            Color32::TRANSPARENT
                        };
                        let txt = if active {
                            palette.text
                        } else {
                            palette.text_muted
                        };
                        let stroke = if active {
                            Stroke::new(1.0_f32, palette.input_border)
                        } else {
                            Stroke::NONE
                        };
                        let btn = egui::Button::new(RichText::new(f.label()).size(12.0).color(txt))
                            .fill(fill)
                            .stroke(stroke)
                            .corner_radius(CornerRadius::same(6));
                        if ui.add(btn).clicked() {
                            *suite_filter = *f;
                        }
                    }

                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(6.0);

                    let mut inc = include_custom_dns;
                    if ui
                        .checkbox(&mut inc, RichText::new("Custom DNS").size(12.0))
                        .changed()
                    {
                        action = SanctionAction::ToggleIncludeCustomDns;
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let add_btn = egui::Button::new(RichText::new("Add").size(12.0))
                            .min_size(vec2(52.0, 26.0))
                            .corner_radius(CornerRadius::same(6));
                        if ui.add(add_btn).clicked() && !custom_input.trim().is_empty() {
                            action = SanctionAction::AddCustomDomain(custom_input.trim().to_string());
                        }
                        let resp = ui.add(
                            egui::TextEdit::singleline(custom_input)
                                .hint_text("Add domain e.g. cursor.com")
                                .desired_width(190.0),
                        );
                        if resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            && !custom_input.trim().is_empty()
                        {
                            action = SanctionAction::AddCustomDomain(custom_input.trim().to_string());
                        }
                    });
                },
            );

            if !custom_domains.is_empty() {
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Custom sites")
                            .size(11.0)
                            .color(palette.text_subtle),
                    );
                    for dom in custom_domains {
                        egui::Frame::new()
                            .fill(palette.raised)
                            .stroke(Stroke::new(1.0_f32, palette.input_border))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(egui::Margin::symmetric(8, 2))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    ui.label(
                                        RichText::new(dom)
                                            .monospace()
                                            .size(11.0)
                                            .color(palette.text),
                                    );
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("×")
                                                    .size(12.0)
                                                    .color(palette.text_muted),
                                            )
                                            .fill(Color32::TRANSPARENT)
                                            .stroke(Stroke::NONE)
                                            .small(),
                                        )
                                        .clicked()
                                    {
                                        action = SanctionAction::RemoveCustomDomain(dom.clone());
                                    }
                                });
                            });
                    }
                });
            }

            if scanning {
                ui.add_space(8.0);
                let total = servers.len().max(1);
                let frac = (completed as f32 / total as f32).clamp(0.0, 1.0);
                ui.add(
                    egui::ProgressBar::new(frac)
                        .desired_height(6.0)
                        .fill(palette.teal)
                        .text(format!(
                            "Testing {completed} / {total} resolvers across {target_count} sites"
                        )),
                );
            }
        });

    ui.add_space(12.0);

    // Sort resolvers
    let mut rows: Vec<(&DnsServer, Option<&SanctionServerResult>)> =
        servers.iter().map(|s| (s, results.get(&s.id))).collect();
    rows.sort_by(|(sa, ra), (sb, rb)| {
        let ord = match sort_col {
            SanctionSortCol::Coverage => {
                let ca = ra.map_or(0.0, |r| r.coverage_ratio());
                let cb = rb.map_or(0.0, |r| r.coverage_ratio());
                ca.total_cmp(&cb).then_with(|| {
                    ra.and_then(|r| r.avg_rtt_ms)
                        .unwrap_or(99999.0)
                        .total_cmp(&rb.and_then(|r| r.avg_rtt_ms).unwrap_or(99999.0))
                        .reverse()
                })
            }
            SanctionSortCol::Latency => ra
                .and_then(|r| r.avg_rtt_ms)
                .unwrap_or(99999.0)
                .total_cmp(&rb.and_then(|r| r.avg_rtt_ms).unwrap_or(99999.0)),
            SanctionSortCol::Name => sa.name.to_ascii_lowercase().cmp(&sb.name.to_ascii_lowercase()),
        };
        if *sort_asc {
            ord
        } else {
            ord.reverse()
        }
    });

    // Results Table (NO outer ScrollArea wrapping TableBuilder)
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(8, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let avail_h = ui.available_height().max(260.0);

            TableBuilder::new(ui)
                .striped(true)
                .vscroll(true)
                .auto_shrink([false, false])
                .max_scroll_height(avail_h)
                .resizable(false)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::remainder().at_least(190.0))
                .column(Column::exact(156.0))
                .column(Column::exact(108.0))
                .column(Column::exact(118.0))
                .column(Column::remainder().at_least(210.0))
                .column(Column::exact(132.0))
                .header(34.0, |mut header| {
                    let hdr = |ui: &mut Ui,
                               label: &str,
                               col: SanctionSortCol,
                               sc: &mut SanctionSortCol,
                               asc: &mut bool| {
                        let marker = if *sc == col {
                            if *asc { " ▲" } else { " ▼" }
                        } else {
                            ""
                        };
                        let resp = ui.add(
                            egui::Label::new(
                                RichText::new(format!("{label}{marker}"))
                                    .size(11.5)
                                    .color(palette.text_muted),
                            )
                            .sense(Sense::click()),
                        );
                        if resp.clicked() {
                            if *sc == col {
                                *asc = !*asc;
                            } else {
                                *sc = col;
                                *asc = col == SanctionSortCol::Latency || col == SanctionSortCol::Name;
                            }
                        }
                    };
                    header.col(|ui| {
                        ui.add_space(8.0);
                        hdr(ui, "Resolver", SanctionSortCol::Name, sort_col, sort_asc);
                    });
                    header.col(|ui| hdr(ui, "Coverage", SanctionSortCol::Coverage, sort_col, sort_asc));
                    header.col(|ui| {
                        ui.label(RichText::new("Routing").size(11.5).color(palette.text_muted));
                    });
                    header.col(|ui| hdr(ui, "Avg latency", SanctionSortCol::Latency, sort_col, sort_asc));
                    header.col(|ui| {
                        ui.label(RichText::new("Suites").size(11.5).color(palette.text_muted));
                    });
                    header.col(|ui| {
                        ui.label(RichText::new("Actions").size(11.5).color(palette.text_muted));
                    });
                })
                .body(|mut body| {
                    for (server, res_opt) in rows {
                        let is_selected = selected_server_id.as_deref() == Some(&server.id);
                        body.row(48.0, |mut row| {
                            row.set_selected(is_selected);

                            // Resolver name + IP
                            row.col(|ui| {
                                ui.add_space(8.0);
                                let resp = ui
                                    .allocate_ui(vec2(ui.available_width(), 44.0), |ui| {
                                        ui.with_layout(
                                            egui::Layout::top_down(egui::Align::LEFT),
                                            |ui| {
                                                ui.add_space(6.0);
                                                ui.spacing_mut().item_spacing.y = 1.0;
                                                ui.horizontal(|ui| {
                                                    ui.label(
                                                        RichText::new(&server.name)
                                                            .size(13.0)
                                                            .strong()
                                                            .color(palette.text),
                                                    );
                                                    if server.category == DnsCategory::Custom {
                                                        ui.label(
                                                            RichText::new("custom")
                                                                .size(10.0)
                                                                .color(palette.accent),
                                                        );
                                                    }
                                                });
                                                ui.label(
                                                    RichText::new(server.display_ips())
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(palette.text_subtle),
                                                );
                                            },
                                        );
                                    })
                                    .response
                                    .interact(Sense::click());
                                if resp.clicked() {
                                    action = SanctionAction::SelectServer(server.id.clone());
                                }
                            });

                            // Coverage bar
                            row.col(|ui| {
                                coverage_bar(ui, res_opt, palette);
                            });

                            // Routing pill
                            row.col(|ui| {
                                routing_pill(ui, res_opt, palette);
                            });

                            // Avg latency
                            row.col(|ui| {
                                latency_bar(ui, res_opt.and_then(|r| r.avg_rtt_ms), palette);
                            });

                            // Per-category pass chips
                            row.col(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                match res_opt {
                                    Some(r) if !r.pending && !r.category_coverage.is_empty() => {
                                        for cc in &r.category_coverage {
                                            let (fg, bg) = if cc.passed == cc.total {
                                                (palette.emerald, palette.emerald_soft)
                                            } else if cc.passed > 0 {
                                                (palette.amber, palette.amber_soft)
                                            } else {
                                                (palette.rose, palette.rose_soft)
                                            };
                                            egui::Frame::new()
                                                .fill(bg)
                                                .corner_radius(CornerRadius::same(5))
                                                .inner_margin(egui::Margin::symmetric(6, 2))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "{} {}/{}",
                                                            cc.category.short_label(),
                                                            cc.passed,
                                                            cc.total
                                                        ))
                                                        .monospace()
                                                        .size(10.5)
                                                        .color(fg),
                                                    );
                                                });
                                        }
                                    }
                                    _ => {
                                        ui.label(
                                            RichText::new(format!("{target_count} sites queued"))
                                                .size(11.0)
                                                .color(palette.text_subtle),
                                        );
                                    }
                                }
                            });

                            // Actions
                            row.col(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                if server.doh.is_some() {
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("DoH").size(11.5))
                                                .min_size(vec2(48.0, 24.0))
                                                .corner_radius(CornerRadius::same(6)),
                                        )
                                        .clicked()
                                    {
                                        action = SanctionAction::ApplyDoh(server.id.clone());
                                    }
                                } else if ui
                                    .add(
                                        egui::Button::new(RichText::new("Apply").size(11.5))
                                            .min_size(vec2(48.0, 24.0))
                                            .corner_radius(CornerRadius::same(6)),
                                    )
                                    .clicked()
                                {
                                    action = SanctionAction::ApplyPlain(server.id.clone());
                                }

                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("Details")
                                                .size(11.5)
                                                .color(palette.text_muted),
                                        )
                                        .min_size(vec2(54.0, 24.0))
                                        .corner_radius(CornerRadius::same(6)),
                                    )
                                    .clicked()
                                {
                                    action = SanctionAction::SelectServer(server.id.clone());
                                }
                            });
                        });
                    }
                });
        });

    action
}

pub fn show_sanction_inspector(
    ui: &mut Ui,
    server: &DnsServer,
    res: Option<&SanctionServerResult>,
    palette: &Palette,
) -> (SanctionAction, bool) {
    let mut action = SanctionAction::None;
    let mut close = false;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new(&server.name)
                    .size(16.0)
                    .strong()
                    .color(palette.text),
            );
            ui.label(
                RichText::new(&server.provider)
                    .size(12.0)
                    .color(palette.text_muted),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
            if ui
                .add(
                    egui::Button::new(RichText::new("×").size(15.0).color(palette.text_muted))
                        .fill(Color32::TRANSPARENT)
                        .stroke(Stroke::NONE),
                )
                .clicked()
            {
                close = true;
            }
        });
    });

    ui.add_space(6.0);
    ui.label(
        RichText::new(server.display_ips())
            .monospace()
            .size(12.0)
            .color(palette.accent),
    );
    ui.add_space(10.0);

    ui.horizontal_wrapped(|ui| {
        if ui.button("Apply plain DNS").clicked() {
            action = SanctionAction::ApplyPlain(server.id.clone());
        }
        if server.doh.is_some() && ui.button("Apply Win11 DoH").clicked() {
            action = SanctionAction::ApplyDoh(server.id.clone());
        }
        if server.has_encrypted()
            && ui
                .button(RichText::new("Use in proxy").color(palette.teal))
                .clicked()
        {
            action = SanctionAction::StartProxyWith(server.id.clone());
        }
    });

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(8.0);

    ScrollArea::vertical().show(ui, |ui| {
        let Some(r) = res else {
            ui.label(
                RichText::new("No anti-sanction results yet. Select Test all to probe this resolver.")
                    .size(12.0)
                    .color(palette.text_muted),
            );
            return;
        };
        if r.pending {
            ui.label(
                RichText::new("Testing sites...")
                    .size(12.0)
                    .color(palette.text_muted),
            );
            return;
        }

        ui.horizontal(|ui| {
            routing_pill(ui, Some(r), palette);
            ui.label(
                RichText::new(format!("{}/{} unblocked", r.unblocked_count, r.total_count))
                    .monospace()
                    .size(12.0)
                    .color(palette.text),
            );
        });
        if !r.proxy_ips.is_empty() {
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Detected SNI proxy IP(s): {}", r.proxy_ips.join(", ")))
                    .monospace()
                    .size(10.5)
                    .color(palette.teal),
            );
        }

        ui.add_space(12.0);
        ui.label(
            RichText::new("Site results")
                .size(12.0)
                .strong()
                .color(palette.text_muted),
        );
        ui.add_space(4.0);

        for sr in &r.site_results {
            let (fg, bg) = site_status_colors(sr.status, palette);
            egui::Frame::new()
                .fill(palette.surface_alt)
                .stroke(Stroke::new(1.0_f32, palette.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&sr.target_name)
                                .strong()
                                .size(12.0)
                                .color(palette.text),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            egui::Frame::new()
                                .fill(bg)
                                .corner_radius(CornerRadius::same(5))
                                .inner_margin(egui::Margin::symmetric(6, 2))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(sr.status.label())
                                            .size(10.5)
                                            .color(fg),
                                    );
                                });
                        });
                    });
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(&sr.domain)
                                .monospace()
                                .size(10.5)
                                .color(palette.text_subtle),
                        );
                        if sr.is_sni_proxied {
                            ui.label(
                                RichText::new("SNI proxy")
                                    .size(10.0)
                                    .color(palette.teal),
                            );
                        }
                    });
                    if let Some(ip) = &sr.resolved_ip {
                        let rtt = sr
                            .http_rtt_ms
                            .or(sr.dns_rtt_ms)
                            .map_or("—".into(), |ms| format!("{ms:.0} ms"));
                        ui.label(
                            RichText::new(format!("{ip}  ·  {rtt}"))
                                .monospace()
                                .size(10.5)
                                .color(palette.text_muted),
                        );
                    }
                    ui.label(
                        RichText::new(&sr.reason)
                            .size(10.5)
                            .color(palette.text_subtle),
                    );
                });
            ui.add_space(4.0);
        }
    });

    (action, close)
}
