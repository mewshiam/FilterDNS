use egui::{vec2, CornerRadius, RichText, ScrollArea, Stroke, Ui};
use egui_extras::{Column, TableBuilder};

use crate::model::dns_server::{DnsCategory, DnsServer};
use crate::model::region::RegionId;
use crate::model::scan::{
    BypassVerdict, DnsAnswerClass, E2eOutcome, RecommendedApply, ServerScanResult, TransportKind,
    TransportStatus,
};
use crate::ui::theme::Palette;
use crate::ui::widgets::{latency_bar, protocol_chip, verdict_colors, verdict_pill};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanFilter {
    All,
    Bypass,
    Encrypted,
    AntiSanction,
    Spoofed,
}

impl ScanFilter {
    pub const ALL: &'static [ScanFilter] = &[
        ScanFilter::All,
        ScanFilter::Bypass,
        ScanFilter::Encrypted,
        ScanFilter::AntiSanction,
        ScanFilter::Spoofed,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ScanFilter::All => "All",
            ScanFilter::Bypass => "Bypass",
            ScanFilter::Encrypted => "Encrypted",
            ScanFilter::AntiSanction => "Anti-sanction",
            ScanFilter::Spoofed => "Spoofed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Score,
    Latency,
    Name,
    Verdict,
}

pub enum ScannerAction {
    None,
    StartScan,
    CancelScan,
    SelectRegion(RegionId),
    SelectServer(String),
    ApplyBest,
    ApplyPlain(String),
    ApplyDoh(String),
    StartProxyWith(String),
}

#[allow(clippy::too_many_arguments)]
pub fn show_scanner_view(
    ui: &mut Ui,
    servers: &[DnsServer],
    results: &std::collections::HashMap<String, ServerScanResult>,
    scanning: bool,
    completed: usize,
    selected_region: RegionId,
    filter: &mut ScanFilter,
    search: &mut String,
    sort_col: &mut SortColumn,
    sort_asc: &mut bool,
    selected_server_id: &Option<String>,
    palette: &Palette,
) -> ScannerAction {
    let mut action = ScannerAction::None;

    // Page header (fixed height so it never expands vertically inside CentralPanel)
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 44.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("DNS scanner")
                    .size(22.0)
                    .strong()
                    .color(palette.text),
            );
            ui.label(
                RichText::new("Probe UDP, TCP, DoH, DoT, and end-to-end TLS reachability")
                    .size(12.5)
                    .color(palette.text_muted),
            );
        });

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if scanning {
                let cancel_btn = egui::Button::new(
                    RichText::new("Cancel scan").size(12.5).color(palette.rose),
                )
                .fill(palette.rose_soft)
                .stroke(Stroke::new(1.0_f32, palette.rose.linear_multiply(0.32)))
                .corner_radius(CornerRadius::same(8))
                .min_size(vec2(96.0, 32.0));
                if ui.add(cancel_btn).clicked() {
                    action = ScannerAction::CancelScan;
                }
            } else {
                let scan_btn = egui::Button::new(
                    RichText::new("Scan all")
                        .size(12.5)
                        .strong()
                        .color(palette.primary_btn_fg),
                )
                .fill(palette.primary_btn_bg)
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(8))
                .min_size(vec2(96.0, 32.0));
                if ui.add(scan_btn).clicked() {
                    action = ScannerAction::StartScan;
                }
            }

            let apply_btn = egui::Button::new(
                RichText::new("Apply best").size(12.5).color(palette.text),
            )
            .min_size(vec2(92.0, 32.0))
            .corner_radius(CornerRadius::same(8));
            if ui
                .add(apply_btn)
                .on_hover_text("Apply highest-scoring working DNS resolver")
                .clicked()
            {
                action = ScannerAction::ApplyBest;
            }
        });
    });

    ui.add_space(16.0);

    let bypass_count = results
        .values()
        .filter(|r| {
            matches!(
                r.verdict,
                BypassVerdict::FullBypass
                    | BypassVerdict::SmartDnsBypass
                    | BypassVerdict::EncryptedOnlyBypass
            )
        })
        .count();
    let enc_count = results
        .values()
        .filter(|r| {
            r.transports
                .iter()
                .any(|t| t.transport.is_encrypted() && t.status == TransportStatus::Clean)
        })
        .count();
    let spoof_count = results
        .values()
        .filter(|r| r.verdict == BypassVerdict::Spoofed)
        .count();

    // Filter & search toolbar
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
                ui.label(RichText::new("Region").size(12.0).color(palette.text_muted));
                egui::ComboBox::from_id_salt("region_selector")
                    .selected_text(selected_region.label())
                    .width(116.0)
                    .show_ui(ui, |ui| {
                        for rid in RegionId::ALL {
                            if ui
                                .selectable_label(selected_region == *rid, rid.label())
                                .clicked()
                            {
                                action = ScannerAction::SelectRegion(*rid);
                            }
                        }
                    });

                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);

                for f in ScanFilter::ALL {
                    let active = *filter == *f;
                    let fill = if active {
                        palette.raised
                    } else {
                        egui::Color32::TRANSPARENT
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
                        *filter = *f;
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(
                        egui::TextEdit::singleline(search)
                            .hint_text("Search resolvers")
                            .desired_width(180.0),
                    );
                    if !results.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!(
                                "{bypass_count} bypass  {enc_count} encrypted  {spoof_count} spoofed"
                            ))
                            .monospace()
                            .size(11.0)
                            .color(palette.text_subtle),
                        );
                    }
                });
            });

            if scanning {
                ui.add_space(8.0);
                let total = servers.len().max(1);
                let frac = (completed as f32 / total as f32).clamp(0.0, 1.0);
                ui.add(
                    egui::ProgressBar::new(frac)
                        .desired_height(6.0)
                        .fill(palette.accent)
                        .text(format!("Scanning {completed} / {total}")),
                );
            }
        });

    ui.add_space(12.0);

    // Filter + sort rows
    let needle = search.trim().to_ascii_lowercase();
    let mut rows: Vec<(&DnsServer, Option<&ServerScanResult>)> = servers
        .iter()
        .filter(|s| {
            if !needle.is_empty()
                && !s.name.to_ascii_lowercase().contains(&needle)
                && !s.primary_ip.contains(&needle)
                && !s.provider.to_ascii_lowercase().contains(&needle)
            {
                return false;
            }
            let r = results.get(&s.id);
            match filter {
                ScanFilter::All => true,
                ScanFilter::Bypass => r.is_some_and(|res| {
                    matches!(
                        res.verdict,
                        BypassVerdict::FullBypass
                            | BypassVerdict::SmartDnsBypass
                            | BypassVerdict::EncryptedOnlyBypass
                    )
                }),
                ScanFilter::Encrypted => s.has_encrypted(),
                ScanFilter::AntiSanction => s.category == DnsCategory::AntiSanction,
                ScanFilter::Spoofed => r.is_some_and(|res| {
                    matches!(
                        res.verdict,
                        BypassVerdict::Spoofed | BypassVerdict::DnsCleanDpiBlocked
                    )
                }),
            }
        })
        .map(|s| (s, results.get(&s.id)))
        .collect();

    rows.sort_by(|(sa, ra), (sb, rb)| {
        let ord = match sort_col {
            SortColumn::Score => ra
                .map_or(0, |r| r.score)
                .cmp(&rb.map_or(0, |r| r.score))
                .then_with(|| {
                    ra.and_then(|r| r.best_rtt_ms)
                        .unwrap_or(99999.0)
                        .total_cmp(&rb.and_then(|r| r.best_rtt_ms).unwrap_or(99999.0))
                        .reverse()
                }),
            SortColumn::Latency => ra
                .and_then(|r| r.best_rtt_ms)
                .unwrap_or(99999.0)
                .total_cmp(&rb.and_then(|r| r.best_rtt_ms).unwrap_or(99999.0)),
            SortColumn::Name => sa.name.to_ascii_lowercase().cmp(&sb.name.to_ascii_lowercase()),
            SortColumn::Verdict => ra
                .map_or(0, |r| r.verdict.rank())
                .cmp(&rb.map_or(0, |r| r.verdict.rank())),
        };
        if *sort_asc {
            ord
        } else {
            ord.reverse()
        }
    });

    // Main table card — NO outer ScrollArea so TableBuilder handles virtual scrolling cleanly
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
                .column(Column::remainder().at_least(200.0))
                .column(Column::remainder().at_least(140.0).at_most(220.0))
                .column(Column::exact(132.0))
                .column(Column::exact(176.0))
                .column(Column::exact(118.0))
                .column(Column::exact(58.0))
                .column(Column::exact(130.0))
                .header(34.0, |mut header| {
                    let hdr = |ui: &mut Ui,
                               label: &str,
                               col: SortColumn,
                               sc: &mut SortColumn,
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
                            .sense(egui::Sense::click()),
                        );
                        if resp.clicked() {
                            if *sc == col {
                                *asc = !*asc;
                            } else {
                                *sc = col;
                                *asc = col == SortColumn::Latency || col == SortColumn::Name;
                            }
                        }
                    };
                    header.col(|ui| {
                        ui.add_space(8.0);
                        hdr(ui, "Server", SortColumn::Name, sort_col, sort_asc);
                    });
                    header.col(|ui| {
                        ui.label(RichText::new("Provider").size(11.5).color(palette.text_muted));
                    });
                    header.col(|ui| hdr(ui, "Verdict", SortColumn::Verdict, sort_col, sort_asc));
                    header.col(|ui| {
                        ui.label(
                            RichText::new("Transports")
                                .size(11.5)
                                .color(palette.text_muted),
                        );
                    });
                    header.col(|ui| hdr(ui, "Latency", SortColumn::Latency, sort_col, sort_asc));
                    header.col(|ui| hdr(ui, "Score", SortColumn::Score, sort_col, sort_asc));
                    header.col(|ui| {
                        ui.label(
                            RichText::new("Actions")
                                .size(11.5)
                                .color(palette.text_muted),
                        );
                    });
                })
                .body(|mut body| {
                    for (server, res_opt) in rows {
                        let is_selected = selected_server_id.as_deref() == Some(&server.id);
                        body.row(48.0, |mut row| {
                            row.set_selected(is_selected);

                            // Column 0: Server name + monospace IP (vertically centered inside 48px)
                            row.col(|ui| {
                                ui.add_space(8.0);
                                let resp = ui
                                    .allocate_ui(vec2(ui.available_width(), 44.0), |ui| {
                                        ui.with_layout(
                                            egui::Layout::top_down(egui::Align::LEFT),
                                            |ui| {
                                                ui.add_space(6.0);
                                                ui.spacing_mut().item_spacing.y = 1.0;
                                                ui.label(
                                                    RichText::new(&server.name)
                                                        .size(13.0)
                                                        .strong()
                                                        .color(palette.text),
                                                );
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
                                    .interact(egui::Sense::click());
                                if resp.clicked() {
                                    action = ScannerAction::SelectServer(server.id.clone());
                                }
                            });

                            // Column 1: Provider / Smart DNS label
                            row.col(|ui| {
                                let resp = ui
                                    .horizontal(|ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&server.provider)
                                                    .size(11.5)
                                                    .color(palette.text_muted),
                                            )
                                            .truncate(),
                                        );
                                    })
                                    .response
                                    .interact(egui::Sense::click());
                                if resp.clicked() {
                                    action = ScannerAction::SelectServer(server.id.clone());
                                }
                            });

                            // Column 2: Verdict pill
                            row.col(|ui| {
                                let v = res_opt.map_or(BypassVerdict::Pending, |r| r.verdict);
                                if verdict_pill(ui, v, palette)
                                    .interact(egui::Sense::click())
                                    .clicked()
                                {
                                    action = ScannerAction::SelectServer(server.id.clone());
                                }
                            });

                            // Column 3: Transports
                            row.col(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                for kind in [
                                    TransportKind::Udp53,
                                    TransportKind::Tcp53,
                                    TransportKind::DoH,
                                    TransportKind::DoT,
                                ] {
                                    let st = res_opt
                                        .and_then(|r| r.transport_status(kind))
                                        .map(|t| t.status);
                                    protocol_chip(ui, kind.short_label(), st, palette);
                                }
                            });

                            // Column 4: Latency bar
                            row.col(|ui| {
                                latency_bar(ui, res_opt.and_then(|r| r.best_rtt_ms), palette);
                            });

                            // Column 5: Score
                            row.col(|ui| match res_opt {
                                Some(r) if r.verdict != BypassVerdict::Pending => {
                                    let (fg, _) = verdict_colors(r.verdict, palette);
                                    ui.label(
                                        RichText::new(format!("{}", r.score))
                                            .monospace()
                                            .size(12.5)
                                            .strong()
                                            .color(fg),
                                    );
                                }
                                _ => {
                                    ui.label(
                                        RichText::new("—")
                                            .monospace()
                                            .color(palette.text_subtle),
                                    );
                                }
                            });

                            // Column 6: Actions
                            row.col(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let rec = res_opt
                                    .map_or(RecommendedApply::PlainDns, |r| r.recommended);
                                if rec == RecommendedApply::LocalProxy && server.has_encrypted() {
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("Proxy").size(11.5))
                                                .min_size(vec2(48.0, 24.0))
                                                .corner_radius(CornerRadius::same(6)),
                                        )
                                        .clicked()
                                    {
                                        action = ScannerAction::StartProxyWith(server.id.clone());
                                    }
                                } else if server.doh.is_some() && rec == RecommendedApply::Win11DoH
                                {
                                    if ui
                                        .add(
                                            egui::Button::new(RichText::new("DoH").size(11.5))
                                                .min_size(vec2(48.0, 24.0))
                                                .corner_radius(CornerRadius::same(6)),
                                        )
                                        .clicked()
                                    {
                                        action = ScannerAction::ApplyDoh(server.id.clone());
                                    }
                                } else if ui
                                    .add(
                                        egui::Button::new(RichText::new("Apply").size(11.5))
                                            .min_size(vec2(48.0, 24.0))
                                            .corner_radius(CornerRadius::same(6)),
                                    )
                                    .clicked()
                                {
                                    action = ScannerAction::ApplyPlain(server.id.clone());
                                }

                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("Inspect")
                                                .size(11.5)
                                                .color(palette.text_muted),
                                        )
                                        .min_size(vec2(54.0, 24.0))
                                        .corner_radius(CornerRadius::same(6)),
                                    )
                                    .clicked()
                                {
                                    action = ScannerAction::SelectServer(server.id.clone());
                                }
                            });
                        });
                    }
                });
        });

    action
}

pub fn show_inspector_drawer(
    ui: &mut Ui,
    server: &DnsServer,
    res: Option<&ServerScanResult>,
    palette: &Palette,
) -> (ScannerAction, bool) {
    let mut action = ScannerAction::None;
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
                        .fill(egui::Color32::TRANSPARENT)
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
    if !server.notes.is_empty() {
        ui.add_space(2.0);
        ui.label(
            RichText::new(&server.notes)
                .size(11.5)
                .color(palette.text_subtle),
        );
    }

    ui.add_space(12.0);

    ui.horizontal_wrapped(|ui| {
        if ui.button("Apply plain DNS").clicked() {
            action = ScannerAction::ApplyPlain(server.id.clone());
        }
        if server.doh.is_some() && ui.button("Apply Win11 DoH").clicked() {
            action = ScannerAction::ApplyDoh(server.id.clone());
        }
        if server.has_encrypted()
            && ui
                .button(RichText::new("Use in proxy").color(palette.teal))
                .clicked()
        {
            action = ScannerAction::StartProxyWith(server.id.clone());
        }
    });

    ui.add_space(12.0);
    ui.separator();
    ui.add_space(8.0);

    ScrollArea::vertical().show(ui, |ui| {
        let Some(r) = res else {
            ui.label(
                RichText::new("No scan results yet. Select Scan all to inspect this resolver")
                    .size(12.0)
                    .color(palette.text_muted),
            );
            return;
        };

        ui.horizontal(|ui| {
            verdict_pill(ui, r.verdict, palette);
            ui.label(
                RichText::new(format!("Score {}/100", r.score))
                    .monospace()
                    .size(12.0)
                    .color(palette.text),
            );
        });
        ui.add_space(6.0);
        ui.label(RichText::new(&r.summary).size(12.0).color(palette.text));

        if !r.findings.is_empty() {
            ui.add_space(12.0);
            ui.label(
                RichText::new("Diagnostics")
                    .size(12.0)
                    .strong()
                    .color(palette.text_muted),
            );
            ui.add_space(4.0);
            for f in &r.findings {
                ui.label(
                    RichText::new(format!("• {f}"))
                        .size(11.5)
                        .color(palette.text_muted),
                );
            }
        }

        ui.add_space(12.0);
        ui.label(
            RichText::new("Transports")
                .size(12.0)
                .strong()
                .color(palette.text_muted),
        );
        ui.add_space(4.0);
        for t in &r.transports {
            egui::Frame::new()
                .fill(palette.surface_alt)
                .stroke(Stroke::new(1.0_f32, palette.border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        protocol_chip(ui, t.transport.short_label(), Some(t.status), palette);
                        ui.label(
                            RichText::new(
                                t.rtt_ms.map_or("—".into(), |ms| format!("{ms:.0} ms")),
                            )
                            .monospace()
                            .size(11.0)
                            .color(palette.text),
                        );
                    });
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(&t.detail)
                            .monospace()
                            .size(10.5)
                            .color(palette.text_subtle),
                    );
                });
            ui.add_space(4.0);
        }

        if !r.domain_probes.is_empty() {
            ui.add_space(12.0);
            ui.label(
                RichText::new("Domain probes")
                    .size(12.0)
                    .strong()
                    .color(palette.text_muted),
            );
            ui.add_space(4.0);
            for d in &r.domain_probes {
                egui::Frame::new()
                    .fill(palette.surface_alt)
                    .stroke(Stroke::new(1.0_f32, palette.border))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let label = if d.qtype == 65 {
                                format!("{} (HTTPS)", d.domain)
                            } else {
                                d.domain.clone()
                            };
                            ui.label(
                                RichText::new(label)
                                    .strong()
                                    .size(11.5)
                                    .color(palette.text),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let c = if d.dns_class.is_spoofed() {
                                        palette.rose
                                    } else if d.dns_class == DnsAnswerClass::Clean {
                                        palette.emerald
                                    } else {
                                        palette.amber
                                    };
                                    ui.label(
                                        RichText::new(d.dns_class.label()).size(11.0).color(c),
                                    );
                                },
                            );
                        });
                        if !d.ips.is_empty() {
                            ui.label(
                                RichText::new(d.ips.join(", "))
                                    .monospace()
                                    .size(10.5)
                                    .color(palette.text_subtle),
                            );
                        } else if d.qtype == 65 {
                            ui.label(
                                RichText::new(format!("HTTPS RR count: {}", d.https_rr_count))
                                    .monospace()
                                    .size(10.5)
                                    .color(palette.text_subtle),
                            );
                        }
                        if d.e2e != E2eOutcome::NotRun {
                            ui.label(
                                RichText::new(format!("E2E: {}", d.e2e.short_label()))
                                    .size(11.0)
                                    .color(match d.e2e {
                                        E2eOutcome::VerifiedOk { .. } => palette.emerald,
                                        _ => palette.amber,
                                    }),
                            );
                        }
                    });
                ui.add_space(4.0);
            }
        }
    });

    (action, close)
}
