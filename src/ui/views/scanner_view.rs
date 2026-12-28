use egui::{CornerRadius, RichText, ScrollArea, Stroke, Ui};
use egui_extras::{Column, TableBuilder};

use crate::model::dns_server::{DnsCategory, DnsServer};
use crate::model::region::RegionId;
use crate::model::scan::{BypassVerdict, RecommendedApply, ServerScanResult, TransportKind};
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
            ScanFilter::AntiSanction => "Anti-Sanction",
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

    // Header + Summary KPIs
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("DNS Censorship Scanner")
                    .size(20.0)
                    .strong()
                    .color(palette.text),
            );
            ui.label(
                RichText::new(
                    "Probes UDP:53, TCP:53, DoH (bare-IP), DoT:853, HTTPS RR & end-to-end TLS/HTTP",
                )
                .size(12.0)
                .color(palette.text_muted),
            );
        });

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if scanning {
                if ui
                    .button(RichText::new("Cancel Scan").color(palette.rose))
                    .clicked()
                {
                    action = ScannerAction::CancelScan;
                }
            } else {
                let scan_btn = egui::Button::new(
                    RichText::new("  Scan All  ").strong().color(egui::Color32::WHITE),
                )
                .fill(palette.accent)
                .stroke(Stroke::NONE)
                .corner_radius(CornerRadius::same(7));
                if ui.add(scan_btn).clicked() {
                    action = ScannerAction::StartScan;
                }
            }

            if ui
                .button(RichText::new("Apply Best").color(palette.text))
                .on_hover_text("Apply highest-scoring working DNS server")
                .clicked()
            {
                action = ScannerAction::ApplyBest;
            }
        });
    });

    ui.add_space(10.0);

    // Compact summary strip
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
            r.transports.iter().any(|t| {
                t.transport.is_encrypted() && t.status == crate::model::scan::TransportStatus::Clean
            })
        })
        .count();
    let spoof_count = results
        .values()
        .filter(|r| r.verdict == BypassVerdict::Spoofed)
        .count();

    // Toolbar card
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Region:").size(12.0).color(palette.text_muted));
                egui::ComboBox::from_id_salt("region_selector")
                    .selected_text(selected_region.label())
                    .width(116.0)
                    .show_ui(ui, |ui| {
                        for rid in RegionId::ALL {
                            if ui.selectable_label(selected_region == *rid, rid.label()).clicked() {
                                action = ScannerAction::SelectRegion(*rid);
                            }
                        }
                    });

                ui.separator();

                for f in ScanFilter::ALL {
                    let active = *filter == *f;
                    let fill = if active {
                        palette.accent_soft
                    } else {
                        egui::Color32::TRANSPARENT
                    };
                    let txt = if active {
                        palette.accent
                    } else {
                        palette.text_muted
                    };
                    let btn = egui::Button::new(RichText::new(f.label()).size(11.5).color(txt))
                        .fill(fill)
                        .stroke(if active {
                            Stroke::new(1.0_f32, palette.accent.linear_multiply(0.5))
                        } else {
                            Stroke::NONE
                        })
                        .corner_radius(CornerRadius::same(12));
                    if ui.add(btn).clicked() {
                        *filter = *f;
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(
                        egui::TextEdit::singleline(search)
                            .hint_text("Search server or IP...")
                            .desired_width(156.0),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{bypass_count} bypass · {enc_count} enc · {spoof_count} spoofed"
                        ))
                        .size(11.5)
                        .color(palette.text_subtle),
                    );
                });
            });

            if scanning {
                ui.add_space(6.0);
                let total = servers.len().max(1);
                let frac = (completed as f32 / total as f32).clamp(0.0, 1.0);
                ui.add(
                    egui::ProgressBar::new(frac)
                        .desired_height(5.0)
                        .fill(palette.accent)
                        .text(format!("Scanning {completed} / {total}")),
                );
            }
        });

    ui.add_space(10.0);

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

    // Main table card
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(6))
        .show(ui, |ui| {
            let avail_h = ui.available_height().max(260.0);
            ScrollArea::vertical()
                .max_height(avail_h)
                .show(ui, |ui| {
                    TableBuilder::new(ui)
                        .striped(false)
                        .resizable(false)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::remainder().at_least(170.0))
                        .column(Column::exact(126.0))
                        .column(Column::exact(172.0))
                        .column(Column::exact(118.0))
                        .column(Column::exact(54.0))
                        .column(Column::exact(122.0))
                        .header(30.0, |mut header| {
                            let hdr = |ui: &mut Ui, label: &str, col: SortColumn, sc: &mut SortColumn, asc: &mut bool| {
                                let marker = if *sc == col {
                                    if *asc { " ▲" } else { " ▼" }
                                } else {
                                    ""
                                };
                                let resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("{label}{marker}"))
                                            .size(11.0)
                                            .strong()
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
                                ui.add_space(6.0);
                                hdr(ui, "SERVER", SortColumn::Name, sort_col, sort_asc);
                            });
                            header.col(|ui| hdr(ui, "VERDICT", SortColumn::Verdict, sort_col, sort_asc));
                            header.col(|ui| {
                                ui.label(
                                    RichText::new("TRANSPORTS")
                                        .size(11.0)
                                        .strong()
                                        .color(palette.text_muted),
                                );
                            });
                            header.col(|ui| hdr(ui, "LATENCY", SortColumn::Latency, sort_col, sort_asc));
                            header.col(|ui| hdr(ui, "SCORE", SortColumn::Score, sort_col, sort_asc));
                            header.col(|ui| {
                                ui.label(
                                    RichText::new("ACTION")
                                        .size(11.0)
                                        .strong()
                                        .color(palette.text_muted),
                                );
                            });
                        })
                        .body(|mut body| {
                            for (server, res_opt) in rows {
                                let is_selected = selected_server_id.as_deref() == Some(&server.id);
                                body.row(44.0, |mut row| {
                                    row.set_selected(is_selected);

                                    row.col(|ui| {
                                        ui.add_space(6.0);
                                        let resp = ui
                                            .vertical(|ui| {
                                                ui.horizontal(|ui| {
                                                    ui.label(
                                                        RichText::new(&server.name)
                                                            .size(13.0)
                                                            .strong()
                                                            .color(palette.text),
                                                    );
                                                    if server.category == DnsCategory::AntiSanction {
                                                        ui.label(
                                                            RichText::new("SMART")
                                                                .size(9.0)
                                                                .strong()
                                                                .color(palette.teal),
                                                        );
                                                    }
                                                });
                                                ui.label(
                                                    RichText::new(server.display_ips())
                                                        .monospace()
                                                        .size(10.8)
                                                        .color(palette.text_subtle),
                                                );
                                            })
                                            .response
                                            .interact(egui::Sense::click());
                                        if resp.clicked() {
                                            action = ScannerAction::SelectServer(server.id.clone());
                                        }
                                    });

                                    row.col(|ui| {
                                        let v = res_opt.map_or(BypassVerdict::Pending, |r| r.verdict);
                                        if verdict_pill(ui, v, palette).interact(egui::Sense::click()).clicked() {
                                            action = ScannerAction::SelectServer(server.id.clone());
                                        }
                                    });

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

                                    row.col(|ui| {
                                        latency_bar(ui, res_opt.and_then(|r| r.best_rtt_ms), palette);
                                    });

                                    row.col(|ui| {
                                        match res_opt {
                                            Some(r) if r.verdict != BypassVerdict::Pending => {
                                                let (fg, _) = verdict_colors(r.verdict, palette);
                                                ui.label(
                                                    RichText::new(format!("{}", r.score))
                                                        .monospace()
                                                        .size(13.0)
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
                                        }
                                    });

                                    row.col(|ui| {
                                        ui.spacing_mut().item_spacing.x = 4.0;
                                        let rec = res_opt.map_or(RecommendedApply::PlainDns, |r| r.recommended);
                                        if rec == RecommendedApply::LocalProxy && server.has_encrypted() {
                                            if ui.small_button("Proxy").clicked() {
                                                action = ScannerAction::StartProxyWith(server.id.clone());
                                            }
                                        } else if server.doh.is_some() && rec == RecommendedApply::Win11DoH {
                                            if ui.small_button("DoH").clicked() {
                                                action = ScannerAction::ApplyDoh(server.id.clone());
                                            }
                                        } else if ui.small_button("Apply").clicked() {
                                            action = ScannerAction::ApplyPlain(server.id.clone());
                                        }

                                        if ui.small_button("Inspect").clicked() {
                                            action = ScannerAction::SelectServer(server.id.clone());
                                        }
                                    });
                                });
                            }
                        });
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
                    .size(11.5)
                    .color(palette.text_muted),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
            if ui.small_button("✕").clicked() {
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
        ui.label(
            RichText::new(&server.notes)
                .size(11.5)
                .color(palette.text_subtle),
        );
    }

    ui.add_space(10.0);

    // Quick Apply Actions
    ui.horizontal_wrapped(|ui| {
        if ui.button("Apply Plain DNS").clicked() {
            action = ScannerAction::ApplyPlain(server.id.clone());
        }
        if server.doh.is_some() && ui.button("Apply Win11 DoH").clicked() {
            action = ScannerAction::ApplyDoh(server.id.clone());
        }
        if server.has_encrypted()
            && ui
                .button(RichText::new("Use in Local Proxy").color(palette.teal))
                .clicked()
        {
            action = ScannerAction::StartProxyWith(server.id.clone());
        }
    });

    ui.add_space(10.0);
    ui.separator();
    ui.add_space(6.0);

    ScrollArea::vertical().show(ui, |ui| {
        let Some(r) = res else {
            ui.label(
                RichText::new("No scan results yet. Run Scan All to inspect this server.")
                    .size(12.0)
                    .color(palette.text_muted),
            );
            return;
        };

        ui.horizontal(|ui| {
            verdict_pill(ui, r.verdict, palette);
            ui.label(
                RichText::new(format!("Score: {}/100", r.score))
                    .monospace()
                    .size(12.0)
                    .color(palette.text),
            );
        });
        ui.add_space(4.0);
        ui.label(RichText::new(&r.summary).size(12.0).color(palette.text));

        if !r.findings.is_empty() {
            ui.add_space(8.0);
            ui.label(
                RichText::new("DIAGNOSTICS")
                    .size(10.5)
                    .strong()
                    .color(palette.text_muted),
            );
            for f in &r.findings {
                ui.label(RichText::new(format!("• {f}")).size(11.5).color(palette.text_muted));
            }
        }

        ui.add_space(10.0);
        ui.label(
            RichText::new("TRANSPORT MATRIX")
                .size(10.5)
                .strong()
                .color(palette.text_muted),
        );
        ui.add_space(4.0);
        for t in &r.transports {
            egui::Frame::new()
                .fill(palette.surface_alt)
                .corner_radius(CornerRadius::same(6))
                .inner_margin(egui::Margin::symmetric(8, 5))
                .show(ui, |ui| {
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
                    ui.label(
                        RichText::new(&t.detail)
                            .monospace()
                            .size(10.5)
                            .color(palette.text_subtle),
                    );
                });
            ui.add_space(3.0);
        }

        if !r.domain_probes.is_empty() {
            ui.add_space(10.0);
            ui.label(
                RichText::new("DOMAIN PROBES & E2E VERIFY")
                    .size(10.5)
                    .strong()
                    .color(palette.text_muted),
            );
            ui.add_space(4.0);
            for d in &r.domain_probes {
                egui::Frame::new()
                    .fill(palette.surface_alt)
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(egui::Margin::symmetric(8, 6))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let label = if d.qtype == 65 {
                                format!("{} (HTTPS)", d.domain)
                            } else {
                                d.domain.clone()
                            };
                            ui.label(RichText::new(label).strong().size(11.5).color(palette.text));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let c = if d.dns_class.is_spoofed() {
                                    palette.rose
                                } else if d.dns_class == crate::model::scan::DnsAnswerClass::Clean {
                                    palette.emerald
                                } else {
                                    palette.amber
                                };
                                ui.label(RichText::new(d.dns_class.label()).size(11.0).color(c));
                            });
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
                        if d.e2e != crate::model::scan::E2eOutcome::NotRun {
                            ui.label(
                                RichText::new(format!("E2E: {}", d.e2e.short_label()))
                                    .size(10.8)
                                    .color(match d.e2e {
                                        crate::model::scan::E2eOutcome::VerifiedOk { .. } => palette.emerald,
                                        _ => palette.amber,
                                    }),
                            );
                        }
                    });
                ui.add_space(3.0);
            }
        }
    });

    (action, close)
}
