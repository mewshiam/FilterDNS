use std::sync::atomic::Ordering;
use std::sync::Arc;

use egui::{CornerRadius, RichText, ScrollArea, Stroke, Ui};
use egui_extras::{Column, TableBuilder};

use crate::model::dns_server::DnsServer;
use crate::proxy::server::ProxyStats;
use crate::ui::theme::Palette;
use crate::ui::widgets::{metric_card, status_dot};

pub enum ProxyAction {
    None,
    Start,
    Stop,
}

#[allow(clippy::too_many_arguments)]
pub fn show_proxy_view(
    ui: &mut Ui,
    servers: &[DnsServer],
    primary_id: &mut String,
    failover_id: &mut Option<String>,
    bind_addr: &mut String,
    apply_to_adapter: &mut bool,
    stats: &Arc<ProxyStats>,
    palette: &Palette,
) -> ProxyAction {
    let mut action = ProxyAction::None;
    let running = stats.running.load(Ordering::Relaxed);

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("Local Encrypted DNS Proxy")
                    .size(20.0)
                    .strong()
                    .color(palette.text),
            );
            ui.label(
                RichText::new(
                    "Forwards system UDP/TCP DNS queries over verified DoH/DoT with caching & safe rollback",
                )
                .size(12.0)
                .color(palette.text_muted),
            );
        });
    });

    ui.add_space(12.0);

    // Control Card
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, if running { palette.teal } else { palette.border }))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                status_dot(ui, if running { palette.teal } else { palette.text_subtle }, 5.0);
                ui.label(
                    RichText::new(if running {
                        format!(
                            "Proxy Running · {} (uptime {}s)",
                            stats.bind_addr.lock().map(|g| g.clone()).unwrap_or_default(),
                            stats.uptime_secs()
                        )
                    } else {
                        "Proxy Stopped".into()
                    })
                    .size(14.5)
                    .strong()
                    .color(palette.text),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if running {
                        let btn = egui::Button::new(
                            RichText::new("  Stop Proxy  ").strong().color(egui::Color32::WHITE),
                        )
                        .fill(palette.rose)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(7));
                        if ui.add(btn).clicked() {
                            action = ProxyAction::Stop;
                        }
                    } else {
                        let btn = egui::Button::new(
                            RichText::new("  Start Proxy  ").strong().color(egui::Color32::WHITE),
                        )
                        .fill(palette.teal)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(7));
                        if ui.add(btn).clicked() {
                            action = ProxyAction::Start;
                        }
                    }
                });
            });

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(10.0);

            let encrypted_servers: Vec<&DnsServer> =
                servers.iter().filter(|s| s.has_encrypted()).collect();
            let primary_label = encrypted_servers
                .iter()
                .find(|s| &s.id == primary_id)
                .map(|s| format!("{} ({})", s.name, s.primary_ip))
                .unwrap_or_else(|| "Select upstream...".into());
            let failover_label = failover_id
                .as_ref()
                .and_then(|id| encrypted_servers.iter().find(|s| &s.id == id))
                .map(|s| format!("{} ({})", s.name, s.primary_ip))
                .unwrap_or_else(|| "None".into());

            egui::Grid::new("proxy_cfg_grid")
                .num_columns(2)
                .spacing([16.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Primary Upstream").color(palette.text_muted));
                    ui.add_enabled_ui(!running, |ui| {
                        egui::ComboBox::from_id_salt("proxy_primary")
                            .selected_text(primary_label)
                            .width(260.0)
                            .show_ui(ui, |ui| {
                                for s in &encrypted_servers {
                                    let proto = match (&s.doh, &s.dot) {
                                        (Some(_), Some(_)) => "DoH + DoT",
                                        (Some(_), None) => "DoH",
                                        (None, Some(_)) => "DoT",
                                        _ => "",
                                    };
                                    let txt = format!("{} ({}) · {proto}", s.name, s.primary_ip);
                                    ui.selectable_value(primary_id, s.id.clone(), txt);
                                }
                            });
                    });
                    ui.end_row();

                    ui.label(RichText::new("Failover Upstream").color(palette.text_muted));
                    ui.add_enabled_ui(!running, |ui| {
                        egui::ComboBox::from_id_salt("proxy_failover")
                            .selected_text(failover_label)
                            .width(260.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(failover_id, None, "None");
                                for s in &encrypted_servers {
                                    let txt = format!("{} ({})", s.name, s.primary_ip);
                                    ui.selectable_value(failover_id, Some(s.id.clone()), txt);
                                }
                            });
                    });
                    ui.end_row();

                    ui.label(RichText::new("Local Bind Address").color(palette.text_muted));
                    ui.add_enabled_ui(!running, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(bind_addr)
                                .desired_width(180.0)
                                .font(egui::TextStyle::Monospace),
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("System Integration").color(palette.text_muted));
                    ui.add_enabled_ui(!running, |ui| {
                        ui.checkbox(
                            apply_to_adapter,
                            "Auto-set selected adapter DNS to 127.0.0.1 (restores previous DNS on stop/exit)",
                        );
                    });
                    ui.end_row();
                });

            if running {
                if let Ok(up) = stats.active_upstream.lock() {
                    if !up.is_empty() {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(format!("Active upstream: {up}"))
                                .monospace()
                                .size(11.0)
                                .color(palette.teal),
                        );
                    }
                }
            }
        });

    ui.add_space(12.0);

    // KPI Cards
    let total = stats.total_queries.load(Ordering::Relaxed);
    let hits = stats.cache_hits.load(Ordering::Relaxed);
    let errs = stats.errors.load(Ordering::Relaxed);
    let avg_ms = stats.avg_upstream_ms();
    let hit_pct = stats.cache_hit_ratio();

    ui.horizontal_wrapped(|ui| {
        metric_card(ui, "TOTAL QUERIES", &format!("{total}"), "UDP + TCP served", palette.text, palette);
        metric_card(ui, "CACHE HIT RATE", &format!("{hit_pct:.1}%"), &format!("{hits} served locally"), palette.emerald, palette);
        metric_card(ui, "AVG UPSTREAM RTT", &format!("{avg_ms:.0} ms"), "Encrypted forward", palette.teal, palette);
        metric_card(ui, "ERRORS", &format!("{errs}"), "Upstream failures", if errs > 0 { palette.rose } else { palette.text_muted }, palette);
    });

    ui.add_space(12.0);

    // Live Query Feed
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.label(
                RichText::new("RECENT QUERIES")
                    .size(11.0)
                    .strong()
                    .color(palette.text_muted),
            );
            ui.add_space(6.0);
            let logs = stats.recent_logs();
            if logs.is_empty() {
                ui.label(
                    RichText::new("No queries forwarded yet.")
                        .size(12.0)
                        .color(palette.text_subtle),
                );
            } else {
                ScrollArea::vertical()
                    .max_height(ui.available_height().max(180.0))
                    .show(ui, |ui| {
                        TableBuilder::new(ui)
                            .column(Column::exact(76.0))
                            .column(Column::remainder().at_least(160.0))
                            .column(Column::exact(54.0))
                            .column(Column::exact(76.0))
                            .column(Column::exact(70.0))
                            .column(Column::exact(110.0))
                            .header(24.0, |mut h| {
                                for lbl in ["TIME", "DOMAIN", "TYPE", "SOURCE", "RTT", "STATUS"] {
                                    h.col(|ui| {
                                        ui.label(RichText::new(lbl).size(10.5).strong().color(palette.text_muted));
                                    });
                                }
                            })
                            .body(|mut b| {
                                for entry in logs {
                                    b.row(24.0, |mut row| {
                                        row.col(|ui| {
                                            ui.label(RichText::new(&entry.timestamp_hms).monospace().size(11.0).color(palette.text_subtle));
                                        });
                                        row.col(|ui| {
                                            ui.label(RichText::new(&entry.domain).monospace().size(11.5).color(palette.text));
                                        });
                                        row.col(|ui| {
                                            let qt = match entry.qtype {
                                                1 => "A",
                                                28 => "AAAA",
                                                65 => "HTTPS",
                                                _ => "OTHER",
                                            };
                                            ui.label(RichText::new(qt).monospace().size(11.0).color(palette.text_muted));
                                        });
                                        row.col(|ui| {
                                            let c = if entry.source == "Cache" { palette.emerald } else { palette.teal };
                                            ui.label(RichText::new(&entry.source).size(11.0).color(c));
                                        });
                                        row.col(|ui| {
                                            ui.label(RichText::new(format!("{:.1}ms", entry.rtt_ms)).monospace().size(11.0).color(palette.text));
                                        });
                                        row.col(|ui| {
                                            let c = if entry.status == "OK" { palette.emerald } else { palette.rose };
                                            ui.label(RichText::new(&entry.status).size(11.0).color(c));
                                        });
                                    });
                                }
                            });
                    });
            }
        });

    action
}
