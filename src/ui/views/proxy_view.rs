use std::sync::atomic::Ordering;
use std::sync::Arc;

use egui::{vec2, CornerRadius, RichText, Stroke, Ui};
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

    ui.vertical(|ui| {
        ui.label(
            RichText::new("Local encrypted DNS proxy")
                .size(22.0)
                .strong()
                .color(palette.text),
        );
        ui.label(
            RichText::new(
                "Forward system UDP/TCP DNS queries over DoH or DoT with caching and automatic rollback",
            )
            .size(12.5)
            .color(palette.text_muted),
        );
    });

    ui.add_space(16.0);

    // Control Card
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(
            1.0_f32,
            if running {
                palette.teal.linear_multiply(0.6)
            } else {
                palette.border
            },
        ))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.allocate_ui_with_layout(
                vec2(ui.available_width(), 34.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                status_dot(
                    ui,
                    if running {
                        palette.teal
                    } else {
                        palette.text_subtle
                    },
                    4.5,
                );
                ui.label(
                    RichText::new(if running {
                        format!(
                            "Running on {} (uptime {}s)",
                            stats.bind_addr.lock().map(|g| g.clone()).unwrap_or_default(),
                            stats.uptime_secs()
                        )
                    } else {
                        "Proxy stopped".into()
                    })
                    .size(14.5)
                    .strong()
                    .color(palette.text),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if running {
                        let btn = egui::Button::new(
                            RichText::new("Stop proxy")
                                .size(12.5)
                                .strong()
                                .color(egui::Color32::WHITE),
                        )
                        .fill(palette.rose)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(8))
                        .min_size(vec2(104.0, 32.0));
                        if ui.add(btn).clicked() {
                            action = ProxyAction::Stop;
                        }
                    } else {
                        let btn = egui::Button::new(
                            RichText::new("Start proxy")
                                .size(12.5)
                                .strong()
                                .color(palette.primary_btn_fg),
                        )
                        .fill(palette.primary_btn_bg)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(8))
                        .min_size(vec2(104.0, 32.0));
                        if ui.add(btn).clicked() {
                            action = ProxyAction::Start;
                        }
                    }
                });
            });

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(12.0);

            let encrypted_servers: Vec<&DnsServer> =
                servers.iter().filter(|s| s.has_encrypted()).collect();
            let primary_label = encrypted_servers
                .iter()
                .find(|s| &s.id == primary_id)
                .map(|s| format!("{} ({})", s.name, s.primary_ip))
                .unwrap_or_else(|| "Select upstream".into());
            let failover_label = failover_id
                .as_ref()
                .and_then(|id| encrypted_servers.iter().find(|s| &s.id == id))
                .map(|s| format!("{} ({})", s.name, s.primary_ip))
                .unwrap_or_else(|| "None".into());

            egui::Grid::new("proxy_cfg_grid")
                .num_columns(2)
                .min_col_width(148.0)
                .spacing([20.0, 12.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Primary upstream").color(palette.text_muted));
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
                                    let txt = format!("{} ({}) — {proto}", s.name, s.primary_ip);
                                    ui.selectable_value(primary_id, s.id.clone(), txt);
                                }
                            });
                    });
                    ui.end_row();

                    ui.label(RichText::new("Failover upstream").color(palette.text_muted));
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

                    ui.label(RichText::new("Local bind address").color(palette.text_muted));
                    ui.add_enabled_ui(!running, |ui| {
                        ui.add_sized(
                            [260.0, 28.0],
                            egui::TextEdit::singleline(bind_addr).font(egui::TextStyle::Monospace),
                        );
                    });
                    ui.end_row();

                    ui.label(RichText::new("System integration").color(palette.text_muted));
                    ui.add_enabled_ui(!running, |ui| {
                        ui.checkbox(
                            apply_to_adapter,
                            "Set selected adapter DNS to 127.0.0.1 and restore on stop or exit",
                        );
                    });
                    ui.end_row();
                });

            if running {
                if let Ok(up) = stats.active_upstream.lock() {
                    if !up.is_empty() {
                        ui.add_space(10.0);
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

    // Full-width balanced 4-column KPI strip
    let total = stats.total_queries.load(Ordering::Relaxed);
    let hits = stats.cache_hits.load(Ordering::Relaxed);
    let errs = stats.errors.load(Ordering::Relaxed);
    let avg_ms = stats.avg_upstream_ms();
    let hit_pct = stats.cache_hit_ratio();

    ui.columns(4, |cols| {
        metric_card(
            &mut cols[0],
            "Total queries",
            &format!("{total}"),
            "UDP and TCP served",
            palette.text,
            palette,
        );
        metric_card(
            &mut cols[1],
            "Cache hit rate",
            &format!("{hit_pct:.1}%"),
            &format!("{hits} served locally"),
            palette.emerald,
            palette,
        );
        metric_card(
            &mut cols[2],
            "Avg upstream latency",
            &format!("{avg_ms:.0} ms"),
            "Encrypted forward",
            palette.teal,
            palette,
        );
        metric_card(
            &mut cols[3],
            "Errors",
            &format!("{errs}"),
            "Upstream failures",
            if errs > 0 {
                palette.rose
            } else {
                palette.text_muted
            },
            palette,
        );
    });

    ui.add_space(12.0);

    // Live query feed — NO outer ScrollArea wrapping TableBuilder
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("Recent queries")
                    .size(13.0)
                    .strong()
                    .color(palette.text),
            );
            ui.add_space(8.0);
            let logs = stats.recent_logs();
            if logs.is_empty() {
                ui.label(
                    RichText::new(
                        "No queries forwarded yet. Start the proxy to inspect live DNS requests.",
                    )
                    .size(12.0)
                    .color(palette.text_subtle),
                );
            } else {
                let avail_h = ui.available_height().max(180.0);
                TableBuilder::new(ui)
                    .striped(true)
                    .vscroll(true)
                    .auto_shrink([false, false])
                    .max_scroll_height(avail_h)
                    .column(Column::exact(80.0))
                    .column(Column::remainder().at_least(180.0))
                    .column(Column::exact(58.0))
                    .column(Column::exact(82.0))
                    .column(Column::exact(76.0))
                    .column(Column::exact(120.0))
                    .header(28.0, |mut h| {
                        for lbl in ["Time", "Domain", "Type", "Source", "Latency", "Status"] {
                            h.col(|ui| {
                                ui.label(
                                    RichText::new(lbl)
                                        .size(11.5)
                                        .color(palette.text_muted),
                                );
                            });
                        }
                    })
                    .body(|mut b| {
                        for entry in logs {
                            b.row(28.0, |mut row| {
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(&entry.timestamp_hms)
                                            .monospace()
                                            .size(11.0)
                                            .color(palette.text_subtle),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(&entry.domain)
                                            .monospace()
                                            .size(11.5)
                                            .color(palette.text),
                                    );
                                });
                                row.col(|ui| {
                                    let qt = match entry.qtype {
                                        1 => "A",
                                        28 => "AAAA",
                                        65 => "HTTPS",
                                        _ => "OTHER",
                                    };
                                    ui.label(
                                        RichText::new(qt)
                                            .monospace()
                                            .size(11.0)
                                            .color(palette.text_muted),
                                    );
                                });
                                row.col(|ui| {
                                    let c = if entry.source == "Cache" {
                                        palette.emerald
                                    } else {
                                        palette.teal
                                    };
                                    ui.label(RichText::new(&entry.source).size(11.5).color(c));
                                });
                                row.col(|ui| {
                                    ui.label(
                                        RichText::new(format!("{:.1} ms", entry.rtt_ms))
                                            .monospace()
                                            .size(11.0)
                                            .color(palette.text),
                                    );
                                });
                                row.col(|ui| {
                                    let c = if entry.status == "OK" {
                                        palette.emerald
                                    } else {
                                        palette.rose
                                    };
                                    ui.label(RichText::new(&entry.status).size(11.5).color(c));
                                });
                            });
                        }
                    });
            }
        });

    action
}
