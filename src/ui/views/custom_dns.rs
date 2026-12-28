use egui::{CornerRadius, RichText, ScrollArea, Stroke, Ui};

use crate::model::dns_server::{DnsCategory, DnsServer, DohConfig, DotConfig};
use crate::ui::theme::Palette;

#[derive(Default)]
pub struct CustomDnsDraft {
    pub name: String,
    pub primary_ip: String,
    pub secondary_ip: String,
    pub category_anti_sanction: bool,
    pub doh_ip: String,
    pub doh_sni: String,
    pub doh_path: String,
    pub dot_sni: String,
    pub notes: String,
    pub error: Option<String>,
}

impl CustomDnsDraft {
    pub fn build_server(&mut self) -> Option<DnsServer> {
        let name = self.name.trim();
        let primary = self.primary_ip.trim();
        if name.is_empty() || primary.is_empty() {
            self.error = Some("Name and Primary IP are required.".into());
            return None;
        }
        if primary.parse::<std::net::IpAddr>().is_err() {
            self.error = Some(format!("Invalid Primary IP: {primary}"));
            return None;
        }
        let sec = self.secondary_ip.trim();
        let secondary_ip = if sec.is_empty() {
            None
        } else if sec.parse::<std::net::IpAddr>().is_err() {
            self.error = Some(format!("Invalid Secondary IP: {sec}"));
            return None;
        } else {
            Some(sec.to_string())
        };

        let doh = if !self.doh_sni.trim().is_empty() {
            let ip = if self.doh_ip.trim().is_empty() {
                primary.to_string()
            } else {
                self.doh_ip.trim().to_string()
            };
            let sni = self.doh_sni.trim().to_string();
            let path = if self.doh_path.trim().is_empty() {
                "/dns-query".into()
            } else {
                self.doh_path.trim().to_string()
            };
            let template_url = format!("https://{sni}{path}");
            Some(DohConfig {
                ip,
                sni,
                path,
                template_url,
                prefer_h2: true,
            })
        } else {
            None
        };

        let dot = if !self.dot_sni.trim().is_empty() {
            Some(DotConfig {
                ip: primary.to_string(),
                sni: self.dot_sni.trim().to_string(),
                port: 853,
            })
        } else {
            None
        };

        self.error = None;
        let id = format!(
            "custom-{}-{}",
            name.to_ascii_lowercase().replace(' ', "-"),
            primary.replace(['.', ':'], "-")
        );
        let server = DnsServer {
            id,
            name: name.to_string(),
            provider: "Custom Entry".into(),
            category: if self.category_anti_sanction {
                DnsCategory::AntiSanction
            } else {
                DnsCategory::Custom
            },
            primary_ip: primary.to_string(),
            secondary_ip,
            alt_port: None,
            doh,
            dot,
            notes: self.notes.trim().to_string(),
            is_custom: true,
        };
        *self = Self::default();
        Some(server)
    }
}

pub enum CustomDnsAction {
    None,
    Added(Box<DnsServer>),
    Deleted(String),
    ImportJson,
    ExportJson,
}

pub fn show_custom_dns_view(
    ui: &mut Ui,
    custom_servers: &[DnsServer],
    draft: &mut CustomDnsDraft,
    palette: &Palette,
) -> CustomDnsAction {
    let mut action = CustomDnsAction::None;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("Custom DNS Manager")
                    .size(20.0)
                    .strong()
                    .color(palette.text),
            );
            ui.label(
                RichText::new("Add private resolvers, custom DoH/DoT endpoints, or import/export JSON lists")
                    .size(12.0)
                    .color(palette.text_muted),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Export JSON").clicked() {
                action = CustomDnsAction::ExportJson;
            }
            if ui.button("Import JSON").clicked() {
                action = CustomDnsAction::ImportJson;
            }
        });
    });

    ui.add_space(12.0);

    // Add form
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.label(RichText::new("Add DNS Server").size(14.0).strong().color(palette.text));
            ui.add_space(8.0);
            egui::Grid::new("custom_dns_form")
                .num_columns(4)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Name *").color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(&mut draft.name).hint_text("My Resolver").desired_width(160.0));
                    ui.label(RichText::new("Primary IP *").color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(&mut draft.primary_ip).hint_text("1.1.1.1").desired_width(150.0));
                    ui.end_row();

                    ui.label(RichText::new("Secondary IP").color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(&mut draft.secondary_ip).hint_text("Optional").desired_width(160.0));
                    ui.label(RichText::new("DoT SNI").color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(&mut draft.dot_sni).hint_text("dns.example.com").desired_width(150.0));
                    ui.end_row();

                    ui.label(RichText::new("DoH SNI / Host").color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(&mut draft.doh_sni).hint_text("1.1.1.1 or host").desired_width(160.0));
                    ui.label(RichText::new("DoH Path").color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(&mut draft.doh_path).hint_text("/dns-query").desired_width(150.0));
                    ui.end_row();

                    ui.label(RichText::new("DoH Pinned IP").color(palette.text_muted));
                    ui.add(egui::TextEdit::singleline(&mut draft.doh_ip).hint_text("Defaults to Primary").desired_width(160.0));
                    ui.label(RichText::new("Category").color(palette.text_muted));
                    ui.checkbox(&mut draft.category_anti_sanction, "Anti-Sanction Smart DNS");
                    ui.end_row();
                });

            if let Some(err) = &draft.error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).size(11.5).color(palette.rose));
            }

            ui.add_space(10.0);
            let btn = egui::Button::new(
                RichText::new("  Add Server  ").strong().color(egui::Color32::WHITE),
            )
            .fill(palette.accent)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(7));
            if ui.add(btn).clicked() {
                if let Some(srv) = draft.build_server() {
                    action = CustomDnsAction::Added(Box::new(srv));
                }
            }
        });

    ui.add_space(12.0);

    // Existing custom entries
    egui::Frame::new()
        .fill(palette.surface)
        .stroke(Stroke::new(1.0_f32, palette.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!("CUSTOM SERVERS ({})", custom_servers.len()))
                    .size(11.0)
                    .strong()
                    .color(palette.text_muted),
            );
            ui.add_space(6.0);
            if custom_servers.is_empty() {
                ui.label(
                    RichText::new("No custom DNS servers added yet.")
                        .size(12.0)
                        .color(palette.text_subtle),
                );
            } else {
                ScrollArea::vertical().show(ui, |ui| {
                    for s in custom_servers {
                        egui::Frame::new()
                            .fill(palette.surface_alt)
                            .corner_radius(CornerRadius::same(7))
                            .inner_margin(egui::Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(RichText::new(&s.name).strong().color(palette.text));
                                        ui.label(
                                            RichText::new(s.display_ips())
                                                .monospace()
                                                .size(11.0)
                                                .color(palette.text_subtle),
                                        );
                                    });
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui
                                            .small_button(RichText::new("Delete").color(palette.rose))
                                            .clicked()
                                        {
                                            action = CustomDnsAction::Deleted(s.id.clone());
                                        }
                                        if let Some(doh) = &s.doh {
                                            ui.label(RichText::new(&doh.template_url).size(10.5).color(palette.teal));
                                        }
                                    });
                                });
                            });
                        ui.add_space(4.0);
                    }
                });
            }
        });

    action
}
