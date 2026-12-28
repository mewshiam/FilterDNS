#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use filterdns::net::probes::init_tls_provider;
use filterdns::ui::app::FilterDnsApp;

fn main() -> eframe::Result<()> {
    init_tls_provider();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to initialize Tokio runtime");
    let handle = rt.handle().clone();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("FilterDNS — Censorship-Bypass DNS Scanner & Proxy")
            .with_inner_size([1180.0, 740.0])
            .with_min_inner_size([920.0, 560.0]),
        ..Default::default()
    };

    eframe::run_native(
        "FilterDNS",
        options,
        Box::new(move |cc| Ok(Box::new(FilterDnsApp::new(cc, handle)))),
    )
}
