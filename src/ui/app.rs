use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use egui::{vec2, CornerRadius, RichText, Stroke};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};

use crate::model::dns_server::{builtin_servers, DnsCategory, DnsServer};
use crate::model::sanction::{
    builtin_sanction_targets, SanctionScanEvent, SanctionServerResult, SanctionTarget,
};
use crate::model::scan::{
    BypassVerdict, RecommendedApply, ScanConfig, ScanEvent, ServerScanResult,
};
use crate::model::settings::{
    clear_rollback, load_config, load_rollback, save_config, save_rollback, AppConfig,
    RollbackState, ThemeMode,
};
use crate::net::sanction_scanner::run_sanction_scan;
use crate::net::scanner::run_scan;
use crate::proxy::server::{
    LiveUpstreamForwarder, LocalDnsProxy, ProxyHandle, ProxyStats, UpstreamForwarder,
    UpstreamTarget,
};
use crate::sys::{default_manager, NetworkAdapter, SystemDnsManager};
use crate::ui::theme::{apply_theme, configure_fonts, Palette};
use crate::ui::views::custom_dns::{show_custom_dns_view, CustomDnsAction, CustomDnsDraft};
use crate::ui::views::proxy_view::{show_proxy_view, ProxyAction};
use crate::ui::views::sanction_view::{
    show_sanction_inspector, show_sanction_view, SanctionAction, SanctionSortCol,
    SanctionSuiteFilter,
};
use crate::ui::views::scanner_view::{
    show_inspector_drawer, show_scanner_view, ScanFilter, ScannerAction, SortColumn,
};
use crate::ui::views::settings_view::show_settings_view;
use crate::ui::widgets::status_dot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Scanner,
    AntiSanction,
    Proxy,
    CustomDns,
    Settings,
}

enum ProxyCmdResult {
    Started(ProxyHandle),
    StartError(String),
    Stopped,
}

type SysInitResult = (bool, Result<Vec<NetworkAdapter>, String>);

pub struct FilterDnsApp {
    rt: Handle,
    sys: Box<dyn SystemDnsManager>,
    is_elevated: bool,
    sys_loading: bool,
    sys_init_rx: Option<mpsc::UnboundedReceiver<SysInitResult>>,
    config: AppConfig,
    palette: Palette,
    active_tab: NavTab,

    // System adapters
    adapters: Vec<NetworkAdapter>,
    selected_adapter: Option<String>,
    stale_rollback: Option<RollbackState>,
    active_proxy_rollback: Option<RollbackState>,

    // Server catalog & scan state
    builtin_servers: Vec<DnsServer>,
    results: HashMap<String, ServerScanResult>,
    scanning: bool,
    scan_completed: usize,
    scan_rx: Option<mpsc::UnboundedReceiver<ScanEvent>>,
    scan_cancel_tx: Option<watch::Sender<bool>>,
    filter: ScanFilter,
    search: String,
    sort_col: SortColumn,
    sort_asc: bool,
    selected_server_id: Option<String>,

    // Anti-sanction scanner state
    sanction_results: HashMap<String, SanctionServerResult>,
    sanction_scanning: bool,
    sanction_completed: usize,
    sanction_rx: Option<mpsc::UnboundedReceiver<SanctionScanEvent>>,
    sanction_cancel_tx: Option<watch::Sender<bool>>,
    sanction_suite_filter: SanctionSuiteFilter,
    sanction_sort_col: SanctionSortCol,
    sanction_sort_asc: bool,
    sanction_selected_server_id: Option<String>,
    sanction_custom_input: String,

    // Local Proxy state
    proxy_stats: Arc<ProxyStats>,
    proxy_handle: Option<ProxyHandle>,
    proxy_starting: bool,
    proxy_cmd_rx: Option<mpsc::UnboundedReceiver<ProxyCmdResult>>,
    proxy_primary_id: String,
    proxy_failover_id: Option<String>,

    // Custom DNS editor
    custom_draft: CustomDnsDraft,

    // Settings region editor buffers
    censored_text: String,
    sanction_text: String,
    sinkhole_text: String,
    block_sigs_text: String,

    // Status feedback toast
    status_msg: Option<(String, bool)>,
}

impl FilterDnsApp {
    pub fn new(cc: &eframe::CreationContext<'_>, rt: Handle) -> Self {
        let config = load_config();
        let palette = Palette::for_mode(config.theme);
        configure_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, config.theme);

        // Probe elevation and network adapters off the UI thread so the window opens immediately.
        let (sys_tx, sys_rx) = mpsc::unbounded_channel();
        let ctx_init = cc.egui_ctx.clone();
        rt.spawn_blocking(move || {
            let mgr = default_manager();
            let elevated = mgr.is_elevated();
            let adapters = mgr.list_adapters();
            let _ = sys_tx.send((elevated, adapters));
            ctx_init.request_repaint();
        });

        let stale_rollback = load_rollback();
        let active_region = config.active_region();

        Self {
            rt,
            sys: default_manager(),
            is_elevated: false,
            sys_loading: true,
            sys_init_rx: Some(sys_rx),
            censored_text: active_region.censored_domains.join(", "),
            sanction_text: active_region.sanction_domains.join(", "),
            sinkhole_text: active_region.sinkhole_prefixes.join(", "),
            block_sigs_text: active_region.http_block_signatures.join(", "),
            config,
            palette,
            active_tab: NavTab::Scanner,
            adapters: Vec::new(),
            selected_adapter: None,
            stale_rollback,
            active_proxy_rollback: None,
            builtin_servers: builtin_servers(),
            results: HashMap::new(),
            scanning: false,
            scan_completed: 0,
            scan_rx: None,
            scan_cancel_tx: None,
            filter: ScanFilter::All,
            search: String::new(),
            sort_col: SortColumn::Score,
            sort_asc: false,
            selected_server_id: None,
            sanction_results: HashMap::new(),
            sanction_scanning: false,
            sanction_completed: 0,
            sanction_rx: None,
            sanction_cancel_tx: None,
            sanction_suite_filter: SanctionSuiteFilter::All,
            sanction_sort_col: SanctionSortCol::Coverage,
            sanction_sort_asc: false,
            sanction_selected_server_id: None,
            sanction_custom_input: String::new(),
            proxy_stats: Arc::new(ProxyStats::new()),
            proxy_handle: None,
            proxy_starting: false,
            proxy_cmd_rx: None,
            proxy_primary_id: "cloudflare".into(),
            proxy_failover_id: Some("quad9".into()),
            custom_draft: CustomDnsDraft::default(),
            status_msg: None,
        }
    }

    fn all_servers(&self) -> Vec<DnsServer> {
        let mut all = self.builtin_servers.clone();
        all.extend(self.config.custom_servers.iter().cloned());
        all
    }

    fn find_server(&self, id: &str) -> Option<DnsServer> {
        self.builtin_servers
            .iter()
            .chain(self.config.custom_servers.iter())
            .find(|s| s.id == id)
            .cloned()
    }

    fn sync_region_text_buffers(&mut self) {
        let r = self.config.active_region();
        self.censored_text = r.censored_domains.join(", ");
        self.sanction_text = r.sanction_domains.join(", ");
        self.sinkhole_text = r.sinkhole_prefixes.join(", ");
        self.block_sigs_text = r.http_block_signatures.join(", ");
    }

    fn set_status(&mut self, msg: impl Into<String>, is_err: bool) {
        self.status_msg = Some((msg.into(), is_err));
    }

    fn refresh_adapters_async(&mut self, ctx: &egui::Context) {
        let (sys_tx, sys_rx) = mpsc::unbounded_channel();
        self.sys_loading = true;
        self.sys_init_rx = Some(sys_rx);
        let ctx_c = ctx.clone();
        self.rt.spawn_blocking(move || {
            let mgr = default_manager();
            let elevated = mgr.is_elevated();
            let adapters = mgr.list_adapters();
            let _ = sys_tx.send((elevated, adapters));
            ctx_c.request_repaint();
        });
    }

    fn current_adapter(&self) -> Option<&NetworkAdapter> {
        let name = self.selected_adapter.as_deref()?;
        self.adapters.iter().find(|a| a.name == name)
    }

    fn start_scan(&mut self) {
        let servers = self.all_servers();
        let region = self.config.active_region();
        let test_sanction = !region.sanction_domains.is_empty();
        let cfg = ScanConfig {
            region,
            timeout_ms: self.config.scan_timeout_ms,
            concurrency: self.config.scan_concurrency,
            enable_e2e_verify: self.config.enable_e2e_verify,
            test_sanction_domains: test_sanction,
        };

        self.results.clear();
        for s in &servers {
            self.results
                .insert(s.id.clone(), ServerScanResult::pending(s.id.clone()));
        }

        let (tx, rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.scan_rx = Some(rx);
        self.scan_cancel_tx = Some(cancel_tx);
        self.scanning = true;
        self.scan_completed = 0;
        self.set_status(format!("Scanning {} resolvers", servers.len()), false);

        self.rt.spawn(run_scan(servers, cfg, tx, cancel_rx));
    }

    fn cancel_scan(&mut self) {
        if let Some(tx) = self.scan_cancel_tx.take() {
            let _ = tx.send(true);
        }
        self.scanning = false;
        self.set_status("Scan cancelled", false);
    }

    fn sanction_servers(&self) -> Vec<DnsServer> {
        let mut out: Vec<DnsServer> = self
            .builtin_servers
            .iter()
            .filter(|s| s.category == DnsCategory::AntiSanction)
            .cloned()
            .collect();
        if self.config.sanction_include_custom_dns {
            out.extend(self.config.custom_servers.iter().cloned());
        }
        out
    }

    fn active_sanction_targets(&self) -> Vec<SanctionTarget> {
        let mut all = builtin_sanction_targets();
        for dom in &self.config.custom_sanction_domains {
            if let Some(t) = SanctionTarget::custom_from_domain(dom) {
                all.push(t);
            }
        }
        all.into_iter()
            .filter(|t| self.sanction_suite_filter.matches_category(t.category))
            .collect()
    }

    fn start_sanction_scan(&mut self, ctx: &egui::Context) {
        let servers = self.sanction_servers();
        let targets = self.active_sanction_targets();
        if servers.is_empty() {
            self.set_status("No anti-sanction resolvers available", true);
            return;
        }
        if targets.is_empty() {
            self.set_status("No target sites match the selected suite filter", true);
            return;
        }

        self.sanction_results.clear();
        for s in &servers {
            self.sanction_results
                .insert(s.id.clone(), SanctionServerResult::pending(s.id.clone()));
        }

        let (tx, rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        self.sanction_rx = Some(rx);
        self.sanction_cancel_tx = Some(cancel_tx);
        self.sanction_scanning = true;
        self.sanction_completed = 0;
        self.set_status(
            format!(
                "Testing {} resolvers across {} sanctioned site(s)",
                servers.len(),
                targets.len()
            ),
            false,
        );

        let timeout_ms = self.config.scan_timeout_ms;
        let concurrency = self.config.scan_concurrency.clamp(1, 6);
        let ctx_c = ctx.clone();
        self.rt.spawn(async move {
            run_sanction_scan(servers, targets, timeout_ms, concurrency, tx, cancel_rx).await;
            ctx_c.request_repaint();
        });
    }

    fn cancel_sanction_scan(&mut self) {
        if let Some(tx) = self.sanction_cancel_tx.take() {
            let _ = tx.send(true);
        }
        self.sanction_scanning = false;
        self.set_status("Anti-sanction scan cancelled", false);
    }

    fn apply_best_sanction(&mut self, ctx: &egui::Context) {
        let best = self
            .sanction_results
            .values()
            .filter(|r| !r.pending && r.unblocked_count > 0)
            .max_by(|a, b| {
                a.unblocked_count.cmp(&b.unblocked_count).then_with(|| {
                    a.avg_rtt_ms
                        .unwrap_or(99999.0)
                        .total_cmp(&b.avg_rtt_ms.unwrap_or(99999.0))
                        .reverse()
                })
            })
            .cloned();

        let Some(best) = best else {
            self.set_status("Run Test all first to find the best anti-sanction DNS", true);
            return;
        };

        if let Some(srv) = self.find_server(&best.server_id) {
            if srv.doh.is_some() {
                self.apply_server_doh(ctx, &srv.id);
            } else {
                self.apply_server_plain(ctx, &srv.id);
            }
        }
    }

    fn poll_async(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &mut self.sys_init_rx {
            if let Ok((elevated, adapters_res)) = rx.try_recv() {
                self.is_elevated = elevated;
                self.sys_loading = false;
                self.sys_init_rx = None;
                match adapters_res {
                    Ok(list) => {
                        if self.selected_adapter.is_none()
                            || !list
                                .iter()
                                .any(|a| Some(&a.name) == self.selected_adapter.as_ref())
                        {
                            self.selected_adapter = list
                                .iter()
                                .find(|a| a.status.eq_ignore_ascii_case("Up"))
                                .or_else(|| list.first())
                                .map(|a| a.name.clone());
                        }
                        self.adapters = list;
                    }
                    Err(e) => {
                        self.set_status(format!("Adapter load failed: {e}"), true);
                    }
                }
            } else {
                ctx.request_repaint_after(Duration::from_millis(80));
            }
        }

        if let Some(rx) = &mut self.scan_rx {
            let mut finished = false;
            while let Ok(evt) = rx.try_recv() {
                match evt {
                    ScanEvent::ServerStarted(_) => {}
                    ScanEvent::ServerFinished(res) => {
                        self.scan_completed += 1;
                        self.results.insert(res.server_id.clone(), res);
                    }
                    ScanEvent::AllFinished => {
                        finished = true;
                    }
                }
            }
            if finished {
                self.scanning = false;
                self.scan_rx = None;
                self.scan_cancel_tx = None;
                let bypass = self
                    .results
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
                self.set_status(
                    format!("Scan complete — {bypass} working bypass resolver(s) found"),
                    false,
                );
            } else {
                ctx.request_repaint_after(Duration::from_millis(80));
            }
        }

        if let Some(rx) = &mut self.sanction_rx {
            let mut finished = false;
            while let Ok(evt) = rx.try_recv() {
                match evt {
                    SanctionScanEvent::ServerFinished(res) => {
                        self.sanction_completed += 1;
                        self.sanction_results.insert(res.server_id.clone(), res);
                    }
                    SanctionScanEvent::AllFinished => {
                        finished = true;
                    }
                }
            }
            if finished {
                self.sanction_scanning = false;
                self.sanction_rx = None;
                self.sanction_cancel_tx = None;
                let working = self
                    .sanction_results
                    .values()
                    .filter(|r| !r.pending && r.unblocked_count > 0)
                    .count();
                self.set_status(
                    format!("Anti-sanction test complete — {working} resolver(s) unblocked sites"),
                    false,
                );
            } else {
                ctx.request_repaint_after(Duration::from_millis(80));
            }
        }

        if let Some(rx) = &mut self.proxy_cmd_rx {
            if let Ok(res) = rx.try_recv() {
                self.proxy_starting = false;
                self.proxy_cmd_rx = None;
                match res {
                    ProxyCmdResult::Started(handle) => {
                        let addr = handle.local_addr;
                        self.proxy_handle = Some(handle);
                        if self.config.proxy_apply_to_adapter && addr.port() == 53 {
                            if let Some(adapter) = self.current_adapter().cloned() {
                                let rb = RollbackState {
                                    adapter_name: adapter.name.clone(),
                                    was_dhcp: adapter.is_dhcp,
                                    previous_servers: adapter.dns_servers.clone(),
                                };
                                match self.sys.apply_plain_dns(&adapter.name, "127.0.0.1", None) {
                                    Ok(()) => {
                                        let _ = save_rollback(&rb);
                                        self.active_proxy_rollback = Some(rb);
                                        self.refresh_adapters_async(ctx);
                                        self.set_status(
                                            format!(
                                                "Local proxy active on {addr} and applied to {}",
                                                adapter.name
                                            ),
                                            false,
                                        );
                                    }
                                    Err(e) => {
                                        self.set_status(
                                            format!(
                                                "Proxy listening on {addr}, adapter apply failed: {e}"
                                            ),
                                            true,
                                        );
                                    }
                                }
                            }
                        } else {
                            self.set_status(format!("Local proxy listening on {addr}"), false);
                        }
                    }
                    ProxyCmdResult::StartError(e) => {
                        self.set_status(format!("Proxy start failed: {e}"), true);
                    }
                    ProxyCmdResult::Stopped => {
                        self.restore_proxy_rollback(ctx);
                        self.set_status("Local proxy stopped", false);
                    }
                }
            }
        }

        if self.proxy_stats.running.load(Ordering::Relaxed) || self.proxy_starting {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    fn apply_server_plain(&mut self, ctx: &egui::Context, server_id: &str) {
        let Some(adapter) = self.selected_adapter.clone() else {
            self.set_status("No network adapter selected", true);
            return;
        };
        let Some(srv) = self.find_server(server_id) else {
            return;
        };
        match self
            .sys
            .apply_plain_dns(&adapter, &srv.primary_ip, srv.secondary_ip.as_deref())
        {
            Ok(()) => {
                self.refresh_adapters_async(ctx);
                self.set_status(
                    format!("Applied {} ({}) to {adapter}", srv.name, srv.primary_ip),
                    false,
                );
            }
            Err(e) => self.set_status(e, true),
        }
    }

    fn apply_server_doh(&mut self, ctx: &egui::Context, server_id: &str) {
        let Some(adapter) = self.selected_adapter.clone() else {
            self.set_status("No network adapter selected", true);
            return;
        };
        let Some(srv) = self.find_server(server_id) else {
            return;
        };
        let Some(doh) = &srv.doh else {
            self.apply_server_plain(ctx, server_id);
            return;
        };
        match self.sys.apply_doh_dns(
            &adapter,
            &srv.primary_ip,
            &doh.template_url,
            srv.secondary_ip.as_deref(),
        ) {
            Ok(()) => {
                self.refresh_adapters_async(ctx);
                self.set_status(
                    format!(
                        "Applied Win11 DoH {} ({}) to {adapter}",
                        srv.name, doh.template_url
                    ),
                    false,
                );
            }
            Err(e) => self.set_status(e, true),
        }
    }

    fn apply_best(&mut self, ctx: &egui::Context) {
        let best = self
            .results
            .values()
            .filter(|r| {
                matches!(
                    r.verdict,
                    BypassVerdict::FullBypass
                        | BypassVerdict::SmartDnsBypass
                        | BypassVerdict::EncryptedOnlyBypass
                )
            })
            .max_by_key(|r| (r.verdict.rank(), r.score))
            .cloned();

        let Some(best) = best else {
            self.set_status("Run a scan first to find the best bypass resolver", true);
            return;
        };

        match best.recommended {
            RecommendedApply::LocalProxy => self.start_proxy_with(&best.server_id),
            RecommendedApply::Win11DoH => self.apply_server_doh(ctx, &best.server_id),
            _ => self.apply_server_plain(ctx, &best.server_id),
        }
    }

    fn target_from_server(server: &DnsServer) -> Option<UpstreamTarget> {
        if let Some(doh) = &server.doh {
            Some(UpstreamTarget::DoH(doh.clone()))
        } else {
            server
                .dot
                .as_ref()
                .map(|dot| UpstreamTarget::DoT(dot.clone()))
        }
    }

    fn start_proxy_with(&mut self, server_id: &str) {
        self.proxy_primary_id = server_id.to_string();
        self.active_tab = NavTab::Proxy;
        self.start_proxy();
    }

    fn start_proxy(&mut self) {
        if self.proxy_handle.is_some() || self.proxy_starting {
            return;
        }
        let bind: SocketAddr = match self.config.proxy_bind_addr.trim().parse() {
            Ok(a) => a,
            Err(e) => {
                self.set_status(format!("Invalid bind address: {e}"), true);
                return;
            }
        };
        let Some(primary_srv) = self.find_server(&self.proxy_primary_id) else {
            self.set_status("Selected primary upstream not found", true);
            return;
        };
        let Some(primary_target) = Self::target_from_server(&primary_srv) else {
            self.set_status("Primary upstream has no DoH/DoT config", true);
            return;
        };
        let failover_target = self
            .proxy_failover_id
            .as_deref()
            .and_then(|id| self.find_server(id))
            .and_then(|s| Self::target_from_server(&s));

        let forwarder: Arc<dyn UpstreamForwarder> = Arc::new(LiveUpstreamForwarder::new(
            primary_target,
            failover_target,
            Duration::from_millis(self.config.scan_timeout_ms.max(2500)),
        ));
        let stats = self.proxy_stats.clone();
        let (tx, rx) = mpsc::unbounded_channel();
        self.proxy_cmd_rx = Some(rx);
        self.proxy_starting = true;
        self.rt.spawn(async move {
            match LocalDnsProxy::start(bind, forwarder, stats).await {
                Ok(handle) => {
                    let _ = tx.send(ProxyCmdResult::Started(handle));
                }
                Err(e) => {
                    let _ = tx.send(ProxyCmdResult::StartError(e));
                }
            }
        });
    }

    fn stop_proxy(&mut self) {
        let Some(handle) = self.proxy_handle.take() else {
            return;
        };
        let (tx, rx) = mpsc::unbounded_channel();
        self.proxy_cmd_rx = Some(rx);
        self.rt.spawn(async move {
            handle.stop().await;
            let _ = tx.send(ProxyCmdResult::Stopped);
        });
    }

    fn restore_rollback_state(&mut self, ctx: Option<&egui::Context>, rb: &RollbackState) {
        let res = if rb.was_dhcp || rb.previous_servers.is_empty() {
            self.sys.restore_dhcp(&rb.adapter_name)
        } else {
            let primary = rb.previous_servers[0].as_str();
            let secondary = rb.previous_servers.get(1).map(String::as_str);
            self.sys
                .apply_plain_dns(&rb.adapter_name, primary, secondary)
        };
        match res {
            Ok(()) => {
                clear_rollback();
                if let Some(c) = ctx {
                    self.refresh_adapters_async(c);
                }
                self.set_status(
                    format!("Restored previous DNS on {}", rb.adapter_name),
                    false,
                );
            }
            Err(e) => self.set_status(format!("Rollback failed: {e}"), true),
        }
    }

    fn restore_proxy_rollback(&mut self, ctx: &egui::Context) {
        if let Some(rb) = self.active_proxy_rollback.take() {
            self.restore_rollback_state(Some(ctx), &rb);
        }
    }

    fn toggle_theme(&mut self, ctx: &egui::Context) {
        self.config.theme = match self.config.theme {
            ThemeMode::Dark => ThemeMode::Light,
            ThemeMode::Light => ThemeMode::Dark,
        };
        self.palette = Palette::for_mode(self.config.theme);
        apply_theme(ctx, self.config.theme);
        let _ = save_config(&self.config);
    }

    fn draw_top_bar(&mut self, ctx: &egui::Context) {
        let p = self.palette;
        egui::TopBottomPanel::top("top_bar")
            .exact_height(56.0)
            .frame(
                egui::Frame::new()
                    .fill(p.chrome)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(egui::Margin::symmetric(20, 0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    // Brand wordmark with quiet live-status mark
                    status_dot(ui, p.accent, 4.5);
                    ui.label(
                        RichText::new("FilterDNS")
                            .size(15.5)
                            .strong()
                            .color(p.text),
                    );
                    ui.label(
                        RichText::new("0.1")
                            .monospace()
                            .size(11.0)
                            .color(p.text_subtle),
                    );

                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(6.0);

                    // Adapter selector
                    let selected_label = if self.sys_loading && self.adapters.is_empty() {
                        "Loading adapters…".into()
                    } else {
                        self.selected_adapter
                            .clone()
                            .unwrap_or_else(|| "No adapters".into())
                    };
                    egui::ComboBox::from_id_salt("adapter_combo")
                        .selected_text(selected_label)
                        .width(156.0)
                        .show_ui(ui, |ui| {
                            for ad in &self.adapters {
                                let label = format!("{} ({})", ad.name, ad.status);
                                ui.selectable_value(
                                    &mut self.selected_adapter,
                                    Some(ad.name.clone()),
                                    label,
                                );
                            }
                        });

                    if ui
                        .add(
                            egui::Button::new(RichText::new("Refresh").size(12.0))
                                .min_size(vec2(64.0, 28.0)),
                        )
                        .clicked()
                    {
                        self.refresh_adapters_async(ctx);
                    }

                    // Truncated current DNS readout so long lists never overlap right controls
                    if let Some(ad) = self.current_adapter() {
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(
                                RichText::new(ad.display_dns())
                                    .monospace()
                                    .size(11.5)
                                    .color(p.text_muted),
                            )
                            .truncate(),
                        );
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let theme_label = if self.config.theme == ThemeMode::Dark {
                            "Light"
                        } else {
                            "Dark"
                        };
                        if ui
                            .add(
                                egui::Button::new(RichText::new(theme_label).size(12.0))
                                    .min_size(vec2(52.0, 28.0)),
                            )
                            .clicked()
                        {
                            self.toggle_theme(ctx);
                        }

                        if ui
                            .add(
                                egui::Button::new(RichText::new("Restore DHCP").size(12.0))
                                    .min_size(vec2(96.0, 28.0)),
                            )
                            .clicked()
                        {
                            if let Some(ad) = self.selected_adapter.clone() {
                                match self.sys.restore_dhcp(&ad) {
                                    Ok(()) => {
                                        clear_rollback();
                                        self.refresh_adapters_async(ctx);
                                        self.set_status(format!("Restored DHCP on {ad}"), false);
                                    }
                                    Err(e) => self.set_status(e, true),
                                }
                            }
                        }

                        if ui
                            .add(
                                egui::Button::new(RichText::new("Flush DNS").size(12.0))
                                    .min_size(vec2(78.0, 28.0)),
                            )
                            .clicked()
                        {
                            match self.sys.flush_dns_cache() {
                                Ok(()) => self.set_status("DNS cache flushed", false),
                                Err(e) => self.set_status(e, true),
                            }
                        }

                        if self.is_elevated {
                            egui::Frame::new()
                                .fill(p.emerald_soft)
                                .stroke(Stroke::new(1.0_f32, p.emerald.linear_multiply(0.28)))
                                .corner_radius(CornerRadius::same(12))
                                .inner_margin(egui::Margin::symmetric(10, 4))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        status_dot(ui, p.emerald, 3.0);
                                        ui.label(
                                            RichText::new("Admin")
                                                .size(11.5)
                                                .color(p.emerald),
                                        );
                                    });
                                });
                        } else {
                            let btn = egui::Button::new(
                                RichText::new("Run as admin").size(11.5).color(p.amber),
                            )
                            .fill(p.amber_soft)
                            .stroke(Stroke::new(1.0_f32, p.amber.linear_multiply(0.32)))
                            .corner_radius(CornerRadius::same(12))
                            .min_size(vec2(96.0, 28.0));
                            if ui
                                .add(btn)
                                .on_hover_text(
                                    "Relaunch elevated to change Windows DNS or bind port 53",
                                )
                                .clicked()
                            {
                                if let Err(e) = self.sys.relaunch_elevated() {
                                    self.set_status(e, true);
                                }
                            }
                        }
                    });
                });
            });
    }

    fn draw_nav_rail(&mut self, ctx: &egui::Context) {
        let p = self.palette;
        let proxy_running = self.proxy_stats.running.load(Ordering::Relaxed);

        egui::SidePanel::left("nav_rail")
            .exact_width(216.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(p.chrome)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .inner_margin(egui::Margin::symmetric(12, 16)),
            )
            .show(ctx, |ui| {
                ui.label(
                    RichText::new("Workspace")
                        .size(11.5)
                        .color(p.text_subtle),
                );
                ui.add_space(4.0);

                let items = [
                    (NavTab::Scanner, "Scanner"),
                    (NavTab::AntiSanction, "Anti-sanction"),
                    (NavTab::Proxy, "Local proxy"),
                    (NavTab::CustomDns, "Custom DNS"),
                    (NavTab::Settings, "Settings"),
                ];

                for (tab, label) in items {
                    let active = self.active_tab == tab;
                    let fill = if active {
                        p.raised
                    } else {
                        egui::Color32::TRANSPARENT
                    };
                    let stroke = if active {
                        Stroke::new(1.0_f32, p.border)
                    } else {
                        Stroke::NONE
                    };
                    let text_col = if active { p.text } else { p.text_muted };

                    let (rect, resp) = ui.allocate_exact_size(
                        vec2(ui.available_width(), 36.0),
                        egui::Sense::click(),
                    );
                    if ui.is_rect_visible(rect) {
                        let bg = if !active && resp.hovered() {
                            p.surface_alt
                        } else {
                            fill
                        };
                        let painter = ui.painter();
                        painter.rect_filled(rect, CornerRadius::same(8), bg);
                        if stroke != Stroke::NONE {
                            painter.rect_stroke(
                                rect,
                                CornerRadius::same(8),
                                stroke,
                                egui::StrokeKind::Inside,
                            );
                        }
                        if active {
                            let bar = egui::Rect::from_min_size(
                                rect.left_center() + vec2(4.0, -7.0),
                                vec2(3.0, 14.0),
                            );
                            painter.rect_filled(bar, CornerRadius::same(2), p.accent);
                        }
                        let text_x = rect.left() + 16.0;
                        painter.text(
                            egui::pos2(text_x, rect.center().y),
                            egui::Align2::LEFT_CENTER,
                            label,
                            egui::FontId::proportional(13.5),
                            text_col,
                        );
                        if tab == NavTab::Proxy && proxy_running {
                            painter.circle_filled(
                                rect.right_center() + vec2(-14.0, 0.0),
                                3.5,
                                p.teal,
                            );
                        }
                    }
                    if resp.clicked() {
                        self.active_tab = tab;
                    }
                    ui.add_space(2.0);
                }

                // Bottom-pinned status card using explicit spacer in normal top_down layout
                let card_h = if proxy_running { 104.0 } else { 88.0 };
                let gap = (ui.available_height() - card_h).max(12.0);
                ui.add_space(gap);
                egui::Frame::new()
                    .fill(p.surface)
                    .stroke(Stroke::new(1.0_f32, p.border))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if proxy_running {
                            ui.horizontal(|ui| {
                                status_dot(ui, p.teal, 3.5);
                                ui.label(
                                    RichText::new("Proxy active")
                                        .size(12.0)
                                        .strong()
                                        .color(p.teal),
                                );
                            });
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(format!(
                                    "{} queries served",
                                    self.proxy_stats.total_queries.load(Ordering::Relaxed)
                                ))
                                .monospace()
                                .size(11.0)
                                .color(p.text_muted),
                            );
                            ui.add_space(6.0);
                            if ui
                                .add(
                                    egui::Button::new(RichText::new("Stop proxy").size(11.5))
                                        .min_size(vec2(ui.available_width(), 26.0)),
                                )
                                .clicked()
                            {
                                self.stop_proxy();
                            }
                        } else {
                            ui.label(
                                RichText::new("Active region")
                                    .size(11.0)
                                    .color(p.text_subtle),
                            );
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(self.config.selected_region_id.label())
                                    .size(13.5)
                                    .strong()
                                    .color(p.text),
                            );
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(format!(
                                    "{} resolvers loaded",
                                    self.all_servers().len()
                                ))
                                .monospace()
                                .size(11.0)
                                .color(p.text_muted),
                            );
                        }
                    });
            });
    }
}

impl eframe::App for FilterDnsApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_async(ctx);
        let p = self.palette;

        self.draw_top_bar(ctx);
        self.draw_nav_rail(ctx);

        // Crash-recovery banner if stale rollback.json exists
        if let Some(rb) = self.stale_rollback.clone() {
            egui::TopBottomPanel::top("rollback_banner")
                .frame(
                    egui::Frame::new()
                        .fill(p.amber_soft)
                        .stroke(Stroke::new(1.0_f32, p.amber.linear_multiply(0.35)))
                        .inner_margin(egui::Margin::symmetric(20, 8)),
                )
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Previous session left DNS rollback state for '{}'. Restore previous DNS?",
                                rb.adapter_name
                            ))
                            .size(12.0)
                            .color(p.amber),
                        );
                        if ui.small_button("Restore now").clicked() {
                            self.restore_rollback_state(Some(ctx), &rb);
                            self.stale_rollback = None;
                        }
                        if ui.small_button("Dismiss").clicked() {
                            clear_rollback();
                            self.stale_rollback = None;
                        }
                    });
                });
        }

        // Bottom status bar
        if let Some((msg, is_err)) = &self.status_msg {
            let fg = if *is_err { p.rose } else { p.text_muted };
            egui::TopBottomPanel::bottom("status_bar")
                .exact_height(30.0)
                .frame(
                    egui::Frame::new()
                        .fill(p.chrome)
                        .stroke(Stroke::new(1.0_f32, p.border))
                        .inner_margin(egui::Margin::symmetric(20, 0)),
                )
                .show(ctx, |ui| {
                    ui.horizontal_centered(|ui| {
                        ui.label(RichText::new(msg).size(11.5).color(fg));
                    });
                });
        }

        // Right Inspector Drawer (Scanner or Anti-sanction)
        if self.active_tab == NavTab::Scanner {
            if let Some(sel_id) = self.selected_server_id.clone() {
                if let Some(srv) = self.find_server(&sel_id) {
                    let res = self.results.get(&sel_id);
                    let mut close_drawer = false;
                    let mut insp_action = ScannerAction::None;
                    egui::SidePanel::right("inspector_drawer")
                        .default_width(340.0)
                        .min_width(280.0)
                        .frame(
                            egui::Frame::new()
                                .fill(p.surface)
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .inner_margin(egui::Margin::same(16)),
                        )
                        .show(ctx, |ui| {
                            let (a, c) = show_inspector_drawer(ui, &srv, res, &p);
                            insp_action = a;
                            close_drawer = c;
                        });
                    if close_drawer {
                        self.selected_server_id = None;
                    }
                    self.handle_scanner_action(ctx, insp_action);
                }
            }
        } else if self.active_tab == NavTab::AntiSanction {
            if let Some(sel_id) = self.sanction_selected_server_id.clone() {
                if let Some(srv) = self.find_server(&sel_id) {
                    let res = self.sanction_results.get(&sel_id);
                    let mut close_drawer = false;
                    let mut s_action = SanctionAction::None;
                    egui::SidePanel::right("sanction_inspector_drawer")
                        .default_width(350.0)
                        .min_width(280.0)
                        .frame(
                            egui::Frame::new()
                                .fill(p.surface)
                                .stroke(Stroke::new(1.0_f32, p.border))
                                .inner_margin(egui::Margin::same(16)),
                        )
                        .show(ctx, |ui| {
                            let (a, c) = show_sanction_inspector(ui, &srv, res, &p);
                            s_action = a;
                            close_drawer = c;
                        });
                    if close_drawer {
                        self.sanction_selected_server_id = None;
                    }
                    self.handle_sanction_action(ctx, s_action);
                }
            }
        }

        // Main Central Panel
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::same(24)))
            .show(ctx, |ui| match self.active_tab {
                NavTab::Scanner => {
                    let servers = self.all_servers();
                    let action = show_scanner_view(
                        ui,
                        &servers,
                        &self.results,
                        self.scanning,
                        self.scan_completed,
                        self.config.selected_region_id,
                        &mut self.filter,
                        &mut self.search,
                        &mut self.sort_col,
                        &mut self.sort_asc,
                        &self.selected_server_id,
                        &p,
                    );
                    self.handle_scanner_action(ctx, action);
                }
                NavTab::AntiSanction => {
                    let servers = self.sanction_servers();
                    let target_count = self.active_sanction_targets().len();
                    let action = show_sanction_view(
                        ui,
                        &servers,
                        &self.sanction_results,
                        self.sanction_scanning,
                        self.sanction_completed,
                        &mut self.sanction_suite_filter,
                        &mut self.sanction_sort_col,
                        &mut self.sanction_sort_asc,
                        &self.sanction_selected_server_id,
                        self.config.sanction_include_custom_dns,
                        &self.config.custom_sanction_domains,
                        &mut self.sanction_custom_input,
                        target_count,
                        &p,
                    );
                    self.handle_sanction_action(ctx, action);
                }
                NavTab::Proxy => {
                    let servers = self.all_servers();
                    let action = show_proxy_view(
                        ui,
                        &servers,
                        &mut self.proxy_primary_id,
                        &mut self.proxy_failover_id,
                        &mut self.config.proxy_bind_addr,
                        &mut self.config.proxy_apply_to_adapter,
                        &self.proxy_stats,
                        &p,
                    );
                    match action {
                        ProxyAction::Start => self.start_proxy(),
                        ProxyAction::Stop => self.stop_proxy(),
                        ProxyAction::None => {}
                    }
                }
                NavTab::CustomDns => {
                    let action = show_custom_dns_view(
                        ui,
                        &self.config.custom_servers,
                        &mut self.custom_draft,
                        &p,
                    );
                    self.handle_custom_dns_action(action);
                }
                NavTab::Settings => {
                    let out = show_settings_view(
                        ui,
                        &mut self.config,
                        &mut self.censored_text,
                        &mut self.sanction_text,
                        &mut self.sinkhole_text,
                        &mut self.block_sigs_text,
                        &p,
                    );
                    if let Some(rid) = out.region_changed {
                        self.config.selected_region_id = rid;
                        self.sync_region_text_buffers();
                    }
                    if out.theme_changed {
                        self.palette = Palette::for_mode(self.config.theme);
                        apply_theme(ctx, self.config.theme);
                    }
                    if out.config_dirty {
                        let _ = save_config(&self.config);
                        self.set_status("Settings saved", false);
                    }
                }
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(handle) = self.proxy_handle.take() {
            self.rt.block_on(handle.stop());
        }
        if let Some(rb) = self.active_proxy_rollback.take() {
            self.restore_rollback_state(None, &rb);
        }
        let _ = save_config(&self.config);
    }
}

impl FilterDnsApp {
    fn handle_sanction_action(&mut self, ctx: &egui::Context, action: SanctionAction) {
        match action {
            SanctionAction::None => {}
            SanctionAction::StartScan => self.start_sanction_scan(ctx),
            SanctionAction::CancelScan => self.cancel_sanction_scan(),
            SanctionAction::SelectServer(id) => {
                self.sanction_selected_server_id = Some(id);
            }
            SanctionAction::ApplyBest => self.apply_best_sanction(ctx),
            SanctionAction::ApplyPlain(id) => self.apply_server_plain(ctx, &id),
            SanctionAction::ApplyDoh(id) => self.apply_server_doh(ctx, &id),
            SanctionAction::StartProxyWith(id) => self.start_proxy_with(&id),
            SanctionAction::AddCustomDomain(raw) => {
                if let Some(t) = SanctionTarget::custom_from_domain(&raw) {
                    let dom = t.domain;
                    if !self
                        .config
                        .custom_sanction_domains
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(&dom))
                    {
                        self.config.custom_sanction_domains.push(dom.clone());
                        let _ = save_config(&self.config);
                        self.set_status(format!("Added custom sanction site '{dom}'"), false);
                    }
                    self.sanction_custom_input.clear();
                } else {
                    self.set_status("Enter a valid domain such as cursor.com", true);
                }
            }
            SanctionAction::RemoveCustomDomain(dom) => {
                self.config.custom_sanction_domains.retain(|d| d != &dom);
                let _ = save_config(&self.config);
                self.set_status(format!("Removed '{dom}'"), false);
            }
            SanctionAction::ToggleIncludeCustomDns => {
                self.config.sanction_include_custom_dns = !self.config.sanction_include_custom_dns;
                let _ = save_config(&self.config);
            }
        }
    }

    fn handle_scanner_action(&mut self, ctx: &egui::Context, action: ScannerAction) {
        match action {
            ScannerAction::None => {}
            ScannerAction::StartScan => self.start_scan(),
            ScannerAction::CancelScan => self.cancel_scan(),
            ScannerAction::SelectRegion(rid) => {
                self.config.selected_region_id = rid;
                self.sync_region_text_buffers();
                let _ = save_config(&self.config);
            }
            ScannerAction::SelectServer(id) => {
                self.selected_server_id = Some(id);
            }
            ScannerAction::ApplyBest => self.apply_best(ctx),
            ScannerAction::ApplyPlain(id) => self.apply_server_plain(ctx, &id),
            ScannerAction::ApplyDoh(id) => self.apply_server_doh(ctx, &id),
            ScannerAction::StartProxyWith(id) => self.start_proxy_with(&id),
        }
    }

    fn handle_custom_dns_action(&mut self, action: CustomDnsAction) {
        match action {
            CustomDnsAction::None => {}
            CustomDnsAction::Added(srv) => {
                let name = srv.name.clone();
                self.config.custom_servers.push(*srv);
                let _ = save_config(&self.config);
                self.set_status(format!("Added custom DNS '{name}'"), false);
            }
            CustomDnsAction::Deleted(id) => {
                self.config.custom_servers.retain(|s| s.id != id);
                self.results.remove(&id);
                let _ = save_config(&self.config);
                self.set_status("Removed custom DNS entry", false);
            }
            CustomDnsAction::ExportJson => {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("filterdns-custom.json")
                    .add_filter("JSON", &["json"])
                    .save_file()
                {
                    match serde_json::to_string_pretty(&self.config.custom_servers)
                        .map_err(|e| e.to_string())
                        .and_then(|j| std::fs::write(&path, j).map_err(|e| e.to_string()))
                    {
                        Ok(()) => self.set_status("Exported custom DNS list", false),
                        Err(e) => self.set_status(format!("Export failed: {e}"), true),
                    }
                }
            }
            CustomDnsAction::ImportJson => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("JSON", &["json"])
                    .pick_file()
                {
                    match std::fs::read_to_string(&path)
                        .map_err(|e| e.to_string())
                        .and_then(|raw| {
                            serde_json::from_str::<Vec<DnsServer>>(&raw).map_err(|e| e.to_string())
                        }) {
                        Ok(list) => {
                            let count = list.len();
                            for mut s in list {
                                s.is_custom = true;
                                if !self.config.custom_servers.iter().any(|e| e.id == s.id) {
                                    self.config.custom_servers.push(s);
                                }
                            }
                            let _ = save_config(&self.config);
                            self.set_status(format!("Imported {count} custom DNS entries"), false);
                        }
                        Err(e) => self.set_status(format!("Import failed: {e}"), true),
                    }
                }
            }
        }
    }
}
