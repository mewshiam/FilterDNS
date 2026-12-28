use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::model::dns_server::{DohConfig, DotConfig};
use crate::net::dns_wire::{extract_question_key, parse_reply};
use crate::net::probes::{query_doh, query_dot};
use crate::proxy::cache::DnsCache;

const MAX_LOG_ENTRIES: usize = 80;

#[derive(Debug, Clone)]
pub enum UpstreamTarget {
    DoH(DohConfig),
    DoT(DotConfig),
}

impl UpstreamTarget {
    pub fn display_label(&self) -> String {
        match self {
            UpstreamTarget::DoH(c) => format!("DoH ({})", c.template_url),
            UpstreamTarget::DoT(c) => format!("DoT ({}:{})", c.sni, c.port),
        }
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait UpstreamForwarder: Send + Sync {
    fn label(&self) -> String;
    fn forward<'a>(&'a self, wire: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>>;
}

pub struct LiveUpstreamForwarder {
    primary: UpstreamTarget,
    failover: Option<UpstreamTarget>,
    timeout: Duration,
}

impl LiveUpstreamForwarder {
    pub fn new(primary: UpstreamTarget, failover: Option<UpstreamTarget>, timeout: Duration) -> Self {
        Self {
            primary,
            failover,
            timeout,
        }
    }

    async fn send_to(target: &UpstreamTarget, wire: &[u8], dur: Duration) -> Result<Vec<u8>, String> {
        match target {
            UpstreamTarget::DoH(doh) => query_doh(doh, wire, dur).await.map(|r| r.wire_reply),
            UpstreamTarget::DoT(dot) => query_dot(dot, wire, dur).await.map(|r| r.wire_reply),
        }
    }
}

impl UpstreamForwarder for LiveUpstreamForwarder {
    fn label(&self) -> String {
        match &self.failover {
            Some(fb) => format!("{} + failover {}", self.primary.display_label(), fb.display_label()),
            None => self.primary.display_label(),
        }
    }

    fn forward<'a>(&'a self, wire: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            match Self::send_to(&self.primary, wire, self.timeout).await {
                Ok(reply) => Ok(reply),
                Err(err1) => {
                    if let Some(fb) = &self.failover {
                        Self::send_to(fb, wire, self.timeout)
                            .await
                            .map_err(|err2| format!("Primary: {err1}; Failover: {err2}"))
                    } else {
                        Err(err1)
                    }
                }
            }
        })
    }
}

#[derive(Debug, Clone)]
pub struct QueryLogEntry {
    pub timestamp_hms: String,
    pub domain: String,
    pub qtype: u16,
    pub source: String,
    pub rtt_ms: f64,
    pub status: String,
}

pub struct ProxyStats {
    pub running: AtomicBool,
    pub total_queries: AtomicU64,
    pub cache_hits: AtomicU64,
    pub errors: AtomicU64,
    pub total_upstream_ms_x10: AtomicU64,
    pub upstream_count: AtomicU64,
    pub logs: Mutex<VecDeque<QueryLogEntry>>,
    pub active_upstream: Mutex<String>,
    pub bind_addr: Mutex<String>,
    pub started_at: Mutex<Option<Instant>>,
}

impl Default for ProxyStats {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyStats {
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            total_queries: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            total_upstream_ms_x10: AtomicU64::new(0),
            upstream_count: AtomicU64::new(0),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            active_upstream: Mutex::new(String::new()),
            bind_addr: Mutex::new(String::new()),
            started_at: Mutex::new(None),
        }
    }

    pub fn avg_upstream_ms(&self) -> f64 {
        let count = self.upstream_count.load(Ordering::Relaxed);
        if count == 0 {
            return 0.0;
        }
        (self.total_upstream_ms_x10.load(Ordering::Relaxed) as f64 / 10.0) / count as f64
    }

    pub fn cache_hit_ratio(&self) -> f64 {
        let total = self.total_queries.load(Ordering::Relaxed);
        if total == 0 {
            return 0.0;
        }
        (self.cache_hits.load(Ordering::Relaxed) as f64 / total as f64) * 100.0
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at
            .lock()
            .ok()
            .and_then(|g| g.map(|t| t.elapsed().as_secs()))
            .unwrap_or(0)
    }

    fn record_log(&self, entry: QueryLogEntry) {
        if let Ok(mut logs) = self.logs.lock() {
            if logs.len() >= MAX_LOG_ENTRIES {
                logs.pop_back();
            }
            logs.push_front(entry);
        }
    }

    pub fn recent_logs(&self) -> Vec<QueryLogEntry> {
        self.logs
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }
}

pub struct ProxyHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
    stats: Arc<ProxyStats>,
}

impl ProxyHandle {
    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.udp_task.await;
        let _ = self.tcp_task.await;
        self.stats.running.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.stats.started_at.lock() {
            *g = None;
        }
    }
}

pub struct LocalDnsProxy;

impl LocalDnsProxy {
    pub async fn start(
        bind_addr: SocketAddr,
        forwarder: Arc<dyn UpstreamForwarder>,
        stats: Arc<ProxyStats>,
    ) -> Result<ProxyHandle, String> {
        let udp_sock = Arc::new(
            UdpSocket::bind(bind_addr)
                .await
                .map_err(|e| format!("Failed to bind UDP {bind_addr}: {e}"))?,
        );
        let actual_addr = udp_sock
            .local_addr()
            .map_err(|e| format!("Failed to inspect UDP local addr: {e}"))?;
        let tcp_listener = TcpListener::bind(actual_addr)
            .await
            .map_err(|e| format!("Failed to bind TCP {actual_addr}: {e}"))?;

        let cache = Arc::new(DnsCache::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        stats.running.store(true, Ordering::SeqCst);
        stats.total_queries.store(0, Ordering::Relaxed);
        stats.cache_hits.store(0, Ordering::Relaxed);
        stats.errors.store(0, Ordering::Relaxed);
        stats.total_upstream_ms_x10.store(0, Ordering::Relaxed);
        stats.upstream_count.store(0, Ordering::Relaxed);
        if let Ok(mut l) = stats.logs.lock() {
            l.clear();
        }
        if let Ok(mut u) = stats.active_upstream.lock() {
            *u = forwarder.label();
        }
        if let Ok(mut b) = stats.bind_addr.lock() {
            *b = actual_addr.to_string();
        }
        if let Ok(mut s) = stats.started_at.lock() {
            *s = Some(Instant::now());
        }

        let udp_task = tokio::spawn(run_udp_loop(
            udp_sock,
            forwarder.clone(),
            cache.clone(),
            stats.clone(),
            shutdown_rx.clone(),
        ));
        let tcp_task = tokio::spawn(run_tcp_loop(
            tcp_listener,
            forwarder,
            cache,
            stats.clone(),
            shutdown_rx,
        ));

        Ok(ProxyHandle {
            local_addr: actual_addr,
            shutdown_tx,
            udp_task,
            tcp_task,
            stats,
        })
    }
}

async fn resolve_with_cache(
    query: &[u8],
    forwarder: &Arc<dyn UpstreamForwarder>,
    cache: &Arc<DnsCache>,
    stats: &Arc<ProxyStats>,
) -> Result<Vec<u8>, String> {
    stats.total_queries.fetch_add(1, Ordering::Relaxed);
    let (domain, qtype) = extract_question_key(query)
        .map(|(d, qt, _)| (d, qt))
        .unwrap_or_else(|| ("<unknown>".into(), 0));

    let t0 = Instant::now();
    if let Some(hit) = cache.get(query) {
        stats.cache_hits.fetch_add(1, Ordering::Relaxed);
        stats.record_log(QueryLogEntry {
            timestamp_hms: now_hms(),
            domain,
            qtype,
            source: "Cache".into(),
            rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
            status: "OK".into(),
        });
        return Ok(hit);
    }

    match forwarder.forward(query).await {
        Ok(reply) => {
            let rtt_ms = t0.elapsed().as_secs_f64() * 1000.0;
            stats
                .total_upstream_ms_x10
                .fetch_add((rtt_ms * 10.0) as u64, Ordering::Relaxed);
            stats.upstream_count.fetch_add(1, Ordering::Relaxed);

            let ttl = parse_reply(&reply).map(|p| p.min_ttl).unwrap_or(60);
            cache.put(query, &reply, ttl);
            stats.record_log(QueryLogEntry {
                timestamp_hms: now_hms(),
                domain,
                qtype,
                source: "Upstream".into(),
                rtt_ms,
                status: "OK".into(),
            });
            Ok(reply)
        }
        Err(err) => {
            stats.errors.fetch_add(1, Ordering::Relaxed);
            stats.record_log(QueryLogEntry {
                timestamp_hms: now_hms(),
                domain,
                qtype,
                source: "Upstream".into(),
                rtt_ms: t0.elapsed().as_secs_f64() * 1000.0,
                status: format!("ERR: {err}"),
            });
            Err(err)
        }
    }
}

async fn run_udp_loop(
    sock: Arc<UdpSocket>,
    forwarder: Arc<dyn UpstreamForwarder>,
    cache: Arc<DnsCache>,
    stats: Arc<ProxyStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 4096];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            recv = sock.recv_from(&mut buf) => {
                let Ok((n, peer)) = recv else {
                    continue;
                };
                let query = buf[..n].to_vec();
                let sock_c = sock.clone();
                let fwd_c = forwarder.clone();
                let cache_c = cache.clone();
                let stats_c = stats.clone();
                tokio::spawn(async move {
                    if let Ok(reply) = resolve_with_cache(&query, &fwd_c, &cache_c, &stats_c).await {
                        let _ = sock_c.send_to(&reply, peer).await;
                    }
                });
            }
        }
    }
}

async fn run_tcp_loop(
    listener: TcpListener,
    forwarder: Arc<dyn UpstreamForwarder>,
    cache: Arc<DnsCache>,
    stats: Arc<ProxyStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((mut stream, _peer)) = accepted else {
                    continue;
                };
                let fwd_c = forwarder.clone();
                let cache_c = cache.clone();
                let stats_c = stats.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let qlen = u16::from_be_bytes(len_buf) as usize;
                    if qlen == 0 || qlen > 4096 {
                        return;
                    }
                    let mut query = vec![0u8; qlen];
                    if stream.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    if let Ok(reply) = resolve_with_cache(&query, &fwd_c, &cache_c, &stats_c).await {
                        if let Ok(rlen) = u16::try_from(reply.len()) {
                            let _ = stream.write_all(&rlen.to_be_bytes()).await;
                            let _ = stream.write_all(&reply).await;
                            let _ = stream.flush().await;
                        }
                    }
                });
            }
        }
    }
}

fn now_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let s = secs % 60;
    let m = (secs / 60) % 60;
    let h = (secs / 3600) % 24;
    format!("{h:02}:{m:02}:{s:02}")
}
