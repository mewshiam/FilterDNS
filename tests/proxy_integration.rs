use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use filterdns::net::dns_wire::{build_query, parse_reply, QTYPE_A};
use filterdns::proxy::server::{BoxFuture, LocalDnsProxy, ProxyStats, UpstreamForwarder};

struct MockForwarder {
    calls: AtomicUsize,
}

impl UpstreamForwarder for MockForwarder {
    fn label(&self) -> String {
        "mock-upstream".into()
    }

    fn forward<'a>(&'a self, wire: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut resp = wire.to_vec();
        // Flip QR=1, RA=1, ANCOUNT=1
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01;
        // Append pointer A record -> 93.184.216.34 (TTL 120s)
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 93, 184, 216,
            34,
        ]);
        Box::pin(async move { Ok(resp) })
    }
}

#[tokio::test]
async fn proxy_serves_udp_tcp_and_caches_replies() {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mock = Arc::new(MockForwarder {
        calls: AtomicUsize::new(0),
    });
    let stats = Arc::new(ProxyStats::new());

    let handle = LocalDnsProxy::start(bind, mock.clone(), stats.clone())
        .await
        .expect("proxy should bind");
    let addr = handle.local_addr;

    // 1. UDP query (cache miss -> calls upstream once)
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q1 = build_query("example.com", QTYPE_A, 0x1234);
    udp.send_to(&q1, addr).await.unwrap();
    let mut buf = vec![0u8; 512];
    let (n, _) = udp.recv_from(&mut buf).await.unwrap();
    let r1 = parse_reply(&buf[..n]).unwrap();
    assert_eq!(r1.txid, 0x1234);
    assert_eq!(r1.ip_strings(), vec!["93.184.216.34"]);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);

    // 2. TCP query for same domain with different TXID (cache hit -> upstream still 1)
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let q2 = build_query("EXAMPLE.COM", QTYPE_A, 0xABCD);
    let qlen = (q2.len() as u16).to_be_bytes();
    tcp.write_all(&qlen).await.unwrap();
    tcp.write_all(&q2).await.unwrap();
    tcp.flush().await.unwrap();

    let mut rlen_buf = [0u8; 2];
    tcp.read_exact(&mut rlen_buf).await.unwrap();
    let rlen = u16::from_be_bytes(rlen_buf) as usize;
    let mut rbuf = vec![0u8; rlen];
    tcp.read_exact(&mut rbuf).await.unwrap();
    let r2 = parse_reply(&rbuf).unwrap();
    assert_eq!(r2.txid, 0xABCD);
    assert_eq!(r2.ip_strings(), vec!["93.184.216.34"]);

    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
    assert_eq!(stats.total_queries.load(Ordering::Relaxed), 2);
    assert_eq!(stats.cache_hits.load(Ordering::Relaxed), 1);

    handle.stop().await;
    assert!(!stats.running.load(Ordering::Relaxed));
}
