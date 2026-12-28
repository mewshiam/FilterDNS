use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_HTTPS: u16 = 65;

static TXID_COUNTER: AtomicU16 = AtomicU16::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsWireError {
    TooShort,
    Truncated,
    NameLoop,
}

impl std::fmt::Display for DnsWireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsWireError::TooShort => write!(f, "DNS packet too short"),
            DnsWireError::Truncated => write!(f, "DNS packet truncated"),
            DnsWireError::NameLoop => write!(f, "DNS name compression loop"),
        }
    }
}

impl std::error::Error for DnsWireError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedDnsReply {
    pub txid: u16,
    pub rcode: u8,
    pub a_records: Vec<Ipv4Addr>,
    pub aaaa_records: Vec<Ipv6Addr>,
    pub https_rr_count: usize,
    pub min_ttl: u32,
}

impl ParsedDnsReply {
    pub fn ip_strings(&self) -> Vec<String> {
        let mut out: Vec<String> = self.a_records.iter().map(|ip| ip.to_string()).collect();
        out.extend(self.aaaa_records.iter().map(|ip| ip.to_string()));
        out
    }
}

pub fn next_txid() -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u16)
        .unwrap_or(0);
    let seq = TXID_COUNTER.fetch_add(1, Ordering::Relaxed);
    seq.wrapping_add(nanos.rotate_left(5))
}

pub fn encode_dns_name(domain: &str) -> Vec<u8> {
    let clean = domain.trim().trim_matches('.');
    if clean.is_empty() {
        return vec![0];
    }
    let mut out = Vec::with_capacity(clean.len() + 2);
    for label in clean.split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&bytes[..len]);
    }
    out.push(0);
    out
}

pub fn build_query(domain: &str, qtype: u16, txid: u16) -> Vec<u8> {
    let qname = encode_dns_name(domain);
    let mut pkt = Vec::with_capacity(12 + qname.len() + 4);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD = 1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    pkt.extend_from_slice(&qname);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    pkt
}

pub fn skip_dns_name(pkt: &[u8], mut off: usize) -> Result<usize, DnsWireError> {
    let mut visited = 0usize;
    loop {
        if off >= pkt.len() {
            return Err(DnsWireError::Truncated);
        }
        let len = pkt[off];
        if len == 0 {
            return Ok(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return Err(DnsWireError::Truncated);
            }
            return Ok(off + 2);
        }
        off += 1 + len as usize;
        visited += 1;
        if visited > 128 {
            return Err(DnsWireError::NameLoop);
        }
    }
}

fn read_dns_name(pkt: &[u8], start: usize) -> Result<(String, usize), DnsWireError> {
    let mut off = start;
    let mut end_off = None;
    let mut labels = Vec::new();
    let mut jumps = 0usize;

    loop {
        if off >= pkt.len() {
            return Err(DnsWireError::Truncated);
        }
        let len = pkt[off];
        if len == 0 {
            let next = off + 1;
            return Ok((labels.join("."), end_off.unwrap_or(next)));
        }
        if (len & 0xC0) == 0xC0 {
            if off + 1 >= pkt.len() {
                return Err(DnsWireError::Truncated);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[off + 1] as usize);
            if end_off.is_none() {
                end_off = Some(off + 2);
            }
            off = ptr;
            jumps += 1;
            if jumps > 64 {
                return Err(DnsWireError::NameLoop);
            }
            continue;
        }
        let label_start = off + 1;
        let label_end = label_start + len as usize;
        if label_end > pkt.len() {
            return Err(DnsWireError::Truncated);
        }
        let label = String::from_utf8_lossy(&pkt[label_start..label_end]).to_ascii_lowercase();
        labels.push(label);
        off = label_end;
        jumps += 1;
        if jumps > 128 {
            return Err(DnsWireError::NameLoop);
        }
    }
}

pub fn parse_reply(pkt: &[u8]) -> Result<ParsedDnsReply, DnsWireError> {
    if pkt.len() < 12 {
        return Err(DnsWireError::TooShort);
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    let rcode = pkt[3] & 0x0F;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off)?;
        if off + 4 > pkt.len() {
            return Err(DnsWireError::Truncated);
        }
        off += 4;
    }

    let mut out = ParsedDnsReply {
        txid,
        rcode,
        min_ttl: u32::MAX,
        ..Default::default()
    };

    for _ in 0..ancount {
        off = match skip_dns_name(pkt, off) {
            Ok(v) => v,
            Err(_) => break,
        };
        if off + 10 > pkt.len() {
            break;
        }
        let atype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let ttl = u32::from_be_bytes([pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off + rdlen > pkt.len() {
            break;
        }
        let rdata = &pkt[off..off + rdlen];
        off += rdlen;

        if ttl > 0 && ttl < out.min_ttl {
            out.min_ttl = ttl;
        }

        match atype {
            QTYPE_A if rdata.len() == 4 => {
                out.a_records
                    .push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
            }
            QTYPE_AAAA if rdata.len() == 16 => {
                let octets: [u8; 16] = rdata.try_into().expect("slice length checked");
                out.aaaa_records.push(Ipv6Addr::from(octets));
            }
            QTYPE_HTTPS => {
                out.https_rr_count += 1;
            }
            _ => {}
        }
    }

    if out.min_ttl == u32::MAX {
        out.min_ttl = 60;
    }

    Ok(out)
}

pub fn extract_question_key(pkt: &[u8]) -> Option<(String, u16, u16)> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let (name, off) = read_dns_name(pkt, 12).ok()?;
    if off + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let qclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
    Some((name, qtype, qclass))
}

pub fn rewrite_txid(pkt: &mut [u8], txid: u16) {
    if pkt.len() >= 2 {
        let b = txid.to_be_bytes();
        pkt[0] = b[0];
        pkt[1] = b[1];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_extract_question() {
        let q = build_query("Example.COM.", QTYPE_A, 0xABCD);
        assert_eq!(&q[0..2], &[0xAB, 0xCD]);
        let key = extract_question_key(&q).unwrap();
        assert_eq!(key, ("example.com".into(), QTYPE_A, 1));
    }

    #[test]
    fn parse_compressed_a_and_https_rr() {
        // Header: txid=0x1234, QR=1, QD=1, AN=2
        let mut pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        // Question: x.com IN A
        pkt.extend_from_slice(&[1, b'x', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        // Answer 1: pointer to 12, A, IN, TTL=120, 104.244.42.1
        pkt.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 104, 244, 42,
            1,
        ]);
        // Answer 2: pointer to 12, HTTPS(65), IN, TTL=300, dummy 4-byte rdata
        pkt.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04, 0x00, 0x01,
            0x00, 0x00,
        ]);

        let parsed = parse_reply(&pkt).unwrap();
        assert_eq!(parsed.txid, 0x1234);
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.a_records, vec![Ipv4Addr::new(104, 244, 42, 1)]);
        assert_eq!(parsed.https_rr_count, 1);
        assert_eq!(parsed.min_ttl, 120);
    }

    #[test]
    fn parse_aaaa_record() {
        let mut pkt = vec![
            0x22, 0x33, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&[1, b'a', 0, 0, 28, 0, 1]);
        pkt.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x10,
        ]);
        pkt.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        let parsed = parse_reply(&pkt).unwrap();
        assert_eq!(parsed.aaaa_records, vec![Ipv6Addr::LOCALHOST]);
    }

    #[test]
    fn rejects_short_and_looping_packets() {
        assert_eq!(parse_reply(&[0u8; 4]), Err(DnsWireError::TooShort));
        let mut loop_pkt = vec![
            0x00, 0x01, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        // Self-referencing compression pointer at offset 12
        loop_pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert!(extract_question_key(&loop_pkt).is_none());
    }

    #[test]
    fn rewrite_txid_updates_header() {
        let mut pkt = build_query("example.com", QTYPE_A, 0x1111);
        rewrite_txid(&mut pkt, 0x9F2E);
        assert_eq!(&pkt[0..2], &[0x9F, 0x2E]);
    }
}
