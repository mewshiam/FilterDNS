use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use crate::net::dns_wire::{extract_question_key, rewrite_txid};

const MAX_CACHE_ENTRIES: usize = 2048;

struct CacheEntry {
    reply: Vec<u8>,
    expires_at: Instant,
}

pub struct DnsCache {
    entries: RwLock<HashMap<(String, u16, u16), CacheEntry>>,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsCache {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    pub fn get(&self, query_pkt: &[u8]) -> Option<Vec<u8>> {
        if query_pkt.len() < 2 {
            return None;
        }
        let req_txid = u16::from_be_bytes([query_pkt[0], query_pkt[1]]);
        let key = extract_question_key(query_pkt)?;
        let now = Instant::now();
        let guard = self.entries.read().ok()?;
        let entry = guard.get(&key)?;
        if now >= entry.expires_at {
            return None;
        }
        let mut reply = entry.reply.clone();
        rewrite_txid(&mut reply, req_txid);
        Some(reply)
    }

    pub fn put(&self, query_pkt: &[u8], reply_pkt: &[u8], min_ttl_secs: u32) {
        let Some(key) = extract_question_key(query_pkt) else {
            return;
        };
        let ttl = min_ttl_secs.clamp(30, 3600) as u64;
        let expires_at = Instant::now() + Duration::from_secs(ttl);
        if let Ok(mut guard) = self.entries.write() {
            if guard.len() >= MAX_CACHE_ENTRIES {
                let now = Instant::now();
                guard.retain(|_, v| now < v.expires_at);
                if guard.len() >= MAX_CACHE_ENTRIES {
                    if let Some(first_key) = guard.keys().next().cloned() {
                        guard.remove(&first_key);
                    }
                }
            }
            guard.insert(
                key,
                CacheEntry {
                    reply: reply_pkt.to_vec(),
                    expires_at,
                },
            );
        }
    }

    pub fn len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.write() {
            guard.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::dns_wire::{build_query, QTYPE_A};

    #[test]
    fn cache_hits_case_insensitively_and_rewrites_txid() {
        let cache = DnsCache::new();
        let q1 = build_query("Example.COM", QTYPE_A, 0x1111);
        let mut reply = q1.clone();
        reply[2] = 0x81;
        reply[3] = 0x80;
        cache.put(&q1, &reply, 60);

        let q2 = build_query("example.com", QTYPE_A, 0xABCD);
        let hit = cache.get(&q2).expect("expected cache hit");
        assert_eq!(&hit[0..2], &[0xAB, 0xCD]);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn cache_returns_none_on_miss() {
        let cache = DnsCache::new();
        let q = build_query("miss.example", QTYPE_A, 0x0001);
        assert!(cache.get(&q).is_none());
    }
}
