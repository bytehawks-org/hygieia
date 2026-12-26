//! Token buckets, and the per-source limiter shared by the DNS transports and the admin API.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Distinct keys kept per map; the map is reset when it is full (bounded memory).
const MAX_KEYS: usize = 10_000;

pub(crate) struct Bucket {
    tokens: f64,
    at: Instant,
}

/// Take one token from the bucket of `key` (refilled at `rate`/s up to `burst`).
pub(crate) fn take<K: std::hash::Hash + Eq>(
    map: &Mutex<HashMap<K, Bucket>>,
    key: K,
    rate: f64,
    burst: f64,
) -> bool {
    let mut b = map.lock().unwrap();
    if b.len() >= MAX_KEYS {
        b.clear();
    }
    let e = b.entry(key).or_insert(Bucket {
        tokens: burst,
        at: Instant::now(),
    });
    let dt = e.at.elapsed().as_secs_f64();
    e.at = Instant::now();
    e.tokens = (e.tokens + dt * rate).min(burst);
    if e.tokens >= 1.0 {
        e.tokens -= 1.0;
        true
    } else {
        false
    }
}

/// Source-address key: IPv6 clients share a /64 (a host can rotate its interface identifier).
fn ip_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut o = v.octets();
                o[8..].fill(0);
                IpAddr::V6(o.into())
            }
        },
        v4 => v4,
    }
}

/// Per-source limits: a general request budget, and a much smaller one that failed
/// authentications draw from (slows credential guessing from one address).
pub struct SourceLimiter {
    rate: f64,
    burst: f64,
    fail_rate: f64,
    fail_burst: f64,
    requests: Mutex<HashMap<IpAddr, Bucket>>,
    failures: Mutex<HashMap<IpAddr, Bucket>>,
    refused: AtomicU64,
}

impl SourceLimiter {
    pub fn new(rate: f64, burst: f64, fail_rate: f64, fail_burst: f64) -> Self {
        Self {
            rate,
            burst,
            fail_rate,
            fail_burst,
            requests: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
            refused: AtomicU64::new(0),
        }
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let k = ip_key(ip);
        // a spent failure budget blocks the source until it refills, whatever credential it presents
        let blocked = self.failures.lock().unwrap().get(&k).is_some_and(|b| {
            b.tokens < 1.0 && b.at.elapsed().as_secs_f64() * self.fail_rate + b.tokens < 1.0
        });
        let ok = !blocked && take(&self.requests, k, self.rate, self.burst);
        if !ok {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    pub fn note_failure(&self, ip: IpAddr) {
        take(&self.failures, ip_key(ip), self.fail_rate, self.fail_burst);
    }

    /// Requests refused since start.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budgets_are_per_source_and_failures_block() {
        let l = SourceLimiter::new(0.0001, 3.0, 0.0001, 2.0);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for _ in 0..3 {
            assert!(l.allow(ip("192.168.0.1")));
        }
        assert!(!l.allow(ip("192.168.0.1")), "burst spent");
        assert!(
            !l.allow(ip("::ffff:192.168.0.1")),
            "mapped IPv4 is the same source"
        );
        assert!(
            l.allow(ip("192.168.0.2")),
            "another source has its own budget"
        );
        l.note_failure(ip("2001:db8::1"));
        assert!(l.allow(ip("2001:db8::1")));
        l.note_failure(ip("2001:db8::2"));
        assert!(!l.allow(ip("2001:db8::3")), "a /64 shares one budget");
        assert_eq!(l.refused(), 3);
    }
}
