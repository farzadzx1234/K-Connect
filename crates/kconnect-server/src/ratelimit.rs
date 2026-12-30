use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::ServerConfig;

pub const MAX_TRACKED_IPS: usize = 65_536;

/// Per-connection signaling rate limiter (protects `pending_connects` & target `ctrl_tx` channels).
#[derive(Debug, Clone)]
pub struct SignalingRateLimiter {
    burst: u32,
    rate_per_sec: f64,
    bucket: TokenBucket,
}

impl SignalingRateLimiter {
    #[must_use]
    pub fn new(burst: u32, rate_per_sec: f64, now: Instant) -> Self {
        Self {
            burst: burst.max(1),
            rate_per_sec: rate_per_sec.max(0.1),
            bucket: TokenBucket::new(burst.max(1), now),
        }
    }

    pub fn try_consume(&mut self, now: Instant) -> bool {
        self.bucket.try_consume(self.burst, self.rate_per_sec, now)
    }
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(burst: u32, now: Instant) -> Self {
        Self {
            tokens: f64::from(burst),
            last_refill: now,
        }
    }

    fn try_consume(&mut self, burst: u32, rate_per_sec: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        let max_tokens = f64::from(burst);
        self.tokens = (self.tokens + elapsed * rate_per_sec).min(max_tokens);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone)]
struct AuthLockoutEntry {
    failures: u32,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

struct GuardInner {
    active_conns: HashMap<IpAddr, usize>,
    tcp_buckets: HashMap<IpAddr, TokenBucket>,
    udp_buckets: HashMap<IpAddr, TokenBucket>,
    auth_lockouts: HashMap<IpAddr, AuthLockoutEntry>,
}

/// RAII permit tracking an active TCP connection for a client IP.
pub struct ConnPermit {
    guard: Arc<IpSecurityGuard>,
    ip: IpAddr,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let mut inner = self.guard.inner.lock().expect("guard mutex poisoned");
        if let Some(count) = inner.active_conns.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.active_conns.remove(&self.ip);
            }
        }
    }
}

/// Per-IP concurrency limiter, token-bucket rate limiter, and exponential auth lockout guard.
pub struct IpSecurityGuard {
    max_tracked_ips: usize,
    max_conns_per_ip: usize,
    rate_limit_burst: u32,
    rate_limit_per_sec: f64,
    stun_rate_burst: u32,
    stun_rate_per_sec: f64,
    auth_fail_threshold: u32,
    auth_lockout_base_secs: u64,
    auth_lockout_max_secs: u64,
    inner: Mutex<GuardInner>,
}

impl IpSecurityGuard {
    #[must_use]
    pub fn from_config(cfg: &ServerConfig) -> Arc<Self> {
        Self::from_config_with_cap(cfg, MAX_TRACKED_IPS)
    }

    #[must_use]
    pub fn from_config_with_cap(cfg: &ServerConfig, max_tracked_ips: usize) -> Arc<Self> {
        Arc::new(Self {
            max_tracked_ips: max_tracked_ips.max(1),
            max_conns_per_ip: cfg.max_conns_per_ip,
            rate_limit_burst: cfg.rate_limit_burst,
            rate_limit_per_sec: cfg.rate_limit_per_sec,
            stun_rate_burst: cfg.stun_rate_burst,
            stun_rate_per_sec: cfg.stun_rate_per_sec,
            auth_fail_threshold: cfg.auth_fail_threshold,
            auth_lockout_base_secs: cfg.auth_lockout_base_secs,
            auth_lockout_max_secs: cfg.auth_lockout_max_secs,
            inner: Mutex::new(GuardInner {
                active_conns: HashMap::new(),
                tcp_buckets: HashMap::new(),
                udp_buckets: HashMap::new(),
                auth_lockouts: HashMap::new(),
            }),
        })
    }

    /// Check TCP rate limit, auth lockout, and acquire a concurrency permit for `ip`.
    pub fn try_accept_tcp(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<ConnPermit, &'static str> {
        let mut inner = self.inner.lock().expect("guard mutex poisoned");

        if let Some(lock) = inner.auth_lockouts.get(&ip)
            && let Some(until) = lock.locked_until
            && now < until
        {
            return Err("ip temporarily locked out after failed authentication");
        }

        enforce_bucket_cap(
            &mut inner.tcp_buckets,
            ip,
            now,
            Duration::from_secs(300),
            self.max_tracked_ips,
        );
        let burst = self.rate_limit_burst;
        let rate = self.rate_limit_per_sec;
        let bucket = inner
            .tcp_buckets
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(burst, now));
        if !bucket.try_consume(burst, rate, now) {
            return Err("rate limit exceeded");
        }

        let current = inner.active_conns.get(&ip).copied().unwrap_or(0);
        if current >= self.max_conns_per_ip {
            return Err("too many concurrent connections from ip");
        }
        inner.active_conns.insert(ip, current + 1);

        Ok(ConnPermit {
            guard: Arc::clone(self),
            ip,
        })
    }

    /// Check per-IP token-bucket rate limit for UDP STUN-lite probes.
    #[must_use]
    pub fn check_udp_stun_rate(&self, ip: IpAddr, now: Instant) -> bool {
        let mut inner = self.inner.lock().expect("guard mutex poisoned");
        enforce_bucket_cap(
            &mut inner.udp_buckets,
            ip,
            now,
            Duration::from_secs(120),
            self.max_tracked_ips,
        );
        let burst = self.stun_rate_burst;
        let rate = self.stun_rate_per_sec;
        let bucket = inner
            .udp_buckets
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(burst, now));
        bucket.try_consume(burst, rate, now)
    }

    /// Check whether `ip` is currently locked out from authentication attempts.
    pub fn check_auth_allowed(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let inner = self.inner.lock().expect("guard mutex poisoned");
        if let Some(entry) = inner.auth_lockouts.get(&ip)
            && let Some(until) = entry.locked_until
            && now < until
        {
            return Err(until.saturating_duration_since(now));
        }
        Ok(())
    }

    /// Record a failed authentication attempt from `ip`, applying exponential backoff.
    pub fn record_auth_failure(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let mut inner = self.inner.lock().expect("guard mutex poisoned");
        enforce_lockout_cap(
            &mut inner.auth_lockouts,
            ip,
            now,
            Duration::from_secs(1800),
            self.max_tracked_ips,
        );
        let entry = inner.auth_lockouts.entry(ip).or_insert(AuthLockoutEntry {
            failures: 0,
            locked_until: None,
            last_seen: now,
        });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_seen = now;

        if entry.failures >= self.auth_fail_threshold {
            let exp = entry.failures.saturating_sub(self.auth_fail_threshold).min(20);
            let secs = self
                .auth_lockout_base_secs
                .saturating_mul(1u64 << exp)
                .min(self.auth_lockout_max_secs);
            let duration = Duration::from_secs(secs);
            entry.locked_until = Some(now + duration);
            Some(duration)
        } else {
            None
        }
    }

    /// Clear lockout state after successful authentication from `ip`.
    pub fn record_auth_success(&self, ip: IpAddr) {
        let mut inner = self.inner.lock().expect("guard mutex poisoned");
        inner.auth_lockouts.remove(&ip);
    }

    /// Periodically prune expired buckets and stale lockout entries.
    pub fn sweep_stale(&self, now: Instant) {
        let mut inner = self.inner.lock().expect("guard mutex poisoned");
        evict_stale_buckets(&mut inner.tcp_buckets, now, Duration::from_secs(300));
        evict_stale_buckets(&mut inner.udp_buckets, now, Duration::from_secs(120));
        evict_stale_lockouts(&mut inner.auth_lockouts, now, Duration::from_secs(1800));
    }

    #[cfg(test)]
    fn tracked_counts(&self) -> (usize, usize, usize) {
        let inner = self.inner.lock().expect("guard mutex poisoned");
        (
            inner.tcp_buckets.len(),
            inner.udp_buckets.len(),
            inner.auth_lockouts.len(),
        )
    }
}

fn evict_stale_buckets(map: &mut HashMap<IpAddr, TokenBucket>, now: Instant, max_age: Duration) {
    map.retain(|_, b| now.saturating_duration_since(b.last_refill) < max_age);
}

fn evict_stale_lockouts(
    map: &mut HashMap<IpAddr, AuthLockoutEntry>,
    now: Instant,
    max_age: Duration,
) {
    map.retain(|_, v| {
        let locked = v.locked_until.is_some_and(|u| now < u);
        locked || now.saturating_duration_since(v.last_seen) < max_age
    });
}

fn enforce_bucket_cap(
    map: &mut HashMap<IpAddr, TokenBucket>,
    ip: IpAddr,
    now: Instant,
    max_age: Duration,
    cap: usize,
) {
    if map.contains_key(&ip) || map.len() < cap {
        return;
    }
    evict_stale_buckets(map, now, max_age);
    if map.len() < cap {
        return;
    }
    let target_len = cap.saturating_sub((cap / 16).max(1));
    let to_remove = map.len().saturating_sub(target_len).max(1);
    let mut entries: Vec<(IpAddr, Instant)> = map.iter().map(|(&k, v)| (k, v.last_refill)).collect();
    entries.sort_unstable_by_key(|&(_, ts)| ts);
    for (k, _) in entries.into_iter().take(to_remove) {
        map.remove(&k);
    }
}

fn enforce_lockout_cap(
    map: &mut HashMap<IpAddr, AuthLockoutEntry>,
    ip: IpAddr,
    now: Instant,
    max_age: Duration,
    cap: usize,
) {
    if map.contains_key(&ip) || map.len() < cap {
        return;
    }
    evict_stale_lockouts(map, now, max_age);
    if map.len() < cap {
        return;
    }
    let target_len = cap.saturating_sub((cap / 16).max(1));
    let to_remove = map.len().saturating_sub(target_len).max(1);
    let mut entries: Vec<(IpAddr, bool, Instant, Option<Instant>)> = map
        .iter()
        .map(|(&k, v)| {
            let active_lock = v.locked_until.is_some_and(|u| now < u);
            (k, active_lock, v.last_seen, v.locked_until)
        })
        .collect();
    entries.sort_unstable_by_key(|&(_, active_lock, last_seen, locked_until)| {
        (active_lock, last_seen, locked_until)
    });
    for (k, _, _, _) in entries.into_iter().take(to_remove) {
        map.remove(&k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn hard_cap_evicts_oldest_entries_under_young_unique_ip_flood() {
        let cfg = ServerConfig::default();
        let cap = 32usize;
        let guard = IpSecurityGuard::from_config_with_cap(&cfg, cap);
        let t0 = Instant::now();

        for i in 0..128u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i));
            let now = t0 + Duration::from_millis(u64::from(i));
            let permit = guard.try_accept_tcp(ip, now).expect("tcp accept");
            drop(permit);
            assert!(guard.check_udp_stun_rate(ip, now));
            let _ = guard.record_auth_failure(ip, now);

            let (tcp_len, udp_len, auth_len) = guard.tracked_counts();
            assert!(tcp_len <= cap, "tcp_buckets exceeded cap: {tcp_len}");
            assert!(udp_len <= cap, "udp_buckets exceeded cap: {udp_len}");
            assert!(auth_len <= cap, "auth_lockouts exceeded cap: {auth_len}");
        }
    }
}
