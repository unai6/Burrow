//! Locks out an IP (or a user) after repeated wrong passwords, so they can't be
//! guessed, and caps how many connections one client may hold open.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Wrong passwords allowed within `WINDOW` before the key is locked out.
const MAX_FAILURES: u32 = 5;
const WINDOW: Duration = Duration::from_secs(10 * 60);
pub const LOCKOUT: Duration = Duration::from_secs(15 * 60);
/// Forget about keys this many entries in, so a flood of addresses can't use up memory.
const MAX_TRACKED: usize = 100_000;

/// What a limiter counts by. IPv6 addresses count per /64, since anyone with one
/// address usually controls the whole /64 and could otherwise rotate through it.
pub trait Key: Hash + Eq + Clone {
    fn normalize(self) -> Self {
        self
    }
}

impl Key for String {}

impl Key for IpAddr {
    fn normalize(self) -> Self {
        client_key(self)
    }
}

/// The address a client is counted by: IPv4 as is, IPv6 by its /64.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

pub struct Limiter<K: Key = IpAddr> {
    max_failures: u32,
    entries: Mutex<HashMap<K, Entry>>,
}

struct Entry {
    failures: u32,
    first: Instant,
    locked_until: Option<Instant>,
}

impl<K: Key> Default for Limiter<K> {
    fn default() -> Self {
        Self::new(MAX_FAILURES)
    }
}

impl<K: Key> Limiter<K> {
    pub fn new(max_failures: u32) -> Self {
        Self { max_failures, entries: Mutex::default() }
    }

    /// Call before checking a password. `Err` with the time left while `key` is locked
    /// out. Otherwise the try counts as a failure up front, so many tries in parallel
    /// can't get past the limit, and the result says whether this one locked the key
    /// out. Call `succeed` when the password was right.
    pub fn attempt(&self, key: K) -> Result<bool, Duration> {
        self.attempt_at(key.normalize(), Instant::now())
    }

    /// Wrong passwords `key` may still try before it's locked out.
    pub fn remaining(&self, key: K) -> u32 {
        let now = Instant::now();
        let entries = self.entries.lock().unwrap();
        match entries.get(&key.normalize()) {
            Some(e) if e.locked_until.is_some_and(|until| until > now) => 0,
            Some(e) if now - e.first < WINDOW && e.locked_until.is_none() => self.max_failures.saturating_sub(e.failures),
            _ => self.max_failures,
        }
    }

    pub fn succeed(&self, key: K) {
        self.entries.lock().unwrap().remove(&key.normalize());
    }

    fn attempt_at(&self, key: K, now: Instant) -> Result<bool, Duration> {
        let mut entries = self.entries.lock().unwrap();
        if let Some(until) = entries.get(&key).and_then(|e| e.locked_until) {
            if until > now {
                return Err(until - now);
            }
        }
        if entries.len() >= MAX_TRACKED {
            entries.retain(|_, e| e.locked_until.is_some_and(|until| until > now) || now - e.first < WINDOW);
        }
        let entry = entries.entry(key).or_insert(Entry { failures: 0, first: now, locked_until: None });
        if now - entry.first >= WINDOW || entry.locked_until.is_some_and(|until| until <= now) {
            *entry = Entry { failures: 0, first: now, locked_until: None };
        }
        entry.failures += 1;
        if entry.failures >= self.max_failures {
            entry.locked_until = Some(now + LOCKOUT);
            return Ok(true);
        }
        Ok(false)
    }
}

/// Caps open connections per client and in total, so one client (or a flood of
/// them) can't use up the server's file descriptors. Loopback peers, i.e. a proxy
/// in front such as Caddy, only count toward the total.
pub struct ConnLimit {
    per_client: usize,
    total: usize,
    counts: Arc<Mutex<Counts>>,
}

#[derive(Default)]
struct Counts {
    total: usize,
    by_client: HashMap<IpAddr, usize>,
}

/// Holds a connection slot until dropped.
pub struct ConnGuard {
    counts: Arc<Mutex<Counts>>,
    client: Option<IpAddr>,
}

impl ConnLimit {
    pub fn new(per_client: usize, total: usize) -> Self {
        Self { per_client, total, counts: Arc::default() }
    }

    /// A slot for a new connection from `ip`, or `None` if it's over the limit.
    pub fn acquire(&self, ip: IpAddr) -> Option<ConnGuard> {
        let mut counts = self.counts.lock().unwrap();
        if counts.total >= self.total {
            return None;
        }
        let client = (!ip.is_loopback()).then(|| client_key(ip));
        if let Some(client) = client {
            let count = counts.by_client.entry(client).or_default();
            if *count >= self.per_client {
                return None;
            }
            *count += 1;
        }
        counts.total += 1;
        Some(ConnGuard { counts: self.counts.clone(), client })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap();
        counts.total -= 1;
        if let Some(client) = self.client {
            if let Some(count) = counts.by_client.get_mut(&client) {
                *count -= 1;
                if *count == 0 {
                    counts.by_client.remove(&client);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn locks_out_after_repeated_failures() {
        let limiter = Limiter::default();
        let start = Instant::now();
        for _ in 0..MAX_FAILURES - 1 {
            assert_eq!(limiter.attempt_at(ip("203.0.113.7"), start), Ok(false));
        }
        assert_eq!(limiter.attempt_at(ip("203.0.113.7"), start), Ok(true));
        assert!(limiter.attempt_at(ip("203.0.113.7"), start).is_err());
        assert!(limiter.attempt_at(ip("203.0.113.8"), start).is_ok());
        assert!(limiter.attempt_at(ip("203.0.113.7"), start + LOCKOUT).is_ok());
    }

    #[test]
    fn forgets_old_failures() {
        let limiter = Limiter::default();
        let start = Instant::now();
        for _ in 0..MAX_FAILURES - 1 {
            limiter.attempt_at(ip("203.0.113.7"), start).unwrap();
        }
        assert_eq!(limiter.attempt_at(ip("203.0.113.7"), start + WINDOW), Ok(false));
    }

    #[test]
    fn counts_remaining_tries() {
        let limiter = Limiter::default();
        let ip = ip("203.0.113.7");
        assert_eq!(limiter.remaining(ip), MAX_FAILURES);
        limiter.attempt(ip).unwrap();
        assert_eq!(limiter.remaining(ip), MAX_FAILURES - 1);
        for _ in 1..MAX_FAILURES {
            limiter.attempt(ip).unwrap();
        }
        assert_eq!(limiter.remaining(ip), 0);
    }

    #[test]
    fn success_resets() {
        let limiter = Limiter::default();
        let ip = ip("203.0.113.7");
        for _ in 0..MAX_FAILURES - 1 {
            limiter.attempt(ip).unwrap();
        }
        limiter.succeed(ip);
        assert_eq!(limiter.remaining(ip), MAX_FAILURES);
    }

    #[test]
    fn counts_ipv6_per_64() {
        let limiter = Limiter::default();
        for i in 0..MAX_FAILURES {
            limiter.attempt(ip(&format!("2001:db8:1:2::{i}"))).unwrap();
        }
        assert!(limiter.attempt(ip("2001:db8:1:2:ffff::1")).is_err());
        assert!(limiter.attempt(ip("2001:db8:1:3::1")).is_ok());
    }

    #[test]
    fn limits_users_by_name() {
        let limiter: Limiter<String> = Limiter::new(2);
        assert_eq!(limiter.attempt("ana".into()), Ok(false));
        assert_eq!(limiter.attempt("ana".into()), Ok(true));
        assert!(limiter.attempt("ana".into()).is_err());
        assert!(limiter.attempt("ben".into()).is_ok());
    }

    #[test]
    fn caps_connections() {
        let limit = ConnLimit::new(2, 3);
        let a = limit.acquire(ip("203.0.113.7")).unwrap();
        let _b = limit.acquire(ip("203.0.113.7")).unwrap();
        assert!(limit.acquire(ip("203.0.113.7")).is_none());
        let _c = limit.acquire(ip("127.0.0.1")).unwrap();
        assert!(limit.acquire(ip("198.51.100.1")).is_none(), "total reached");
        drop(a);
        assert!(limit.acquire(ip("203.0.113.7")).is_some());
    }
}
