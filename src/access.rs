//! Password hashing and IP rules, shared by the server and the client.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use anyhow::{bail, Context, Result};
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use ipnet::IpNet;
use rand::distributions::Alphanumeric;
use rand::Rng;
use tokio::sync::Semaphore;

/// Shortest password accepted for accounts and tunnels.
pub const MIN_PASSWORD_LEN: usize = 8;

/// Argon2id hash in PHC format (`$argon2id$v=19$...`), safe to store or send.
pub fn hash_password(password: &str) -> Result<String> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        bail!("passwords need at least {MIN_PASSWORD_LEN} characters");
    }
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("can't hash the password: {e}"))?
        .to_string())
}

/// Constant time. Takes ~50 ms and ~19 MiB on purpose, so use `check_password` from
/// async code.
pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
}

/// Password checks allowed at once. Each one takes ~19 MiB, so without a cap a flood
/// of logins could use up the server's memory; extra checks wait their turn.
const MAX_CONCURRENT_CHECKS: usize = 4;

/// `verify_password` off the async threads, at most `MAX_CONCURRENT_CHECKS` at once.
pub async fn check_password(password: String, hash: String) -> bool {
    static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    let slots = SLOTS.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_CHECKS))).clone();
    let Ok(permit) = slots.acquire_owned().await else { return false };
    // The permit moves into the task, so a caller that gives up doesn't free its
    // slot while the check still runs.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verify_password(&password, &hash)
    })
    .await
    .unwrap_or(false)
}

pub fn is_password_hash(hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|parsed| parsed.algorithm.as_str().starts_with("argon2"))
}

/// Long random secret for session cookies and resume keys.
pub fn random_secret() -> String {
    rand::thread_rng().sample_iter(Alphanumeric).take(32).map(char::from).collect()
}

/// `203.0.113.7` or `203.0.113.0/24` (IPv4 or IPv6).
pub fn parse_rule(rule: &str) -> Result<IpNet> {
    let rule = rule.trim();
    if let Ok(ip) = rule.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    rule.parse::<IpNet>().with_context(|| format!("'{rule}' isn't an IP address or CIDR range"))
}

pub fn parse_rules(rules: &[String]) -> Result<Vec<IpNet>> {
    rules.iter().map(|rule| parse_rule(rule)).collect()
}

/// A public path prefix: absolute, without `.`/`..` segments, query or encoded characters.
pub fn check_public_path(prefix: &str) -> Result<()> {
    let valid = prefix.starts_with('/')
        && !prefix.contains(['?', '#', '%', '\\'])
        && !prefix.split('/').any(|segment| segment == "." || segment == "..");
    if !valid {
        bail!("'{prefix}' isn't a valid public path, e.g. /public");
    }
    Ok(())
}

pub fn check_public_paths(prefixes: &[String]) -> Result<()> {
    prefixes.iter().try_for_each(|prefix| check_public_path(prefix))
}

/// Whether `path` is one of `prefixes` or below one, by whole segments. Paths with
/// `.`/`..` segments or backslashes, plain or percent-encoded, never are, so they
/// can't climb out of a public prefix into a protected path.
pub fn is_public(path: &str, prefixes: &[String]) -> bool {
    // Decode until nothing changes, so double-encoded dots can't reach an app that
    // decodes twice.
    let mut decoded = path.to_owned();
    for _ in 0..3 {
        let next = crate::proxy::percent_decode(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let climbs = decoded.split('/').any(|segment| {
        // Tomcat and Spring drop `;` parameters, so `..;x` is `..` to them.
        let segment = segment.split(';').next().unwrap_or("");
        segment == "." || segment == ".."
    });
    if climbs || decoded.contains('\\') {
        return false;
    }
    prefixes.iter().any(|prefix| {
        let prefix = prefix.trim_end_matches('/');
        prefix.is_empty() || path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Constant-time string comparison, for secrets.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_and_verifies() {
        let hash = hash_password("correct horse").unwrap();
        assert!(is_password_hash(&hash));
        assert!(verify_password("correct horse", &hash));
        assert!(!verify_password("correct horsE", &hash));
        assert!(!verify_password("correct horse", "not a hash"));
        assert!(hash_password("short").is_err());
    }

    #[test]
    fn parses_rules() {
        let net = parse_rule("203.0.113.0/24").unwrap();
        assert!(net.contains(&"203.0.113.99".parse::<IpAddr>().unwrap()));
        assert!(!net.contains(&"203.0.114.1".parse::<IpAddr>().unwrap()));
        let single = parse_rule(" 2001:db8::1 ").unwrap();
        assert!(single.contains(&"2001:db8::1".parse::<IpAddr>().unwrap()));
        assert!(parse_rule("example.com").is_err());
    }

    #[test]
    fn matches_public_paths() {
        let prefixes = vec!["/api/public".to_owned()];
        assert!(is_public("/api/public", &prefixes));
        assert!(is_public("/api/public/files", &prefixes));
        assert!(!is_public("/api/publicX", &prefixes));
        assert!(!is_public("/api", &prefixes));
        assert!(!is_public("/api/public/../../admin", &prefixes));
        assert!(!is_public("/api/public/%2e%2e/admin", &prefixes));
        assert!(!is_public("/api/public/..%5cadmin", &prefixes));
        assert!(!is_public("/api/public/..;/..;/admin", &prefixes));
        assert!(!is_public("/api/public/%252e%252e/admin", &prefixes));
        assert!(is_public("/api/public/a;v=1", &prefixes));
        assert!(is_public("/api/public/files", &["/api/public/".to_owned()]));
        assert!(!is_public("/anything", &[]));
    }

    #[test]
    fn validates_public_paths() {
        assert!(check_public_path("/api/public").is_ok());
        assert!(check_public_path("api/public").is_err());
        assert!(check_public_path("/v1/../admin").is_err());
        assert!(check_public_path("/v1/%2e%2e").is_err());
        assert!(check_public_path("/v1?x=1").is_err());
    }

    #[test]
    fn compares_secrets() {
        assert!(constant_time_eq("secret", "secret"));
        assert!(!constant_time_eq("secret", "secreT"));
        assert!(!constant_time_eq("secret", "secrets"));
    }
}
