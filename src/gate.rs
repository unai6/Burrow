//! The visitor password: a login page on each protected tunnel, and session cookies
//! that let visitors in afterwards. It runs on the server, so requests without a
//! valid session never reach the tunnel or the local app.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::header::HeaderValue;
use hyper::http::request::Parts;
use hyper::{Method, Response, StatusCode};

use crate::access;
use crate::limiter::{Limiter, LOCKOUT};
use crate::proxy::{self, Body};

pub const LOGIN_PATH: &str = "/_burrow/login";
/// On https the `__Host-` name stops other tunnels, which share the parent domain,
/// from setting or overwriting this cookie: browsers only accept it from this host.
const COOKIE: &str = "__Host-burrow_session";
/// The name on plain http, where browsers don't allow `__Host-`.
const COOKIE_INSECURE: &str = "burrow_session";
const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
/// Per tunnel, so logging in over and over can't use up memory.
const MAX_SESSIONS: usize = 10_000;
const MAX_FORM: usize = 8 * 1024;

#[derive(Default)]
pub struct Sessions {
    /// Tunnel name → its sessions.
    tunnels: Mutex<HashMap<String, TunnelSessions>>,
}

struct TunnelSessions {
    /// Sessions only count for the password they were opened with.
    password_hash: String,
    /// Token → expiry.
    tokens: HashMap<String, Instant>,
}

impl Sessions {
    /// Call when a tunnel (re)connects: a changed password logs everyone out. Also
    /// forgets expired sessions, and closed tunnels left with none.
    pub fn set_password(&self, name: &str, password_hash: Option<&str>, is_open: impl Fn(&str) -> bool) {
        let mut tunnels = self.tunnels.lock().unwrap();
        let now = Instant::now();
        tunnels.retain(|tunnel, sessions| {
            sessions.tokens.retain(|_, expiry| *expiry > now);
            tunnel == name || is_open(tunnel) || !sessions.tokens.is_empty()
        });
        match password_hash {
            Some(hash) if tunnels.get(name).is_some_and(|t| t.password_hash == hash) => {}
            Some(hash) => {
                tunnels.insert(name.into(), TunnelSessions { password_hash: hash.into(), tokens: HashMap::new() });
            }
            None => {
                tunnels.remove(name);
            }
        }
    }

    fn is_valid(&self, name: &str, token: &str) -> bool {
        let tunnels = self.tunnels.lock().unwrap();
        tunnels
            .get(name)
            .and_then(|t| t.tokens.get(token))
            .is_some_and(|expiry| *expiry > Instant::now())
    }

    fn create(&self, name: &str) -> Option<String> {
        let mut tunnels = self.tunnels.lock().unwrap();
        let tunnel = tunnels.get_mut(name)?;
        let now = Instant::now();
        tunnel.tokens.retain(|_, expiry| *expiry > now);
        if tunnel.tokens.len() >= MAX_SESSIONS {
            let oldest = tunnel.tokens.iter().min_by_key(|(_, expiry)| **expiry).map(|(t, _)| t.clone());
            if let Some(oldest) = oldest {
                tunnel.tokens.remove(&oldest);
            }
        }
        let token = access::random_secret();
        tunnel.tokens.insert(token.clone(), now + SESSION_TTL);
        Some(token)
    }
}

pub enum Gate {
    /// Let the request through (the burrow cookie has been removed from it).
    Open(Incoming),
    /// Answer the visitor directly, e.g. with the login page.
    Answer(Response<Body>),
    /// A wrong password or lockout; the reason is reported to the tunnel client.
    Deny(&'static str, Response<Body>),
}

pub struct Visitor<'a> {
    pub name: &'a str,
    pub password_hash: &'a str,
    pub ip: IpAddr,
    /// Mark the cookie `Secure` (public URLs are https).
    pub secure: bool,
    /// Path prefixes that don't need the password.
    pub public_paths: &'a [String],
}

pub async fn check(sessions: &Sessions, limiter: &Limiter, visitor: &Visitor<'_>, parts: &mut Parts, body: Incoming) -> Gate {
    let path = parts.uri.path();
    if path == LOGIN_PATH {
        if parts.method != Method::POST {
            let next = proxy::query_value(parts.uri.query().unwrap_or(""), "next");
            return Gate::Answer(login_page(StatusCode::OK, None, &safe_next(next.as_deref())));
        }
        return log_in(sessions, limiter, visitor, body).await;
    }
    let public = access::is_public(path, visitor.public_paths);
    if take_cookie(parts, visitor.secure).is_some_and(|token| sessions.is_valid(visitor.name, &token)) || public {
        return Gate::Open(body);
    }
    let next = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    Gate::Answer(login_page(StatusCode::UNAUTHORIZED, None, &safe_next(Some(next))))
}

async fn log_in(sessions: &Sessions, limiter: &Limiter, visitor: &Visitor<'_>, body: Incoming) -> Gate {
    // Counted as a failure up front, so tries made in parallel can't get past the limit.
    let locked_now = match limiter.attempt(visitor.ip) {
        Ok(locked_now) => locked_now,
        Err(left) => return Gate::Deny("locked", locked_page(left)),
    };
    let form = match Limited::new(body, MAX_FORM).collect().await {
        Ok(collected) => String::from_utf8_lossy(&collected.to_bytes()).into_owned(),
        Err(_) => return Gate::Answer(proxy::page(StatusCode::PAYLOAD_TOO_LARGE, "Too large", "That form is too large.")),
    };
    let password = proxy::query_value(&form, "password").unwrap_or_default();
    let next = safe_next(proxy::query_value(&form, "next").as_deref());
    if !access::check_password(password, visitor.password_hash.to_owned()).await {
        if locked_now {
            return Gate::Deny("locked", locked_page(LOCKOUT));
        }
        return Gate::Deny("password", login_page(StatusCode::UNAUTHORIZED, Some("Wrong password."), &next));
    }
    limiter.succeed(visitor.ip);
    let Some(token) = sessions.create(visitor.name) else {
        return Gate::Answer(proxy::page(StatusCode::SERVICE_UNAVAILABLE, "Try again", "The tunnel is reconnecting."));
    };
    let cookie = if visitor.secure {
        format!("{COOKIE}={token}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax; Secure", SESSION_TTL.as_secs())
    } else {
        format!("{COOKIE_INSECURE}={token}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax", SESSION_TTL.as_secs())
    };
    Gate::Answer(
        Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header("location", next)
            .header("set-cookie", cookie)
            .header("cache-control", "no-store")
            .body(proxy::empty())
            .expect("valid response"),
    )
}

/// Removes the burrow cookies so the local app never sees them, and returns the
/// value of the one this tunnel uses.
fn take_cookie(parts: &mut Parts, secure: bool) -> Option<String> {
    let wanted = if secure { COOKIE } else { COOKIE_INSECURE };
    let mut token = None;
    let mut kept = Vec::new();
    for value in parts.headers.get_all("cookie") {
        for pair in value.to_str().unwrap_or("").split(';') {
            let pair = pair.trim();
            match pair.split_once('=') {
                Some((name, value)) if name == wanted => token = Some(value.to_owned()),
                Some((name, _)) if name == COOKIE || name == COOKIE_INSECURE => {}
                _ if !pair.is_empty() => kept.push(pair.to_owned()),
                _ => {}
            }
        }
    }
    parts.headers.remove("cookie");
    if !kept.is_empty() {
        if let Ok(value) = HeaderValue::from_str(&kept.join("; ")) {
            parts.headers.insert("cookie", value);
        }
    }
    token
}

/// Only same-site paths, so the login page can't redirect visitors elsewhere.
fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(next) if next.starts_with('/') && !next.starts_with("//") && !next.contains('\\') && !next.starts_with(LOGIN_PATH) => {
            next.to_owned()
        }
        _ => "/".to_owned(),
    }
}

fn login_page(status: StatusCode, error: Option<&str>, next: &str) -> Response<Body> {
    let error = error.map(|e| format!("<p class=\"error\" role=\"alert\">{}</p>", proxy::escape(e))).unwrap_or_default();
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Password required</title>\
         <style>:root{{color-scheme:light dark}}body{{font:16px/1.5 system-ui,sans-serif;max-width:22rem;\
         margin:18vh auto;padding:0 1rem}}h1{{font-size:1.3rem;margin:0 0 .25rem}}p{{opacity:.75;margin:0 0 1.25rem}}\
         input,button{{font:inherit;width:100%;padding:.6rem .75rem;border-radius:8px;border:1px solid #8886;\
         box-sizing:border-box}}button{{margin-top:.75rem;cursor:pointer;font-weight:600}}\
         .error{{color:#d33;opacity:1}}small{{display:block;margin-top:2rem;opacity:.5}}</style></head>\
         <body><h1>Password required</h1><p>This tunnel is protected.</p>{error}\
         <form method=\"post\" action=\"{LOGIN_PATH}\"><input type=\"hidden\" name=\"next\" value=\"{next}\">\
         <input type=\"password\" name=\"password\" placeholder=\"Password\" autocomplete=\"current-password\" \
         required autofocus aria-label=\"Password\"><button type=\"submit\">Continue</button></form>\
         <small>burrow</small></body></html>",
        next = proxy::escape(next),
    );
    Response::builder()
        .status(status)
        .header("content-type", "text/html; charset=utf-8")
        .header("cache-control", "no-store")
        .header("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        .body(proxy::full(html))
        .expect("valid response")
}

fn locked_page(left: Duration) -> Response<Body> {
    let minutes = left.as_secs().div_ceil(60).max(1);
    let mut response = proxy::page(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many attempts",
        &format!("Too many wrong passwords from your address. Try again in {minutes} min."),
    );
    if let Ok(value) = HeaderValue::from_str(&left.as_secs().to_string()) {
        response.headers_mut().insert("retry-after", value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_forms() {
        assert_eq!(proxy::query_value("next=%2Fapi%3Fa%3D1&password=p%40ss+word", "password").as_deref(), Some("p@ss word"));
        assert_eq!(proxy::query_value("next=%2Fapi%3Fa%3D1&password=x", "next").as_deref(), Some("/api?a=1"));
        assert_eq!(proxy::query_value("a=1", "password"), None);
        assert_eq!(proxy::percent_decode("100%"), "100%");
        assert_eq!(proxy::percent_decode("%zz"), "%zz");
    }

    #[test]
    fn keeps_redirects_on_site() {
        assert_eq!(safe_next(Some("/admin?x=1")), "/admin?x=1");
        assert_eq!(safe_next(Some("//evil.example")), "/");
        assert_eq!(safe_next(Some("https://evil.example")), "/");
        assert_eq!(safe_next(Some("/\\evil.example")), "/");
        assert_eq!(safe_next(Some(LOGIN_PATH)), "/");
        assert_eq!(safe_next(None), "/");
    }

    #[test]
    fn sessions_follow_the_password() {
        let sessions = Sessions::default();
        assert!(sessions.create("app").is_none());
        sessions.set_password("app", Some("hash1"), |_| false);
        let token = sessions.create("app").unwrap();
        assert!(sessions.is_valid("app", &token));
        assert!(!sessions.is_valid("other", &token));
        sessions.set_password("app", Some("hash1"), |_| false);
        assert!(sessions.is_valid("app", &token));
        sessions.set_password("app", Some("hash2"), |_| false);
        assert!(!sessions.is_valid("app", &token));

        // Closed tunnels without live sessions are forgotten when another tunnel
        // connects; open ones are kept.
        sessions.set_password("other", Some("hash3"), |name| name == "app");
        assert!(sessions.tunnels.lock().unwrap().contains_key("app"));
        sessions.set_password("other", Some("hash3"), |_| false);
        assert!(!sessions.tunnels.lock().unwrap().contains_key("app"));
    }

    #[test]
    fn strips_the_session_cookie() {
        let (mut parts, ()) = hyper::Request::builder()
            .header("cookie", "theme=dark; __Host-burrow_session=abc; burrow_session=planted")
            .header("cookie", "lang=es")
            .body(())
            .unwrap()
            .into_parts();
        assert_eq!(take_cookie(&mut parts, true).as_deref(), Some("abc"));
        assert_eq!(parts.headers.get("cookie").unwrap(), "theme=dark; lang=es");
    }
}
