//! The local web inspector (http://127.0.0.1:4040): lists the requests that came
//! through the tunnel with their status, timing and headers, and the visitors the
//! server turned away.
//!
//! It needs a password (or the random key in the URL burrow prints), and only answers
//! to localhost names, so neither other users of the machine nor web pages using DNS
//! rebinding can read the traffic.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderValue, CACHE_CONTROL, CONTENT_TYPE, HOST};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use tokio::net::TcpListener;

use crate::access;
use crate::proxy::{self, Body};

const PAGE: &str = include_str!("inspector.html");
const MAX_RECORDS: usize = 500;
const COOKIE: &str = "burrow_inspector";
/// Inspector logins kept at once; the oldest is dropped beyond this.
const MAX_SESSIONS: usize = 32;

#[derive(Serialize, Clone, Default, Debug)]
pub struct Record {
    pub id: u64,
    /// Unix time in milliseconds.
    pub time: u64,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: f64,
    pub client_ip: Option<String>,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    /// Set when the server turned the visitor away: `password`, `locked`, `blocked`
    /// or `not-allowed`. Such requests never reached the local app.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denied: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Status {
    pub online: bool,
    pub url: Option<String>,
    pub target: String,
    pub total: u64,
    /// Why the tunnel isn't online, e.g. a refused login.
    pub error: Option<String>,
}

type Listener = Box<dyn Fn(&Record) + Send + Sync>;
type StatusListener = Box<dyn Fn(&Status) + Send + Sync>;

pub struct Inspector {
    target: String,
    state: Mutex<State>,
    listener: Mutex<Option<Listener>>,
    status_listener: Mutex<Option<StatusListener>>,
}

#[derive(Default)]
struct State {
    online: bool,
    url: Option<String>,
    error: Option<String>,
    total: u64,
    next_id: u64,
    /// Newest first.
    records: VecDeque<Record>,
}

impl Inspector {
    pub fn new(target: &str) -> Self {
        Self { target: target.into(), state: Mutex::default(), listener: Mutex::new(None), status_listener: Mutex::new(None) }
    }

    /// Called with every new record, e.g. to show notifications.
    pub fn on_record(&self, listener: impl Fn(&Record) + Send + Sync + 'static) {
        *self.listener.lock().unwrap() = Some(Box::new(listener));
    }

    /// Called whenever the tunnel goes online or offline, or fails.
    pub fn on_status(&self, listener: impl Fn(&Status) + Send + Sync + 'static) {
        *self.status_listener.lock().unwrap() = Some(Box::new(listener));
    }

    pub fn set_online(&self, url: &str) {
        {
            let mut state = self.state.lock().unwrap();
            state.online = true;
            state.url = Some(url.into());
            state.error = None;
        }
        self.status_changed();
    }

    pub fn set_offline(&self) {
        self.state.lock().unwrap().online = false;
        self.status_changed();
    }

    pub fn set_error(&self, error: &str) {
        {
            let mut state = self.state.lock().unwrap();
            state.online = false;
            state.error = Some(error.into());
        }
        self.status_changed();
    }

    fn status_changed(&self) {
        if let Some(listener) = &*self.status_listener.lock().unwrap() {
            listener(&self.status());
        }
    }

    pub fn record(&self, mut record: Record) {
        let mut state = self.state.lock().unwrap();
        state.next_id += 1;
        state.total += 1;
        record.id = state.next_id;
        record.time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
        state.records.push_front(record.clone());
        state.records.truncate(MAX_RECORDS);
        drop(state);
        if let Some(listener) = &*self.listener.lock().unwrap() {
            listener(&record);
        }
    }

    pub fn status(&self) -> Status {
        let state = self.state.lock().unwrap();
        Status {
            online: state.online,
            url: state.url.clone(),
            target: self.target.clone(),
            total: state.total,
            error: state.error.clone(),
        }
    }

    /// Newest first.
    pub fn records(&self) -> Vec<Record> {
        self.state.lock().unwrap().records.iter().cloned().collect()
    }

    pub fn clear(&self) {
        self.state.lock().unwrap().records.clear();
    }
}

pub fn header_list(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
        .collect()
}

/// Who may use the web inspector: whoever knows `secret` (a password, or the random
/// key in the printed URL), from then on by session cookie.
struct Web {
    inspector: Arc<Inspector>,
    secret: String,
    port: u16,
    /// Oldest first.
    sessions: Mutex<VecDeque<String>>,
}

pub async fn serve(inspector: Arc<Inspector>, listener: TcpListener, secret: String) {
    let port = listener.local_addr().map_or(0, |addr: SocketAddr| addr.port());
    let web = Arc::new(Web { inspector, secret, port, sessions: Mutex::default() });
    loop {
        let Ok((tcp, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let web = web.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req: Request<Incoming>| {
                let web = web.clone();
                async move { Ok::<_, Infallible>(web.handle(req).await) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(30))
                .serve_connection(TokioIo::new(tcp), service)
                .await;
        });
    }
}

impl Web {
    async fn handle(&self, req: Request<Incoming>) -> Response<Body> {
        // DNS rebinding: a web page that points its own name at 127.0.0.1 arrives with that name.
        let host = req.headers().get(HOST).and_then(|h| h.to_str().ok()).unwrap_or("");
        let local = ["127.0.0.1", "localhost", "[::1]"].iter().any(|name| host == format!("{name}:{}", self.port));
        if !local {
            return proxy::page(StatusCode::FORBIDDEN, "Forbidden", "Open the inspector at 127.0.0.1.");
        }
        if let Some(key) = proxy::query_value(req.uri().query().unwrap_or(""), "key") {
            if access::constant_time_eq(&key, &self.secret) {
                return self.start_session();
            }
        }
        if req.uri().path() == "/login" && req.method() == Method::POST {
            let form = match Limited::new(req.into_body(), 4096).collect().await {
                Ok(body) => String::from_utf8_lossy(&body.to_bytes()).into_owned(),
                Err(_) => String::new(),
            };
            let password = proxy::query_value(&form, "password").unwrap_or_default();
            if access::constant_time_eq(&password, &self.secret) {
                return self.start_session();
            }
            // Slow down guessing.
            tokio::time::sleep(Duration::from_millis(500)).await;
            return login_page(true);
        }
        if !self.has_session(&req) {
            return login_page(false);
        }
        route(&self.inspector, &req)
    }

    fn start_session(&self) -> Response<Body> {
        let token = access::random_secret();
        let mut sessions = self.sessions.lock().unwrap();
        sessions.push_back(token.clone());
        if sessions.len() > MAX_SESSIONS {
            sessions.pop_front();
        }
        drop(sessions);
        Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header("location", "/")
            .header("set-cookie", format!("{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict"))
            .body(proxy::empty())
            .expect("valid response")
    }

    fn has_session(&self, req: &Request<Incoming>) -> bool {
        let sessions = self.sessions.lock().unwrap();
        req.headers()
            .get_all("cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| pair.trim().strip_prefix(&format!("{COOKIE}=")).map(str::to_owned))
            .any(|token| sessions.contains(&token))
    }
}

fn login_page(wrong: bool) -> Response<Body> {
    let error = if wrong { "<p class=\"error\" role=\"alert\">Wrong password.</p>" } else { "" };
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>burrow inspector</title>\
         <style>:root{{color-scheme:light dark}}body{{font:16px/1.5 system-ui,sans-serif;max-width:22rem;\
         margin:18vh auto;padding:0 1rem}}h1{{font-size:1.3rem;margin:0 0 .25rem}}p{{opacity:.75;margin:0 0 1.25rem}}\
         input,button{{font:inherit;width:100%;padding:.6rem .75rem;border-radius:8px;border:1px solid #8886;\
         box-sizing:border-box}}button{{margin-top:.75rem;cursor:pointer;font-weight:600}}.error{{color:#d33;opacity:1}}</style>\
         </head><body><h1>burrow inspector</h1><p>Enter the inspector password, or open the link burrow printed.</p>\
         {error}<form method=\"post\" action=\"/login\"><input type=\"password\" name=\"password\" \
         placeholder=\"Password\" autocomplete=\"current-password\" required autofocus aria-label=\"Password\">\
         <button type=\"submit\">Open</button></form></body></html>"
    );
    let mut response = respond("text/html; charset=utf-8", html);
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    response
        .headers_mut()
        .insert("content-security-policy", HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"));
    response
}

fn route(inspector: &Inspector, req: &Request<Incoming>) -> Response<Body> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/") => page(),
        (&Method::GET, "/api/status") => json(&inspector.status()),
        (&Method::GET, "/api/requests") => json(&inspector.records()),
        (&Method::DELETE, "/api/requests") => {
            inspector.clear();
            json(&serde_json::json!({ "ok": true }))
        }
        _ => proxy::page(StatusCode::NOT_FOUND, "Not found", "The inspector has no such page."),
    }
}

/// The inspector page, with a CSP that only runs its own script and style.
fn page() -> Response<Body> {
    let nonce = access::random_secret();
    let html = PAGE
        .replacen("<script>", &format!("<script nonce=\"{nonce}\">"), 1)
        .replacen("<style>", &format!("<style nonce=\"{nonce}\">"), 1);
    let mut response = respond("text/html; charset=utf-8", html);
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; \
         base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    response.headers_mut().insert("content-security-policy", HeaderValue::from_str(&csp).expect("valid header"));
    response
}

fn json(value: &impl Serialize) -> Response<Body> {
    respond("application/json", serde_json::to_string(value).expect("serializable"))
}

fn respond(content_type: &'static str, body: String) -> Response<Body> {
    Response::builder()
        .header(CONTENT_TYPE, content_type)
        .header(CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .body(proxy::full(body))
        .expect("valid response")
}
