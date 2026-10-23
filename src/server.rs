//! `burrow server`: accepts tunnel clients and routes public requests for
//! `<name>.<domain>` to the client that registered `<name>`.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Args;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::http2::{self, SendRequest};
use hyper::header::{HeaderValue, HOST, LOCATION, UPGRADE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use ipnet::IpNet;
use rand::Rng;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::access;
use crate::accounts::Accounts;
use crate::gate::{self, Gate, Sessions};
use crate::limiter::{ConnLimit, Limiter, LOCKOUT};
use crate::protocol::{self, BoxIo, Event, Hello, Welcome};
use crate::proxy::{self, Body};
use crate::tls;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Pings on idle tunnels, so a client that vanished frees its name within ~35 s.
const KEEPALIVE: Duration = Duration::from_secs(15);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);
/// Answers Caddy's on-demand TLS check, see the README.
const ASK_PATH: &str = "/_burrow/ask";
/// Wrong passwords for one user, from any address, before that user is locked out
/// for 15 minutes. Higher than the per-address limit so one guesser rarely locks
/// out the owner, but it caps guessing spread over many addresses.
const USER_MAX_FAILURES: u32 = 20;
/// Open connections allowed per client address (IPv6: per /64) and in total, well
/// below the 65536 file descriptors the systemd unit allows.
const PUBLIC_CONNS_PER_CLIENT: usize = 256;
const PUBLIC_CONNS_TOTAL: usize = 30_000;
const TUNNEL_CONNS_PER_CLIENT: usize = 32;
const TUNNEL_CONNS_TOTAL: usize = 5_000;
/// Closes public connections that don't send a request's headers in time, so idle
/// connections can't pile up.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Args)]
pub struct ServerArgs {
    /// Base domain. Tunnels are served at <name>.<domain>, so point *.<domain> at this machine.
    #[arg(long, env = "BURROW_DOMAIN")]
    domain: String,
    /// Accounts file (see `burrow user add`). Clients then log in with a user and
    /// password, and each fixed name belongs to the first user who opens it. Instead,
    /// BURROW_TOKEN can hold a single shared secret (it's only read from the
    /// environment, so it never shows up in `ps` or shell history).
    #[arg(long, env = "BURROW_USERS")]
    users: Option<PathBuf>,
    /// Where to keep which user owns which name. systemd's StateDirectory= sets it.
    #[arg(long, env = "STATE_DIRECTORY")]
    state_dir: Option<PathBuf>,
    /// Certificate chain (PEM) covering <domain> and *.<domain>. Enables HTTPS.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    /// Private key (PEM) for --tls-cert.
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Use the certificate only for the tunnel port, and serve public traffic as plain
    /// HTTP on --http-addr, for a proxy in front (Caddy) that handles public HTTPS.
    #[arg(long, requires = "tls_cert")]
    tunnel_tls_only: bool,
    /// Plain HTTP listener. With TLS it only redirects to HTTPS.
    #[arg(long, default_value = "0.0.0.0:80")]
    http_addr: SocketAddr,
    /// HTTPS listener, used with --tls-cert.
    #[arg(long, default_value = "0.0.0.0:443")]
    https_addr: SocketAddr,
    /// Where `burrow http` clients connect.
    #[arg(long, default_value = "0.0.0.0:4443")]
    tunnel_addr: SocketAddr,
    /// Scheme of public URLs, for when a proxy in front (Caddy, Cloudflare) terminates TLS.
    /// Default: https with --tls-cert, otherwise http.
    #[arg(long, value_parser = ["http", "https"])]
    public_scheme: Option<String>,
    /// Port of public URLs, when it differs from the listener's (e.g. behind a proxy).
    #[arg(long)]
    public_port: Option<u16>,
    /// Take the visitor's IP from X-Forwarded-For when the connection comes from
    /// localhost, i.e. from a proxy in front such as Caddy. Needed for IP rules and
    /// password lockouts to see real visitors behind a proxy.
    #[arg(long)]
    trust_proxy: bool,
}

struct State {
    domain: String,
    accounts: Option<Accounts>,
    token: Option<String>,
    trust_proxy: bool,
    scheme: String,
    /// `:8080`, or empty for the scheme's default port.
    port_suffix: String,
    tunnels: Mutex<HashMap<String, Tunnel>>,
    next_id: AtomicU64,
    /// Wrong account passwords on the tunnel port, by client IP.
    logins: Limiter,
    /// Wrong account passwords by user, so guessing from many addresses is limited too.
    user_logins: Limiter<String>,
    /// Wrong visitor passwords on public URLs, by visitor IP.
    visitors: Limiter,
    sessions: Sessions,
    /// Open connections on the public listeners and on the tunnel port.
    public_conns: ConnLimit,
    tunnel_conns: ConnLimit,
}

struct Tunnel {
    id: u64,
    resume: String,
    /// The account that opened it, on a server with --users.
    user: Option<String>,
    access: Arc<Rules>,
    sender: SendRequest<Body>,
}

/// A tunnel's `Access`, parsed.
#[derive(Default)]
struct Rules {
    password_hash: Option<String>,
    allow: Vec<IpNet>,
    block: Vec<IpNet>,
    public_paths: Vec<String>,
}

impl Rules {
    fn parse(access: &protocol::Access) -> Result<Self, String> {
        if let Some(hash) = &access.password_hash {
            if !access::is_password_hash(hash) {
                return Err("the visitor password must be sent as an Argon2 hash; update the client".into());
            }
        }
        Ok(Self {
            password_hash: access.password_hash.clone(),
            allow: access::parse_rules(&access.allow).map_err(|e| e.to_string())?,
            block: access::parse_rules(&access.block).map_err(|e| e.to_string())?,
            public_paths: {
                access::check_public_paths(&access.public_paths).map_err(|e| e.to_string())?;
                access.public_paths.clone()
            },
        })
    }

    /// Why `ip` may not come in, if it may not.
    fn deny_reason(&self, ip: IpAddr) -> Option<&'static str> {
        if self.block.iter().any(|net| net.contains(&ip)) {
            Some("blocked")
        } else if !self.allow.is_empty() && !self.allow.iter().any(|net| net.contains(&ip)) {
            Some("not-allowed")
        } else {
            None
        }
    }
}

impl State {
    fn url(&self, name: &str) -> String {
        format!("{}://{name}.{}{}", self.scheme, self.domain, self.port_suffix)
    }

    fn is_live(&self, name: &str) -> bool {
        self.tunnels.lock().unwrap().get(name).is_some_and(|t| !t.sender.is_closed())
    }
}

pub async fn run(args: ServerArgs) -> Result<()> {
    let domain = args.domain.trim_end_matches('.').to_ascii_lowercase();
    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(tls::server_config(cert, key)?),
        _ => None,
    };
    let public_tls = if args.tunnel_tls_only { None } else { tls.clone() };
    let scheme = args
        .public_scheme
        .clone()
        .unwrap_or_else(|| if public_tls.is_some() { "https" } else { "http" }.into());
    let listen_port = if public_tls.is_some() { args.https_addr.port() } else { args.http_addr.port() };
    let port = args.public_port.unwrap_or(listen_port);
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port_suffix = if port == default_port { String::new() } else { format!(":{port}") };
    let token = std::env::var("BURROW_TOKEN").ok().filter(|token| !token.is_empty());
    if args.users.is_some() && token.is_some() {
        bail!("use either --users or BURROW_TOKEN, not both");
    }
    let accounts = match &args.users {
        Some(path) => Some(Accounts::open(path, args.state_dir.as_deref())?),
        None => None,
    };
    if accounts.is_none() && token.is_none() {
        eprintln!("warning: no --users or BURROW_TOKEN, so anyone who can reach {} can open tunnels", args.tunnel_addr);
    }
    let behind_proxy = args.tunnel_tls_only || args.public_scheme.is_some() || args.public_port.is_some();
    if behind_proxy && !args.trust_proxy && args.http_addr.ip().is_loopback() {
        eprintln!(
            "warning: behind a proxy without --trust-proxy every visitor looks like {}, so IP rules \
             and password lockouts treat them all as one",
            args.http_addr.ip()
        );
    }

    let state = Arc::new(State {
        domain,
        accounts,
        token,
        trust_proxy: args.trust_proxy,
        scheme,
        port_suffix,
        tunnels: Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(1),
        logins: Limiter::default(),
        user_logins: Limiter::new(USER_MAX_FAILURES),
        visitors: Limiter::default(),
        sessions: Sessions::default(),
        public_conns: ConnLimit::new(PUBLIC_CONNS_PER_CLIENT, PUBLIC_CONNS_TOTAL),
        tunnel_conns: ConnLimit::new(TUNNEL_CONNS_PER_CLIENT, TUNNEL_CONNS_TOTAL),
    });

    let tunnel_listener = bind(args.tunnel_addr).await?;
    let http_listener = bind(args.http_addr).await?;
    let mut tasks = tokio::task::JoinSet::new();

    println!("burrow server for *.{}", state.domain);
    match (&args.users, &state.token) {
        (Some(path), _) => println!("  logins   users in {}", path.display()),
        (None, Some(_)) => println!("  logins   shared token"),
        (None, None) => println!("  logins   none (open to anyone)"),
    }
    println!("  tunnels  {} ({})", args.tunnel_addr, if tls.is_some() { "TLS" } else { "plain TCP" });
    let tunnel_tls = tls.map(|config| TlsAcceptor::from(Arc::new(config)));
    tasks.spawn(accept_tunnels(state.clone(), tunnel_listener, tunnel_tls));
    match public_tls {
        Some(mut config) => {
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let https_listener = bind(args.https_addr).await?;
            println!("  https    {}", args.https_addr);
            println!("  http     {} (redirects to https)", args.http_addr);
            tasks.spawn(serve_public(state.clone(), https_listener, Some(TlsAcceptor::from(Arc::new(config)))));
            tasks.spawn(serve_redirects(state.clone(), http_listener));
        }
        None => {
            println!("  http     {}", args.http_addr);
            tasks.spawn(serve_public(state.clone(), http_listener, None));
        }
    }
    println!("  urls     {}", state.url("<name>"));

    // The accept loops never return, so this only ends if one of them panics.
    if let Some(result) = tasks.join_next().await {
        result?;
    }
    Ok(())
}

async fn bind(addr: SocketAddr) -> Result<TcpListener> {
    TcpListener::bind(addr).await.with_context(|| {
        let hint = if addr.port() < 1024 { " (ports below 1024 need root or CAP_NET_BIND_SERVICE)" } else { "" };
        format!("can't listen on {addr}{hint}")
    })
}

async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                let _ = stream.set_nodelay(true);
                return (stream, addr);
            }
            // Usually out of file descriptors; back off instead of spinning.
            Err(e) => {
                eprintln!("accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

// MARK: Tunnels

async fn accept_tunnels(state: Arc<State>, listener: TcpListener, tls: Option<TlsAcceptor>) {
    loop {
        let (tcp, addr) = accept(&listener).await;
        let Some(slot) = state.tunnel_conns.acquire(addr.ip()) else { continue };
        let (state, tls) = (state.clone(), tls.clone());
        tokio::spawn(async move {
            let _slot = slot;
            if let Err(e) = handle_tunnel(state, tcp, addr, tls).await {
                eprintln!("{}  tunnel from {addr}: {e:#}", now());
            }
        });
    }
}

async fn handle_tunnel(state: Arc<State>, tcp: TcpStream, addr: SocketAddr, tls: Option<TlsAcceptor>) -> Result<()> {
    let mut io: BoxIo = match tls {
        Some(acceptor) => Box::new(timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await.context("TLS handshake timed out")??),
        None => Box::new(tcp),
    };
    let hello: Hello = timeout(HANDSHAKE_TIMEOUT, protocol::read_json(&mut io)).await.context("no hello")??;
    let accepted = match authenticate(&state, &hello, addr.ip()).await {
        Ok(_) if hello.check => {
            protocol::write_json(&mut io, &Welcome { ok: true, ..Welcome::default() }).await?;
            return Ok(());
        }
        Ok(user) => Rules::parse(&hello.access).and_then(|rules| Ok((choose_name(&state, &hello, user.as_deref())?, user, rules))),
        Err(reason) => Err(reason),
    };
    let (name, user, rules) = match accepted {
        Ok(accepted) => accepted,
        Err(reason) => {
            protocol::write_json(&mut io, &Welcome::rejected(&reason)).await?;
            bail!("refused: {reason}");
        }
    };
    let resume = access::random_secret();
    let url = state.url(&name);
    protocol::write_json(&mut io, &Welcome::accepted(&name, &url, &resume)).await?;

    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .keep_alive_interval(KEEPALIVE)
        .keep_alive_timeout(KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true);
    let (sender, connection) = builder.handshake::<_, Body>(TokioIo::new(io)).await?;
    let id = state.next_id.fetch_add(1, Ordering::Relaxed);
    {
        let mut tunnels = state.tunnels.lock().unwrap();
        if let Some(existing) = tunnels.get(&name) {
            if !existing.sender.is_closed() && !may_replace(existing, &hello, user.as_deref()) {
                bail!("{name} was taken by another client meanwhile");
            }
        }
        state.sessions.set_password(&name, rules.password_hash.as_deref(), |other| {
            tunnels.get(other).is_some_and(|t| !t.sender.is_closed())
        });
        // Replacing an entry drops the old connection's sender, which closes it.
        let old = tunnels.insert(name.clone(), Tunnel { id, resume, user: user.clone(), access: Arc::new(rules), sender });
        if let Some(old) = old.filter(|old| !old.sender.is_closed() && hello.resume.as_deref() != Some(old.resume.as_str())) {
            tell_replaced(old.sender);
        }
    }
    let who = user.map(|u| format!("{u}, ")).unwrap_or_default();
    println!("{}  up    {url}  ({who}{addr})", now());

    let result = connection.await;
    {
        let mut tunnels = state.tunnels.lock().unwrap();
        // A resumed session may already have replaced this one.
        if tunnels.get(&name).is_some_and(|t| t.id == id) {
            tunnels.remove(&name);
        }
    }
    match result {
        Ok(()) => println!("{}  down  {url}", now()),
        Err(e) => println!("{}  down  {url}  ({e})", now()),
    }
    Ok(())
}

/// Checks the client's credentials. Returns the user on a server with --users.
async fn authenticate(state: &State, hello: &Hello, ip: IpAddr) -> Result<Option<String>, String> {
    if hello.version != protocol::VERSION {
        return Err(format!(
            "this server speaks protocol {}, the client {}; use the same burrow version on both",
            protocol::VERSION,
            hello.version
        ));
    }
    if state.accounts.is_none() && state.token.is_none() {
        return Ok(None);
    }
    let credentials = match (&state.accounts, &hello.user, &hello.password) {
        (Some(_), Some(user), Some(password)) => Some((user.clone(), password.clone())),
        (Some(_), _, _) => return Err("this server needs a user and password (burrow login)".into()),
        (None, _, _) => None,
    };
    let locked_out = |what: &str, left: Duration| format!("too many failed logins {what}; try again in {} min", minutes(left));
    // Counted as failures up front, so tries made in parallel can't get past the limit.
    let ip_locked = state.logins.attempt(ip).map_err(|left| locked_out("from your address", left))?;
    let (ok, user_locked) = match (&state.accounts, credentials) {
        (Some(accounts), Some((user, password))) => {
            // Unknown users are counted too, so this doesn't reveal which users exist.
            let user_locked = state.user_logins.attempt(user.clone()).map_err(|left| locked_out(&format!("for {user}"), left))?;
            let hash = accounts.password_hash(&user).map_err(|e| {
                eprintln!("{}  {e:#}", now());
                "the server can't read its accounts".to_string()
            })?;
            // Verify against a dummy hash for unknown users too, so timing doesn't reveal which exist.
            let hash = hash.unwrap_or_else(|| dummy_hash().to_owned());
            if access::check_password(password, hash).await {
                state.logins.succeed(ip);
                state.user_logins.succeed(user.clone());
                return Ok(Some(user));
            }
            (false, user_locked.then_some(user))
        }
        _ => {
            let ok = hello.token.as_deref().zip(state.token.as_deref()).is_some_and(|(token, expected)| access::constant_time_eq(token, expected));
            (ok, None)
        }
    };
    if ok {
        state.logins.succeed(ip);
        return Ok(None);
    }
    let what = if state.accounts.is_some() { "wrong user or password" } else { "invalid token" };
    let lockout = minutes(LOCKOUT);
    if ip_locked {
        return Err(format!("{what}; that was the last try, so your address is locked out for {lockout} min"));
    }
    if let Some(user) = user_locked {
        return Err(format!("{what}; too many failed logins for {user}, so it's locked for {lockout} min"));
    }
    let left = state.logins.remaining(ip);
    Err(format!("{what} ({left} {} left before a {lockout}-minute lockout)", if left == 1 { "try" } else { "tries" }))
}

fn minutes(duration: Duration) -> u64 {
    duration.as_secs().div_ceil(60).max(1)
}

/// Hash of a random password, for timing-safe checks of unknown users.
fn dummy_hash() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| access::hash_password(&access::random_secret()).expect("hashing a random password"))
}

/// A live tunnel may be taken over by the same client resuming, or by its owner.
fn may_replace(existing: &Tunnel, hello: &Hello, user: Option<&str>) -> bool {
    hello.resume.as_deref() == Some(existing.resume.as_str()) || (user.is_some() && existing.user.as_deref() == user)
}

fn choose_name(state: &State, hello: &Hello, user: Option<&str>) -> Result<String, String> {
    let Some(requested) = &hello.subdomain else {
        let tunnels = state.tunnels.lock().unwrap();
        return Ok(loop {
            let name = random_name();
            if !tunnels.contains_key(&name) {
                break name;
            }
        });
    };
    let name = requested.to_ascii_lowercase();
    if !valid_name(&name) {
        return Err(format!("'{name}' isn't a valid subdomain: use a-z, 0-9 and '-', up to 63 characters"));
    }
    if let (Some(accounts), Some(user)) = (&state.accounts, user) {
        accounts.claim(&name, user)?;
    }
    let replaces = {
        let tunnels = state.tunnels.lock().unwrap();
        tunnels.get(&name).is_some_and(|t| may_replace(t, hello, user))
    };
    if state.is_live(&name) && !replaces {
        return Err(format!("{name} is already in use"));
    }
    Ok(name)
}

fn valid_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn random_name() -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..8).map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char).collect()
}

// MARK: Public traffic

async fn serve_public(state: Arc<State>, listener: TcpListener, tls: Option<TlsAcceptor>) {
    loop {
        let (tcp, addr) = accept(&listener).await;
        let Some(slot) = state.public_conns.acquire(addr.ip()) else { continue };
        let (state, tls) = (state.clone(), tls.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let (io, proto): (BoxIo, &'static str) = match tls {
                Some(acceptor) => match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(stream)) => (Box::new(stream), "https"),
                    _ => return,
                },
                None => (Box::new(tcp), "http"),
            };
            let service = service_fn(move |req| forward(state.clone(), req, addr, proto));
            let mut builder = auto::Builder::new(TokioExecutor::new());
            builder.http1().timer(TokioTimer::new()).header_read_timeout(HEADER_READ_TIMEOUT);
            builder
                .http2()
                .timer(TokioTimer::new())
                .keep_alive_interval(KEEPALIVE)
                .keep_alive_timeout(KEEPALIVE_TIMEOUT);
            let _ = builder.serve_connection(TokioIo::new(io), service).await;
        });
    }
}

async fn forward(
    state: Arc<State>,
    req: Request<Incoming>,
    client: SocketAddr,
    proto: &'static str,
) -> Result<Response<Body>, Infallible> {
    let host = request_host(&req);
    let hostname = proxy::strip_port(&host).to_ascii_lowercase();
    let name = hostname
        .strip_suffix(&state.domain)
        .and_then(|rest| rest.strip_suffix('.'))
        .filter(|name| !name.is_empty() && !name.contains('.'));
    let Some(name) = name else {
        if req.uri().path() == ASK_PATH {
            return Ok(answer_ask(&state, &req));
        }
        if hostname == state.domain {
            return Ok(status_page(&state));
        }
        return Ok(proxy::page(StatusCode::NOT_FOUND, "Unknown host", &format!("{hostname} isn't served here.")));
    };

    let tunnel = state.tunnels.lock().unwrap().get(name).map(|t| (t.sender.clone(), t.access.clone()));
    let Some((mut sender, rules)) = tunnel else {
        return Ok(proxy::page(
            StatusCode::NOT_FOUND,
            "Tunnel not found",
            &format!("No tunnel is running at {hostname}."),
        ));
    };
    if req.headers().contains_key(UPGRADE) {
        return Ok(proxy::page(
            StatusCode::NOT_IMPLEMENTED,
            "Upgrades not supported",
            "burrow doesn't tunnel WebSocket or other upgraded connections yet.",
        ));
    }

    let (mut parts, body) = req.into_parts();
    let ip = visitor_ip(&state, &parts, client);
    if let Some(reason) = rules.deny_reason(ip) {
        let response = proxy::page(StatusCode::FORBIDDEN, "Forbidden", "Your address may not open this tunnel.");
        report(&sender, reason, ip, &parts, &response);
        return Ok(response);
    }
    let body = match &rules.password_hash {
        None => body,
        Some(hash) => {
            let visitor = gate::Visitor {
                name,
                password_hash: hash,
                ip,
                secure: state.scheme == "https",
                public_paths: &rules.public_paths,
            };
            match gate::check(&state.sessions, &state.visitors, &visitor, &mut parts, body).await {
                Gate::Open(body) => body,
                Gate::Answer(response) => return Ok(response),
                Gate::Deny(reason, response) => {
                    report(&sender, reason, ip, &parts, &response);
                    return Ok(response);
                }
            }
        }
    };
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    parts.uri = match Uri::builder().scheme(proto).authority(host.as_str()).path_and_query(path).build() {
        Ok(uri) => uri,
        Err(_) => return Ok(proxy::page(StatusCode::BAD_REQUEST, "Bad request", "Invalid host or path.")),
    };
    parts.version = Version::HTTP_2;
    proxy::strip_hop_by_hop(&mut parts.headers);
    // HTTP/2 carries the host in the URI's authority instead.
    parts.headers.remove(HOST);
    let headers = &mut parts.headers;
    // Only the address burrow vouches for: anything a visitor sent could be forged.
    if let Ok(value) = HeaderValue::from_str(&ip.to_string()) {
        headers.insert("x-forwarded-for", value);
    }
    if !headers.contains_key("x-forwarded-proto") {
        headers.insert("x-forwarded-proto", HeaderValue::from_static(proto));
    }
    if let Ok(value) = HeaderValue::from_str(&host) {
        headers.insert("x-forwarded-host", value);
    }

    if sender.ready().await.is_err() {
        return Ok(proxy::page(StatusCode::BAD_GATEWAY, "Tunnel offline", "The tunnel client disconnected."));
    }
    match sender.send_request(Request::from_parts(parts, body.boxed())).await {
        Ok(response) => {
            let (mut parts, body) = response.into_parts();
            proxy::strip_hop_by_hop(&mut parts.headers);
            parts.version = Version::HTTP_11;
            Ok(Response::from_parts(parts, body.boxed()))
        }
        Err(e) => Ok(proxy::page(
            StatusCode::BAD_GATEWAY,
            "Bad gateway",
            &format!("The tunnel didn't answer: {e}"),
        )),
    }
}

/// The visitor's address: the peer's, or with --trust-proxy, the one a local proxy
/// (Caddy) appended last to X-Forwarded-For.
fn visitor_ip(state: &State, parts: &hyper::http::request::Parts, peer: SocketAddr) -> IpAddr {
    if !state.trust_proxy || !peer.ip().is_loopback() {
        return peer.ip();
    }
    parts
        .headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .last()
        .and_then(|ip| ip.trim().parse().ok())
        .unwrap_or(peer.ip())
}

/// Tells a client its name was taken over by another session of the same user, so
/// it doesn't reconnect and take it back. Its connection closes once this is sent.
fn tell_replaced(mut sender: SendRequest<Body>) {
    let request = Request::builder()
        .method(hyper::Method::POST)
        .uri(format!("https://{}{}", protocol::EVENT_AUTHORITY, protocol::REPLACED_PATH))
        .version(Version::HTTP_2)
        .body(proxy::empty());
    let Ok(request) = request else { return };
    tokio::spawn(async move {
        if sender.ready().await.is_ok() {
            let _ = timeout(HANDSHAKE_TIMEOUT, sender.send_request(request)).await;
        }
    });
}

/// Tells the tunnel client about a visitor that was turned away, in the background.
fn report(sender: &SendRequest<Body>, reason: &str, ip: IpAddr, parts: &hyper::http::request::Parts, response: &Response<Body>) {
    let event = Event {
        denied: reason.into(),
        ip: ip.to_string(),
        method: parts.method.to_string(),
        path: parts.uri.path_and_query().map_or("/", |p| p.as_str()).to_owned(),
        status: response.status().as_u16(),
        headers: parts
            .headers
            .iter()
            .map(|(name, value)| (name.to_string(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
            .collect(),
    };
    let request = Request::builder()
        .method(hyper::Method::POST)
        .uri(format!("https://{}/", protocol::EVENT_AUTHORITY))
        .version(Version::HTTP_2)
        .body(proxy::full(serde_json::to_vec(&event).expect("serializable")));
    let Ok(request) = request else { return };
    let mut sender = sender.clone();
    tokio::spawn(async move {
        if sender.ready().await.is_ok() {
            let _ = sender.send_request(request).await;
        }
    });
}

/// Caddy's on-demand TLS asks `?domain=<host>` before getting a certificate; say yes
/// only for the base domain and live tunnels, so nobody can make it issue arbitrary ones.
fn answer_ask(state: &State, req: &Request<Incoming>) -> Response<Body> {
    let domain = req
        .uri()
        .query()
        .unwrap_or("")
        .split('&')
        .find_map(|pair| pair.strip_prefix("domain="))
        .unwrap_or("")
        .to_ascii_lowercase();
    let allowed = domain == state.domain
        || domain
            .strip_suffix(&state.domain)
            .and_then(|rest| rest.strip_suffix('.'))
            .is_some_and(|name| state.is_live(name));
    let status = if allowed { StatusCode::OK } else { StatusCode::NOT_FOUND };
    Response::builder().status(status).body(proxy::empty()).expect("valid response")
}

fn status_page(state: &State) -> Response<Body> {
    let live = state.tunnels.lock().unwrap().values().filter(|t| !t.sender.is_closed()).count();
    let tunnels = if live == 1 { "1 tunnel".to_string() } else { format!("{live} tunnels") };
    proxy::page(StatusCode::OK, "burrow is running", &format!("{tunnels} open on *.{}.", state.domain))
}

async fn serve_redirects(state: Arc<State>, listener: TcpListener) {
    loop {
        let (tcp, addr) = accept(&listener).await;
        let Some(slot) = state.public_conns.acquire(addr.ip()) else { continue };
        let state = state.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let service = service_fn(move |req: Request<Incoming>| {
                let response = redirect(&state, &req);
                async move { Ok::<_, Infallible>(response) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(TokioIo::new(tcp), service)
                .await;
        });
    }
}

fn redirect(state: &State, req: &Request<Incoming>) -> Response<Body> {
    let host = request_host(req);
    let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
    let location = format!("https://{}{}{path}", proxy::strip_port(&host), state.port_suffix);
    match HeaderValue::from_str(&location) {
        Ok(location) => Response::builder()
            .status(StatusCode::PERMANENT_REDIRECT)
            .header(LOCATION, location)
            .body(proxy::empty())
            .expect("valid response"),
        Err(_) => proxy::page(StatusCode::BAD_REQUEST, "Bad request", "Invalid host."),
    }
}

/// The host the visitor asked for: the authority on HTTP/2, the Host header on HTTP/1.
fn request_host(req: &Request<Incoming>) -> String {
    req.uri()
        .authority()
        .map(|a| a.as_str().to_owned())
        .or_else(|| req.headers().get(HOST)?.to_str().ok().map(str::to_owned))
        .unwrap_or_default()
}

fn now() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_names() {
        assert!(valid_name("myapp"));
        assert!(valid_name("my-app-2"));
        assert!(!valid_name(""));
        assert!(!valid_name("-app"));
        assert!(!valid_name("app-"));
        assert!(!valid_name("my.app"));
        assert!(!valid_name("MyApp"));
        assert!(!valid_name(&"a".repeat(64)));
    }

    #[test]
    fn dummy_hash_is_valid() {
        assert!(access::is_password_hash(dummy_hash()));
        assert!(!access::verify_password("", dummy_hash()));
    }

    #[test]
    fn applies_ip_rules() {
        let rules = |allow: &[&str], block: &[&str]| {
            Rules::parse(&protocol::Access {
                password_hash: None,
                allow: allow.iter().map(|s| s.to_string()).collect(),
                block: block.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            })
            .unwrap()
        };
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(rules(&[], &[]).deny_reason(ip("198.51.100.1")), None);
        assert_eq!(rules(&[], &["198.51.100.0/24"]).deny_reason(ip("198.51.100.1")), Some("blocked"));
        assert_eq!(rules(&["203.0.113.5"], &[]).deny_reason(ip("198.51.100.1")), Some("not-allowed"));
        assert_eq!(rules(&["203.0.113.5"], &[]).deny_reason(ip("203.0.113.5")), None);
        assert_eq!(rules(&["203.0.113.0/24"], &["203.0.113.5"]).deny_reason(ip("203.0.113.5")), Some("blocked"));
        assert!(Rules::parse(&protocol::Access { password_hash: Some("plain".into()), ..Default::default() }).is_err());
        assert!(Rules::parse(&protocol::Access { public_paths: vec!["/a/../b".into()], ..Default::default() }).is_err());
    }
}
