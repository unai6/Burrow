//! `burrow http <port>`: connects to a burrow server and forwards the requests it
//! receives to a local HTTP server, reconnecting when the connection drops.
//!
//! `run_tunnel` is the part without the terminal UI. With `--json` it reports to the
//! macOS app instead, which runs one `burrow http --json` per tunnel.

use std::convert::Infallible;
use std::fmt;
use std::io::{IsTerminal, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::Serialize;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::header::{HeaderValue, HOST};
use hyper::http::uri::Authority;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Version};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

use crate::access;
use crate::credentials;
use crate::inspector::{self, Inspector, Record, Status};
use crate::protocol::{self, Access, BoxIo, Event, Hello, Welcome};
use crate::proxy::{self, Body};
use crate::tls;

const DEFAULT_SERVER_PORT: u16 = 4443;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RETRY_DELAY: Duration = Duration::from_secs(30);

/// Secrets are only read from the environment (BURROW_PASSWORD, BURROW_TOKEN,
/// BURROW_VISITOR_PASSWORD, BURROW_INSPECT_PASSWORD), the keychain or a prompt, never
/// from arguments, which other users of the machine can see in `ps`.
#[derive(Args)]
#[command(after_help = "Secrets come from the environment, never from arguments:\n  \
    BURROW_PASSWORD           account password (or `burrow login`, or a prompt)\n  \
    BURROW_TOKEN              shared secret, for a server run with BURROW_TOKEN\n  \
    BURROW_VISITOR_PASSWORD   visitor password for --protect (or a prompt)\n  \
    BURROW_INSPECT_PASSWORD   inspector password (default: a random key in the link)")]
pub struct ClientArgs {
    /// Local server to expose: a port (3000), host:port, or http://host:port.
    target: String,
    /// The burrow server, as host or host:port (default port 4443). Default: the one
    /// saved by `burrow login`.
    #[arg(long, short, env = "BURROW_SERVER")]
    server: Option<String>,
    /// Your account on the server. The password comes from BURROW_PASSWORD, the
    /// keychain (`burrow login`), or a prompt.
    #[arg(long, short, env = "BURROW_USER")]
    user: Option<String>,
    /// Ask visitors for a password before they reach your app (prompts for it, or
    /// set BURROW_VISITOR_PASSWORD).
    #[arg(long)]
    protect: bool,
    /// Only let these IPs or CIDR ranges in, e.g. --allow-ip 203.0.113.7,10.0.0.0/8.
    #[arg(long, value_delimiter = ',')]
    allow_ip: Vec<String>,
    /// Turn these IPs or CIDR ranges away.
    #[arg(long, value_delimiter = ',')]
    block_ip: Vec<String>,
    /// Let these path prefixes skip the --protect password, e.g. --public-path /public.
    /// IP rules still apply.
    #[arg(long, value_delimiter = ',')]
    public_path: Vec<String>,
    /// Ask for a fixed name, e.g. `myapp` for https://myapp.<domain>. Default: random.
    #[arg(long)]
    subdomain: Option<String>,
    /// Connect to the server without TLS. Only for a server run without --tls-cert.
    #[arg(long)]
    no_tls: bool,
    /// Extra CA certificate (PEM) to trust for the server, e.g. a self-signed one.
    #[arg(long)]
    ca_cert: Option<PathBuf>,
    /// Address of the local request inspector.
    #[arg(long, default_value = "127.0.0.1:4040")]
    inspect_addr: SocketAddr,
    /// Don't start the request inspector.
    #[arg(long)]
    no_inspect: bool,
    /// Host header for the local server: `preserve` (the public host), `rewrite`
    /// (the local address, for dev servers that check it) or a fixed value.
    #[arg(long, default_value = "preserve")]
    host_header: String,
    /// Print status changes and requests as JSON lines instead of the terminal UI,
    /// and quit when stdin closes. For apps that run burrow, like the macOS app.
    #[arg(long)]
    json: bool,
}

/// One line of `--json` output.
#[derive(Serialize)]
#[serde(tag = "event", rename_all = "lowercase")]
enum JsonEvent<'a> {
    Status(&'a Status),
    Request(&'a Record),
}

fn emit(event: &JsonEvent) {
    let mut out = std::io::stdout().lock();
    // The app reading us may be gone; then there's nobody left to tell.
    let _ = serde_json::to_writer(&mut out, event).map_err(std::io::Error::from).and_then(|()| writeln!(out));
}

/// The server answered the handshake with a refusal. Retrying won't help.
#[derive(Debug)]
struct Refused(String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "the server refused the tunnel: {}", self.0)
    }
}

impl std::error::Error for Refused {}

enum HostHeader {
    Preserve,
    Fixed(HeaderValue),
}

/// What each forwarded request needs.
struct Forwarder {
    local: String,
    http: Client<HttpConnector, Incoming>,
    host_header: HostHeader,
    inspector: Arc<Inspector>,
    /// Print the terminal UI, or stay quiet (`--json`, where the inspector reports).
    print: bool,
    color: bool,
    /// The server said another session of ours took the name over.
    replaced: AtomicBool,
}

struct Session {
    forwarder: Arc<Forwarder>,
    server_addr: String,
    server_name: ServerName<'static>,
    tls: Option<TlsConnector>,
    user: Option<String>,
    password: Option<String>,
    token: Option<String>,
    access: Access,
    inspect_url: Option<String>,
    /// The name to ask for; after the first connection, the one the server gave us.
    subdomain: Option<String>,
    resume: Option<String>,
    connected_before: bool,
}

/// Everything a tunnel needs, without the terminal UI.
#[derive(Clone, Default)]
pub struct Options {
    /// A port (3000), host:port, or http://host:port.
    pub target: String,
    pub server: String,
    pub user: Option<String>,
    pub password: Option<String>,
    pub token: Option<String>,
    pub subdomain: Option<String>,
    pub no_tls: bool,
    pub ca_cert: Option<PathBuf>,
    /// `preserve`, `rewrite` or a fixed value.
    pub host_header: String,
    /// The visitor password must already be hashed, see `access::hash_password`.
    pub access: Access,
}

pub async fn run(args: ClientArgs) -> Result<()> {
    let saved = credentials::load();
    let server = args
        .server
        .clone()
        .or_else(|| saved.server.clone())
        .context("no server given: pass --server, set BURROW_SERVER, or run `burrow login`")?;
    // A saved user only counts for the server it was saved for.
    let user = args.user.clone().or_else(|| saved.user.clone().filter(|_| saved.server.as_deref() == Some(server.as_str())));
    let password = match &user {
        Some(user) => Some(match std::env::var("BURROW_PASSWORD") {
            Ok(password) => password,
            Err(_) => match credentials::saved_password(&server, user) {
                Some(password) => password,
                None if std::io::stdin().is_terminal() => rpassword::prompt_password(format!("Password for {user}@{server}: "))?,
                None => bail!("no password for {user}: run `burrow login` or set BURROW_PASSWORD"),
            },
        }),
        None => None,
    };
    let visitor_password = match std::env::var("BURROW_VISITOR_PASSWORD") {
        Ok(password) => Some(password),
        Err(_) if args.protect => {
            let password = rpassword::prompt_password("Password for visitors: ")?;
            if rpassword::prompt_password("Repeat it: ")? != password {
                bail!("the passwords don't match");
            }
            Some(password)
        }
        Err(_) => None,
    };
    access::parse_rules(&args.allow_ip).context("invalid --allow-ip")?;
    access::parse_rules(&args.block_ip).context("invalid --block-ip")?;
    access::check_public_paths(&args.public_path).context("invalid --public-path")?;
    let options = Options {
        target: args.target,
        server,
        user,
        password,
        token: secret_env("BURROW_TOKEN"),
        subdomain: args.subdomain,
        no_tls: args.no_tls,
        ca_cert: args.ca_cert,
        host_header: args.host_header,
        access: Access {
            password_hash: visitor_password.as_deref().map(access::hash_password).transpose()?,
            allow: args.allow_ip,
            block: args.block_ip,
            public_paths: args.public_path,
        },
    };

    let inspector = Arc::new(Inspector::new(&parse_target(&options.target)?));
    let inspect_url = if args.no_inspect {
        None
    } else {
        let listener = TcpListener::bind(args.inspect_addr)
            .await
            .with_context(|| format!("can't start the inspector on {} (use --inspect-addr or --no-inspect)", args.inspect_addr))?;
        let (secret, url) = match secret_env("BURROW_INSPECT_PASSWORD") {
            Some(password) => (password, format!("http://{}", args.inspect_addr)),
            None => {
                let key = access::random_secret();
                let url = format!("http://{}/?key={key}", args.inspect_addr);
                (key, url)
            }
        };
        tokio::spawn(inspector::serve(inspector.clone(), listener, secret));
        Some(url)
    };
    if args.json {
        inspector.on_record(|record| emit(&JsonEvent::Request(record)));
        inspector.on_status(|status| emit(&JsonEvent::Status(status)));
        // The app that started us holds our stdin; when it quits or crashes, so do we.
        tokio::spawn(async {
            let _ = tokio::io::copy(&mut tokio::io::stdin(), &mut tokio::io::sink()).await;
            std::process::exit(0);
        });
    }
    run_tunnel(options, inspector, !args.json, inspect_url).await
}

/// Keeps a tunnel open, reconnecting with backoff, until the server refuses it.
/// Progress and requests go to `inspector`, and to stdout when `print` is set.
pub async fn run_tunnel(options: Options, inspector: Arc<Inspector>, print: bool, inspect_url: Option<String>) -> Result<()> {
    let local = parse_target(&options.target)?;
    let (server_host, server_addr) = parse_server(&options.server)?;
    let tls = if options.no_tls {
        None
    } else {
        Some(TlsConnector::from(Arc::new(tls::client_config(options.ca_cert.as_deref())?)))
    };
    let host_header = match options.host_header.as_str() {
        "preserve" | "" => HostHeader::Preserve,
        "rewrite" => HostHeader::Fixed(HeaderValue::from_str(&local)?),
        value => HostHeader::Fixed(HeaderValue::from_str(value).context("invalid --host-header")?),
    };

    let mut session = Session {
        forwarder: Arc::new(Forwarder {
            local,
            http: Client::builder(TokioExecutor::new()).build_http(),
            host_header,
            inspector,
            print,
            color: print && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
            replaced: AtomicBool::new(false),
        }),
        server_name: ServerName::try_from(server_host).context("invalid server name")?,
        server_addr,
        tls,
        user: options.user,
        password: options.password,
        token: options.token,
        access: options.access,
        inspect_url,
        subdomain: options.subdomain,
        resume: None,
        connected_before: false,
    };

    let mut delay = Duration::from_secs(1);
    loop {
        match session.connect().await {
            // The session was up and has ended; try again right away.
            Ok(()) => delay = Duration::from_secs(1),
            Err(e) if e.downcast_ref::<Refused>().is_some() => {
                session.forwarder.inspector.set_error(&e.to_string());
                return Err(e);
            }
            Err(e) => {
                let message = format!("can't connect to {}: {e:#}. Retrying in {} s", session.server_addr, delay.as_secs());
                session.forwarder.inspector.set_error(&message);
                if print {
                    eprintln!("{message}");
                }
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(MAX_RETRY_DELAY);
            }
        }
    }
}

/// Checks that `options` can log in to the server, without opening a tunnel.
pub async fn check_login(options: &Options) -> Result<()> {
    let (server_host, server_addr) = parse_server(&options.server)?;
    let tls = if options.no_tls {
        None
    } else {
        Some(TlsConnector::from(Arc::new(tls::client_config(options.ca_cert.as_deref())?)))
    };
    let server_name = ServerName::try_from(server_host).context("invalid server name")?;
    let hello = Hello {
        version: protocol::VERSION,
        user: options.user.clone(),
        password: options.password.clone(),
        token: options.token.clone(),
        subdomain: None,
        resume: None,
        access: Access::default(),
        check: true,
    };
    match handshake(&server_addr, &server_name, tls.as_ref(), &hello).await {
        Ok(_) => Ok(()),
        Err(e) => match e.downcast::<Refused>() {
            Ok(Refused(reason)) => bail!("the server refused the login: {reason}"),
            Err(e) => Err(e),
        },
    }
}

/// Connects, logs in, and returns the connection once the server accepted it.
async fn handshake(server_addr: &str, server_name: &ServerName<'static>, tls: Option<&TlsConnector>, hello: &Hello) -> Result<(BoxIo, Welcome)> {
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(server_addr)).await.context("timed out")??;
    tcp.set_nodelay(true)?;
    let mut io: BoxIo = match tls {
        Some(connector) => match timeout(CONNECT_TIMEOUT, connector.connect(server_name.clone(), tcp)).await {
            Err(_) => bail!("TLS handshake timed out"),
            Ok(Ok(stream)) => Box::new(stream),
            // Usually the address of a tunnel (myapp.example.com) given as the server.
            Ok(Err(e)) if format!("{e:?}").contains("NotValidForName") => {
                let host = server_addr.rsplit_once(':').map_or(server_addr, |(host, _)| host);
                bail!(
                    "the server's certificate doesn't cover {host}. Use the server's base address \
                     (e.g. tunnel.example.com), not a tunnel's address like myapp.tunnel.example.com"
                )
            }
            Ok(Err(e)) => return Err(anyhow::Error::new(e).context("TLS handshake failed (for a server without --tls-cert, pass --no-tls)")),
        },
        None => Box::new(tcp),
    };
    protocol::write_json(&mut io, hello).await?;
    let welcome: Welcome = timeout(CONNECT_TIMEOUT, protocol::read_json(&mut io))
        .await
        .context("the server didn't answer")?
        .context("the server closed the connection (is it a burrow server? does it need --no-tls?)")?;
    if !welcome.ok {
        return Err(Refused(welcome.error.unwrap_or_else(|| "no reason given".into())).into());
    }
    Ok((io, welcome))
}

impl Session {
    /// Runs one connection to the server. Returns `Ok` once an established session ends.
    async fn connect(&mut self) -> Result<()> {
        let hello = Hello {
            version: protocol::VERSION,
            user: self.user.clone(),
            password: self.password.clone(),
            token: self.token.clone(),
            subdomain: self.subdomain.clone(),
            resume: self.resume.clone(),
            access: self.access.clone(),
            check: false,
        };
        let (io, welcome) = handshake(&self.server_addr, &self.server_name, self.tls.as_ref(), &hello).await?;
        let url = welcome.url.unwrap_or_default();
        self.subdomain = welcome.subdomain;
        self.resume = welcome.resume;
        self.announce(&url);
        self.forwarder.inspector.set_online(&url);

        let forwarder = self.forwarder.clone();
        let service = service_fn(move |req| forward(forwarder.clone(), req));
        let mut builder = http2::Builder::new(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .keep_alive_interval(Duration::from_secs(15))
            .keep_alive_timeout(Duration::from_secs(20));
        let result = builder.serve_connection(TokioIo::new(io), service).await;

        self.forwarder.inspector.set_offline();
        if self.forwarder.replaced.swap(false, Ordering::Relaxed) {
            let name = self.subdomain.as_deref().unwrap_or("this name");
            return Err(Refused(format!("another session of yours took over {name}")).into());
        }
        if self.forwarder.print {
            match result {
                Ok(()) => eprintln!("{}  the server closed the tunnel, reconnecting…", time()),
                Err(e) => eprintln!("{}  lost the connection to the server ({e}), reconnecting…", time()),
            }
        }
        Ok(())
    }

    fn announce(&mut self, url: &str) {
        let f = &self.forwarder;
        if !f.print {
            return;
        }
        if self.connected_before {
            println!("{}  {} {url}", time(), f.paint("32", "reconnected"));
            return;
        }
        self.connected_before = true;
        println!();
        println!("{}{}", f.paint("1", "burrow"), f.paint("2", "                                   (Ctrl+C to quit)"));
        println!();
        println!("Session      {}", f.paint("32", "online"));
        println!("Forwarding   {} -> http://{}", f.paint("1", url), f.local);
        let mut guards = Vec::new();
        if self.access.password_hash.is_some() {
            guards.push("password".to_owned());
            if !self.access.public_paths.is_empty() {
                guards.push(format!("no password for {}", self.access.public_paths.join(", ")));
            }
        }
        if !self.access.allow.is_empty() {
            guards.push(format!("only {}", self.access.allow.join(", ")));
        }
        if !self.access.block.is_empty() {
            guards.push(format!("blocking {}", self.access.block.join(", ")));
        }
        if guards.is_empty() {
            println!("Visitors     {}", f.paint("33", "anyone with the link (use --protect to require a password)"));
        } else {
            println!("Visitors     {}", guards.join(" · "));
        }
        if let Some(inspect) = &self.inspect_url {
            println!("Inspector    {inspect}");
        }
        println!();
        println!("HTTP requests");
        println!("-------------");
    }
}

async fn forward(f: Arc<Forwarder>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    if req.uri().authority().map(|a| a.as_str()) == Some(protocol::EVENT_AUTHORITY) {
        if req.uri().path() == protocol::REPLACED_PATH {
            f.replaced.store(true, Ordering::Relaxed);
            return Ok(Response::builder().status(StatusCode::NO_CONTENT).body(proxy::empty()).expect("valid response"));
        }
        return Ok(record_event(&f, req).await);
    }
    let started = Instant::now();
    let (mut parts, body) = req.into_parts();
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str()).to_owned();
    let public_host = parts.uri.authority().map(|a| a.to_string()).unwrap_or_default();
    let method = parts.method.to_string();
    let client_ip = parts
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|ip| ip.trim().to_owned());

    parts.uri = format!("http://{}{path}", f.local).parse().expect("target and path were validated");
    parts.version = Version::HTTP_11;
    let host = match &f.host_header {
        HostHeader::Preserve => HeaderValue::from_str(&public_host).ok(),
        HostHeader::Fixed(value) => Some(value.clone()),
    };
    if let Some(host) = host {
        parts.headers.insert(HOST, host);
    }
    let request_headers = inspector::header_list(&parts.headers);

    let response = match f.http.request(Request::from_parts(parts, body)).await {
        Ok(response) => {
            let (mut parts, body) = response.into_parts();
            proxy::strip_hop_by_hop(&mut parts.headers);
            Response::from_parts(parts, body.boxed())
        }
        Err(e) => proxy::page(
            StatusCode::BAD_GATEWAY,
            "Local server unreachable",
            &format!("burrow couldn't reach http://{}: {}", f.local, error_chain(&e)),
        ),
    };

    let elapsed = started.elapsed();
    f.log(&method, &path, response.status(), elapsed);
    f.inspector.record(Record {
        method,
        path,
        status: response.status().as_u16(),
        duration_ms: elapsed.as_secs_f64() * 1000.0,
        client_ip,
        request_headers,
        response_headers: inspector::header_list(response.headers()),
        ..Record::default()
    });
    Ok(response)
}

/// A visitor the server turned away: show it like a request, marked as denied.
async fn record_event(f: &Forwarder, req: Request<Incoming>) -> Response<Body> {
    let event = match req.into_body().collect().await.map(|body| serde_json::from_slice::<Event>(&body.to_bytes())) {
        Ok(Ok(event)) => event,
        _ => return Response::builder().status(StatusCode::BAD_REQUEST).body(proxy::empty()).expect("valid response"),
    };
    if f.print {
        let status = StatusCode::from_u16(event.status).unwrap_or(StatusCode::FORBIDDEN);
        f.log(&event.method, &event.path, status, Duration::ZERO);
        println!("{}", f.paint("2", &format!("          denied by the server ({}) for {}", denied_reason(&event.denied), event.ip)));
    }
    f.inspector.record(Record {
        method: event.method,
        path: event.path,
        status: event.status,
        client_ip: Some(event.ip),
        request_headers: event.headers,
        denied: Some(event.denied),
        ..Record::default()
    });
    Response::builder().status(StatusCode::NO_CONTENT).body(proxy::empty()).expect("valid response")
}

pub fn denied_reason(code: &str) -> &'static str {
    match code {
        "password" => "wrong password",
        "locked" => "too many wrong passwords",
        "blocked" => "blocked IP",
        "not-allowed" => "IP not on the allow list",
        _ => "denied",
    }
}

impl Forwarder {
    fn log(&self, method: &str, path: &str, status: StatusCode, elapsed: Duration) {
        if !self.print {
            return;
        }
        let color = match status.as_u16() {
            200..=299 => "32",
            300..=399 => "36",
            400..=499 => "33",
            _ => "31",
        };
        let status = format!("{} {}", status.as_u16(), status.canonical_reason().unwrap_or(""));
        let path = if path.chars().count() > 48 {
            format!("{}…", path.chars().take(47).collect::<String>())
        } else {
            path.to_owned()
        };
        println!(
            "{}  {:<7} {:<48}  {}  {}",
            time(),
            method,
            path,
            self.paint(color, &format!("{status:<24}")),
            self.paint("2", &format_duration(elapsed)),
        );
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }
}

fn secret_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// `3000` → `localhost:3000`; `http://127.0.0.1:8080/` → `127.0.0.1:8080`.
pub fn parse_target(target: &str) -> Result<String> {
    if target.starts_with("https://") {
        bail!("local HTTPS servers aren't supported yet; point burrow at a plain HTTP port");
    }
    let target = target.strip_prefix("http://").unwrap_or(target).trim_end_matches('/');
    if target.is_empty() || target.starts_with(':') {
        bail!("give a port (3000) or host:port to expose");
    }
    let authority = if target.bytes().all(|b| b.is_ascii_digit()) {
        format!("localhost:{target}")
    } else if target.contains(':') {
        target.to_owned()
    } else {
        format!("{target}:80")
    };
    authority
        .parse::<Authority>()
        .ok()
        .filter(|a| a.port_u16().is_some() && !authority.contains('/'))
        .with_context(|| format!("'{target}' isn't a port or host:port"))?;
    Ok(authority)
}

/// `tunnel.example.com` → (`tunnel.example.com`, `tunnel.example.com:4443`).
fn parse_server(server: &str) -> Result<(String, String)> {
    let server = server.strip_prefix("https://").unwrap_or(server).trim_end_matches('/');
    let host = proxy::strip_port(server);
    if host.is_empty() {
        bail!("--server is empty");
    }
    let addr = if host == server { format!("{server}:{DEFAULT_SERVER_PORT}") } else { server.to_owned() };
    Ok((host.trim_start_matches('[').trim_end_matches(']').to_owned(), addr))
}

fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

fn format_duration(elapsed: Duration) -> String {
    let ms = elapsed.as_secs_f64() * 1000.0;
    if ms < 1000.0 {
        format!("{ms:.0} ms")
    } else {
        format!("{:.2} s", ms / 1000.0)
    }
}

fn time() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets() {
        assert_eq!(parse_target("3000").unwrap(), "localhost:3000");
        assert_eq!(parse_target("127.0.0.1:8080").unwrap(), "127.0.0.1:8080");
        assert_eq!(parse_target("http://localhost:5173/").unwrap(), "localhost:5173");
        assert_eq!(parse_target("myhost").unwrap(), "myhost:80");
        assert!(parse_target("https://localhost:3000").is_err());
        assert!(parse_target("localhost:3000/path").is_err());
        assert!(parse_target("").is_err());
    }

    #[test]
    fn parses_servers() {
        assert_eq!(parse_server("t.example.com").unwrap(), ("t.example.com".into(), "t.example.com:4443".into()));
        assert_eq!(parse_server("t.example.com:9000").unwrap(), ("t.example.com".into(), "t.example.com:9000".into()));
        assert_eq!(parse_server("127.0.0.1").unwrap(), ("127.0.0.1".into(), "127.0.0.1:4443".into()));
    }
}
