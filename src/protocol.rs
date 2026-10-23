//! The tunnel handshake. The client connects to the server's tunnel port and sends
//! one JSON line (`Hello`); the server answers with one JSON line (`Welcome`).
//! After that the roles flip: the server speaks HTTP/2 as the *client* on the same
//! connection, sending each public request as a stream, and the tunnel client
//! answers them as an HTTP/2 server by forwarding to the local app.
//!
//! The server also uses that HTTP/2 connection to tell the client about visitors it
//! turned away (`EVENT_AUTHORITY`), since those requests never reach the client.

use anyhow::{bail, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VERSION: u32 = 2;
/// Authority of the requests that carry an `Event` from server to client. `.invalid`
/// can't be a tunnel's public host, so visitors can't forge these.
pub const EVENT_AUTHORITY: &str = "events.burrow.invalid";
/// Path of the event telling a client that another session of the same user took
/// its name over, so it stops instead of taking it back.
pub const REPLACED_PATH: &str = "/replaced";
const MAX_LINE: usize = 8 * 1024;

/// A plain TCP or TLS stream.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Io for T {}
pub type BoxIo = Box<dyn Io>;

#[derive(Serialize, Deserialize)]
pub struct Hello {
    pub version: u32,
    /// Account on a server run with --users.
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    /// Shared secret of a server run with --token.
    pub token: Option<String>,
    /// The name asked for; the server picks a random one when absent.
    pub subdomain: Option<String>,
    /// Key from a previous `Welcome`, so a reconnecting client gets its name back
    /// even before the server has noticed the old connection is dead.
    pub resume: Option<String>,
    /// Who may reach the tunnel's public URL.
    #[serde(default)]
    pub access: Access,
    /// Only check the login and close, without opening a tunnel.
    #[serde(default)]
    pub check: bool,
}

/// Visitor rules the server enforces before a request reaches the tunnel.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub struct Access {
    /// Argon2 hash (PHC string) of the password visitors must enter. The client
    /// hashes it, so the server never sees the password itself.
    pub password_hash: Option<String>,
    /// IPs or CIDR ranges allowed in; empty means everyone not blocked.
    pub allow: Vec<String>,
    /// IPs or CIDR ranges always turned away.
    pub block: Vec<String>,
    /// Path prefixes that skip the visitor password. IP rules still apply.
    #[serde(default)]
    pub public_paths: Vec<String>,
}

/// A visitor the server turned away, sent to the client as JSON.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Event {
    /// `password` (wrong password), `locked` (too many wrong passwords),
    /// `blocked` (on the block list) or `not-allowed` (not on the allow list).
    pub denied: String,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Welcome {
    pub ok: bool,
    pub url: Option<String>,
    pub subdomain: Option<String>,
    pub resume: Option<String>,
    pub error: Option<String>,
}

impl Welcome {
    pub fn accepted(subdomain: &str, url: &str, resume: &str) -> Self {
        Self {
            ok: true,
            url: Some(url.into()),
            subdomain: Some(subdomain.into()),
            resume: Some(resume.into()),
            error: None,
        }
    }

    pub fn rejected(error: &str) -> Self {
        Self { error: Some(error.into()), ..Self::default() }
    }
}

pub async fn write_json<T: Serialize>(io: &mut (impl AsyncWrite + Unpin), message: &T) -> Result<()> {
    let mut line = serde_json::to_vec(message)?;
    line.push(b'\n');
    io.write_all(&line).await?;
    io.flush().await?;
    Ok(())
}

/// Reads one JSON line a byte at a time, so nothing after the newline (the start
/// of the HTTP/2 stream) is consumed.
pub async fn read_json<T: DeserializeOwned>(io: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    let mut line = Vec::new();
    loop {
        let byte = io.read_u8().await?;
        if byte == b'\n' {
            break;
        }
        line.push(byte);
        if line.len() > MAX_LINE {
            bail!("handshake line too long");
        }
    }
    Ok(serde_json::from_slice(&line)?)
}
