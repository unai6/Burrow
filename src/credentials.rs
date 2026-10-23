//! Saved logins for `burrow http`. `burrow login` keeps the server and user in a
//! config file and the password in the system keychain (macOS Keychain, Windows
//! Credential Manager), so it never sits in shell history or the environment.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Args;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Config {
    pub server: Option<String>,
    pub user: Option<String>,
}

fn config_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("burrow").join("config.json"))
}

pub fn load() -> Config {
    config_path()
        .and_then(|path| fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save(config: &Config) -> Result<()> {
    let path = config_path().context("no config directory on this system")?;
    fs::create_dir_all(path.parent().expect("has a parent"))?;
    fs::write(&path, serde_json::to_vec_pretty(config)?).with_context(|| format!("can't write {}", path.display()))
}

#[cfg(any(target_os = "macos", windows))]
mod keychain {
    use anyhow::Result;

    fn entry(server: &str, user: &str) -> keyring::Result<keyring::Entry> {
        keyring::Entry::new("burrow", &format!("{user}@{server}"))
    }

    pub fn get(server: &str, user: &str) -> Option<String> {
        entry(server, user).ok()?.get_password().ok()
    }

    pub fn set(server: &str, user: &str, password: &str) -> Result<()> {
        Ok(entry(server, user)?.set_password(password)?)
    }

    pub fn delete(server: &str, user: &str) -> Result<()> {
        match entry(server, user)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod keychain {
    use anyhow::{bail, Result};

    pub fn get(_server: &str, _user: &str) -> Option<String> {
        None
    }

    pub fn set(_server: &str, _user: &str, _password: &str) -> Result<()> {
        bail!("no keychain support on this system; set BURROW_PASSWORD instead")
    }

    pub fn delete(_server: &str, _user: &str) -> Result<()> {
        Ok(())
    }
}

pub fn saved_password(server: &str, user: &str) -> Option<String> {
    keychain::get(server, user)
}

#[derive(Args)]
pub struct LoginArgs {
    /// The burrow server, as host or host:port.
    #[arg(long, short, env = "BURROW_SERVER")]
    server: Option<String>,
    /// Your account on that server.
    #[arg(long, short, env = "BURROW_USER")]
    user: Option<String>,
    /// Only check the login, without saving anything.
    #[arg(long)]
    check: bool,
}

pub async fn login(args: LoginArgs) -> Result<()> {
    let saved = load();
    let server = match args.server.or(saved.server) {
        Some(server) => server,
        None => ask("Server (e.g. tunnel.example.com): ")?,
    };
    let user = match args.user.or(saved.user) {
        Some(user) => user,
        None => ask("User: ")?,
    };
    let password = match std::env::var("BURROW_PASSWORD") {
        Ok(password) => password,
        Err(_) => rpassword::prompt_password(format!("Password for {user}@{server}: "))?,
    };
    if password.is_empty() {
        bail!("no password given");
    }
    let options = crate::client::Options {
        server: server.clone(),
        user: Some(user.clone()),
        password: Some(password.clone()),
        ..Default::default()
    };
    if args.check {
        crate::client::check_login(&options).await?;
        println!("Logged in to {server} as {user}.");
        return Ok(());
    }
    crate::client::check_login(&options).await.context("not saved")?;
    keychain::set(&server, &user, &password)?;
    save(&Config { server: Some(server.clone()), user: Some(user.clone()) })?;
    println!("Saved. `burrow http <port>` now logs in to {server} as {user}.");
    Ok(())
}

pub fn logout() -> Result<()> {
    let saved = load();
    if let (Some(server), Some(user)) = (&saved.server, &saved.user) {
        keychain::delete(server, user)?;
        println!("Forgot the password for {user}@{server}.");
    }
    save(&Config::default())
}

fn ask(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    let line = line.trim().to_owned();
    if line.is_empty() {
        bail!("nothing entered");
    }
    Ok(line)
}
