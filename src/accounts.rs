//! Server accounts: who may open tunnels (`--users`), and which names each one owns.
//!
//! The users file is JSON that `burrow user add` writes and the server only reads,
//! re-reading it on every login so changes apply without a restart. The first user
//! to open a tunnel under a fixed name owns it from then on; owners are kept in
//! `claims.json` in the server's state directory.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};

use crate::access;

#[derive(Serialize, Deserialize, Default)]
struct UsersFile {
    #[serde(default)]
    users: BTreeMap<String, UserEntry>,
}

#[derive(Serialize, Deserialize)]
struct UserEntry {
    password_hash: String,
}

pub struct Accounts {
    users_path: PathBuf,
    claims_path: Option<PathBuf>,
    /// Name → user.
    claims: Mutex<BTreeMap<String, String>>,
}

impl Accounts {
    pub fn open(users_path: &Path, state_dir: Option<&Path>) -> Result<Self> {
        let users = read_users(users_path)?;
        if users.users.is_empty() {
            eprintln!("warning: {} has no users yet; add one with `burrow user add <name>`", users_path.display());
        }
        let claims_path = state_dir.map(|dir| dir.join("claims.json"));
        let claims = match &claims_path {
            Some(path) if path.exists() => serde_json::from_slice(&fs::read(path)?)
                .with_context(|| format!("can't parse {}", path.display()))?,
            _ => BTreeMap::new(),
        };
        if claims_path.is_none() {
            eprintln!("warning: no --state-dir, so name ownership is forgotten on restart");
        }
        Ok(Self { users_path: users_path.into(), claims_path, claims: Mutex::new(claims) })
    }

    /// The user's password hash, or `None` for an unknown user.
    pub fn password_hash(&self, user: &str) -> Result<Option<String>> {
        Ok(read_users(&self.users_path)?.users.remove(user).map(|u| u.password_hash))
    }

    /// Gives `name` to `user` unless another existing user owns it.
    pub fn claim(&self, name: &str, user: &str) -> Result<(), String> {
        let mut claims = self.claims.lock().unwrap();
        match claims.get(name) {
            Some(owner) if owner == user => return Ok(()),
            // Names of deleted users are free again.
            Some(owner) if self.password_hash(owner).map_or(true, |hash| hash.is_some()) => {
                return Err(format!("{name} belongs to another user"));
            }
            _ => {}
        }
        claims.insert(name.into(), user.into());
        if let Some(path) = &self.claims_path {
            let json = serde_json::to_vec_pretty(&*claims).expect("serializable");
            if let Err(e) = write_file(path, &json, 0o600) {
                eprintln!("can't save {}: {e:#}", path.display());
            }
        }
        Ok(())
    }
}

fn read_users(path: &Path) -> Result<UsersFile> {
    let bytes = fs::read(path).with_context(|| format!("can't read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("can't parse {}", path.display()))
}

/// Overwrites in place, so the file keeps its owner and group (e.g. root:burrow).
fn write_file(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path).with_context(|| format!("can't write {}", path.display()))?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

fn valid_user(name: &str) -> bool {
    (1..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

// MARK: `burrow user`

#[derive(Args)]
pub struct UserArgs {
    #[command(subcommand)]
    command: UserCommand,
    /// The server's users file.
    #[arg(long, env = "BURROW_USERS", default_value = "/etc/burrow/users.json", global = true)]
    users: PathBuf,
}

#[derive(Subcommand)]
enum UserCommand {
    /// Add a user, or set a new password for an existing one.
    Add {
        name: String,
        /// Read the password from the first line of stdin instead of prompting.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Remove a user. Names they owned become free.
    Remove { name: String },
    /// List users.
    List,
}

pub fn run(args: UserArgs) -> Result<()> {
    let mut file = if args.users.exists() { read_users(&args.users)? } else { UsersFile::default() };
    match args.command {
        UserCommand::Add { name, password_stdin } => {
            if !valid_user(&name) {
                bail!("user names use a-z, 0-9, '-' and '_', up to 32 characters");
            }
            let password = if password_stdin {
                let mut line = String::new();
                io::stdin().lock().read_line(&mut line)?;
                line.trim_end_matches(['\r', '\n']).to_owned()
            } else {
                let password = rpassword::prompt_password(format!("Password for {name}: "))?;
                if rpassword::prompt_password("Repeat it: ")? != password {
                    bail!("the passwords don't match");
                }
                password
            };
            let existed = file.users.contains_key(&name);
            file.users.insert(name.clone(), UserEntry { password_hash: access::hash_password(&password)? });
            save_users(&args.users, &file)?;
            println!("{} {name}", if existed { "Updated" } else { "Added" });
        }
        UserCommand::Remove { name } => {
            if file.users.remove(&name).is_none() {
                bail!("no user called {name}");
            }
            save_users(&args.users, &file)?;
            println!("Removed {name}");
        }
        UserCommand::List => {
            for name in file.users.keys() {
                println!("{name}");
            }
        }
    }
    Ok(())
}

fn save_users(path: &Path, file: &UsersFile) -> Result<()> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(dir).with_context(|| format!("can't create {}", dir.display()))?;
    }
    write_file(path, &serde_json::to_vec_pretty(file).expect("serializable"), 0o640)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("burrow-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn claims_names_for_their_owner() {
        let dir = temp_dir("claims");
        let users = dir.join("users.json");
        let mut file = UsersFile::default();
        for name in ["ana", "ben"] {
            file.users.insert(name.into(), UserEntry { password_hash: access::hash_password("password1").unwrap() });
        }
        save_users(&users, &file).unwrap();

        let accounts = Accounts::open(&users, Some(&dir)).unwrap();
        assert!(accounts.password_hash("ana").unwrap().is_some());
        assert!(accounts.password_hash("nobody").unwrap().is_none());
        assert!(accounts.claim("shop", "ana").is_ok());
        assert!(accounts.claim("shop", "ana").is_ok());
        assert!(accounts.claim("shop", "ben").is_err());

        // Ownership survives a restart, and a removed user's names are free again.
        let accounts = Accounts::open(&users, Some(&dir)).unwrap();
        assert!(accounts.claim("shop", "ben").is_err());
        file.users.remove("ana");
        save_users(&users, &file).unwrap();
        assert!(accounts.claim("shop", "ben").is_ok());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validates_user_names() {
        assert!(valid_user("ana"));
        assert!(valid_user("dev_2"));
        assert!(!valid_user(""));
        assert!(!valid_user("Ana"));
        assert!(!valid_user("a b"));
    }
}
