# burrow

A small, self-hosted ngrok written in Rust. Run `burrow http 3000` on your laptop and get a public HTTPS URL like `https://k3x9a2mq.tunnel.example.com` that forwards to `http://localhost:3000`. Every request shows up in the terminal and in a local web inspector.

The project has three parts:

| Part | What it is |
| --- | --- |
| `burrow server` | The relay. Runs on a machine with a public IP (any small VPS) that your domain points at. |
| `burrow http <port>` | The client. Runs where your app is and keeps a tunnel to the server open. |
| `macos/` | A native macOS app (SwiftUI) that runs several tunnels in the background, with a live request log and notifications. Install it with `./install.sh`. |

The server and client are the same binary. It works on macOS and Linux, and saved logins also work on Windows.

```
browser ──HTTPS──▶ burrow server ══ one TLS connection, HTTP/2 streams ══▶ burrow http ──HTTP──▶ localhost:3000
                   (*.tunnel.example.com)                                 (your laptop)
```

Everything needs a password. Opening tunnels requires a user account. Visitors can be asked for a password and filtered by IP before anything reaches your laptop. The local inspector and the macOS app are locked too. See [Security](#security).

## Quick start

Everything has a `make` shortcut. Run `make` to list them.

| Command | What it does |
| --- | --- |
| `make install` | Builds the macOS app, installs it in `/Applications` and opens it. Run it again to update. |
| `make app` | Only builds `target/macos-app/Burrow.app`. |
| `make dmg` | Builds `target/macos-app/Burrow-<version>.dmg`, to send the app to someone who doesn't have the repo. |
| `make uninstall` | Removes the app. Settings and passwords stay. |
| `make cli` | Installs the `burrow` command in `~/.cargo/bin`. |
| `make deploy HOST=user@host` | Uploads the source to the server, builds it there and restarts it. |
| `make test` | Runs the tests and builds the app. |
| `make clean` | Deletes build output. |

To give someone the app: send them the repo and have them run `make install`, or send them the `.dmg` from `make dmg`. They need a user on your server (`burrow user add`).

## Contents

- [How it works](#how-it-works)
- [Build](#build)
- [1. Set up the server](#1-set-up-the-server)
- [2. Open a tunnel](#2-open-a-tunnel)
- [macOS app](#macos-app)
- [Security](#security)
- [Options](#options)
- [Try it on one machine](#try-it-on-one-machine)
- [Troubleshooting](#troubleshooting)
- [Project layout](#project-layout)
- [Deploy scripts](#deploy-scripts)
- [Running the server on Azure](docs/azure-vm.md)
- [Not supported yet](#not-supported-yet)

## How it works

1. **The client dials out.** `burrow http` opens a TCP connection to the server's tunnel port (4443), wrapped in TLS. Because the client starts the connection, it works behind NAT and firewalls without opening any ports on your laptop.
2. **Handshake.** The client sends one JSON line (`Hello`) with its protocol version, login, the name it wants and its visitor rules. The server replies with one JSON line (`Welcome`) that has the public URL and a *resume key*, or a refusal with a reason. Client and server must run the same protocol version.
3. **Roles flip.** On that same connection the server becomes an HTTP/2 *client* and the tunnel client becomes an HTTP/2 *server*. Each public request arrives as its own HTTP/2 stream, so many requests run in parallel over one connection.
4. **Public traffic.** A visitor opens `https://myapp.tunnel.example.com`. The server finds the tunnel named `myapp` and applies its IP rules and visitor password. If the visitor gets through, the server sends the request down the tunnel. The client forwards it to `localhost:3000` and streams the response back.
5. **Denied visitors.** Visitors the server turns away never reach your laptop. The server tells the client about each one over the tunnel, so the client can still show them in the terminal, the inspector and the macOS app.
6. **Staying up.** Both sides send HTTP/2 pings every 15 s, so a client that vanishes frees its name within about 35 s. When the connection drops, the client reconnects with backoff (1 s, doubling up to 30 s). It sends its resume key so it gets the same name back, even if the server hasn't noticed the old connection is dead yet.

## Build

```bash
cargo build --release        # → target/release/burrow
cargo test                   # unit tests
```

Build on each OS you need, for example the Linux server and your Mac. It's plain Rust, and the only system requirement is a C compiler for `ring`.

## 1. Set up the server

You need a domain (or subdomain) for tunnels, say `tunnel.example.com`.

**DNS.** Add two records pointing at the server's IP:

| Name | Type | Value |
| --- | --- | --- |
| `tunnel.example.com` | A | `203.0.113.10` |
| `*.tunnel.example.com` | A | `203.0.113.10` |

**Firewall.** Open TCP 80, 443 and 4443. On cloud VMs that means both the provider's security list and the OS firewall (`ufw`/`iptables`).

**Certificate.** Each tunnel gets its own subdomain, so you need a *wildcard* certificate covering `tunnel.example.com` and `*.tunnel.example.com`. Let's Encrypt only issues wildcards through a DNS challenge. With certbot and your DNS provider's plugin (Cloudflare shown):

```bash
sudo apt install certbot python3-certbot-dns-cloudflare
certbot certonly --dns-cloudflare --dns-cloudflare-credentials ~/.cloudflare.ini \
  -d tunnel.example.com -d '*.tunnel.example.com'
```

Without a plugin, `--manual --preferred-challenges dns` asks you to add a TXT record by hand. That works too, but then you have to renew by hand as well.

**Accounts.** Add a user for everyone who may open tunnels. The command asks for the password (at least 8 characters) and stores an Argon2 hash:

```bash
sudo burrow user add ana            # also sets a new password for an existing user
sudo burrow user list
sudo burrow user remove ana         # names ana owned become free again
echo "$PASS" | sudo burrow user add ana --password-stdin   # for scripts
```

User names use `a-z`, `0-9`, `-` and `_`, up to 32 characters. Users are stored in `/etc/burrow/users.json` (change it with `--users`). The server re-reads that file on every login, so changes apply right away.

**Run it.**

```bash
sudo burrow server \
  --domain tunnel.example.com \
  --users /etc/burrow/users.json --state-dir /var/lib/burrow \
  --tls-cert /etc/letsencrypt/live/tunnel.example.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/tunnel.example.com/privkey.pem
```

This serves HTTPS on 443, redirects 80 to HTTPS, and accepts tunnel clients on 4443 (TLS, same certificate). Open `https://tunnel.example.com` to see a status page with the number of open tunnels. The server logs each tunnel going up or down, with the user and IP.

`--state-dir` is where the server keeps `claims.json`, the record of which user owns which fixed name. Without it, name ownership is forgotten on restart.

### Running as a systemd service

[`deploy/burrow.service`](deploy/burrow.service) runs the server as an unprivileged `burrow` user that can still bind ports 80 and 443 and read the Let's Encrypt certificates. As root:

```bash
install -m 755 target/release/burrow /usr/local/bin/burrow
useradd --system --no-create-home --shell /usr/sbin/nologin burrow
install -d -m 750 -g burrow /etc/burrow
burrow user add ana
chgrp burrow /etc/burrow/users.json
echo "BURROW_DOMAIN=tunnel.example.com" > /etc/burrow.env && chmod 600 /etc/burrow.env
cp deploy/burrow.service /etc/systemd/system/ && systemctl enable --now burrow
journalctl -u burrow -f                     # watch tunnels come and go
```

systemd's `StateDirectory=` creates `/var/lib/burrow` and passes it to burrow as the state directory. burrow only reads the certificate at startup, so restart it after renewals: `certbot renew --deploy-hook "systemctl restart burrow"`.

### Alternative: behind Caddy, no wildcard certificate

If you'd rather avoid DNS challenges, let [Caddy](https://caddyserver.com) get a certificate per tunnel on demand and run burrow behind it with plain HTTP:

```bash
burrow server --domain tunnel.example.com --users /etc/burrow/users.json \
  --http-addr 127.0.0.1:8080 --public-scheme https --public-port 443 \
  --tls-cert cert.pem --tls-key key.pem --tunnel-tls-only --trust-proxy
```

```caddyfile
{
  on_demand_tls {
    ask http://127.0.0.1:8080/_burrow/ask
  }
}
https:// {
  tls { on_demand }
  reverse_proxy 127.0.0.1:8080
}
```

burrow answers `/_burrow/ask` with 200 only for the base domain and for tunnels that are open right now, so Caddy never requests certificates for random names.

`--tunnel-tls-only` keeps TLS on the tunnel port (4443) and leaves public HTTPS to Caddy. That port only needs an ordinary certificate for `tunnel.example.com`. You can point `--tls-cert`/`--tls-key` at the one Caddy already keeps for the base domain (under `~/.local/share/caddy/certificates/`), or get one with certbot's HTTP challenge. You could also drop the certificate and use `--no-tls` on clients, but then passwords travel in clear text.

`--trust-proxy` makes burrow take the visitor's address from the `X-Forwarded-For` header that Caddy adds. Without it, every visitor looks like 127.0.0.1, and the server warns about it at startup. burrow only trusts that header on connections from localhost, and IP rules and password lockouts need it when burrow runs behind a proxy. Note that *any* process on the server can connect from localhost, so on a machine shared with people you don't trust, they could fake a visitor's address.

### Shared token instead of accounts

For a single-person setup you can skip accounts. Set the same secret in `BURROW_TOKEN` for the server and for clients. It is only read from the environment, never from a command-line argument, so other users of the machine can't see it in `ps` and it doesn't end up in shell history. With systemd, put it in `/etc/burrow.env`. With neither `--users` nor `BURROW_TOKEN`, anyone who can reach port 4443 can open tunnels, and the server prints a warning.

## 2. Open a tunnel

Log in once. burrow checks the login against the server first, then saves the server and user to a config file (`~/Library/Application Support/burrow/config.json` on macOS, `~/.config/burrow/config.json` on Linux) and the password to the system keychain:

```bash
burrow login --server tunnel.example.com --user ana
burrow logout                      # forget the saved login and keychain entry
```

The keychain is the macOS Keychain or the Windows Credential Manager. Linux has no keychain support, so `burrow login` refuses there. Pass the password in `BURROW_PASSWORD` instead, or type it when asked.

Then expose something:

```bash
burrow http 3000                   # random 8-character name
burrow http 3000 --subdomain myapp # https://myapp.tunnel.example.com, yours from now on
burrow http 192.168.1.20:8080      # anything reachable from this machine
burrow http 3000 --protect         # visitors need a password (prompts for it)
burrow http 3000 --allow-ip 203.0.113.7,10.0.0.0/8   # only these visitors
burrow http 3000 --block-ip 198.51.100.0/24          # everyone but these
```

The target can be a port (`3000` → `localhost:3000`), `host:port`, or `http://host:port`. A fixed subdomain uses `a-z`, `0-9` and `-`, up to 63 characters. The first user who opens it owns it.

Without `burrow login`, pass `--server` and `--user` (or set `BURROW_SERVER` and `BURROW_USER`), and give the password in `BURROW_PASSWORD` or type it when asked.

```
burrow                                   (Ctrl+C to quit)

Session      online
Forwarding   https://myapp.tunnel.example.com -> http://localhost:3000
Visitors     password
Inspector    http://127.0.0.1:4040/?key=3kq9…

HTTP requests
-------------
16:36:08  GET     /                          200 OK                 6 ms
16:36:09  GET     /api/users                 404 Not Found          3 ms
16:36:11  POST    /login                     502 Bad Gateway        1 ms
16:36:14  POST    /_burrow/login             401 Unauthorized       0 ms
          denied by the server (wrong password) for 203.0.113.7
```

A `502 Bad Gateway` means the tunnel works but nothing answered on the local port.

**Inspector.** Open the Inspector link to see the last 500 requests with their status, time, client IP and request/response headers, including the visitors the server turned away. The link carries a random key. Set `BURROW_INSPECT_PASSWORD` to use a password of your own instead, change the address with `--inspect-addr`, or turn the inspector off with `--no-inspect`. Headers that may hold credentials (`Authorization`, `Cookie`, `Set-Cookie`) stay hidden until you click them, here and in the macOS app. The inspector also has a small JSON API: `GET /api/status`, `GET /api/requests` and `DELETE /api/requests`.

**Reconnects and takeovers.** If the connection drops, the client reconnects and keeps its name. If you open the same name again somewhere else (another terminal, another machine, the macOS app), the newer session takes over and the older one stops with "another session of yours took over …" instead of fighting for it.

**Dev servers that check the Host header** (Vite, webpack-dev-server, Rails) may reject the public hostname. Use `--host-header rewrite` to send `localhost:3000` instead, set a fixed value with `--host-header myhost.local`, or allow the host in the dev server's config.

**Headers your app receives:** `X-Forwarded-For` (the visitor's address as burrow saw it; any value the visitor sent is dropped), `X-Forwarded-Proto` and `X-Forwarded-Host`. Hop-by-hop headers are stripped in both directions.

## macOS app

`macos/` is a native SwiftUI app for running tunnels without a terminal. It bundles the `burrow` binary and runs one `burrow http --json` per tunnel, so the tunnels use exactly the same code as the CLI.

**Install.** On the Mac, from the repo:

```bash
make install        # or ./install.sh
```

That's the only step. The script checks for the Xcode Command Line Tools and Rust and offers to install whichever is missing. It then builds the tunnel engine (Rust) and the app (Swift), puts them together in `Burrow.app` (about 5 MB), installs it in `/Applications` (or `~/Applications` if that isn't writable) and opens it. The first build takes a few minutes. Run it again to update; it quits the running app first. It needs macOS 13 or later.

**Sharing without the repo.** `make dmg` builds `target/macos-app/Burrow-<version>.dmg` (about 3 MB). Whoever gets it opens it and drags Burrow to Applications. The app isn't notarized by Apple, so the first time they open it macOS blocks it. They right-click Burrow → **Open**, or go to System Settings → Privacy & Security → **Open Anyway**.

**Using it:**

1. **Unlock.** The app opens locked. Unlock it with Touch ID or your Mac's password.
2. **Settings → Server login.** Enter the server's base address (`tunnel.example.com`, not `myapp.tunnel.example.com`) and the user and password you got from whoever runs the server (`burrow user add`). **Test login** checks them without saving.
3. **+ New tunnel.** Give it a name (only shown in the app), a local port or address, and optionally a fixed subdomain and the Host header mode. Under *Who can visit*, set a visitor password (**Generate** makes one), an allow list, a block list, and public paths that skip the password, one entry per line.
4. **Start.** The tunnel's public URL appears, with **Copy** and a link that opens it in your browser. Requests stream into the table, with counters for requests, visitor IPs and denied visitors. You can filter by *All / Allowed / Denied* or by path and IP. Select a request to see its headers. **Block <ip>** adds the IP to the tunnel's block list and restarts the tunnel so the rule takes effect.
5. **Notifications** (Settings) for a new visitor IP on a tunnel and for denied visitors (wrong password, blocked IP). macOS asks for permission the first time.

**Where things are kept.** Settings (server, user, tunnels, IP rules) are in `~/Library/Application Support/Burrow/settings.json`, readable only by you. The server password and visitor passwords are one item in your login Keychain, called "Burrow passwords". They never go in a file or on a command line: the app hands them to `burrow` through environment variables.

**Locking.** The app locks after an idle time you choose (5 min, 15 min by default, 1 h, or never), and ⌘L locks it right away. While locked, the passwords are dropped from memory and the request log is hidden. Tunnels keep running while the app is locked or its window is closed. The menu-bar icon shows which ones are online. Quit with ⌘Q to stop them. If the app crashes, its tunnels stop too, because each `burrow` process exits when the app goes away.

**After an update,** macOS may ask once whether Burrow may use its Keychain item. The app is signed locally on your Mac, not by Apple, so each build counts as a new version. Choose *Always Allow*.

The app always connects with TLS and logs in with a user account. It has no equivalent of `--no-tls`, `--ca-cert` or `BURROW_TOKEN`.

## Security

| What | How |
| --- | --- |
| Opening tunnels | User accounts (`burrow user add`), Argon2-hashed, at least 8 characters. A fixed name belongs to the first user who opens it; other users get "belongs to another user". |
| Guessing account passwords | 5 wrong passwords from an IP within 10 minutes lock that IP out for 15 minutes. IPv6 addresses count per /64, since one attacker usually controls the whole /64. 20 wrong passwords for one user, from any address, lock that user for 15 minutes (this also locks out the real owner, but it stops guessing spread across many addresses). Each try counts before the password is checked, so tries sent in parallel can't get around the limit. Unknown users take as long to reject as wrong passwords and are counted the same way, so neither timing nor lockouts reveal which users exist. |
| Visitors | `--protect` asks for a password on a login page that burrow serves on the server. Visitors get a session cookie (12 h, `HttpOnly`, `SameSite=Lax`; on HTTPS it is `Secure` and named `__Host-burrow_session`, so other tunnels on the same domain can't set or overwrite it) that burrow strips before your app sees it, so your app's own cookies and `Authorization` headers keep working. The client only sends the server an Argon2 hash of the visitor password. Changing the password logs everyone out. Same lockout as accounts. |
| Visitor IPs | `--allow-ip` and `--block-ip` take IPv4/IPv6 addresses or CIDR ranges (comma-separated or repeated), checked on the server. The block list wins over the allow list. |
| Public paths | `--public-path /public` lets that path and everything below it skip the visitor password. IP rules still apply, so you can pair it with `--allow-ip`. Paths with `.`/`..` segments never count as public, even percent-encoded (once or twice) or written `..;` (which Tomcat and Spring treat as `..`). |
| Turned-away visitors | Reported to your client and shown in the terminal, the inspector and the macOS app. They are never forwarded. |
| Inspector | Needs its key or password, and only answers to `127.0.0.1`/`localhost` host names, so a web page can't read it through DNS rebinding. Its page has a strict CSP (only its own script, with a new nonce for each page load), `nosniff` and `no-referrer`. |
| Secrets on the command line | None. Account passwords, the token, visitor passwords and the inspector password come from environment variables, the keychain or a prompt, so they never show in `ps` or shell history. |
| Server resources | At most 4 password checks run at once (each Argon2 check takes ~19 MiB), so a flood of logins can't use up memory. Connections that don't send their request headers within 30 s are closed, idle HTTP/2 connections are pinged, and each client address (IPv6: each /64) may hold at most 256 public and 32 tunnel connections (30,000 and 5,000 in total). |
| Saved login | `burrow login` keeps the password in the macOS Keychain or Windows Credential Manager, not in files or the environment. |
| macOS app | Passwords in the macOS Keychain, never in files or arguments; unlock with Touch ID or the Mac's password; auto-lock, after which the app hides all request data and drops the passwords from memory. |

Scripts can log in to a protected tunnel with a cookie jar:

```bash
curl -c jar -d password=... https://myapp.tunnel.example.com/_burrow/login
curl -b jar https://myapp.tunnel.example.com/api/orders
```

## Options

`burrow --help`, `burrow server --help`, `burrow http --help` and `burrow user --help` list everything.

| Command | |
| --- | --- |
| `burrow server` | Run the relay. |
| `burrow user add/remove/list` | Manage the server's accounts (`--users`, default `/etc/burrow/users.json`). |
| `burrow login` | Check and save server, user and password for `burrow http`. |
| `burrow logout` | Forget the saved login. |
| `burrow http <target>` | Open a tunnel to a local server. |

| Server | |
| --- | --- |
| `--domain` | Base domain; tunnels live at `<name>.<domain>`. Env `BURROW_DOMAIN`. |
| `--users` | Accounts file. Env `BURROW_USERS`. Without it (or `BURROW_TOKEN`), anyone can open tunnels. |
| `--state-dir` | Where name ownership (`claims.json`) is kept. Env `STATE_DIRECTORY`, set by systemd's `StateDirectory=`. |
| `BURROW_TOKEN` (env only) | Single shared secret instead of accounts. |
| `--trust-proxy` | Behind a local proxy: take the visitor's IP from `X-Forwarded-For`. |
| `--tls-cert`, `--tls-key` | PEM files. Enables HTTPS and TLS on the tunnel port. |
| `--tunnel-tls-only` | Use the certificate only on the tunnel port; serve plain HTTP for a proxy in front. |
| `--http-addr`, `--https-addr`, `--tunnel-addr` | Listeners. Defaults `0.0.0.0:80`, `:443`, `:4443`. |
| `--public-scheme`, `--public-port` | How public URLs are printed when a proxy sits in front. |

| Client (`burrow http`) | |
| --- | --- |
| `--server`, `-s` | `host` or `host:port` (default port 4443). Env `BURROW_SERVER`. Default: from `burrow login`. |
| `--user`, `-u` | Account. Env `BURROW_USER`; password from `BURROW_PASSWORD`, the keychain, or a prompt. |
| `BURROW_TOKEN` (env only) | Shared secret, for a server run with `BURROW_TOKEN`. |
| `--subdomain` | Fixed name instead of a random one. |
| `--protect` | Visitors need a password. Prompts for it, or set `BURROW_VISITOR_PASSWORD`. |
| `--allow-ip`, `--block-ip` | Only let in / turn away these IPs or CIDR ranges. |
| `--public-path` | Path prefixes that skip the `--protect` password, e.g. `/public`. IP rules still apply. |
| `--host-header` | `preserve` (default), `rewrite`, or a fixed value. |
| `--inspect-addr`, `--no-inspect` | Inspector address (default `127.0.0.1:4040`), or no inspector. |
| `--json` | Status changes and requests as JSON lines instead of the terminal UI; exits when stdin closes. Used by the macOS app. |
| `BURROW_INSPECT_PASSWORD` (env only) | Inspector password instead of a random key. |
| `--ca-cert` | Trust an extra CA, e.g. for a self-signed server certificate. |
| `--no-tls` | For a server without `--tls-cert`. |

Set `NO_COLOR` to turn off colors in the terminal output.

## Try it on one machine

No domain needed: names under `localhost` resolve to your own machine in browsers and curl.

```bash
python3 -m http.server 3999 &
burrow server --domain localhost --http-addr 127.0.0.1:8080 --tunnel-addr 127.0.0.1:4443 &
burrow http 3999 --server 127.0.0.1:4443 --no-tls --subdomain demo
# open http://demo.localhost:8080
```

## Troubleshooting

| Message | Meaning |
| --- | --- |
| `the server's certificate doesn't cover myapp.tunnel.example.com` | You gave a tunnel's address as `--server`. Use the base domain. |
| `TLS handshake failed (… pass --no-tls)` / `the server closed the connection` | The server runs without `--tls-cert` (use `--no-tls`), or something other than burrow is listening on that port. |
| `this server speaks protocol X, the client Y` | Client and server come from different burrow versions. Rebuild both from the same source. |
| `wrong user or password (N tries left …)` | After 5 wrong tries, that IP is locked out for 15 minutes. |
| `too many failed logins for ana` | 20 wrong passwords for that user from any address. It unlocks after 15 minutes, or when the server restarts. |
| `error: unexpected argument '--token'` | Secrets are only read from the environment now: set `BURROW_TOKEN` (or `BURROW_INSPECT_PASSWORD`) instead. |
| `myapp belongs to another user` | Another account opened that name first. Pick another name, or remove that user. |
| `myapp is already in use` | A tunnel with that name is open from another client. |
| `can't listen on 0.0.0.0:443 (ports below 1024 need root …)` | Run as root, or use the systemd unit, which grants `CAP_NET_BIND_SERVICE`. |
| `can't start the inspector on 127.0.0.1:4040` | Another `burrow http` is already using it. Pass `--inspect-addr 127.0.0.1:4041` or `--no-inspect`. |
| `502 Local server unreachable` | The tunnel works, but nothing answered on the local port. |
| `501 Upgrades not supported` | A WebSocket request; see below. |

## Project layout

```
src/
  main.rs         CLI entry point (clap): server, user, http, login, logout
  server.rs       relay: tunnel handshake, routing <name>.<domain>, IP rules, status page, Caddy ask
  client.rs       burrow http: connect, reconnect, forward to the local app, terminal output
  protocol.rs     Hello/Welcome handshake and the server→client event messages
  gate.rs         visitor password: login page, session cookies (server side)
  accounts.rs     users file, `burrow user`, name ownership (claims.json)
  credentials.rs  burrow login/logout, config file and keychain
  inspector.rs    local request log and web inspector (+ inspector.html)
  access.rs       Argon2 hashing, IP/CIDR rules, random secrets
  limiter.rs      lockouts after wrong passwords (per IP and per user), connection caps
  proxy.rs        shared HTTP helpers: hop-by-hop headers, error pages
  tls.rs          rustls server and client configs
macos/            the macOS app (Swift package)
  Sources/Burrow/
    BurrowApp.swift         app entry, window, menu-bar icon, ⌘L
    AppModel.swift          settings, Keychain, lock, notifications, starting tunnels
    TunnelRunner.swift      runs `burrow http --json` and reads its events
    Models.swift            settings, records, validation
    Keychain.swift          the "Burrow passwords" Keychain item
    *View*.swift            SwiftUI screens
  Resources/AppIcon.icns
install.sh        builds and installs Burrow.app (--build, --dmg, --uninstall)
Makefile          the `make` shortcuts
docs/azure-vm.md  running the server on an Azure VM
deploy/           systemd unit and server scripts
```

The app and `burrow` talk through the CLI. The app passes flags and environment variables to `burrow http --json`, which writes one JSON object per line on stdout: `{"event":"status",…}` when the tunnel goes online or offline or fails, and `{"event":"request",…}` for each request or denied visitor. `burrow login --check` tests a login without saving it.

## Deploy scripts

- **`deploy/burrow.service`**: systemd unit, see [Running as a systemd service](#running-as-a-systemd-service).
- **`deploy/update-server.sh [user@host]`**: uploads the local source over SSH, builds it on the server (keeping `target/` between deploys so only changed code recompiles), installs it to `/usr/local/bin/burrow`, restarts the service and prints the last log lines. It leaves out `.env*`, `*.pem`, `*.key`, `*.p12`/`*.pfx` and `users.json`, so local secrets don't get uploaded. Pass the host as `user@host`, or set `BURROW_SSH`. The server needs Rust (`~/.cargo/bin/cargo`) and the installed service.
- **`deploy/oci-launch-retry.sh`**: keeps trying to create an Always Free Oracle Cloud VM (ARM `VM.Standard.A1.Flex` or AMD `VM.Standard.E2.1.Micro`, Ubuntu 24.04) until there's capacity, then prints its public IP. Needs the OCI CLI configured in `~/.oci/config` and an SSH key (default `~/.ssh/oracle_burrow.pub`). Override with `SSH_PUB_KEY`, `SUBNET_ID`, `SHAPES`, `INTERVAL` and `NAME`.

## Not supported yet

- WebSockets and other upgraded connections (answered with 501), so hot reload over WebSocket won't work through the tunnel.
- Raw TCP tunnels, and local servers that only speak HTTPS.
- Reloading certificates without a restart.
- Saved logins (`burrow login`) on Linux.
