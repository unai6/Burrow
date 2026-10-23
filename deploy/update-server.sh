#!/usr/bin/env bash
# Upload the local source to the server, build it there and restart the service.
#
#   deploy/update-server.sh user@host        (or set BURROW_SSH=user@host; `make deploy HOST=user@host`)
#
# The server needs Rust (~/.cargo/bin/cargo) and an installed burrow.service.

set -euo pipefail

HOST="${1:-${BURROW_SSH:-}}"
[ -n "$HOST" ] || { echo "usage: deploy/update-server.sh user@host (or set BURROW_SSH)" >&2; exit 1; }
cd "$(dirname "$0")/.."

echo "Uploading source to $HOST..."
# Only source goes up: never local secrets that happen to sit in the folder.
tar --exclude=target --exclude=.git --exclude=.DS_Store \
  --exclude='.env' --exclude='.env.*' --exclude='*.pem' --exclude='*.key' --exclude='*.p12' --exclude='*.pfx' \
  --exclude='users.json' --exclude=.build -czf - . \
  | ssh "$HOST" 'rm -rf ~/burrow.new && mkdir ~/burrow.new && tar -xzf - -C ~/burrow.new 2>/dev/null'

echo "Building (about 2 minutes)..."
ssh "$HOST" 'set -e
  # Keep target/ between deploys so only changed code recompiles.
  mkdir -p ~/burrow/target && mv ~/burrow/target ~/burrow.new/ && rm -rf ~/burrow && mv ~/burrow.new ~/burrow
  cd ~/burrow && ~/.cargo/bin/cargo build --release -q
  sudo install -m 755 target/release/burrow /usr/local/bin/burrow
  sudo systemctl restart burrow
  sleep 1
  systemctl is-active burrow
  sudo journalctl -u burrow -n 4 --no-pager -o cat'
