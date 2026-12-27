#!/usr/bin/env bash
#
# Turn on the SSH tunnel to a Wazuh whose Indexer (and maybe its Manager API) listens on that
# host's own 127.0.0.1 — reachable over the VPN by SSH, but not on port 9200.
#
#   ./setup-tunnel.sh wazuh-user@172.17.106.6
#
# It checks which ports are really open, makes an SSH key for this machine if there is none, puts
# it on the Wazuh host, trusts that host's key, writes the tunnel settings into .env, and brings
# the stack up. Run it once; after that ./deploy.sh is all you need.
#
# Options:
#   --remote-host H     where the ports live as seen FROM the Wazuh host (default 127.0.0.1)
#   --indexer-port N    default 9200
#   --manager-port N    default 55000
#   --key PATH          SSH key to use/create (default ~/.ssh/id_ed25519_wazuh)
#   --force             set the tunnel up even if the ports look directly reachable
#
# .env and .env.local are backed up (.bak) before any line is changed; no other file is touched.

set -euo pipefail
cd "$(dirname "$0")"

TARGET=""
REMOTE_HOST="127.0.0.1"
INDEXER_PORT="9200"
MANAGER_PORT="55000"
KEY="$HOME/.ssh/id_ed25519_wazuh"
KNOWN_HOSTS="$HOME/.ssh/known_hosts"
FORCE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --remote-host) REMOTE_HOST="$2"; shift 2 ;;
    --indexer-port) INDEXER_PORT="$2"; shift 2 ;;
    --manager-port) MANAGER_PORT="$2"; shift 2 ;;
    --key) KEY="$2"; shift 2 ;;
    --force) FORCE=1; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    -*) echo "Unknown option: $1 (see --help)" >&2; exit 1 ;;
    *) TARGET="$1"; shift ;;
  esac
done

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$1"; }
ok()   { printf '    \033[32mok\033[0m %s\n' "$1"; }
warn() { printf '    \033[33m!\033[0m  %s\n' "$1"; }
die()  { printf '\n\033[1;31mStopped:\033[0m %s\n' "$1" >&2; exit 1; }

[ -n "$TARGET" ] || die "Give the SSH login for the Wazuh host, e.g.
    ./setup-tunnel.sh wazuh-user@172.17.106.6
  It is the same value as WAZUH_SSH_TARGET in the laptop's .env."

case "$TARGET" in *@*) ;; *) die "'$TARGET' is not user@host" ;; esac
SSH_USER="${TARGET%@*}"
SSH_HOST="${TARGET#*@}"

[ -f .env ] || die "No .env here. Run ./setup-macmini.sh first (it creates one from the template)."

# Rewrites KEY=... in a .env-style file, keeping every other line as it is. A second, older line
# for the same key is commented out rather than left to override the new one.
set_env() {
  local key="$1" value="$2" file="$3" tmp
  tmp="$(mktemp)"
  if grep -qE "^#? *$key=" "$file"; then
    awk -v k="$key" -v v="$value" '
      $0 ~ "^#? *" k "=" { if (!seen) { print k "=" v; seen = 1 } else { print "# " $0 } ; next }
      { print }
    ' "$file" > "$tmp"
  else
    cat "$file" > "$tmp"
    printf '%s=%s\n' "$key" "$value" >> "$tmp"
  fi
  mv "$tmp" "$file"
  chmod 600 "$file"
}

# --- 1. What is actually open ---------------------------------------------------------------------

step "Checking ports on $SSH_HOST"
open_port() { nc -z -G 5 "$SSH_HOST" "$1" >/dev/null 2>&1; }

open_port 22 && ok "22 (SSH) open" || die "port 22 on $SSH_HOST is closed — without SSH there can be no tunnel.
  Is the VPN up, and is this the right host?"

if open_port "$INDEXER_PORT"; then
  ok "$INDEXER_PORT (Indexer) is open directly"
  if [ "$FORCE" -eq 0 ]; then
    warn "no tunnel needed for the Indexer — set WAZUH_INDEXER_URL=https://$SSH_HOST:$INDEXER_PORT in .env.local instead"
    die "nothing to do (use --force to set the tunnel up anyway)"
  fi
else
  ok "$INDEXER_PORT (Indexer) is NOT reachable — this is what the tunnel is for"
fi

MANAGER_DIRECT=1
if open_port "$MANAGER_PORT"; then
  ok "$MANAGER_PORT (Manager API) is open directly — it will stay direct"
else
  MANAGER_DIRECT=0
  ok "$MANAGER_PORT (Manager API) is NOT reachable — it will go through the tunnel too"
fi

# --- 2. SSH key ------------------------------------------------------------------------------------

step "SSH key for this Mac"
if [ -f "$KEY" ]; then
  ok "using $KEY"
else
  # Passphrase-free on purpose: Compose starts the tunnel detached, with nobody to type one.
  ssh-keygen -t ed25519 -N '' -C "wazuh-dashboard@$(hostname -s)" -f "$KEY"
  ok "created $KEY"
fi

step "Trusting the host key of $SSH_HOST"
mkdir -p "$(dirname "$KNOWN_HOSTS")"
touch "$KNOWN_HOSTS"
if ssh-keygen -F "$SSH_HOST" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
  ok "already in $KNOWN_HOSTS"
else
  ssh-keyscan -H "$SSH_HOST" >> "$KNOWN_HOSTS" 2>/dev/null
  ssh-keygen -F "$SSH_HOST" -f "$KNOWN_HOSTS" >/dev/null 2>&1 || die "could not read the host key of $SSH_HOST"
  ok "added to $KNOWN_HOSTS"
fi

step "Logging in with the key"
if ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN_HOSTS" \
     -o ConnectTimeout=10 "$TARGET" 'echo ok' >/dev/null 2>&1; then
  ok "key already works"
else
  warn "installing the public key on $SSH_HOST — it will ask for ${SSH_USER}'s password once"
  if command -v ssh-copy-id >/dev/null 2>&1; then
    ssh-copy-id -i "$KEY.pub" -o UserKnownHostsFile="$KNOWN_HOSTS" "$TARGET"
  else
    ssh -o UserKnownHostsFile="$KNOWN_HOSTS" "$TARGET" \
      'mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys' < "$KEY.pub"
  fi
  ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN_HOSTS" \
    -o ConnectTimeout=10 "$TARGET" 'echo ok' >/dev/null 2>&1 \
    || die "the key still does not log in. Check that $SSH_HOST allows public-key login for $SSH_USER."
  ok "key login works"
fi

# --- 3. Write the settings ---------------------------------------------------------------------------

step "Writing .env"
cp .env .env.bak
set_env COMPOSE_FILE "compose.yaml:compose.tunnel.yaml" .env
set_env WAZUH_SSH_TARGET "$TARGET" .env
set_env WAZUH_SSH_REMOTE_HOST "$REMOTE_HOST" .env
set_env WAZUH_INDEXER_REMOTE_PORT "$INDEXER_PORT" .env
set_env WAZUH_MANAGER_REMOTE_PORT "$MANAGER_PORT" .env
set_env SSH_PRIVATE_KEY_PATH "$KEY" .env
set_env SSH_KNOWN_HOSTS_PATH "$KNOWN_HOSTS" .env
ok "tunnel settings written (old file kept as .env.bak)"

# Compose overrides WAZUH_INDEXER_URL by itself while the tunnel file is active, so .env.local only
# needs changing when the Manager has to go through the tunnel as well.
if [ "$MANAGER_DIRECT" -eq 0 ] && [ -f .env.local ]; then
  step "Pointing the Manager at the tunnel"
  cp .env.local .env.local.bak
  set_env WAZUH_MANAGER_URL "https://wazuh-tunnel:$MANAGER_PORT" .env.local
  ok "WAZUH_MANAGER_URL=https://wazuh-tunnel:$MANAGER_PORT (old file kept as .env.local.bak)"
fi

# --- 4. Start and prove it works -----------------------------------------------------------------------

# Before anything is written: the Mac reaching the Wazuh host does not mean a container can.
# Docker Desktop runs containers in a VM, and some VPN clients do not carry its traffic.
step "Checking that Docker itself can reach $SSH_HOST"
if docker run --rm alpine sh -c "nc -z -w 5 $SSH_HOST 22" >/dev/null 2>&1; then
  ok "containers can reach $SSH_HOST:22"
else
  warn "this Mac reaches $SSH_HOST:22 but a container does not — the VPN is not carrying Docker's traffic"
  die "the tunnel cannot work from inside Docker while that is true. Either allow local/LAN traffic in
  the VPN client, or run the dashboard without Docker (it then uses the Mac's own network):
    brew install node@22 && npm ci && npm run build
    DEPLOY_MODE=native ./deploy.sh"
fi

step "Starting the stack"
# Compose exits non-zero when the tunnel is unhealthy; the logs below are the point of this step,
# so the failure is kept rather than ending the script here.
docker compose up -d || true
docker compose ps

step "Waiting for the tunnel to report healthy"
healthy=0
for _ in $(seq 1 45); do
  cid="$(docker compose ps -q wazuh-tunnel || true)"
  if [ -n "$cid" ]; then
    state="$(docker inspect --format '{{.State.Health.Status}}' "$cid" 2>/dev/null || echo starting)"
    [ "$state" = "healthy" ] && { healthy=1; break; }
    [ "$state" = "unhealthy" ] && break
  fi
  sleep 2
done
if [ "$healthy" -ne 1 ]; then
  docker compose logs --tail=30 wazuh-tunnel || true
  die "the tunnel did not come up — the log above says why (key, host key, or SSH refusing the forward)."
fi
ok "tunnel healthy"

step "Reading the Indexer from inside the app container"
docker compose exec -T app sh -c \
  'wget -qO- --no-check-certificate -T 10 --user="$WAZUH_INDEXER_USERNAME" --password="$WAZUH_INDEXER_PASSWORD" "$WAZUH_INDEXER_URL/_cluster/health"' \
  && echo \
  || warn "no answer yet — check: docker compose logs --tail=40 app"

cat <<EOF

$(printf '\033[1;32mDone.\033[0m')  Open http://$(hostname -s).local:3000 and refresh — the header pills should go green.

  Tunnel log   docker compose logs -f wazuh-tunnel
  App log      docker compose logs -f app
  Updates      ./deploy.sh
EOF
