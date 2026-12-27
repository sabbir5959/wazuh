#!/usr/bin/env bash
#
# Run the dashboard on this Mac without Docker, as two launchd services:
#
#   com.paynext.wazuh-tunnel   ssh -L to the Wazuh host, so the Indexer's own 127.0.0.1:9200
#                              (and the Manager API, if that is closed too) becomes local
#   com.paynext.wazuh          next start on :3000
#
#   ./setup-native.sh                      # reads the SSH login from .env (WAZUH_SSH_TARGET)
#   ./setup-native.sh wazuh-user@10.0.0.5  # or give it
#
# This is the way to run it when Docker cannot reach the Wazuh host: containers live in a VM whose
# traffic some VPN clients do not carry, while a plain process on the Mac uses the Mac's own routes.
#
# It makes the SSH key, puts it on the Wazuh host, writes both launchd services and builds the app,
# so this is the only script a fresh Mac needs. Both services come back on their own after a reboot
# (auto-login must be on) and after a crash. .env.local is backed up before its URLs are adjusted;
# nothing else of yours is touched.

set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(pwd)"

APP_LABEL="com.paynext.wazuh"
TUNNEL_LABEL="com.paynext.wazuh-tunnel"
DATA_DIR="${INCIDENTS_DATA_DIR:-$HOME/wazuh-data}"
KEY="${SSH_KEY:-$HOME/.ssh/id_ed25519_wazuh}"
KNOWN_HOSTS="$HOME/.ssh/known_hosts"
PORT="${PORT:-3000}"
AGENTS="$HOME/Library/LaunchAgents"
LOGS="$HOME/Library/Logs"

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$1"; }
ok()   { printf '    \033[32mok\033[0m %s\n' "$1"; }
warn() { printf '    \033[33m!\033[0m  %s\n' "$1"; }
die()  { printf '\n\033[1;31mStopped:\033[0m %s\n' "$1" >&2; exit 1; }

[ "$(uname -s)" = "Darwin" ] || die "This script sets up launchd services, so it is macOS only."
[ -f .env.local ] || die "No .env.local here. Copy it from the laptop first."

# The Wazuh host: the argument, or WAZUH_SSH_TARGET if .env already names it.
TARGET="${1:-}"
[ -z "$TARGET" ] && [ -f .env ] && TARGET="$(grep -E '^WAZUH_SSH_TARGET=' .env | tail -1 | cut -d= -f2- | tr -d '"'"'"'' | tr -d ' ')"
[ -n "$TARGET" ] || die "Give the SSH login for the Wazuh host:  ./setup-native.sh wazuh-user@172.17.106.6"
case "$TARGET" in *@*) ;; *) die "'$TARGET' is not user@host" ;; esac
SSH_HOST="${TARGET#*@}"

INDEXER_PORT="$(grep -E '^WAZUH_INDEXER_REMOTE_PORT=' .env 2>/dev/null | tail -1 | cut -d= -f2- || true)"
MANAGER_PORT="$(grep -E '^WAZUH_MANAGER_REMOTE_PORT=' .env 2>/dev/null | tail -1 | cut -d= -f2- || true)"
INDEXER_PORT="${INDEXER_PORT:-9200}"
MANAGER_PORT="${MANAGER_PORT:-55000}"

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

# --- 1. Nothing else may hold the port -------------------------------------------------------------

step "Clearing the way"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  if [ -n "$(docker compose ps -aq 2>/dev/null)" ]; then
    docker compose down --remove-orphans || true
    ok "Docker stack stopped (it could not reach Wazuh from inside the VM anyway)"
  fi
fi
if lsof -nP -i ":$PORT" >/dev/null 2>&1; then
  lsof -nP -i ":$PORT" || true
  warn "something is already listening on :$PORT — if it is an old 'next start', stop it"
fi

# --- 2. Node ----------------------------------------------------------------------------------------

step "Node"
NODE=""
if command -v node >/dev/null 2>&1 && [ "$(node -p 'process.versions.node.split(".")[0]')" -ge 20 ] 2>/dev/null; then
  NODE="$(command -v node)"
  ok "$($NODE -v) at $NODE"
else
  command -v brew >/dev/null 2>&1 || die "Homebrew is needed to install Node. See https://brew.sh"
  warn "installing Node 22"
  brew install node@22
  NODE="$(brew --prefix node@22)/bin/node"
  [ -x "$NODE" ] || die "Node did not install where expected ($NODE)"
  ok "$($NODE -v) at $NODE"
fi
NPM="$(dirname "$NODE")/npm"
[ -x "$NPM" ] || NPM="$(command -v npm)"
[ -x "$NPM" ] || die "npm not found next to $NODE"

# --- 3. The tunnel -----------------------------------------------------------------------------------

step "SSH to $SSH_HOST"
nc -z -G 5 "$SSH_HOST" 22 >/dev/null 2>&1 || die "port 22 on $SSH_HOST is closed — is the VPN up, and is this the right host?"

# A passphrase-free key of this machine's own: launchd starts the tunnel with nobody to type one.
if [ -f "$KEY" ]; then
  ok "using the key at $KEY"
else
  ssh-keygen -t ed25519 -N '' -C "wazuh-dashboard@$(hostname -s)" -f "$KEY"
  ok "created $KEY"
fi

mkdir -p "$(dirname "$KNOWN_HOSTS")"
touch "$KNOWN_HOSTS"
if ssh-keygen -F "$SSH_HOST" -f "$KNOWN_HOSTS" >/dev/null 2>&1; then
  ok "$SSH_HOST is already trusted"
else
  ssh-keyscan -H "$SSH_HOST" >> "$KNOWN_HOSTS" 2>/dev/null
  ssh-keygen -F "$SSH_HOST" -f "$KNOWN_HOSTS" >/dev/null 2>&1 || die "could not read the host key of $SSH_HOST"
  ok "added $SSH_HOST to $KNOWN_HOSTS"
fi

login_works() {
  ssh -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN_HOSTS" \
    -o ConnectTimeout=10 "$TARGET" 'echo ok' >/dev/null 2>&1
}
if login_works; then
  ok "key login works"
else
  warn "installing the public key on $SSH_HOST — it asks for ${TARGET%@*}'s password once"
  if command -v ssh-copy-id >/dev/null 2>&1; then
    ssh-copy-id -i "$KEY.pub" -o UserKnownHostsFile="$KNOWN_HOSTS" "$TARGET"
  else
    ssh -o UserKnownHostsFile="$KNOWN_HOSTS" "$TARGET" \
      'mkdir -p ~/.ssh && chmod 700 ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys' < "$KEY.pub"
  fi
  login_works || die "the key still does not log in. Does $SSH_HOST allow public-key login for ${TARGET%@*}?"
  ok "key login works"
fi

# The Manager usually answers on its own port; only forward what is actually closed.
MANAGER_DIRECT=1
nc -z -G 5 "$SSH_HOST" "$MANAGER_PORT" >/dev/null 2>&1 || MANAGER_DIRECT=0
[ "$MANAGER_DIRECT" -eq 1 ] && ok "Manager :$MANAGER_PORT is reachable directly" || ok "Manager :$MANAGER_PORT is closed — forwarding it too"

FORWARDS=( -L "127.0.0.1:$INDEXER_PORT:127.0.0.1:$INDEXER_PORT" )
[ "$MANAGER_DIRECT" -eq 0 ] && FORWARDS+=( -L "127.0.0.1:$MANAGER_PORT:127.0.0.1:$MANAGER_PORT" )

step "Tunnel service"
mkdir -p "$AGENTS" "$LOGS" "$DATA_DIR"
{
  cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$TUNNEL_LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/ssh</string>
    <string>-N</string><string>-T</string>
    <string>-o</string><string>BatchMode=yes</string>
    <string>-o</string><string>ExitOnForwardFailure=yes</string>
    <string>-o</string><string>ServerAliveInterval=30</string>
    <string>-o</string><string>ServerAliveCountMax=3</string>
    <string>-o</string><string>StrictHostKeyChecking=yes</string>
    <string>-o</string><string>UserKnownHostsFile=$KNOWN_HOSTS</string>
    <string>-i</string><string>$KEY</string>
PLIST
  for item in "${FORWARDS[@]}"; do printf '    <string>%s</string>\n' "$item"; done
  cat <<PLIST
    <string>$TARGET</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>$LOGS/$TUNNEL_LABEL.log</string>
  <key>StandardErrorPath</key><string>$LOGS/$TUNNEL_LABEL.log</string>
</dict>
</plist>
PLIST
} > "$AGENTS/$TUNNEL_LABEL.plist"

launchctl bootout "gui/$(id -u)/$TUNNEL_LABEL" >/dev/null 2>&1 || true
launchctl bootstrap "gui/$(id -u)" "$AGENTS/$TUNNEL_LABEL.plist"
ok "loaded $TUNNEL_LABEL"

printf '    waiting for 127.0.0.1:%s ' "$INDEXER_PORT"
tunnel_up=0
for _ in $(seq 1 20); do
  if nc -z 127.0.0.1 "$INDEXER_PORT" >/dev/null 2>&1; then tunnel_up=1; break; fi
  printf '.'; sleep 1
done
echo
[ "$tunnel_up" -eq 1 ] || { tail -20 "$LOGS/$TUNNEL_LABEL.log" 2>/dev/null || true; die "the tunnel did not open :$INDEXER_PORT — see $LOGS/$TUNNEL_LABEL.log"; }
ok "Indexer is now local on 127.0.0.1:$INDEXER_PORT"

# --- 4. Point the app at the local ends ----------------------------------------------------------------

step "Adjusting .env.local"
cp .env.local .env.local.bak
set_env WAZUH_INDEXER_URL "https://127.0.0.1:$INDEXER_PORT" .env.local
[ "$MANAGER_DIRECT" -eq 0 ] && set_env WAZUH_MANAGER_URL "https://127.0.0.1:$MANAGER_PORT" .env.local
[ "$MANAGER_DIRECT" -eq 1 ] && set_env WAZUH_MANAGER_URL "https://$SSH_HOST:$MANAGER_PORT" .env.local
set_env INCIDENTS_DATA_DIR "$DATA_DIR" .env.local
ok "URLs point at the tunnel; records go to $DATA_DIR (old file kept as .env.local.bak)"

# Next's own .env parser cuts an unquoted value at the first #, and the mail password has one in it.
# Docker never had this problem because Compose passed the value through as it was.
if grep -qE "^SMTP_PASS=[^'\"]*#" .env.local; then
  warn "SMTP_PASS contains a # and is not quoted — Next will cut it short. Make it SMTP_PASS='...' (single quotes)"
fi

# --- 5. Build ---------------------------------------------------------------------------------------------

step "Installing dependencies and building"
"$NPM" ci
"$NPM" run build
ok "built"

# --- 6. The app service ------------------------------------------------------------------------------------

step "App service"
cat > "$AGENTS/$APP_LABEL.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$APP_LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$NODE</string>
    <string>$ROOT/node_modules/next/dist/bin/next</string>
    <string>start</string>
    <string>-p</string><string>$PORT</string>
    <string>-H</string><string>0.0.0.0</string>
  </array>
  <key>WorkingDirectory</key><string>$ROOT</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>$(dirname "$NODE"):/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>NODE_ENV</key><string>production</string>
    <key>INCIDENTS_DATA_DIR</key><string>$DATA_DIR</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>$LOGS/$APP_LABEL.log</string>
  <key>StandardErrorPath</key><string>$LOGS/$APP_LABEL.log</string>
</dict>
</plist>
PLIST

launchctl bootout "gui/$(id -u)/$APP_LABEL" >/dev/null 2>&1 || true
launchctl bootstrap "gui/$(id -u)" "$AGENTS/$APP_LABEL.plist"
ok "loaded $APP_LABEL"

printf '    waiting for :%s ' "$PORT"
app_up=0
for _ in $(seq 1 45); do
  code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/login" || true)"
  if [ -n "$code" ] && [ "$code" != "000" ]; then app_up=1; break; fi
  printf '.'; sleep 2
done
echo
[ "$app_up" -eq 1 ] || { tail -30 "$LOGS/$APP_LABEL.log" 2>/dev/null || true; die "the app did not answer on :$PORT — see $LOGS/$APP_LABEL.log"; }
ok "answering on :$PORT"

# --- 7. Sign-in and what is left --------------------------------------------------------------------------------

step "Sign in"
# A fresh data directory means a fresh admin account, and its one-time password is in the log.
if grep -q 'SOC dashboard sign-in' "$LOGS/$APP_LABEL.log" 2>/dev/null; then
  sed -n '/SOC dashboard sign-in/,/====$/p' "$LOGS/$APP_LABEL.log" | tail -20
else
  ok "the admin account already exists in $DATA_DIR — use the password you set"
fi

cat <<EOF

$(printf '\033[1;32mDone.\033[0m')

  Open         http://$(hostname -s).local:$PORT
  App log      tail -f $LOGS/$APP_LABEL.log
  Tunnel log   tail -f $LOGS/$TUNNEL_LABEL.log
  Restart      launchctl kickstart -k gui/$(id -u)/$APP_LABEL
  Updates      DEPLOY_MODE=native ./deploy.sh

  By hand, once: System Settings -> Users & Groups -> Automatically log in,
  and make the VPN connect by itself at login — the tunnel cannot dial out without it.
EOF
