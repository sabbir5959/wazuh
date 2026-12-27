#!/usr/bin/env bash
#
# First-time setup of this dashboard on a Mac mini that runs it as an always-on server.
#
#   ./setup-macmini.sh            # install what is missing, then build and start
#   ./setup-macmini.sh --power    # also stop the Mac sleeping and make it boot after a power cut
#   ./setup-macmini.sh --skip-install   # Docker is already there: just build and start
#
# Run it once. After that, every update is ./deploy.sh — pull, rebuild, restart.
#
# It installs Homebrew and Docker Desktop if they are missing, checks that .env / .env.local are
# real (they are not in git — copy them from the laptop first), tries the Wazuh endpoints before
# building anything, brings the stack up and prints the one-time admin password.
#
# Nothing here is destructive: it never edits .env, .env.local or data, and running it twice is
# safe.

set -euo pipefail
cd "$(dirname "$0")"

POWER=0
SKIP_INSTALL=0
for arg in "$@"; do
  case "$arg" in
    --power) POWER=1 ;;
    --skip-install) SKIP_INSTALL=1 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg (see --help)" >&2; exit 1 ;;
  esac
done

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$1"; }
ok()   { printf '    \033[32mok\033[0m %s\n' "$1"; }
warn() { printf '    \033[33m!\033[0m  %s\n' "$1"; }
die()  { printf '\n\033[1;31mStopped:\033[0m %s\n' "$1" >&2; exit 1; }

[ "$(uname -s)" = "Darwin" ] || die "This script is for macOS. On Linux just run: docker compose up -d --build"

# --- 1. Homebrew and Docker ----------------------------------------------------------------------

if [ "$SKIP_INSTALL" -eq 0 ]; then
  step "Homebrew"
  if command -v brew >/dev/null 2>&1; then
    ok "already installed ($(brew --version | head -1))"
  else
    warn "installing Homebrew — it will ask for your password"
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    # Apple Silicon puts brew in /opt/homebrew, Intel in /usr/local; make it usable now and later.
    for prefix in /opt/homebrew /usr/local; do
      if [ -x "$prefix/bin/brew" ]; then
        eval "$("$prefix/bin/brew" shellenv)"
        grep -q "$prefix/bin/brew shellenv" ~/.zprofile 2>/dev/null \
          || echo "eval \"\$($prefix/bin/brew shellenv)\"" >> ~/.zprofile
      fi
    done
    command -v brew >/dev/null 2>&1 || die "Homebrew did not install. Follow https://brew.sh and run this again."
  fi

  step "Docker Desktop"
  if command -v docker >/dev/null 2>&1; then
    ok "already installed ($(docker --version))"
  else
    warn "installing Docker Desktop — it will ask for your password"
    brew install --cask docker
  fi
fi

command -v docker >/dev/null 2>&1 || die "docker is not on PATH. Install Docker Desktop, then run this again."

step "Docker engine"
if ! docker info >/dev/null 2>&1; then
  warn "starting Docker Desktop and waiting for the engine"
  open -a Docker || die "Could not start Docker Desktop. Open it from Applications once, accept the terms, then run this again."
  for _ in $(seq 1 90); do
    docker info >/dev/null 2>&1 && break
    sleep 2
  done
fi
docker info >/dev/null 2>&1 || die "The Docker engine did not come up. Open Docker Desktop, finish its first-run setup, then run this again."
ok "engine is running"

# Reboot must bring the whole thing back without anyone touching it.
SETTINGS="$HOME/Library/Group Containers/group.com.docker/settings-store.json"
if [ -f "$SETTINGS" ] && command -v python3 >/dev/null 2>&1; then
  python3 - "$SETTINGS" <<'PY' || warn "could not set 'start at login' — set it in Docker Desktop → Settings → General"
import json, shutil, sys
path = sys.argv[1]
with open(path) as handle:
    data = json.load(handle)
# The key's name has changed between Docker Desktop versions, so this is a best effort: it is
# written, and the line below still asks for it to be confirmed in the UI.
shutil.copyfile(path, path + '.bak')
data['AutoStart'] = True
data['OpenUIOnStartupDisabled'] = True
with open(path, 'w') as handle:
    json.dump(data, handle, indent=2)
print('    \033[33m!\033[0m  wrote AutoStart=true to Docker settings — confirm the tick in Docker Desktop -> Settings -> General')
PY
else
  warn "turn on Docker Desktop → Settings → General → 'Start Docker Desktop when you sign in'"
fi
warn "and turn on System Settings → Users & Groups → Automatically log in (Docker needs a session)"

# --- 2. Configuration ----------------------------------------------------------------------------

step "Configuration files"
missing=0
for file in .env .env.local; do
  if [ ! -f "$file" ]; then
    cp "$file.example" "$file"
    warn "created $file from the template"
    missing=1
  else
    ok "$file is here"
  fi
done
[ "$missing" -eq 1 ] && die "Fill the new file(s) in — or copy the real ones from the laptop:
    scp .env .env.local $(whoami)@$(hostname -s).local:$(pwd)/
  Then run this script again."

grep -qE '^WAZUH_(MANAGER|INDEXER)_URL=https://your-' .env.local \
  && die ".env.local still has the template URLs (your-manager / your-indexer). Put the real Wazuh host in it."

# Compose reads the whole file before it starts anything, so a required variable that is missing
# fails the build even when it belongs to a service you did not ask for.
for key in MAXMIND_ACCOUNT_ID MAXMIND_LICENSE_KEY; do
  grep -qE "^$key=.+" .env || die "$key is empty in .env. Compose needs it (the GeoIP updater is a required service).
  A free MaxMind account gives you both values: https://www.maxmind.com/en/geolite2/signup"
done
ok "MaxMind keys present"

# The tunnel sidecar is for a Wazuh whose ports are not reachable. Over the VPN they are, and a
# tunnel left on here fails the whole stack on a missing SSH key rather than quietly doing nothing.
if grep -qE '^COMPOSE_FILE=.*compose\.tunnel\.yaml' .env; then
  warn "the SSH tunnel is enabled in .env (COMPOSE_FILE=...compose.tunnel.yaml)"
  warn "over the VPN it is usually not needed — comment that line out unless the ports really need it"
  # A .env copied from another machine carries that machine's key paths. Compose fails on the
  # mount rather than on the tunnel, which reads as a Docker problem and is not one.
  for key in SSH_PRIVATE_KEY_PATH SSH_KNOWN_HOSTS_PATH; do
    path="$(grep -E "^$key=" .env | tail -1 | cut -d= -f2- | sed -e 's/^ *//' -e 's/ *$//')"
    [ -n "$path" ] && [ -e "$path" ] && continue
    die "the tunnel is on, but $key points at '${path:-nothing}', which does not exist on this Mac.
  Over the VPN you do not need the tunnel at all — turn it off and start again:
    sed -i '' 's/^COMPOSE_FILE=/# COMPOSE_FILE=/' .env
    docker compose down --remove-orphans
  Then make sure WAZUH_INDEXER_URL in .env.local is the real Wazuh host, not 127.0.0.1."
  done
fi

# --- 3. Can this machine reach Wazuh at all? ------------------------------------------------------

step "Reaching Wazuh"
# Read one value without sourcing the file: it holds passwords with # and $ in them, and a shell
# would mangle or expand those.
val() { grep -E "^$1=" .env.local | tail -1 | cut -d= -f2- | sed -e 's/^ *//' -e 's/ *$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'\$/\1/"; }
indexer_url="$(val WAZUH_INDEXER_URL)"
manager_url="$(val WAZUH_MANAGER_URL)"

probe() {
  local name="$1" url="$2" user="$3" pass="$4" path="$5" method="$6"
  [ -n "$url" ] || { warn "$name: no URL in .env.local"; return; }
  local code
  code="$(curl -sk -m 10 -o /dev/null -w '%{http_code}' -X "$method" -u "$user:$pass" "$url$path" || true)"
  case "$code" in
    200) ok "$name answered 200" ;;
    000) warn "$name ($url) did not answer — is the VPN up?" ;;
    401|403) warn "$name answered $code — reachable, but the credentials in .env.local were refused" ;;
    *) warn "$name answered $code" ;;
  esac
}
probe "Indexer" "$indexer_url" "$(val WAZUH_INDEXER_USERNAME)" "$(val WAZUH_INDEXER_PASSWORD)" "/_cluster/health" GET
probe "Manager" "$manager_url" "$(val WAZUH_API_USERNAME)" "$(val WAZUH_API_PASSWORD)" "/security/user/authenticate" POST
warn "a warning above is not fatal — the dashboard starts anyway and shows the same problem on its own health badge"

# --- 4. Keep the machine awake --------------------------------------------------------------------

if [ "$POWER" -eq 1 ]; then
  step "Power settings (needs your password)"
  sudo pmset -a sleep 0 disksleep 0 autorestart 1 womp 1
  ok "no sleep, boots again after a power cut, wakes on LAN"
fi

# --- 5. Build and start ----------------------------------------------------------------------------

step "Building and starting (first time takes a few minutes)"
docker compose up -d --build
docker compose ps

step "Waiting for the dashboard"
up=0
for _ in $(seq 1 90); do
  code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/login || true)"
  if [ -n "$code" ] && [ "$code" != "000" ]; then up=1; break; fi
  sleep 2
done
[ "$up" -eq 1 ] || die "It did not answer on :3000. Look at the logs: docker compose logs -f app"
ok "answering on :3000"

# --- 6. What to do next -----------------------------------------------------------------------------

step "Sign in"
if docker compose logs app 2>/dev/null | grep -q 'SOC dashboard sign-in'; then
  docker compose logs app 2>/dev/null | sed -n '/SOC dashboard sign-in/,/====$/p' | tail -20
else
  ok "the admin account already exists — use the password you set"
fi

cat <<EOF

$(printf '\033[1;32mDone.\033[0m')

  Open        http://$(hostname -s).local:3000   (or http://$(ipconfig getifaddr en0 2>/dev/null || echo '<this-mac-ip>'):3000)
  Logs        docker compose logs -f app
  Update      git pull is done for you by:  ./deploy.sh
  Stop/start  docker compose stop  /  docker compose start

  Still by hand, once:
    - System Settings -> Users & Groups -> Automatically log in
    - make the VPN connect on its own at login, or the dashboard wakes up blind
EOF
