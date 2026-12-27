#!/usr/bin/env bash
#
# Move a working dashboard's own state from one machine to another: the accounts, the report
# schedule and recipients, the Discord connections, the incidents, the audit trail — everything
# the app keeps in its data directory — plus the mail lines of .env.local, which are not in git.
#
# On the machine that already works (the laptop):
#
#   ./migrate-settings.sh export                       # writes ~/soc-migration.tgz
#   ./migrate-settings.sh export user@mac-mini.local   # and copies it over with scp
#
# On the new machine (the Mac mini):
#
#   ./migrate-settings.sh import                       # reads ~/soc-migration.tgz
#
# Import stops the dashboard, keeps a backup of whatever was there, writes the files, merges the
# mail settings into .env.local without duplicating a key, repairs a password Next would cut at a
# '#', and starts the dashboard again.
#
# The bundle holds password hashes and the mailbox password, so it is written 0600 and belongs
# nowhere near git. Delete it once the new machine works.

set -euo pipefail
cd "$(dirname "$0")"

MODE="${1:-}"
DEST="${2:-}"
BUNDLE="${BUNDLE:-$HOME/soc-migration.tgz}"
VOLUME="${VOLUME:-wazuh_incidents}"
APP_LABEL="${APP_LABEL:-com.paynext.wazuh}"
MAIL_KEYS='^(SMTP_|IMAP_|ZIMBRA_)'

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$1"; }
ok()   { printf '    \033[32mok\033[0m %s\n' "$1"; }
warn() { printf '    \033[33m!\033[0m  %s\n' "$1"; }
die()  { printf '\n\033[1;31mStopped:\033[0m %s\n' "$1" >&2; exit 1; }

# Where this machine keeps the dashboard's records.
data_dir() {
  local fromEnv=""
  [ -f .env.local ] && fromEnv="$(grep -E '^INCIDENTS_DATA_DIR=' .env.local | tail -1 | cut -d= -f2- | tr -d '"'"'"'' | tr -d ' ')"
  echo "${fromEnv:-$HOME/wazuh-data}"
}

case "$MODE" in

# --- Export ----------------------------------------------------------------------------------------
export)
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT

  step "Collecting the dashboard's records"
  if command -v docker >/dev/null 2>&1 && docker volume inspect "$VOLUME" >/dev/null 2>&1; then
    # Those files belong to the container's user and are not readable here, so the archive is made
    # inside a container and handed back owned by whoever is running this.
    docker run --rm -v "$VOLUME":/from -v "$WORK":/out alpine \
      sh -c "tar czf /out/data.tgz -C /from . && chown $(id -u):$(id -g) /out/data.tgz"
    ok "archived the Docker volume $VOLUME"
  elif [ -d "$(data_dir)" ]; then
    tar czf "$WORK/data.tgz" -C "$(data_dir)" .
    ok "archived $(data_dir)"
  else
    die "found neither the Docker volume '$VOLUME' nor a data directory to export"
  fi
  printf '    %s\n' "$(tar tzf "$WORK/data.tgz" | sed -n 's|^\./\([^/]*\)$|\1|p' | tr '\n' ' ')"

  step "Collecting the mail settings"
  if [ -f .env.local ] && grep -qE "$MAIL_KEYS" .env.local; then
    grep -E "$MAIL_KEYS" .env.local > "$WORK/mail.env"
    ok "$(grep -c . "$WORK/mail.env") lines (values not shown)"
  else
    : > "$WORK/mail.env"
    warn "no SMTP/IMAP lines in .env.local — mail will have to be set up by hand"
  fi

  step "Writing the bundle"
  rm -f "$BUNDLE"
  (umask 077 && tar czf "$BUNDLE" -C "$WORK" data.tgz mail.env)
  chmod 600 "$BUNDLE"
  ok "$BUNDLE ($(du -h "$BUNDLE" | cut -f1))"

  if [ -n "$DEST" ]; then
    step "Copying to $DEST"
    scp "$BUNDLE" "$DEST:~/soc-migration.tgz"
    ok "copied"
    echo "
  On that machine:
    cd <the repo> && git pull && ./migrate-settings.sh import"
  else
    echo "
  Next:
    scp $BUNDLE user@mac-mini.local:~/
  then on that machine:
    cd <the repo> && git pull && ./migrate-settings.sh import"
  fi
  echo "
  It holds password hashes and the mailbox password — delete both copies once the new machine works."
  ;;

# --- Import ----------------------------------------------------------------------------------------
import)
  [ -n "$DEST" ] && BUNDLE="$DEST"
  [ -f "$BUNDLE" ] || die "no bundle at $BUNDLE. Copy it over first, or give the path:
    ./migrate-settings.sh import /path/to/soc-migration.tgz"
  [ -f .env.local ] || die "no .env.local here — set the machine up first (./setup-native.sh)."

  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT
  tar xzf "$BUNDLE" -C "$WORK"
  [ -f "$WORK/data.tgz" ] || die "that bundle has no records in it"

  DATA="$(data_dir)"
  step "Stopping the dashboard"
  if launchctl print "gui/$(id -u)/$APP_LABEL" >/dev/null 2>&1; then
    launchctl bootout "gui/$(id -u)/$APP_LABEL" >/dev/null 2>&1 || true
    ok "stopped $APP_LABEL"
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && [ -n "$(docker compose ps -q 2>/dev/null)" ]; then
    docker compose stop app || true
    ok "stopped the app container"
  else
    warn "nothing was running"
  fi

  step "Keeping what is here now"
  mkdir -p "$DATA"
  if [ -n "$(ls -A "$DATA" 2>/dev/null)" ]; then
    BACKUP="$HOME/wazuh-data-before-import-$(date +%Y%m%d-%H%M%S).tgz"
    (umask 077 && tar czf "$BACKUP" -C "$DATA" .)
    ok "backed up to $BACKUP"
  else
    ok "$DATA was empty"
  fi

  step "Writing the records into $DATA"
  # Unpacked by this user, so everything ends up owned by whoever runs the dashboard here.
  tar xzf "$WORK/data.tgz" -C "$DATA"
  chmod 700 "$DATA"
  # auth.json and auth-secret decide who can sign in; nothing but the owner should read them.
  for file in auth.json auth-secret notification-settings.json; do
    [ -f "$DATA/$file" ] && chmod 600 "$DATA/$file"
  done
  ok "$(ls "$DATA" | tr '\n' ' ')"
  warn "sign in with the accounts and passwords of the machine this came from"

  step "Merging the mail settings into .env.local"
  if [ -s "$WORK/mail.env" ]; then
    cp .env.local .env.local.bak
    changed=0
    while IFS= read -r line; do
      case "$line" in ''|'#'*) continue ;; esac
      key="${line%%=*}"
      value="${line#*=}"
      tmp="$(mktemp)"
      if grep -qE "^#? *$key=" .env.local; then
        awk -v k="$key" -v v="$value" '
          $0 ~ "^#? *" k "=" { if (!seen) { print k "=" v; seen = 1 } else { print "# " $0 } ; next }
          { print }
        ' .env.local > "$tmp"
      else
        cat .env.local > "$tmp"
        printf '%s=%s\n' "$key" "$value" >> "$tmp"
      fi
      mv "$tmp" .env.local
      changed=$((changed + 1))
    done < "$WORK/mail.env"
    chmod 600 .env.local
    ok "$changed mail settings written (.env.local.bak kept)"
  else
    warn "the bundle carried no mail settings"
  fi

  # Next's .env parser ends a value at the first unquoted '#', and the mailbox password has one.
  # Under Docker the value came through whole, so a bundle from a Docker machine needs this.
  if grep -qE "^SMTP_PASS=[^'\"]*#" .env.local; then
    tmp="$(mktemp)"
    awk '
      /^SMTP_PASS=/ && !seen { seen = 1; value = substr($0, 11); printf "SMTP_PASS='"'"'%s'"'"'\n", value; next }
      { print }
    ' .env.local > "$tmp"
    mv "$tmp" .env.local
    chmod 600 .env.local
    ok "quoted SMTP_PASS so its '#' survives"
  fi

  step "Starting the dashboard"
  if [ -f "$HOME/Library/LaunchAgents/$APP_LABEL.plist" ]; then
    launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/$APP_LABEL.plist"
    ok "started $APP_LABEL"
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && [ -f compose.yaml ]; then
    docker compose up -d && ok "started the containers" || warn "the containers did not start — docker compose logs app"

  else
    warn "start it yourself — no launchd service and no Docker here"
  fi

  printf '    waiting for :3000 '
  up=0
  for _ in $(seq 1 45); do
    code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/login || true)"
    if [ -n "$code" ] && [ "$code" != "000" ]; then up=1; break; fi
    printf '.'; sleep 2
  done
  echo
  [ "$up" -eq 1 ] && ok "answering" || warn "no answer yet — check the log: tail -f ~/Library/Logs/$APP_LABEL.log"

  cat <<EOF

$(printf '\033[1;32mDone.\033[0m')  Everything is as it was on the other machine.

  Check      http://$(hostname -s).local:3000/reports/settings  and  /notifications
  Mail test  node check-mail.mjs you@paynext.com.bd
  Then       rm $BUNDLE      (it holds password hashes and the mailbox password)
EOF
  ;;

*)
  sed -n '2,22p' "$0"
  exit 1
  ;;
esac
