#!/usr/bin/env bash
#
# The last mile on a new machine, in one go: bring the old machine's settings in, check that mail
# works, point alerts at Discord, switch the scheduled report on, and clear the bundle away.
#
#   ./finish-setup.sh                                   # asks for what it needs
#   ./finish-setup.sh --discord "https://discord.com/api/webhooks/…" \
#                     --groups attack,authentication_failed \
#                     --schedule daily:8 --mail-test you@paynext.com.bd
#
# Options:
#   --discord URL      the channel webhook (blank/omitted: it asks, and Enter skips Discord)
#   --groups a,b       what that channel is sent — required to turn delivery on
#   --level N          alert level from which to forward (default 12, critical only)
#   --schedule S       daily:8 | weekly:9:1 | off
#   --mail-test ADDR   send one test email there
#   --bundle PATH      the migration bundle (default ~/soc-migration.tgz)
#   --skip-import      leave the data directory alone
#   --keep-bundle      do not delete the bundle at the end
#
# Every step is a script of its own — migrate-settings.sh, check-mail.mjs, configure.mjs — so any
# of them can be re-run by hand later. This only runs them in the right order with one password.

set -euo pipefail
cd "$(dirname "$0")"

# Set one per line, and read back with ${VAR:-}: under `set -u` an empty answer must never be
# the thing that stops a setup half way through.
DISCORD=""
GROUPS=""
LEVEL="12"
SCHEDULE=""
MAIL_TEST=""
BUNDLE="$HOME/soc-migration.tgz"
SKIP_IMPORT=0
KEEP_BUNDLE=0
APP_LABEL="com.paynext.wazuh"

while [ $# -gt 0 ]; do
  case "$1" in
    --discord) DISCORD="${2:-}"; shift 2 ;;
    --groups) GROUPS="${2:-}"; shift 2 ;;
    --level) LEVEL="${2:-12}"; shift 2 ;;
    --schedule) SCHEDULE="${2:-}"; shift 2 ;;
    --mail-test) MAIL_TEST="${2:-}"; shift 2 ;;
    --bundle) BUNDLE="${2:-}"; shift 2 ;;
    --skip-import) SKIP_IMPORT=1; shift ;;
    --keep-bundle) KEEP_BUNDLE=1; shift ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1 (see --help)" >&2; exit 1 ;;
  esac
done

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$1"; }
ok()   { printf '    \033[32mok\033[0m %s\n' "$1"; }
warn() { printf '    \033[33m!\033[0m  %s\n' "$1"; }
die()  { printf '\n\033[1;31mStopped:\033[0m %s\n' "$1" >&2; exit 1; }

node_bin="$(command -v node || true)"
[ -n "$node_bin" ] || die "node is not on PATH. Run ./setup-native.sh first."

# --- 1. The other machine's settings ----------------------------------------------------------------

step "Settings from the old machine"
if [ "${SKIP_IMPORT:-0}" -eq 1 ]; then
  ok "skipped"
elif [ -f "$BUNDLE" ]; then
  BUNDLE="$BUNDLE" ./migrate-settings.sh import "$BUNDLE"
else
  warn "no bundle at $BUNDLE — nothing to import"
  warn "to make one, on the old machine:  ./migrate-settings.sh export $(whoami)@$(hostname -s).local"
fi

# --- 2. Mail ------------------------------------------------------------------------------------------

step "Mail"
if [ -z "${MAIL_TEST:-}" ]; then
  read -r -p "    Send a test email to which address (Enter to skip): " MAIL_TEST || MAIL_TEST=""
fi
# --fix-quotes repairs a password Next would cut at a '#'; a failure here is reported, not fatal,
# because the rest of the setup is still worth finishing.
if node check-mail.mjs --fix-quotes ${MAIL_TEST:+"${MAIL_TEST}"}; then
  ok "mail works"
else
  warn "mail is not working yet — the output above says where it stops"
fi
# The app reads .env.local only at start, so a repaired password needs a restart to take effect.
if launchctl print "gui/$(id -u)/$APP_LABEL" >/dev/null 2>&1; then
  launchctl kickstart -k "gui/$(id -u)/$APP_LABEL" >/dev/null 2>&1 || true
  printf '    waiting for the dashboard '
  for _ in $(seq 1 30); do
    code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/login || true)"
    [ -n "$code" ] && [ "$code" != "000" ] && break
    printf '.'; sleep 2
  done
  echo
  ok "restarted so it reads the current .env.local"
fi

# --- 3. Discord and the schedule ------------------------------------------------------------------------

if [ -z "${DISCORD:-}" ]; then
  step "Discord"
  echo "    Discord -> Edit Channel -> Integrations -> Webhooks -> New Webhook -> Copy Webhook URL"
  read -r -p "    Webhook URL (Enter to skip Discord): " DISCORD || DISCORD=""
fi
if [ -n "${DISCORD:-}" ] && [ -z "${GROUPS:-}" ]; then
  read -r -p "    Which rule groups [attack,authentication_failed]: " GROUPS || GROUPS=""
  GROUPS="${GROUPS:-attack,authentication_failed}"
fi
if [ -z "${SCHEDULE:-}" ]; then
  read -r -p "    Scheduled report — daily:8, weekly:9:1, off (Enter to leave as it is): " SCHEDULE || SCHEDULE=""
fi

if [ -n "${DISCORD:-}" ] || [ -n "${SCHEDULE:-}" ]; then
  step "Signing in to apply them"
  # One password for both calls below, never echoed and never written anywhere.
  printf '    Dashboard password for admin: '
  stty -echo 2>/dev/null || true
  read -r DASHBOARD_PASSWORD || DASHBOARD_PASSWORD=""
  stty echo 2>/dev/null || true
  echo
  export DASHBOARD_PASSWORD

  if [ -n "${DISCORD:-}" ]; then
    node configure.mjs --discord "$DISCORD" --groups "${GROUPS:-attack,authentication_failed}" --level "${LEVEL:-12}" --test \
      || warn "Discord was not saved — see the message above"
  fi
  if [ -n "${SCHEDULE:-}" ]; then
    node configure.mjs --schedule "$SCHEDULE" || warn "the schedule was not saved"
  fi
  unset DASHBOARD_PASSWORD
fi

# --- 4. Clear the bundle away ------------------------------------------------------------------------------

step "Tidying up"
if [ -f "$BUNDLE" ] && [ "${KEEP_BUNDLE:-0}" -eq 0 ]; then
  rm -f "$BUNDLE"
  ok "deleted $BUNDLE (it held password hashes and the mailbox password)"
  warn "delete the copy on the laptop too:  rm ~/soc-migration.tgz"
else
  [ -f "$BUNDLE" ] && warn "$BUNDLE kept — delete it once everything works"
fi

cat <<EOF

$(printf '\033[1;32mDone.\033[0m')  http://$(hostname -s).local:3000

  Check      /reports/settings · /notifications · /management
  Logs       tail -f ~/Library/Logs/$APP_LABEL.log
  Updates    ./deploy.sh

  Still by hand, once (macOS will not let a script do these):
    System Settings -> Users & Groups -> Automatically log in
    the VPN set to connect by itself at login — without it the tunnel cannot dial out
EOF
