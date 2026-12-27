#!/usr/bin/env bash
#
# Pull the latest main and restart the dashboard. Run this ON THE SERVER (the Mac mini), never on
# a laptop where the code is edited:
#
#   ./deploy.sh
#
# Docker is the default. For a plain Node install (no Docker), run it as:
#
#   DEPLOY_MODE=native ./deploy.sh
#
# Nothing here touches .env.local, .env or data/ — they are not in git and stay as they are on this
# machine. The script refuses to run if anything in the working tree was edited locally, because a
# fast-forward pull would fail halfway and leave the server on a half-updated checkout.

set -euo pipefail
cd "$(dirname "$0")"

BRANCH="${DEPLOY_BRANCH:-main}"
PORT="${PORT:-3000}"
# launchd label of the native service, used only when MODE=native.
SERVICE="${DEPLOY_SERVICE:-com.paynext.wazuh}"

# How this machine runs the dashboard. setup-native.sh leaves a launchd plist behind, so its
# presence is the answer; DEPLOY_MODE still wins where both are set up.
if [ -n "${DEPLOY_MODE:-}" ]; then
  MODE="$DEPLOY_MODE"
elif [ -f "$HOME/Library/LaunchAgents/$SERVICE.plist" ]; then
  MODE="native"
else
  MODE="docker"
fi
echo "Mode: $MODE"

if [ -n "$(git status --porcelain)" ]; then
  echo "The working tree has local changes. This machine only pulls; commit or discard them first:" >&2
  git status --short >&2
  exit 1
fi

echo "==> Pulling $BRANCH"
git fetch origin "$BRANCH"
before="$(git rev-parse HEAD)"
git merge --ff-only "origin/$BRANCH"
after="$(git rev-parse HEAD)"

if [ "$before" = "$after" ]; then
  echo "Already up to date ($(git log -1 --format='%h %s'))"
else
  git --no-pager log --oneline "$before..$after"
fi

case "$MODE" in
  docker)
    echo "==> Rebuilding and restarting the containers"
    docker compose up -d --build
    docker compose ps
    ;;
  native)
    echo "==> Installing dependencies and building"
    npm ci
    npm run build
    echo "==> Restarting $SERVICE"
    # kickstart -k stops the job if it is running and starts it again; the plist decides the rest.
    launchctl kickstart -k "gui/$(id -u)/$SERVICE" 2>/dev/null || launchctl kickstart -k "system/$SERVICE"
    ;;
  *)
    echo "Unknown DEPLOY_MODE '$MODE' (use docker or native)" >&2
    exit 1
    ;;
esac

echo "==> Waiting for the dashboard to answer on :$PORT"
for _ in $(seq 1 60); do
  # Any HTTP answer means the server is up; /api/health needs a session, so 401 is a pass.
  code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/login" || true)"
  if [ "$code" != "000" ] && [ -n "$code" ]; then
    echo "Up — HTTP $code from /login"
    exit 0
  fi
  sleep 2
done

echo "The dashboard did not answer on :$PORT within two minutes. Check the logs:" >&2
[ "$MODE" = "docker" ] && echo "  docker compose logs -f app" >&2 || echo "  tail -f /tmp/$SERVICE.log" >&2
exit 1
