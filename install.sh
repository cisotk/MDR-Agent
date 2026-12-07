#!/usr/bin/env bash
# Installs the CISOTK MDR agent as a systemd service.
#
#   sudo ./install.sh --api https://api.ciso-toolkit.com
#   (the token is asked for, so it doesn't end up in your shell history)
#
# Options:
#   --api URL          CISOTK API address (required the first time)
#   --token TOKEN      agent token (otherwise asked for, or kept from an earlier install)
#   --allow DIRS       folders the agent may read, comma separated (default /var/log)
#   --no-adm-group     don't add the cisotk-mdr user to the adm group
#   --build            build from source with Go instead of using the binary in dist/
set -euo pipefail

API="" TOKEN="" ALLOW="/var/log" ADM=1 BUILD=0
while [ $# -gt 0 ]; do
  case "$1" in
    --api) API="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --allow) ALLOW="${2:-}"; shift 2 ;;
    --no-adm-group) ADM=0; shift ;;
    --build) BUILD=1; shift ;;
    -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

[ "$(id -u)" -eq 0 ] || { echo "Run this as root (sudo ./install.sh ...)." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "This installer needs systemd." >&2; exit 1; }
cd "$(dirname "$0")"

CONF=/etc/cisotk-mdr/agent.conf
if [ -z "$API" ] && [ -f "$CONF" ]; then API=$(sed -n 's/^api_url *= *//p' "$CONF" | head -1); fi
[ -n "$API" ] || { echo "Missing --api (the CISOTK API address)." >&2; exit 2; }
case "$API" in https://*) ;; *) echo "--api must start with https://" >&2; exit 2 ;; esac
if [ -z "$TOKEN" ] && [ -f "$CONF" ]; then TOKEN=$(sed -n 's/^token *= *//p' "$CONF" | head -1); fi
if [ -z "$TOKEN" ]; then
  read -rsp "Agent token (from CISOTK › MDR): " TOKEN; echo
fi
case "$TOKEN" in mdr_*) ;; *) echo "That doesn't look like an MDR agent token (it starts with mdr_)." >&2; exit 2 ;; esac

# 1. The binary
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) ARCH=""; BUILD=1 ;;
esac
BIN="dist/cisotk-mdr-linux-$ARCH"
if [ "$BUILD" -eq 0 ] && [ -f "$BIN" ]; then
  if [ -f dist/SHA256SUMS ] && command -v sha256sum >/dev/null; then
    (cd dist && grep " cisotk-mdr-linux-$ARCH\$" SHA256SUMS | sha256sum -c --quiet -) || { echo "Checksum mismatch for $BIN. Not installing." >&2; exit 1; }
  fi
else
  command -v go >/dev/null || { echo "No prebuilt binary for this machine and Go isn't installed. Install Go 1.21+ and run again with --build." >&2; exit 1; }
  echo "Building from source..."
  BIN=$(mktemp)
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$BIN" .
fi
install -m 0755 "$BIN" /usr/local/bin/cisotk-mdr

# 2. Its own user, with no login and no home
if ! id cisotk-mdr >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /var/lib/cisotk-mdr --shell /usr/sbin/nologin cisotk-mdr
fi
if [ "$ADM" -eq 1 ] && getent group adm >/dev/null; then
  usermod -aG adm cisotk-mdr
  echo "Added cisotk-mdr to the adm group, so it can read the usual files in /var/log."
fi
install -d -o cisotk-mdr -g cisotk-mdr -m 0700 /var/lib/cisotk-mdr

# 3. Settings: only root can change them, the agent can read them
install -d -m 0755 /etc/cisotk-mdr
umask 027
{
  echo "# CISOTK MDR agent settings. Only root can change this file."
  echo "api_url = $API"
  echo "token = $TOKEN"
  echo "# The only folders the agent may ever read, comma separated."
  echo "allow = $ALLOW"
  echo "backfill_kb = 512"
} > "$CONF"
chown root:cisotk-mdr "$CONF"
chmod 0640 "$CONF"
install -d -m 0755 /opt/cisotk-mdr
install -m 0644 README.md /opt/cisotk-mdr/README.md

# 4. The service
install -m 0644 packaging/cisotk-mdr.service /etc/systemd/system/cisotk-mdr.service
systemctl daemon-reload
systemctl enable cisotk-mdr >/dev/null 2>&1
systemctl restart cisotk-mdr

echo
echo "CISOTK MDR agent $(/usr/local/bin/cisotk-mdr -version | awk '{print $2}') is running."
echo
runuser -u cisotk-mdr -- /usr/local/bin/cisotk-mdr -config "$CONF" -check || true
echo
echo "Next: in CISOTK › Infrastructure Security › MDR, add the log files to watch."
echo "The agent reads them as the cisotk-mdr user. If a file shows 'permission denied', give it read access:"
echo "  sudo setfacl -m u:cisotk-mdr:r /path/to/file.log"
echo "Logs:  journalctl -u cisotk-mdr -f"
