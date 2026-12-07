#!/usr/bin/env bash
# Removes the CISOTK MDR agent, its settings, its state and its user.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run this as root (sudo ./uninstall.sh)." >&2; exit 1; }
systemctl disable --now cisotk-mdr >/dev/null 2>&1 || true
rm -f /etc/systemd/system/cisotk-mdr.service /usr/local/bin/cisotk-mdr
systemctl daemon-reload
rm -rf /etc/cisotk-mdr /var/lib/cisotk-mdr /opt/cisotk-mdr
id cisotk-mdr >/dev/null 2>&1 && userdel cisotk-mdr || true
echo "The CISOTK MDR agent is removed. Remove the server in CISOTK › MDR too, so its token stops working."
