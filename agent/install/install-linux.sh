#!/usr/bin/env bash
# SecTool Endpoint Agent — Linux installer
# Usage: sudo bash install-linux.sh --api http://sectool:8000 --token agt_xxxxx
#
# Tested on: Ubuntu 22.04+, RHEL 8/9, Debian 12
# Requires:  Python 3.10+, pip, systemd

set -euo pipefail

INSTALL_DIR="/opt/sectool-agent"
SERVICE_FILE="/etc/systemd/system/sectool-agent.service"
AGENT_USER="sectool-agent"
SECTOOL_API="http://localhost:8000"
SECTOOL_TOKEN=""
SECTOOL_INTERVAL=30

# ── Parse arguments ────────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case $1 in
    --api)      SECTOOL_API="$2";      shift 2 ;;
    --token)    SECTOOL_TOKEN="$2";    shift 2 ;;
    --interval) SECTOOL_INTERVAL="$2"; shift 2 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

if [[ -z "$SECTOOL_TOKEN" ]]; then
  echo "ERROR: --token is required. Generate one in SecTool → Administration → Enrollment Keys."
  exit 1
fi

echo "=== SecTool Agent Installer ==="
echo "  Install dir : $INSTALL_DIR"
echo "  API         : $SECTOOL_API"
echo "  Interval    : ${SECTOOL_INTERVAL}s"
echo ""

# ── Create system user ─────────────────────────────────────────────────────────
if ! id "$AGENT_USER" &>/dev/null; then
  echo "[1/5] Creating system user: $AGENT_USER"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$AGENT_USER"
else
  echo "[1/5] System user $AGENT_USER already exists"
fi

# ── Install agent files ────────────────────────────────────────────────────────
echo "[2/5] Installing agent to $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cp "$SCRIPT_DIR/../simulator.py"    "$INSTALL_DIR/simulator.py"
cp "$SCRIPT_DIR/../requirements.txt" "$INSTALL_DIR/requirements.txt"

# ── Create virtualenv and install deps ────────────────────────────────────────
echo "[3/5] Creating Python virtualenv"
python3 -m venv "$INSTALL_DIR/venv"
"$INSTALL_DIR/venv/bin/pip" install --quiet --upgrade pip
"$INSTALL_DIR/venv/bin/pip" install --quiet -r "$INSTALL_DIR/requirements.txt"

# ── Write systemd service ──────────────────────────────────────────────────────
echo "[4/5] Installing systemd service"
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=SecTool Endpoint Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$AGENT_USER
Group=$AGENT_USER
WorkingDirectory=$INSTALL_DIR
Environment="SECTOOL_API=$SECTOOL_API"
Environment="SECTOOL_TOKEN=$SECTOOL_TOKEN"
Environment="SECTOOL_INTERVAL=$SECTOOL_INTERVAL"
ExecStart=$INSTALL_DIR/venv/bin/python $INSTALL_DIR/simulator.py \\
    --api \${SECTOOL_API} \\
    --token \${SECTOOL_TOKEN} \\
    --interval \${SECTOOL_INTERVAL}
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=sectool-agent
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=$INSTALL_DIR

[Install]
WantedBy=multi-user.target
EOF

chown -R "$AGENT_USER:$AGENT_USER" "$INSTALL_DIR"

# ── Enable and start ───────────────────────────────────────────────────────────
echo "[5/5] Enabling and starting service"
systemctl daemon-reload
systemctl enable --now sectool-agent

echo ""
echo "=== Done ==="
echo "  Status : systemctl status sectool-agent"
echo "  Logs   : journalctl -u sectool-agent -f"
echo "  Stop   : systemctl stop sectool-agent"
echo "  Remove : systemctl disable --now sectool-agent && rm -rf $INSTALL_DIR $SERVICE_FILE"
