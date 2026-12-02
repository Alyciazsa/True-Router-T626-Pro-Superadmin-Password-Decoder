#!/data/data/com.termux/files/usr/bin/bash
set -e

BRIDGE_URL="https://raw.githubusercontent.com/Alyciazsa/True-Router-T626-Pro-Superadmin-Password-Decoder/main/AIO/t3unlock_bridge.py"
INDEX_URL="https://t3unlock.alyciax.top/index.html"
BRIDGE_PATH="$HOME/t3unlock_bridge.py"
INDEX_PATH="$HOME/index.html"

if ! command -v python3 >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
  echo "[*] Installing python and curl in Termux..."
  pkg update -y >/dev/null 2>&1 || true
  pkg install -y python curl
fi

echo "[*] Downloading latest t3unlock_bridge.py..."
curl -fsSL "$BRIDGE_URL" -o "$BRIDGE_PATH"

echo "[*] Downloading latest T3Unlock Web UI (for http://127.0.0.1:8765/)..."
curl -fsSL "$INDEX_URL" -o "$INDEX_PATH" || true

# Keep CPU awake while switching between Termux and Chrome/Edge on Android
termux-wake-lock >/dev/null 2>&1 || true

echo ""
echo "======================================================"
echo " T3Unlock AIO Bridge running on http://127.0.0.1:8765"
echo " Open http://127.0.0.1:8765/ in Chrome/Edge"
echo " (recommended on Android!) or return to"
echo " https://t3unlock.alyciax.top/"
echo " Press Ctrl+C (or tap Exit Server) to stop."
echo "======================================================"
echo ""

exec python3 "$BRIDGE_PATH"
