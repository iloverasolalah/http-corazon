#!/usr/bin/env bash
# Altare setup: builds a private VLESS + Reality proxy on this server with Xray-core.
# Safe to run again: the ID and keys are kept, so the link does not change.
#
#   curl -fsSL https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/tools/altare-setup.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/tools/altare-setup.sh | SNI=www.apple.com bash
#
# Settings (environment variables, all optional):
#   SNI          site name the connection pretends to be, default www.microsoft.com
#   PORT         TCP port to listen on, default 32242
#   HOST         server address written into the link, default us-dal02.altare.global
#   XRAY_DIR     install folder, default /opt/xray
#   DRY_RUN=1    test mode: builds and checks everything, but stops and starts nothing

set -euo pipefail

SNI="${SNI:-www.microsoft.com}"
PORT="${PORT:-32242}"
HOST="${HOST:-us-dal02.altare.global}"
XRAY_DIR="${XRAY_DIR:-/opt/xray}"
DRY_RUN="${DRY_RUN:-0}"

XRAY_BIN="$XRAY_DIR/xray"
CONF="$XRAY_DIR/config.json"
STATE="$XRAY_DIR/state.env"
LINK_FILE="$XRAY_DIR/link.txt"
LOG="$XRAY_DIR/xray.log"
RESTART="$XRAY_DIR/restart.sh"
RELEASE_BASE="https://github.com/XTLS/Xray-core/releases/latest/download"

TMP_DIR=""
ZIP_NAME=""
UUID=""
PRIVATE_KEY=""
PUBLIC_KEY=""
SHORT_ID=""

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
cleanup() { if [ -n "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi; }
trap cleanup EXIT

valid_uuid() { [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; }
valid_key() { [[ "$1" =~ ^[A-Za-z0-9_-]{43}$ ]]; }
valid_sid() { [[ "$1" =~ ^[0-9a-f]{16}$ ]]; }

# Reads NAME=value from the state file (empty when missing).
read_state_value() {
  [ -f "$STATE" ] || return 0
  awk -v k="$1" 'index($0, k "=") == 1 {print substr($0, length(k) + 2); exit}' "$STATE"
}

# Finds the line matching regex $1 in the key output $2 and prints the value after the colon.
# Handles both the old labels (Private key / Public key) and the new ones (PrivateKey / Password (PublicKey)).
key_field() {
  awk -v re="$1" '$0 ~ re {sub(/^[^:]*:[ \t]*/, ""); gsub(/[ \t\r]/, ""); print; exit}' <<<"$2"
}

# Sends SIGTERM to every process whose program name is exactly $1 (no pkill needed).
kill_named() {
  local d pid name
  for d in /proc/[0-9]*; do
    pid="${d#/proc/}"
    name="$(cat "$d/comm" 2>/dev/null || true)"
    if [ "$name" = "$1" ]; then kill "$pid" 2>/dev/null || true; fi
  done
}

# Stops any Xray process started from this install folder.
kill_old_xray() {
  local d pid cmd
  for d in /proc/[0-9]*; do
    pid="${d#/proc/}"
    cmd="$(2>/dev/null tr '\0' ' ' <"$d/cmdline" || true)"
    case "$cmd" in
      "$XRAY_BIN run "*)
        kill "$pid" 2>/dev/null || true
        say "Stopped an old proxy process ($pid)."
        ;;
    esac
  done
}

# True when something is listening (TCP LISTEN state) on $PORT, IPv4 or IPv6.
port_listening() {
  local hex
  hex="$(printf '%04X' "$PORT")"
  awk -v h="$hex" '$4 == "0A" && toupper($2) ~ (":" h "$") {found = 1} END {exit !found}' \
    /proc/net/tcp /proc/net/tcp6 2>/dev/null
}

validate_settings() {
  [[ "$SNI" =~ ^[A-Za-z0-9.-]+$ ]] || fail "SNI looks wrong. Use a plain site name such as www.microsoft.com."
  [[ "$HOST" =~ ^[A-Za-z0-9.-]+$ ]] || fail "HOST looks wrong. Use a plain server name."
  if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
    fail "PORT must be a number from 1 to 65535."
  fi
}

install_tools() {
  local missing=()
  command -v curl >/dev/null 2>&1 || missing+=(curl)
  command -v unzip >/dev/null 2>&1 || missing+=(unzip)
  command -v openssl >/dev/null 2>&1 || missing+=(openssl)
  [ -s /etc/ssl/certs/ca-certificates.crt ] || missing+=(ca-certificates)

  if [ ${#missing[@]} -eq 0 ]; then
    say "curl, unzip and openssl are already installed."
    return 0
  fi
  command -v apt-get >/dev/null 2>&1 || fail "Missing tools (${missing[*]}) and apt-get is not available."
  say "Installing missing tools: ${missing[*]}"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq </dev/null
  apt-get install -y -qq "${missing[@]}" </dev/null
  say "Tools installed."
}

download_xray() {
  case "$(uname -m)" in
    x86_64|amd64) ZIP_NAME="Xray-linux-64.zip" ;;
    aarch64|arm64) ZIP_NAME="Xray-linux-arm64-v8a.zip" ;;
    *) fail "This CPU type ($(uname -m)) is not supported by this script." ;;
  esac
  say "CPU type $(uname -m). Downloading the latest Xray-core release from GitHub..."

  TMP_DIR="$(mktemp -d)"
  curl -fsSL --retry 3 -o "$TMP_DIR/xray.zip" "$RELEASE_BASE/$ZIP_NAME" \
    || fail "Could not download Xray-core from GitHub. Wait a minute and run the line again."
  curl -fsSL --retry 3 -o "$TMP_DIR/xray.zip.dgst" "$RELEASE_BASE/$ZIP_NAME.dgst" \
    || fail "Could not download the Xray-core checksum from GitHub. Run the line again."

  local expected actual
  expected="$(awk '$1 == "SHA2-256=" {print $2; exit}' "$TMP_DIR/xray.zip.dgst")"
  actual="$(sha256sum "$TMP_DIR/xray.zip" | awk '{print $1}')"
  if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    fail "The download does not match its checksum. Run the line again."
  fi
  say "Download checked (SHA-256 matches)."

  mkdir -p "$TMP_DIR/unpack"
  unzip -q -o "$TMP_DIR/xray.zip" -d "$TMP_DIR/unpack" </dev/null
  [ -f "$TMP_DIR/unpack/xray" ] || fail "The xray program was not found in the download."

  mkdir -p "$XRAY_DIR"
  install -m 755 "$TMP_DIR/unpack/xray" "$XRAY_BIN.new"
  mv -f "$XRAY_BIN.new" "$XRAY_BIN"
  local f
  for f in geoip.dat geosite.dat; do
    if [ -f "$TMP_DIR/unpack/$f" ]; then
      install -m 644 "$TMP_DIR/unpack/$f" "$XRAY_DIR/$f"
    fi
  done
  say "Xray installed in $XRAY_DIR: $("$XRAY_BIN" version 2>/dev/null </dev/null | awk 'NR == 1 {print $1, $2}' || true)"
}

make_keys() {
  local uuid priv pub sid kp
  uuid="$(read_state_value UUID)"
  priv="$(read_state_value PRIVATE_KEY)"
  pub="$(read_state_value PUBLIC_KEY)"
  sid="$(read_state_value SHORT_ID)"

  if valid_uuid "$uuid"; then
    say "Kept the existing ID, so the link stays the same."
  else
    uuid="$("$XRAY_BIN" uuid </dev/null)"
    valid_uuid "$uuid" || fail "Could not create an ID with Xray. Send a screenshot of this screen."
    say "Created a new ID."
  fi

  if valid_key "$priv" && valid_key "$pub"; then
    say "Kept the existing key pair."
  else
    kp="$("$XRAY_BIN" x25519 </dev/null 2>/dev/null || true)"
    priv="$(key_field '^Private ?[Kk]ey:' "$kp")"
    pub="$(key_field '^(Password [(]PublicKey[)]|Public ?[Kk]ey):' "$kp")"
    if ! valid_key "$priv" || ! valid_key "$pub"; then
      fail "Could not read the key pair from Xray. Send a screenshot of this screen."
    fi
    say "Created a new key pair."
  fi

  if ! valid_sid "$sid"; then
    sid="$(openssl rand -hex 8)"
    valid_sid "$sid" || fail "Could not create the short ID."
    say "Created a new short ID."
  fi

  UUID="$uuid"
  PRIVATE_KEY="$priv"
  PUBLIC_KEY="$pub"
  SHORT_ID="$sid"

  umask 077
  {
    printf 'UUID=%s\n' "$UUID"
    printf 'PRIVATE_KEY=%s\n' "$PRIVATE_KEY"
    printf 'PUBLIC_KEY=%s\n' "$PUBLIC_KEY"
    printf 'SHORT_ID=%s\n' "$SHORT_ID"
    printf 'PORT=%s\n' "$PORT"
    printf 'SNI=%s\n' "$SNI"
    printf 'HOST=%s\n' "$HOST"
  } >"$STATE.tmp"
  mv -f "$STATE.tmp" "$STATE"
  chmod 600 "$STATE"
}

write_config() {
  umask 077
  cat >"$CONF.tmp" <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "listen": "0.0.0.0",
      "port": $PORT,
      "protocol": "vless",
      "settings": {
        "clients": [ { "id": "$UUID", "flow": "xtls-rprx-vision" } ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "show": false,
          "dest": "$SNI:443",
          "xver": 0,
          "serverNames": [ "$SNI" ],
          "privateKey": "$PRIVATE_KEY",
          "shortIds": [ "$SHORT_ID" ]
        }
      }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" }
  ]
}
EOF
  mv -f "$CONF.tmp" "$CONF"
  chmod 600 "$CONF"

  if "$XRAY_BIN" run -test -c "$CONF" </dev/null >"$TMP_DIR/check.log" 2>&1; then
    say "Config check passed."
  else
    cat "$TMP_DIR/check.log" >&2
    fail "The config check failed. Send a screenshot of this screen."
  fi
}

stop_old_services() {
  if [ "$DRY_RUN" = 1 ]; then
    say "Test mode: nothing is stopped."
    return 0
  fi
  local u
  if command -v systemctl >/dev/null 2>&1; then
    for u in ssh.socket ssh.service sshd.service; do
      systemctl stop "$u" </dev/null >/dev/null 2>&1 || true
    done
  fi
  kill_named sshd
  kill_old_xray
  for _ in $(seq 1 15); do
    if ! port_listening; then
      say "Port $PORT is free."
      return 0
    fi
    sleep 1
  done
  fail "Port $PORT is still in use by another program. Nothing new was started."
}

start_xray() {
  if [ "$DRY_RUN" = 1 ]; then
    say "Test mode: xray is not started."
    return 0
  fi
  if command -v setsid >/dev/null 2>&1; then
    setsid nohup "$XRAY_BIN" run -c "$CONF" >>"$LOG" 2>&1 </dev/null &
  else
    nohup "$XRAY_BIN" run -c "$CONF" >>"$LOG" 2>&1 </dev/null &
  fi
  for _ in $(seq 1 20); do
    if port_listening; then
      say "The proxy is listening on port $PORT."
      return 0
    fi
    sleep 1
  done
  printf 'The proxy did not start. Last lines of its log:\n' >&2
  tail -n 20 "$LOG" >&2 || true
  fail "Nothing is listening on port $PORT. Send a screenshot of this screen."
}

write_restart_script() {
  cat >"$RESTART.tmp" <<'RESTART_EOF'
#!/usr/bin/env bash
# Starts the private proxy again after a server reboot. Run: bash /opt/xray/restart.sh
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
XRAY_BIN="$DIR/xray"
CONF="$DIR/config.json"
LOG="$DIR/xray.log"
LINK_FILE="$DIR/link.txt"
PORT="$(awk -F= '$1 == "PORT" {print $2; exit}' "$DIR/state.env" 2>/dev/null)"
PORT="${PORT:-32242}"

kill_named() {
  local d pid name
  for d in /proc/[0-9]*; do
    pid="${d#/proc/}"
    name="$(cat "$d/comm" 2>/dev/null || true)"
    if [ "$name" = "$1" ]; then kill "$pid" 2>/dev/null || true; fi
  done
}

kill_old_xray() {
  local d pid cmd
  for d in /proc/[0-9]*; do
    pid="${d#/proc/}"
    cmd="$(2>/dev/null tr '\0' ' ' <"$d/cmdline" || true)"
    case "$cmd" in "$XRAY_BIN run "*) kill "$pid" 2>/dev/null || true ;; esac
  done
}

port_listening() {
  local hex
  hex="$(printf '%04X' "$PORT")"
  awk -v h="$hex" '$4 == "0A" && toupper($2) ~ (":" h "$") {found = 1} END {exit !found}' \
    /proc/net/tcp /proc/net/tcp6 2>/dev/null
}

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this as root: bash $DIR/restart.sh"
  exit 1
fi
if [ ! -x "$XRAY_BIN" ] || [ ! -f "$CONF" ]; then
  echo "The proxy is not set up yet. Run the setup line first."
  exit 1
fi

echo "Stopping SSH on port $PORT and any old proxy..."
if command -v systemctl >/dev/null 2>&1; then
  for u in ssh.socket ssh.service sshd.service; do
    systemctl stop "$u" </dev/null >/dev/null 2>&1 || true
  done
fi
kill_named sshd
kill_old_xray

for _ in $(seq 1 15); do
  port_listening || break
  sleep 1
done
if port_listening; then
  echo "Port $PORT is still in use by another program. Nothing new was started."
  exit 1
fi

setsid nohup "$XRAY_BIN" run -c "$CONF" >>"$LOG" 2>&1 </dev/null &
for _ in $(seq 1 20); do
  if port_listening; then
    echo "The proxy is running again on port $PORT."
    echo "Your link is in: $LINK_FILE"
    exit 0
  fi
  sleep 1
done
echo "The proxy did not start. Last lines of its log:"
tail -n 20 "$LOG" || true
exit 1
RESTART_EOF
  mv -f "$RESTART.tmp" "$RESTART"
  chmod 755 "$RESTART"
}

save_link() {
  local link
  link="vless://${UUID}@${HOST}:${PORT}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${SNI}&fp=chrome&pbk=${PUBLIC_KEY}&sid=${SHORT_ID}&type=tcp#HTTP-CORAZON-Altare"
  umask 077
  printf '%s\n' "$link" >"$LINK_FILE"
  chmod 600 "$LINK_FILE"
  write_restart_script

  say ""
  say "=============================================================="
  if [ "$DRY_RUN" = 1 ]; then
    say "TEST MODE: nothing was stopped or started on this server."
  fi
  say "Done. Copy the whole line below into Hiddify (add from clipboard):"
  say ""
  say "$link"
  say ""
  say "=============================================================="
  say "Saved to $LINK_FILE (read it later with: cat $LINK_FILE)"
  say "After a server reboot, run: bash $RESTART"
}

main() {
  validate_settings
  if [ "$DRY_RUN" != 1 ] && [ "$(id -u)" -ne 0 ]; then
    fail "Run this as root (the Altare console is root by default)."
  fi
  if [ "$DRY_RUN" = 1 ]; then
    say "TEST MODE (DRY_RUN=1): building only, nothing will be stopped or started."
  fi

  step "1/6 Checking tools"
  install_tools

  step "2/6 Getting Xray-core"
  download_xray

  step "3/6 ID and keys"
  make_keys

  step "4/6 Writing and checking the config"
  write_config

  step "5/6 Stopping SSH and old proxy, then starting the proxy"
  stop_old_services
  start_xray

  step "6/6 Saving the link"
  save_link
}

main "$@"
