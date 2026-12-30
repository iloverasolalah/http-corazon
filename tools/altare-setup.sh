#!/usr/bin/env bash
# Altare setup: builds a private VLESS proxy on this server with Xray-core.
# Safe to run again: the ID and keys are kept, so the link does not change.
#
# Two modes:
#   tls (default)  VLESS over WebSocket with TLS on the same port, using a
#                  self-signed certificate. Default SNI telmidtice.men.gov.ma.
#   reality        VLESS with Reality. Default SNI www.microsoft.com.
#
#   curl -fsSL https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/tools/altare-setup.sh | bash
#   curl -fsSL https://raw.githubusercontent.com/iloverasolalah/http-corazon/main/tools/altare-setup.sh | MODE=reality SNI=www.microsoft.com bash
#
# The platform SSH service (altare-sshd, or sshd) may hold the proxy port. Then the script
# stops only that listener, so the SSH session disconnects. The link is printed and saved first.
#
# Settings (environment variables, all optional):
#   MODE         tls (default) or reality
#   SNI          site name the connection pretends to be. Default depends on MODE:
#                telmidtice.men.gov.ma (tls) or www.microsoft.com (reality)
#   HOSTHDR      tls mode only: Host header of the WebSocket request, default the same as SNI
#   PORT         TCP port to listen on, default 32242
#   HOST         server address written into the link, default us-dal02.altare.global
#   XRAY_DIR     install folder, default /opt/xray
#   SWITCH_DELAY seconds to wait before SSH on the port is stopped, default 30 (time to copy the link)
#   LINK_HOME    extra copy of the link for the web console Filesystem tab,
#                default /home/container/xray-link.txt
#   DRY_RUN=1    test mode: builds and checks everything, but stops and starts nothing

set -euo pipefail

MODE="${MODE:-tls}"
if [ "$MODE" = tls ]; then
  SNI_DEFAULT="telmidtice.men.gov.ma"
else
  SNI_DEFAULT="www.microsoft.com"
fi
SNI="${SNI:-$SNI_DEFAULT}"
HOSTHDR="${HOSTHDR:-$SNI}"
PORT="${PORT:-32242}"
HOST="${HOST:-us-dal02.altare.global}"
XRAY_DIR="${XRAY_DIR:-/opt/xray}"
SWITCH_DELAY="${SWITCH_DELAY:-30}"
LINK_HOME="${LINK_HOME:-/home/container/xray-link.txt}"
DRY_RUN="${DRY_RUN:-0}"

XRAY_BIN="$XRAY_DIR/xray"
CONF="$XRAY_DIR/config.json"
STATE="$XRAY_DIR/state.env"
LINK_FILE="$XRAY_DIR/link.txt"
RESTART="$XRAY_DIR/restart.sh"
SWITCH="$XRAY_DIR/switch-port.sh"
START_LOG="$XRAY_DIR/start.log"
CERT_FILE="$XRAY_DIR/cert.pem"
KEY_FILE="$XRAY_DIR/key.pem"
RELEASE_BASE="https://github.com/XTLS/Xray-core/releases/latest/download"

TMP_DIR=""
ZIP_NAME=""
UUID=""
PRIVATE_KEY=""
PUBLIC_KEY=""
SHORT_ID=""
WS_PATH=""

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
fail() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }
cleanup() { if [ -n "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi; }
trap cleanup EXIT

valid_uuid() { [[ "$1" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; }
valid_key() { [[ "$1" =~ ^[A-Za-z0-9_-]{43}$ ]]; }
valid_sid() { [[ "$1" =~ ^[0-9a-f]{16}$ ]]; }
valid_path() { [[ "$1" =~ ^/[a-z0-9]{8,32}$ ]]; }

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

validate_settings() {
  case "$MODE" in
    tls|reality) ;;
    *) fail "MODE must be tls or reality." ;;
  esac
  [[ "$SNI" =~ ^[A-Za-z0-9.-]+$ ]] || fail "SNI looks wrong. Use a plain site name such as telmidtice.men.gov.ma."
  [[ "$HOSTHDR" =~ ^[A-Za-z0-9.-]+$ ]] || fail "HOSTHDR looks wrong. Use a plain site name."
  [[ "$HOST" =~ ^[A-Za-z0-9.-]+$ ]] || fail "HOST looks wrong. Use a plain server name."
  if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
    fail "PORT must be a number from 1 to 65535."
  fi
  if ! [[ "$SWITCH_DELAY" =~ ^[0-9]+$ ]]; then
    fail "SWITCH_DELAY must be a number of seconds."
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
  curl -fsSL --connect-timeout 20 --retry 3 -o "$TMP_DIR/xray.zip" "$RELEASE_BASE/$ZIP_NAME" \
    || fail "Could not download Xray-core from GitHub. Wait a minute and run the line again."
  curl -fsSL --connect-timeout 20 --retry 3 -o "$TMP_DIR/xray.zip.dgst" "$RELEASE_BASE/$ZIP_NAME.dgst" \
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

# Writes the state file. Keys and ID are always kept there, so switching modes keeps the same ID.
save_state() {
  umask 077
  {
    printf 'MODE=%s\n' "$MODE"
    printf 'UUID=%s\n' "$UUID"
    printf 'PRIVATE_KEY=%s\n' "$PRIVATE_KEY"
    printf 'PUBLIC_KEY=%s\n' "$PUBLIC_KEY"
    printf 'SHORT_ID=%s\n' "$SHORT_ID"
    printf 'WS_PATH=%s\n' "$WS_PATH"
    printf 'PORT=%s\n' "$PORT"
    printf 'SNI=%s\n' "$SNI"
    printf 'HOSTHDR=%s\n' "$HOSTHDR"
    printf 'HOST=%s\n' "$HOST"
  } >"$STATE.tmp"
  mv -f "$STATE.tmp" "$STATE"
  chmod 600 "$STATE"
}

make_keys() {
  local uuid priv pub sid path kp
  uuid="$(read_state_value UUID)"
  priv="$(read_state_value PRIVATE_KEY)"
  pub="$(read_state_value PUBLIC_KEY)"
  sid="$(read_state_value SHORT_ID)"
  path="$(read_state_value WS_PATH)"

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

  if ! valid_path "$path"; then
    path="/$(openssl rand -hex 6)"
    valid_path "$path" || fail "Could not create the WebSocket path."
    say "Created a new WebSocket path."
  fi

  UUID="$uuid"
  PRIVATE_KEY="$priv"
  PUBLIC_KEY="$pub"
  SHORT_ID="$sid"
  WS_PATH="$path"
  save_state
}

# Makes a self-signed certificate for $SNI, or keeps the one already there when it still fits.
make_tls_cert() {
  local sans
  if [ -s "$CERT_FILE" ] && [ -s "$KEY_FILE" ] \
    && openssl x509 -in "$CERT_FILE" -noout -checkend 86400 >/dev/null 2>&1; then
    sans="$(openssl x509 -in "$CERT_FILE" -noout -ext subjectAltName 2>/dev/null | tail -n 1 | tr -d ' \t\r' || true)"
    case ",$sans," in
      *",DNS:$SNI,"*)
        say "Kept the existing certificate for $SNI."
        return 0
        ;;
    esac
  fi
  umask 077
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=$SNI" -addext "subjectAltName=DNS:$SNI" \
    -keyout "$KEY_FILE.tmp" -out "$CERT_FILE.tmp" </dev/null >/dev/null 2>&1 \
    || fail "Could not create the certificate with openssl. Send a screenshot of this screen."
  mv -f "$KEY_FILE.tmp" "$KEY_FILE"
  mv -f "$CERT_FILE.tmp" "$CERT_FILE"
  chmod 600 "$KEY_FILE"
  chmod 644 "$CERT_FILE"
  say "Created a new self-signed certificate for $SNI."
}

# The "streamSettings" part of the server config, for each mode (no trailing comma).
tls_stream_json() {
  cat <<EOF
"streamSettings": {
        "network": "ws",
        "security": "tls",
        "tlsSettings": {
          "serverName": "$SNI",
          "alpn": [ "http/1.1" ],
          "certificates": [ { "certificateFile": "$CERT_FILE", "keyFile": "$KEY_FILE" } ]
        },
        "wsSettings": { "path": "$WS_PATH" }
      }
EOF
}

reality_stream_json() {
  cat <<EOF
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
EOF
}

write_config() {
  local client stream
  umask 077
  if [ "$MODE" = tls ]; then
    make_tls_cert
    client="{ \"id\": \"$UUID\" }"
    stream="$(tls_stream_json)"
  else
    client="{ \"id\": \"$UUID\", \"flow\": \"xtls-rprx-vision\" }"
    stream="$(reality_stream_json)"
  fi

  cat >"$CONF.tmp" <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "listen": "0.0.0.0",
      "port": $PORT,
      "protocol": "vless",
      "settings": {
        "clients": [ $client ],
        "decryption": "none"
      },
      $stream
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

# The helper that frees the port and starts the proxy. It is written as a file, because it has to
# keep running after the SSH session that started it is gone. It only stops the port's holder when
# that holder is sshd or altare-sshd (same user), or an old proxy from this folder. Never anything else.
write_switch_script() {
  cat >"$SWITCH.tmp" <<'SWITCH_EOF'
#!/usr/bin/env bash
# Starts the private proxy. First frees the proxy port when the platform SSH service holds it.
# Started detached (setsid), so it keeps going when the SSH session drops.
# Result: start.log, the line that starts with RESULT:
# Check only: bash /opt/xray/switch-port.sh --check   (prints free, mine, ssh or other)
set -u

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
XRAY_BIN="$DIR/xray"
CONF="$DIR/config.json"
LOG="$DIR/xray.log"
START_LOG="$DIR/start.log"
DELAY="${SWITCH_DELAY:-30}"
case "$DELAY" in *[!0-9]*|"") DELAY=30 ;; esac

read_setting() {
  awk -v k="$1" 'index($0, k "=") == 1 {print substr($0, length(k) + 2); exit}' "$DIR/state.env" 2>/dev/null
}
PORT="$(read_setting PORT)"
PORT="${PORT:-32242}"
case "$PORT" in *[!0-9]*|"") PORT=32242 ;; esac
# The real user id of this process (the sandbox shows root, but the kernel does not).
MY_UID="$(awk '/^Uid:/ {print $2; exit}' /proc/self/status 2>/dev/null || true)"

log() { printf '%s %s\n' "$(date '+%H:%M:%S')" "$*" >>"$START_LOG"; }
result() { printf 'RESULT: %s\n' "$*" >>"$START_LOG"; }

# True when something listens (TCP LISTEN state) on the port, IPv4 or IPv6.
port_listening() {
  local hex
  hex="$(printf '%04X' "$PORT")"
  awk -v h="$hex" '$4 == "0A" && toupper($2) ~ (":" h "$") {found = 1} END {exit !found}' \
    /proc/net/tcp /proc/net/tcp6 2>/dev/null
}

# Prints the process IDs listening on the port: from ss first, else from a scan of /proc.
holder_pids() {
  local pids inodes d pid fd link inode
  pids="$(ss -ltnp 2>/dev/null | awk -v p=":$PORT" '$4 ~ (p "$")' | grep -o 'pid=[0-9]*' | cut -d= -f2 || true)"
  if [ -z "$pids" ]; then
    inodes="$(awk -v h="$(printf '%04X' "$PORT")" '$4 == "0A" && toupper($2) ~ (":" h "$") {print $10}' \
      /proc/net/tcp /proc/net/tcp6 2>/dev/null || true)"
    if [ -n "$inodes" ]; then
      for d in /proc/[0-9]*; do
        pid="${d#/proc/}"
        for fd in "$d"/fd/*; do
          link="$(readlink "$fd" 2>/dev/null || true)"
          case "$link" in
            socket:*)
              inode="${link#socket:[}"
              inode="${inode%]}"
              if printf '%s\n' "$inodes" | grep -qxF "$inode"; then pids="$pids$pid"$'\n'; fi
              ;;
          esac
        done
      done
    fi
  fi
  printf '%s\n' "$pids" | awk 'NF' | sort -un
}

# True only for the platform SSH listener: program name sshd or altare-sshd, same user as this
# script, and not PID 1 or this script. The container's own parents (entrypoint, tini, proot)
# never have those names, and their command lines are refused as well.
is_stoppable() {
  local pid="$1" name uid cmd
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  if [ "$pid" -le 1 ] || [ "$pid" = "$$" ]; then return 1; fi
  name="$(cat "/proc/$pid/comm" 2>/dev/null || true)"
  # A per-session child of altare-sshd can show as ".altare-sshd"; the leading dot is ignored.
  case "${name#.}" in
    altare-sshd|sshd) ;;
    *) return 1 ;;
  esac
  cmd="$(cat "/proc/$pid/cmdline" 2>/dev/null | tr '\0' ' ' || true)"
  case "$cmd" in
    *entrypoint*|*tini*|*proot*) return 1 ;;
  esac
  uid="$(awk '/^Uid:/ {print $2; exit}' "/proc/$pid/status" 2>/dev/null || true)"
  [ -n "$MY_UID" ] && [ "$uid" = "$MY_UID" ]
}

# True when $1 is the Xray proxy started from this folder.
is_our_xray() {
  local cmd
  cmd="$(cat "/proc/$1/cmdline" 2>/dev/null | tr '\0' ' ' || true)"
  case "$cmd" in
    "$XRAY_BIN run "*) return 0 ;;
  esac
  return 1
}

# Prints one word: free (nothing listens), mine (only our old proxy), ssh (only the platform
# SSH listener, which may be stopped) or other (anything else: nothing is touched).
holder_kind() {
  local pids pid kind="mine"
  if ! port_listening; then echo free; return 0; fi
  pids="$(holder_pids)"
  if [ -z "$pids" ]; then echo other; return 0; fi
  while read -r pid; do
    [ -n "$pid" ] || continue
    if is_our_xray "$pid"; then continue; fi
    if is_stoppable "$pid"; then kind="ssh"; continue; fi
    echo other
    return 0
  done <<<"$pids"
  echo "$kind"
}

kill_old_xray() {
  local d pid
  for d in /proc/[0-9]*; do
    pid="${d#/proc/}"
    if is_our_xray "$pid"; then
      kill -TERM "$pid" 2>/dev/null || true
      log "Stopped an old proxy process ($pid)."
    fi
  done
}

# Asks the SSH listener on the port to stop (TERM), waits 5 seconds, then forces it (KILL).
stop_ssh_holders() {
  local pids pid i u
  pids="$(holder_pids)"
  if command -v systemctl >/dev/null 2>&1; then
    for u in ssh.socket ssh.service sshd.service; do
      systemctl stop "$u" </dev/null >/dev/null 2>&1 || true
    done
  fi
  while read -r pid; do
    [ -n "$pid" ] || continue
    if is_stoppable "$pid"; then
      log "Stopping the SSH process $pid that holds port $PORT."
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done <<<"$pids"
  for i in 1 2 3 4 5; do
    port_listening || return 0
    sleep 1
  done
  while read -r pid; do
    [ -n "$pid" ] || continue
    if [ -d "/proc/$pid" ] && is_stoppable "$pid"; then
      log "Process $pid did not stop. Forcing it."
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done <<<"$pids"
}

run_switch() {
  local kind i
  : >"$START_LOG"
  log "Starting the proxy on port $PORT."
  kind="$(holder_kind)"
  if [ "$kind" = other ]; then
    result "FAILED. Port $PORT is used by another program. Nothing was stopped."
    return 1
  fi
  if [ "$kind" = ssh ]; then
    log "The platform SSH service holds port $PORT. Waiting $DELAY seconds so the link can be copied."
    sleep "$DELAY"
    kind="$(holder_kind)"
    if [ "$kind" = other ]; then
      result "FAILED. Port $PORT is used by another program. Nothing was stopped."
      return 1
    fi
    if [ "$kind" = ssh ]; then stop_ssh_holders; fi
  fi
  kill_old_xray
  for i in $(seq 1 10); do
    port_listening || break
    sleep 1
  done
  if port_listening; then
    result "FAILED. Port $PORT is still in use after stopping SSH. The platform may have started SSH again. Nothing new was started."
    return 1
  fi
  log "Port $PORT is free. Starting Xray."
  setsid nohup "$XRAY_BIN" run -c "$CONF" >>"$LOG" 2>&1 </dev/null &
  for i in $(seq 1 20); do
    if port_listening; then
      result "OK. The proxy is running on port $PORT."
      return 0
    fi
    sleep 1
  done
  result "FAILED. The proxy did not start. Its log is in $LOG."
  return 1
}

# Only runs when this file is executed, not when it is sourced for tests.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  if [ "${1:-}" = "--check" ]; then
    holder_kind
    exit 0
  fi
  run_switch
  exit $?
fi
SWITCH_EOF
  mv -f "$SWITCH.tmp" "$SWITCH"
  chmod 755 "$SWITCH"
}

write_restart_script() {
  cat >"$RESTART.tmp" <<'RESTART_EOF'
#!/usr/bin/env bash
# Starts the private proxy again, for example after a server restart. Run: bash /opt/xray/restart.sh
# If the platform SSH service holds the proxy port, it is stopped after about 30 seconds,
# so this SSH session disconnects. That is normal.
set -u

DIR="$(cd "$(dirname "$0")" && pwd)"
CONF="$DIR/config.json"
LINK_FILE="$DIR/link.txt"
LINK_HOME="${LINK_HOME:-/home/container/xray-link.txt}"
START_LOG="$DIR/start.log"

# Reads NAME=value from state.env (empty when missing).
read_setting() {
  awk -v k="$1" 'index($0, k "=") == 1 {print substr($0, length(k) + 2); exit}' "$DIR/state.env" 2>/dev/null
}
PORT="$(read_setting PORT)"
PORT="${PORT:-32242}"
# Installs made before the TLS mode existed are Reality installs.
MODE="$(read_setting MODE)"
MODE="${MODE:-reality}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this as root: bash $DIR/restart.sh"
  exit 1
fi
if [ ! -x "$DIR/xray" ] || [ ! -f "$CONF" ] || [ ! -x "$DIR/switch-port.sh" ]; then
  echo "The proxy is not set up yet. Run the setup line first."
  exit 1
fi

# The saved settings and the saved config must be for the same mode.
if [ "$MODE" = tls ]; then
  if ! grep -qF '"security": "tls"' "$CONF" || [ ! -s "$DIR/cert.pem" ] || [ ! -s "$DIR/key.pem" ]; then
    echo "The saved setup does not match its settings. Run the setup line again."
    exit 1
  fi
else
  if ! grep -qF '"security": "reality"' "$CONF"; then
    echo "The saved setup does not match its settings. Run the setup line again."
    exit 1
  fi
fi
if [ ! -s "$LINK_FILE" ]; then
  echo "The link file is missing. Run the setup line again."
  exit 1
fi

# Prints the link first, because SSH may disconnect soon after.
echo "Your link (copy it now):"
echo
cat "$LINK_FILE"
echo
link_dir="$(dirname "$LINK_HOME")"
if [ -d "$link_dir" ] && [ -w "$link_dir" ] && cp -f "$LINK_FILE" "$LINK_HOME" 2>/dev/null; then
  chmod 600 "$LINK_HOME" 2>/dev/null || true
  echo "Also saved to $LINK_HOME (web console, Filesystem tab)."
  echo
fi
echo "Starting the proxy in $MODE mode on port $PORT."
echo "If SSH holds that port, it is stopped in about 30 seconds, and this SSH session disconnects."
echo "That is normal. The result is written to: $START_LOG"
rm -f "$START_LOG"
setsid nohup bash "$DIR/switch-port.sh" >/dev/null 2>&1 </dev/null &
exit 0
RESTART_EOF
  mv -f "$RESTART.tmp" "$RESTART"
  chmod 755 "$RESTART"
}

save_link() {
  local link link_dir
  if [ "$MODE" = tls ]; then
    link="vless://${UUID}@${HOST}:${PORT}?encryption=none&security=tls&sni=${SNI}&fp=chrome&alpn=http/1.1&allowInsecure=1&insecure=1&type=ws&host=${HOSTHDR}&path=%2F${WS_PATH#/}#HTTP-CORAZON-Altare-TLS"
  else
    link="vless://${UUID}@${HOST}:${PORT}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${SNI}&fp=chrome&pbk=${PUBLIC_KEY}&sid=${SHORT_ID}&type=tcp#HTTP-CORAZON-Altare"
  fi
  umask 077
  printf '%s\n' "$link" >"$LINK_FILE"
  chmod 600 "$LINK_FILE"
  write_restart_script
  write_switch_script

  say ""
  say "=============================================================="
  if [ "$DRY_RUN" = 1 ]; then
    say "TEST MODE: nothing was stopped or started on this server."
  fi
  say "Mode: $MODE. Site name in the link: $SNI"
  say "Your link. Copy the whole line below (add it to Hiddify from the clipboard):"
  say ""
  say "$link"
  say ""
  say "=============================================================="
  link_dir="$(dirname "$LINK_HOME")"
  if [ -d "$link_dir" ] && [ -w "$link_dir" ] && cp -f "$LINK_FILE" "$LINK_HOME" 2>/dev/null; then
    chmod 600 "$LINK_HOME" 2>/dev/null || true
    say "Also saved to $LINK_HOME (open it in the web console, Filesystem tab)."
  else
    say "Saved to $LINK_FILE (read it later with: cat $LINK_FILE)"
  fi
}

# Starts the proxy. If the platform SSH service holds the port, the helper stops it after a delay.
start_proxy() {
  local kind line
  kind="$(bash "$SWITCH" --check 2>/dev/null || echo other)"
  if [ "$DRY_RUN" = 1 ]; then
    say "Test mode: the port is currently: $kind. Nothing is stopped or started."
    return 0
  fi
  case "$kind" in
    free|mine|ssh) ;;
    *) fail "Port $PORT is used by another program. Nothing was stopped. Send a screenshot of this screen." ;;
  esac

  rm -f "$START_LOG"
  SWITCH_DELAY="$SWITCH_DELAY" setsid nohup bash "$SWITCH" >/dev/null 2>&1 </dev/null &

  if [ "$kind" = ssh ]; then
    say ""
    say "SSH will disconnect now (normal). The platform SSH service uses port $PORT,"
    say "and it is stopped in about $SWITCH_DELAY seconds. The link is printed above and saved in $LINK_FILE."
    say "The proxy then starts by itself. The result is written to $START_LOG."
    say "SSH to this server will not work until the server restarts. After a restart, reconnect and run:"
    say "bash $RESTART"
    return 0
  fi

  for _ in $(seq 1 40); do
    if grep -q '^RESULT:' "$START_LOG" 2>/dev/null; then
      line="$(grep '^RESULT:' "$START_LOG" | tail -n 1)"
      if [[ "$line" == "RESULT: OK"* ]]; then
        say "The proxy is running on port $PORT. Copy the link above into Hiddify."
        return 0
      fi
      fail "The proxy did not start. $line Send a screenshot of this screen."
    fi
    sleep 1
  done
  fail "No result yet. Check it later with: cat $START_LOG"
}

main() {
  validate_settings
  if [ "$DRY_RUN" != 1 ] && [ "$(id -u)" -ne 0 ]; then
    fail "Run this as root (the Altare console is root by default)."
  fi
  if [ "$DRY_RUN" = 1 ]; then
    say "TEST MODE (DRY_RUN=1): building only, nothing will be stopped or started."
  fi
  say "Mode: $MODE (SNI $SNI, port $PORT)."

  step "1/6 Checking tools"
  install_tools

  step "2/6 Getting Xray-core"
  download_xray

  step "3/6 ID and keys"
  make_keys

  step "4/6 Writing and checking the config"
  write_config

  step "5/6 Saving the link"
  save_link

  step "6/6 Starting the proxy"
  start_proxy
}

main "$@"
