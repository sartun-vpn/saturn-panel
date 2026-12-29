#!/usr/bin/env bash
# Install or update Saturn Server Panel (Go) and its Saturn Endpoint binary.
#
# Usage:
#   sudo bash install.sh [PATH_TO_PANEL_ARCHIVE]
#
# Without an argument the matching panel archive and Saturn Endpoint are
# downloaded from GitHub releases. With one argument, PATH_TO_PANEL_ARCHIVE must
# be named saturn-linux-<arch>.tar.xz with an adjacent .sha256 file; the
# Endpoint is still downloaded from its release.
#
# Environment overrides (for forks and tests):
#   SATURN_PANEL_TAG           panel release tag (default: latest)
#   SATURN_PANEL_BASE_URL      base URL containing the panel archive and .sha256
#   BASE_URL                   alias for SATURN_PANEL_BASE_URL
#   SATURN_ENDPOINT_TAG        Saturn Endpoint tag (default: v1.0.0)
#   SATURN_ENDPOINT_BASE_URL   base URL containing SATURN_ENDPOINT_TAG assets
set -euo pipefail
umask 077

service=saturn-server-panel
program=/opt/$service
state=/var/lib/$service
config=/etc/$service
unit=/etc/systemd/system/$service.service
command_path=/usr/local/bin/saturn

die() { echo "saturn-server-panel install: $*" >&2; exit 1; }

[[ $EUID == 0 ]] || die 'Run as root: sudo bash install.sh [PATH_TO_PANEL_ARCHIVE]'
[[ $# -le 1 ]] || die 'Usage: sudo bash install.sh [PATH_TO_PANEL_ARCHIVE]'
[[ -d /run/systemd/system ]] || die 'A running systemd instance is required.'
for cmd in curl sha256sum tar xz systemctl runuser useradd userdel groupdel getent flock ss cmp install find awk grep; do
  command -v "$cmd" >/dev/null || die "Missing command: $cmd"
done

case "$(uname -m)" in
  x86_64)  arch=amd64; upstream=x86_64 ;;
  aarch64) arch=arm64; upstream=aarch64 ;;
  *) die 'Unsupported architecture. Supported: x86_64 (amd64) and aarch64 (arm64).' ;;
esac

panel_tag=${SATURN_PANEL_TAG:-}
panel_base=${SATURN_PANEL_BASE_URL:-${BASE_URL:-}}
endpoint_tag=${SATURN_ENDPOINT_TAG:-v1.0.0}
endpoint_base=${SATURN_ENDPOINT_BASE_URL:-}
[[ $endpoint_tag =~ ^[A-Za-z0-9._-]+$ ]] || die "Invalid SATURN_ENDPOINT_TAG: $endpoint_tag"
if [[ -n $panel_tag ]]; then
  [[ $panel_tag =~ ^[A-Za-z0-9._-]+$ ]] || die "Invalid SATURN_PANEL_TAG: $panel_tag"
  [[ -n $panel_base ]] ||
    panel_base="https://github.com/saturn-vpn/saturn-panel/releases/download/$panel_tag"
fi
[[ -n $panel_base ]] ||
  panel_base='https://github.com/saturn-vpn/saturn-panel/releases/latest/download'
panel_base=${panel_base%/}
[[ -n $endpoint_base ]] ||
  endpoint_base="https://github.com/saturn-vpn/saturn/releases/download/$endpoint_tag"
endpoint_base=${endpoint_base%/}
panel_name="saturn-linux-$arch.tar.xz"
endpoint_name="saturn-linux-$upstream-$endpoint_tag.tar.gz"

exec 9>/run/saturn-server-panel-install.lock
flock -n 9 || die 'Another saturn-server-panel installation is already running.'

for path in "$program" "$state" "$config" "$unit"; do
  [[ ! -L $path ]] || die "Refusing symbolic link: $path"
done
if [[ -e $command_path || -L $command_path ]]; then
  [[ -L $command_path && $(readlink "$command_path") == "$program/saturn" ]] ||
    die "Command already owned by another installation: $command_path"
fi

updating=0
if [[ -f $config/port && -f $unit && -f $program/saturn && -f $state/state.json ]]; then
  updating=1
else
  for path in "$program" "$state" "$config" "$unit"; do
    [[ ! -e $path ]] || die "Existing installation files require inspection: $path"
  done
  if getent passwd "$service" >/dev/null || getent group "$service" >/dev/null; then
    die "System account or group already exists: $service"
  fi
fi

work=$(mktemp -d)
created=0
cleanup() {
  code=$?
  trap - EXIT
  if (( code && created )); then
    systemctl disable --now "$service.service" >/dev/null 2>&1 || true
    rm -f -- "$unit" "$command_path"
    rm -rf -- "$program" "$state" "$config"
    systemctl daemon-reload >/dev/null 2>&1 || true
    userdel "$service" >/dev/null 2>&1 || true
    if getent group "$service" >/dev/null 2>&1; then
      groupdel "$service" >/dev/null 2>&1 || true
    fi
    echo 'Installation failed; removed the partial installation.' >&2
  fi
  rm -rf -- "$work"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 0700 "$work"

fetch() {
  local url=$1 out=$2
  if ! curl -fsSL --retry 3 --retry-all-errors --connect-timeout 20 --max-time 300 "$url" -o "$out"; then
    die "Could not download $url"
  fi
}

verify_sha256() {
  local expected=$1 file=$2
  if ! printf '%s  %s\n' "$expected" "$file" | sha256sum -c --status -; then
    die "Checksum verification failed for $(basename "$file")"
  fi
}

checksum_from_sums() {
  local sums=$1 name=$2
  awk -v name="$name" '{ n=$2; sub(/^\*/, "", n); if (n == name) { print $1; exit } }' "$sums"
}

wait_ready() {
  local port=$1 ready=0 _
  for _ in {1..30}; do
    if curl --fail --silent --noproxy '*' --max-time 1 "http://127.0.0.1:$port/login" >/dev/null &&
        systemctl is-active --quiet "$service.service"; then
      ready=1
      break
    fi
    sleep 0.2
  done
  (( ready ))
}

summary() {
  local port=$1 mode=$2
  printf '\nSaturn Server Panel is running locally at http://127.0.0.1:%s\n' "$port"
  printf 'SSH tunnel: ssh -L %s:127.0.0.1:%s USER@SERVER\n' "$port" "$port"
  printf 'Sign-in file (root only): %s/sign-in  (sudo cat %s/sign-in)\n' "$config" "$config"
  if [[ $mode == fresh ]]; then
    printf '\n'
    cat "$config/sign-in"
  fi
  printf '\nNext: open the panel through the SSH tunnel, then Settings -> Share links -> Public HTTPS URL,\n'
  printf 'create an Inbound and a client, and use "Share link".\n'
  printf 'The admin panel listens on 127.0.0.1 only. A public TLS reverse proxy for https://.../s/<token>\n'
  printf 'is left to the server owner and is not configured by this installer.\n'
  printf 'CLI: saturn version\n'
}

write_unit() {
  local port=$1 out=$2
  cat > "$out" <<EOF
[Unit]
Description=Saturn Server Panel
After=network.target

[Service]
Type=exec
User=$service
Group=$service
ExecStart=$program/saturn serve -state $state -endpoint $program/saturn-server -listen 127.0.0.1:$port
Restart=on-failure
RestartSec=2s
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=$state

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$out"
}

# --- Acquire and verify the panel archive -----------------------------------
if [[ $# == 1 ]]; then
  archive=$(realpath -- "$1") || die "Panel archive not found: $1"
  [[ -f $archive ]] || die "Panel archive not found: $1"
  [[ ${archive##*/} == "$panel_name" ]] ||
    die "Expected panel archive named $panel_name, got $(basename "$archive")"
  [[ -f $archive.sha256 ]] || die "Missing checksum file next to the archive: $archive.sha256"
  cp -- "$archive" "$work/$panel_name"
  cp -- "$archive.sha256" "$work/$panel_name.sha256"
  echo "Using local panel archive: $archive"
else
  echo "Downloading Saturn Server Panel $arch from $panel_base/$panel_name"
  fetch "$panel_base/$panel_name" "$work/$panel_name"
  fetch "$panel_base/$panel_name.sha256" "$work/$panel_name.sha256"
fi

panel_digest=''
panel_file=''
panel_extra=''
read -r panel_digest panel_file panel_extra < "$work/$panel_name.sha256" || true
panel_file=${panel_file#\*}
[[ ${panel_digest:-} =~ ^[0-9a-fA-F]{64}$ && ( -z ${panel_file:-} || $panel_file == "$panel_name" ) && -z ${panel_extra:-} ]] ||
  die "Invalid panel checksum file: $work/$panel_name.sha256"
panel_digest=$(printf '%s' "$panel_digest" | tr 'A-F' 'a-f')
verify_sha256 "$panel_digest" "$work/$panel_name"

panel_member=$(tar -tJf "$work/$panel_name" | grep -E '^(\./)?saturn$' | head -n1 || true)
[[ -n $panel_member ]] || die "Panel archive does not contain the saturn binary: $work/$panel_name"
tar -xJOf "$work/$panel_name" "$panel_member" > "$work/saturn"
chmod 0755 "$work/saturn"
"$work/saturn" version >/dev/null 2>&1 ||
  die 'The downloaded panel binary does not run on this system.'

# --- Acquire and verify Saturn Endpoint -------------------------------------
echo "Downloading Saturn Endpoint $endpoint_tag ($upstream) from $endpoint_base/$endpoint_name"
fetch "$endpoint_base/SHA256SUMS.txt" "$work/SHA256SUMS.txt"
endpoint_digest=$(checksum_from_sums "$work/SHA256SUMS.txt" "$endpoint_name")
if [[ ! ${endpoint_digest:-} =~ ^[0-9a-fA-F]{64}$ ]]; then
  available=$(awk '{ n=$2; sub(/^\*/, "", n); if (n != "") { printf "%s%s", sep, n; sep=", " } }' "$work/SHA256SUMS.txt")
  [[ -n ${available:-} ]] || available='none'
  die "No checksum for $endpoint_name in $endpoint_base/SHA256SUMS.txt. Available assets: $available"
fi
endpoint_digest=$(printf '%s' "$endpoint_digest" | tr 'A-F' 'a-f')
fetch "$endpoint_base/$endpoint_name" "$work/$endpoint_name"
verify_sha256 "$endpoint_digest" "$work/$endpoint_name"
endpoint_member=$(tar -tzf "$work/$endpoint_name" | grep -E '(^|/)\.?/?saturn-server$' | head -n1 || true)
[[ -n $endpoint_member ]] || die "Endpoint archive does not contain saturn-server: $work/$endpoint_name"
tar -xzOf "$work/$endpoint_name" "$endpoint_member" > "$work/saturn-server"
chmod 0755 "$work/saturn-server"
"$work/saturn-server" --version >/dev/null 2>&1 ||
  die 'The downloaded Saturn Endpoint binary does not run on this system.'

# --- Update an existing installation ----------------------------------------
if (( updating )); then
  port=$(tr -d '[:space:]' < "$config/port")
  [[ $port =~ ^[0-9]+$ ]] || die "Invalid panel port in $config/port"
  ln -sfn "$program/saturn" "$command_path"

  write_unit "$port" "$work/$service.service"
  changed=0
  cmp -s "$work/saturn" "$program/saturn" || changed=1
  if [[ ! -f $program/saturn-server ]] || ! cmp -s "$work/saturn-server" "$program/saturn-server"; then
    changed=1
  fi
  if [[ ! -f $unit ]] || ! cmp -s "$work/$service.service" "$unit"; then
    changed=1
  fi

  if (( changed )); then
    mkdir -p "$work/backup"
    cp -a "$program/saturn" "$work/backup/saturn"
    had_endpoint=0
    if [[ -f $program/saturn-server ]]; then
      cp -a "$program/saturn-server" "$work/backup/saturn-server"
      had_endpoint=1
    fi
    had_unit=0
    if [[ -f $unit ]]; then
      cp -a "$unit" "$work/backup/$service.service"
      had_unit=1
    fi
    systemctl stop "$service.service" >/dev/null 2>&1 || true
    if ! install -m 0755 "$work/saturn" "$program/saturn" ||
       ! install -m 0755 "$work/saturn-server" "$program/saturn-server" ||
       ! install -m 0644 "$work/$service.service" "$unit" ||
       ! systemctl daemon-reload ||
       ! systemctl start "$service.service" ||
       ! wait_ready "$port"; then
      echo 'Update failed; restoring the previous binaries.' >&2
      systemctl stop "$service.service" >/dev/null 2>&1 || true
      install -m 0755 "$work/backup/saturn" "$program/saturn" || true
      if (( had_endpoint )); then
        install -m 0755 "$work/backup/saturn-server" "$program/saturn-server" || true
      else
        rm -f -- "$program/saturn-server"
      fi
      if (( had_unit )); then
        install -m 0644 "$work/backup/$service.service" "$unit" || true
      fi
      systemctl daemon-reload >/dev/null 2>&1 || true
      if systemctl start "$service.service" && wait_ready "$port"; then
        echo 'Previous Saturn Server Panel installation was restored.' >&2
      else
        echo "Rollback did not restore http://127.0.0.1:$port/login. Inspect: journalctl -u $service.service" >&2
      fi
      exit 1
    fi
  else
    systemctl is-active --quiet "$service.service" || systemctl start "$service.service" ||
      die "Could not start $service.service"
    wait_ready "$port" ||
      die "The service is active but http://127.0.0.1:$port/login did not respond. Inspect: journalctl -u $service.service"
  fi

  summary "$port" update
  exit 0
fi

# --- Fresh installation ------------------------------------------------------
port=
for ((candidate=8080; candidate<=8180; candidate++)); do
  if [[ -z $(ss -H -ltn "sport = :$candidate") ]]; then
    port=$candidate
    break
  fi
done
[[ -n $port ]] || die 'No available port in 8080-8180.'

useradd --system --user-group --no-create-home --home-dir "$state" --shell /usr/sbin/nologin "$service"
created=1
install -d -m 0755 "$program"
install -d -m 0700 "$config"
install -d -m 0700 -o "$service" -g "$service" "$state"
install -m 0755 "$work/saturn" "$program/saturn"
install -m 0755 "$work/saturn-server" "$program/saturn-server"
runuser -u "$service" -- "$program/saturn" init -state "$state" > "$config/sign-in"
printf '%s\n' "$port" > "$config/port"
ln -sfn "$program/saturn" "$command_path"
write_unit "$port" "$unit"
systemctl daemon-reload
systemctl enable --now "$service.service"
wait_ready "$port" ||
  die 'The panel did not become ready. Check: journalctl -u saturn-server-panel.service'
summary "$port" fresh
