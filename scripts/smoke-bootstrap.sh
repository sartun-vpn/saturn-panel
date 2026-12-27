#!/usr/bin/env bash
# One-command fresh install smoke test: panel + first node + first client.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -e /opt/saturn || -e /etc/saturn/vpn.toml ]] || systemctl cat saturn.service saturn-endpoint.service >/dev/null 2>&1; then
    echo "Run the bootstrap smoke test on a fresh VM or CI runner." >&2
    exit 1
fi
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/source"
tar -xJf dist/saturn.tar.xz -C "$work/source"
printf -v command '%q ' sudo bash "$work/source/install.sh" --source "$work/source"
if ! script -eqc "$command" /dev/null </dev/null 2>&1 | tr -d '\r' >"$work/install.log"; then
    sed '/^saturn .* | .* | /d' "$work/install.log" >&2
    exit 1
fi
systemctl is-active --quiet saturn.service
systemctl is-active --quiet saturn-endpoint.service
for config in vpn hosts credentials; do
    sudo test -s "/etc/saturn/$config.toml"
done
grep -Fq 'First client:       owner' "$work/install.log"
grep -Eq '^ Password: +[^ ]+$' "$work/install.log"
grep -Eq '^ Direct link:        saturn://v1\?' "$work/install.log"
grep -Fq 'Stable one-click invite links need HTTPS' "$work/install.log"
sudo grep -Fq 'Direct link: saturn://v1?' /root/saturn-signin.txt
test "$(sudo stat -c %a /root/saturn-signin.txt)" = 600
sudo -u saturn /opt/saturn/venv/bin/python - <<'PY'
import json
import urllib.request
from pathlib import Path

import tomlkit

vpn = tomlkit.parse(Path("/etc/saturn/vpn.toml").read_text(encoding="utf-8"))
server = tomlkit.parse(Path("/etc/saturn/server.toml").read_text(encoding="utf-8"))
assert server["listen_udp"] == "0.0.0.0:443", server["listen_udp"]
assert server["listen_tcp"] == "0.0.0.0:443", server["listen_tcp"]
devices = tomlkit.parse(Path("/etc/saturn/devices.toml").read_text(encoding="utf-8"))["devices"]
assert [device["name"] for device in devices] == ["owner"], devices
assert len(devices[0]["public_key"]) == 64
address = vpn["metrics"]["address"]
with urllib.request.urlopen(f"http://{address}/health", timeout=5) as response:
    health = json.loads(response.read())
assert health["status"] == "ok", health
with urllib.request.urlopen(f"http://{address}/clients", timeout=5) as response:
    clients = json.loads(response.read())
assert [row["name"] for row in clients] == ["owner"], clients
PY
# The installer prints only the panel URL, "Username:" and "Password:" lines; the
# "saturn /saturn | admin | <password>" record lives exclusively in the root-only file.
sudo cat /root/saturn-signin.txt >"$work/signin.txt"
python3 - "$work/install.log" "$work/signin.txt" <<'PY'
import re
import sys
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, build_opener

log = Path(sys.argv[1]).read_text(encoding="utf-8")
assert " Password:" in log and "First client:       owner" in log
password = re.search(r"^saturn /saturn \| admin \| (\S+)$", Path(sys.argv[2]).read_text(), re.M)[1]
client = build_opener(HTTPCookieProcessor(CookieJar()))
base = "http://127.0.0.1:8080/saturn"
page = client.open(base + "/login", timeout=15).read().decode()
csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]
client.open(base + "/login", urlencode({"csrf": csrf, "username": "admin", "password": password}).encode(), timeout=15).read()
page = client.open(base + "/clients", timeout=15).read().decode()
assert "owner" in page
csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]
exported = client.open(base + "/export", urlencode({"csrf": csrf, "username": "owner", "address": "", "format": "deeplink"}).encode(), timeout=60).read().decode()
assert "HTTPS required for one-click links" in exported
assert "saturn://v1?" in exported
PY
echo "One-command install created the panel, the owner node and the direct link."
