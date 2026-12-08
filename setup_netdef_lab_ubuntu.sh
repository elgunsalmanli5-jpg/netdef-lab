#!/usr/bin/env bash
set -Eeuo pipefail

# NETDEF teaching lab bootstrap.
# Run only inside a disposable Ubuntu VM with a VirtualBox Host-only adapter.
# This script resets UFW rules and replaces /etc/squid/squid.conf.

if [[ ${EUID} -ne 0 ]]; then
  echo "Run as root: sudo bash setup_netdef_lab_ubuntu.sh"
  exit 1
fi

if [[ ! -r /etc/os-release ]]; then
  echo "Cannot identify this operating system."
  exit 1
fi
# shellcheck disable=SC1091
source /etc/os-release
if [[ "${ID:-}" != "ubuntu" ]]; then
  echo "This lab setup is prepared for an Ubuntu VM. Detected: ${PRETTY_NAME:-unknown}."
  exit 1
fi

cat <<'NOTICE'
SAFETY CHECK
This lab is for a disposable Ubuntu virtual machine only.
It will reset UFW rules and replace /etc/squid/squid.conf.
Use the VM console, not an SSH session. Keep the VM network host-only
during the classroom demo. Do not run this on your everyday computer.
NOTICE
read -r -p 'Type LAB to continue inside the disposable VM: ' CONFIRM
if [[ "$CONFIRM" != "LAB" ]]; then
  echo "Cancelled. No lab configuration was applied."
  exit 0
fi

echo
echo "Network interfaces (identify the VirtualBox Host-only interface):"
ip -br -4 address
read -r -p 'Host-only interface name (for example enp0s8): ' LAB_IFACE
if [[ ! -d "/sys/class/net/${LAB_IFACE}" ]]; then
  echo "Interface ${LAB_IFACE} was not found."
  exit 1
fi
LAB_IP="$(ip -4 -o address show dev "$LAB_IFACE" | awk 'NR==1 {split($4,a,"/"); print a[1]}')"
if [[ -z "$LAB_IP" ]]; then
  echo "No IPv4 address found on ${LAB_IFACE}. Configure the Host-only adapter first."
  exit 1
fi
read -r -p 'Host-only subnet [192.168.56.0/24]: ' LAB_CIDR
LAB_CIDR="${LAB_CIDR:-192.168.56.0/24}"

LAB_DIR="/opt/netdef-lab"
WWW_DIR="${LAB_DIR}/www"
SURICATA_RULE="/etc/suricata/rules/netdef-lab.rules"

echo
echo "Installing lab tools. Internet access is needed for package and signature updates."
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  ufw squid suricata clamav clamav-freshclam python3

mkdir -p "$WWW_DIR" /var/log/suricata/netdef-lab
chmod 755 /opt/netdef-lab "$WWW_DIR"
printf '%s\n' 'NETDEF LAB: allowed response' > "${WWW_DIR}/allowed.txt"
printf '%s\n' 'NETDEF LAB: this page should be denied by the proxy ACL' > "${WWW_DIR}/blocked.txt"
chmod 644 "${WWW_DIR}/allowed.txt" "${WWW_DIR}/blocked.txt"

cat > /etc/systemd/system/netdef-lab-web.service <<EOF
[Unit]
Description=NETDEF local test web server
After=network.target

[Service]
Type=simple
User=www-data
Group=www-data
ExecStart=/usr/bin/python3 -m http.server 8000 --bind 0.0.0.0 --directory ${WWW_DIR}
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now netdef-lab-web.service

if [[ -e /etc/squid/squid.conf ]]; then
  cp -a /etc/squid/squid.conf "/etc/squid/squid.conf.before-netdef-lab.$(date +%Y%m%d%H%M%S)"
fi
cat > /etc/squid/squid.conf <<EOF
# NETDEF teaching lab: HTTP only, reachable from the host-only subnet.
http_port 3128
acl lab_clients src ${LAB_CIDR}
acl Safe_ports port 80 443 8000
acl SSL_ports port 443
acl CONNECT method CONNECT
acl lab_blocked_path urlpath_regex -i ^/blocked

http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access deny lab_blocked_path
http_access allow lab_clients
http_access deny all

access_log daemon:/var/log/squid/access.log squid
cache deny all
EOF
squid -k parse
systemctl enable squid
systemctl restart squid

echo
echo "Updating ClamAV signatures (this may take a little while)."
systemctl stop clamav-freshclam.service 2>/dev/null || true
if ! freshclam; then
  echo "WARNING: signature update did not finish. Retry with: sudo freshclam"
fi
systemctl enable clamav-freshclam.service 2>/dev/null || true
systemctl start clamav-freshclam.service 2>/dev/null || true

# EICAR is a standardized antivirus test string, not malware. It is scanned,
# never executed. It is created only inside this disposable VM.
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' \
  > "${LAB_DIR}/eicar.com"
chmod 600 "${LAB_DIR}/eicar.com"

install -d -m 755 /etc/suricata/rules
cat > "$SURICATA_RULE" <<'RULE'
alert tcp any any -> any 3128 (msg:"NETDEF LAB: blocked-path request observed"; flow:established,to_server; content:"/blocked"; sid:1000001; rev:1;)
RULE
systemctl disable --now suricata.service 2>/dev/null || true
suricata -T -c /etc/suricata/suricata.yaml -S "$SURICATA_RULE"

echo
echo "Configuring UFW for the Host-only lab network (${LAB_CIDR})."
ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw allow from "$LAB_CIDR" to any port 3128 proto tcp comment 'NETDEF lab proxy'
ufw deny from "$LAB_CIDR" to any port 8000 proto tcp comment 'NETDEF lab direct web blocked'
ufw --force enable

cat <<SUMMARY

LAB PREPARATION COMPLETE
Ubuntu Host-only IP: ${LAB_IP}
Host-only interface: ${LAB_IFACE}
Host-only subnet: ${LAB_CIDR}
Proxy: http://${LAB_IP}:3128
Test web server: 127.0.0.1:8000 (reachable through the proxy only)

Before presenting:
1. Disable the VM's NAT adapter in VirtualBox; leave Host-only enabled.
2. From the Windows host, try direct access to port 8000, then try via Squid.
3. Run Suricata in a separate VM terminal:
   sudo suricata -c /etc/suricata/suricata.yaml -i ${LAB_IFACE} -S ${SURICATA_RULE} -l /var/log/suricata/netdef-lab
4. Watch the logs in another terminal:
   sudo tail -f /var/log/squid/access.log
   sudo tail -f /var/log/suricata/netdef-lab/fast.log
5. Scan the EICAR test file; do not execute it:
   sudo clamscan --infected /opt/netdef-lab/eicar.com

Use the companion HTML runbook for the exact host-side test commands.
SUMMARY
