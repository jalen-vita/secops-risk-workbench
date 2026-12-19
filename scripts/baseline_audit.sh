#!/usr/bin/env bash
# Read-only host baseline check. Safe to run without root.
# The script never changes system state and always exits 0.

set -u

have() {
  command -v "$1" >/dev/null 2>&1
}

section() {
  printf '\n== %s ==\n' "$1"
}

readable() {
  [ -r "$1" ]
}

echo "SecOps baseline audit"
echo "This check is read-only. It does not change host settings."
echo "Collected at: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"

section "Host and kernel"
if have uname; then
  uname -a || true
else
  echo "uname is not available"
fi
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "OS: ${PRETTY_NAME:-unknown}"
elif have sw_vers; then
  sw_vers || true
else
  echo "OS release file is not readable"
fi
echo "Hostname: $(hostname 2>/dev/null || echo unknown)"
echo "Current user: $(id -un 2>/dev/null || echo unknown)"

section "Listening ports"
if have ss; then
  ss -lntu 2>/dev/null || echo "ss could not list sockets without extra permission"
elif have netstat; then
  netstat -lntu 2>/dev/null || netstat -an 2>/dev/null | head -n 40 || true
elif have lsof; then
  lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null || echo "lsof could not list listeners"
else
  echo "No ss, netstat, or lsof command found"
fi

section "SSH visibility"
if readable /etc/ssh/sshd_config; then
  echo "sshd_config is readable. Selected settings:"
  grep -E '^(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|AllowUsers|AllowGroups)\b' /etc/ssh/sshd_config || echo "No matching SSH directives found"
else
  echo "sshd_config is not readable from this account"
fi
if have sshd; then
  echo "sshd binary is present"
elif [ -x /usr/sbin/sshd ]; then
  echo "sshd binary is present at /usr/sbin/sshd"
else
  echo "sshd binary was not found on PATH"
fi

section "Firewall visibility"
if have ufw; then
  ufw status 2>/dev/null || echo "ufw is installed but status is not readable without extra permission"
elif have firewall-cmd; then
  firewall-cmd --state 2>/dev/null || echo "firewalld is present but state is not readable"
elif have iptables; then
  iptables -L -n 2>/dev/null | head -n 30 || echo "iptables is present but rules are not readable"
elif have pfctl; then
  pfctl -s info 2>/dev/null || echo "pfctl is present but status is not readable"
elif [ -x /usr/libexec/ApplicationFirewall/socketfilterfw ]; then
  /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null || echo "macOS application firewall state is not readable"
else
  echo "No common firewall tool was readable from this account"
fi

section "Summary"
echo "Review listening services, SSH exposure, and firewall visibility."
echo "Treat unexpected listeners or password-based remote login as follow-up items."
echo "Audit finished."
exit 0
