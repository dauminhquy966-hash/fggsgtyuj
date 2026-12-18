#!/bin/bash
# vm310_remediation_verify.sh — run INSIDE the CentOS 7.9 (kernel 3.10.0-1160) VM as root.
# Verifies REMEDIATION_TX 3.3 item 3/4 fixes:
#  (A) polkit-0.112-26.el7_9.1 / sudo-1.8.23-10.el7_9.3 installed -> PwnKit PoC as labuser must NOT yield root
#  (B) explicit sysctls (dmesg_restrict=1, yama ptrace_scope=1, perf_event_paranoid=3) -> non-root probes denied
echo "=== vm310_remediation_verify begin $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "--- [0] versions"
uname -r
rpm -q polkit sudo glibc
ls -la /usr/bin/pkexec /usr/bin/sudo
getenforce

echo "--- [A] PwnKit PoC re-run as labuser after polkit fix"
cd /tmp/pk || { echo "no /tmp/pk"; exit 1; }
rm -f /tmp/pwnkit_root.txt
runuser -u labuser -- sh -c 'cd /tmp/pk && ./cve-2021-4034' 2>&1
echo "exploit_rc=$?"
if [ -e /tmp/pwnkit_root.txt ]; then echo "PROOF_FILE_PRESENT (unexpected)"; cat /tmp/pwnkit_root.txt; else echo "PROOF_FILE_ABSENT (expected after fix)"; fi
ls -la /tmp/pwnkit_root.txt 2>&1

echo "--- [B] hardening sysctls (REMEDIATION_TX 3.3 item 4)"
cat > /etc/sysctl.d/99-hardening.conf <<'EOF'
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.perf_event_paranoid = 3
EOF
sysctl -p /etc/sysctl.d/99-hardening.conf 2>&1
echo "## live values:"
for k in kernel.kptr_restrict kernel.dmesg_restrict kernel.perf_event_paranoid kernel.yama.ptrace_scope user.max_user_namespaces; do
  p=/proc/sys/$(echo "$k" | tr . /); printf "%-36s = %s\n" "$k" "$(cat $p 2>&1)"
done
echo "## non-root probes after hardening (labuser):"
runuser -u labuser -- sh -c '
echo "## dmesg:"; dmesg 2>&1 | tail -2
echo "## perf probe:"; /tmp/probe/bpf_probe 2>&1
echo "## unshare -U:"; unshare -U true 2>&1; echo rc=$?
echo "## kallsyms:"; head -2 /proc/kallsyms
'
echo "=== vm310_remediation_verify end ==="
