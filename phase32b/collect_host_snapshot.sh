#!/usr/bin/env bash
# PHASE32-B read-only host snapshot collector
# Run ON the authorized host (root or any user able to read /proc). Pure read-only:
# no writes, no service changes, no package/config changes, no network calls.
# Usage:  bash collect_host_snapshot.sh > host_snapshot_$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1
# Then review the file for secrets (nginx -T / configs may contain tokens) before returning.
set -u

echo "=== PHASE32B_SNAPSHOT_BEGIN $(date -u +%Y-%m-%dT%H:%M:%SZ) host=$(hostname 2>/dev/null) ==="

echo "--- [1] os_release_and_uname"
cat /etc/os-release 2>/dev/null
cat /etc/centos-release 2>/dev/null
cat /etc/redhat-release 2>/dev/null
uname -a 2>/dev/null

echo "--- [2] selinux_mode"
getenforce 2>/dev/null
cat /sys/fs/selinux/enforce 2>/dev/null
sestatus 2>/dev/null | head -20

echo "--- [3] nginx_process_context"
ps -eo pid,ppid,user,group,label,comm,args 2>/dev/null | grep -E '[n]ginx'
echo "(fallback without label column)"
ps -eo pid,ppid,user,args 2>/dev/null | grep -E '[n]ginx'
for p in $(pgrep -x nginx 2>/dev/null); do
  echo "pid=$p comm=$(cat /proc/$p/comm 2>/dev/null) ctx=$(cat /proc/$p/attr/current 2>/dev/null)"
done
mp=$(pgrep -o -x nginx 2>/dev/null)
if [ -n "${mp:-}" ]; then
  echo "master=$mp exe=$(readlink -f /proc/$mp/exe 2>/dev/null)"
  pp=$(ps -o ppid= -p "$mp" 2>/dev/null | tr -d ' ')
  echo "master_ppid=$pp comm=$(cat /proc/$pp/comm 2>/dev/null) ctx=$(cat /proc/$pp/attr/current 2>/dev/null)"
  ps -o pid,ppid,user,label,comm,args -p "$pp" 2>/dev/null
fi

echo "--- [4] launch_management"
systemctl cat nginx 2>&1
systemctl show nginx -p FragmentPath -p DropInPaths -p UnitFileState -p ActiveState -p SubState -p Type -p User -p Group -p ExecStart -p ExecStartPre -p ExecReload -p PIDFile -p MainPID 2>&1
systemctl is-enabled nginx 2>&1
systemctl is-active nginx 2>&1
ls -la /etc/systemd/system/nginx.service.d/ 2>&1
find /etc/systemd/system /usr/lib/systemd/system -maxdepth 2 -iname '*nginx*' 2>/dev/null
ls -la /etc/init.d/ 2>/dev/null | grep -i nginx
ls -la /etc/rc.local /etc/rc.d/rc.local 2>/dev/null
echo "(rc.local)"; cat /etc/rc.local 2>/dev/null; cat /etc/rc.d/rc.local 2>/dev/null
echo "(cron)"; ls -la /etc/cron.d 2>/dev/null
crontab -l 2>&1
for u in root www nginx; do echo "crontab -u $u:"; crontab -l -u "$u" 2>&1; done
echo "(pm2)"; which pm2 2>/dev/null; pm2 list 2>&1 | head -20
echo "(panels)"; ls -d /www/server/panel /usr/local/bt /opt/bt /usr/local/nginx 2>/dev/null
ls -la /usr/sbin/nginx /usr/local/nginx/sbin/nginx 2>/dev/null

echo "--- [5] versions"
rpm -q polkit sudo PackageKit kernel glibc nginx openssl 2>&1
rpm -q --qf '%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}\n' polkit sudo PackageKit kernel glibc nginx openssl 2>&1
pkexec --version 2>&1 | head -1
sudo -V 2>&1 | head -1
echo -n "sudo_changelog_CVE-2021-3156_entries="; rpm -q --changelog sudo 2>/dev/null | grep -c -i 'CVE-2021-3156'
echo -n "packagekit_changelog_CVE-2026-41651_entries="; rpm -q --changelog PackageKit 2>/dev/null | grep -c -i 'CVE-2026-41651'
ls -l /usr/bin/pkexec 2>&1
/lib64/libc.so.6 2>/dev/null | head -1
nginx -v 2>&1

echo "--- [6] httpd_tmp_exec"
getsebool httpd_tmp_exec 2>&1
sestatus -b 2>/dev/null | grep -E 'httpd_tmp_exec|httpd_execmem'
cat /sys/fs/selinux/booleans/httpd_tmp_exec 2>/dev/null

echo "--- [7] worker_uid_gid_caps"
for p in $(pgrep -x nginx 2>/dev/null); do
  echo "== pid $p"
  grep -E '^(Name|Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' /proc/$p/status 2>/dev/null
  echo -n "cgroup="; cat /proc/$p/cgroup 2>/dev/null | tr '\n' ';'; echo
  echo -n "ns="; for n in mnt pid net ipc uts user; do echo -n "$n:$(readlink /proc/$p/ns/$n 2>/dev/null) "; done; echo
done
grep -nE '^[[:space:]]*(user|worker_processes|worker_connections|worker_rlimit_nofile)' /etc/nginx/nginx.conf 2>/dev/null
echo -n "systemd_detect_virt="; systemd-detect-virt 2>/dev/null || echo none
echo -n "pid1_cgroup="; cat /proc/1/cgroup 2>/dev/null | tr '\n' ';'; echo

echo "--- [8] packagekit"
rpm -q PackageKit 2>&1
systemctl is-enabled packagekit 2>&1
systemctl is-active packagekit 2>&1
systemctl status packagekit --no-pager 2>&1 | head -12
ls -la /usr/libexec/packagekitd 2>&1
ls -la /etc/dbus-1/system.d/org.freedesktop.PackageKit.conf 2>&1
ps -eo pid,user,label,comm,args 2>/dev/null | grep -E '[p]ackagekitd|[p]olkitd'

echo "--- [9] transfer_extras"
uname -r
lsmod 2>/dev/null | grep -E '^(algif_aead|algif_skcipher|espintcp|tls|sctp|esp4|esp6)[[:space:]]'
ls -la /lib/modules/$(uname -r)/kernel/crypto/algif_aead.ko* 2>&1
cat /proc/sys/kernel/kptr_restrict 2>/dev/null
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
grep -E 'CONFIG_CRYPTO_USER_API(_AEAD|_SKCIPHER)?=' /boot/config-$(uname -r) 2>/dev/null

echo "=== PHASE32B_SNAPSHOT_END $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
