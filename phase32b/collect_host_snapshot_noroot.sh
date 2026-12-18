#!/usr/bin/env bash
# PHASE32-B read-only host snapshot collector - NON-ROOT variant (v3n, 2026-12-19)
# Run as ANY ordinary local user on the authorized host (no sudo needed).
# Pure read-only: no writes, no service/package/config changes, no network calls.
# Fields that require root are printed as NEEDS_ROOT (never guessed).
# Usage: bash collect_host_snapshot_noroot.sh > host_snapshot_noroot_$(date -u +%Y%m%dT%H%M%SZ).txt 2>&1
# Review the file for secrets before returning.
set -u

echo "=== PHASE32B_SNAPSHOT_BEGIN $(date -u +%Y-%m-%dT%H:%M:%SZ) host=$(hostname 2>/dev/null) mode=noroot user=$(id -un 2>/dev/null) ==="

echo "--- [1] os_release_and_uname"
cat /etc/os-release 2>/dev/null
cat /etc/centos-release 2>/dev/null
cat /etc/redhat-release 2>/dev/null
uname -a 2>/dev/null

echo "--- [2] selinux_mode"
getenforce 2>/dev/null || echo "NEEDS_ROOT_OR_ABSENT"
cat /sys/fs/selinux/enforce 2>/dev/null || echo "NEEDS_ROOT_OR_ABSENT"
sestatus 2>/dev/null | head -20 || echo "NEEDS_ROOT_OR_ABSENT"

echo "--- [3] nginx_process_context"
ps -eo pid,ppid,user,group,label,comm,args 2>/dev/null | grep -E '[n]ginx' || echo "no nginx process visible"
for p in $(pgrep -x nginx 2>/dev/null); do
  echo "pid=$p comm=$(cat /proc/$p/comm 2>/dev/null) ctx=$(cat /proc/$p/attr/current 2>/dev/null || echo NEEDS_ROOT)"
done
mp=$(pgrep -o -x nginx 2>/dev/null)
if [ -n "${mp:-}" ]; then
  echo "master=$mp exe=$(readlink -f /proc/$mp/exe 2>/dev/null || echo NEEDS_ROOT)"
  pp=$(ps -o ppid= -p "$mp" 2>/dev/null | tr -d ' ')
  echo "master_ppid=$pp comm=$(cat /proc/$pp/comm 2>/dev/null) ctx=$(cat /proc/$pp/attr/current 2>/dev/null || echo NEEDS_ROOT)"
  ps -o pid,ppid,user,label,comm,args -p "$pp" 2>/dev/null
fi

echo "--- [4] launch_management"
systemctl cat nginx 2>&1 | head -40
systemctl show nginx -p FragmentPath -p DropInPaths -p UnitFileState -p ActiveState -p SubState -p Type -p User -p Group -p ExecStart -p MainPID 2>&1
systemctl is-enabled nginx 2>&1
systemctl is-active nginx 2>&1
ls -la /etc/systemd/system/nginx.service.d/ 2>&1
find /etc/systemd/system /usr/lib/systemd/system -maxdepth 2 -iname '*nginx*' 2>/dev/null
ls -la /etc/init.d/ 2>/dev/null | grep -i nginx
ls -la /etc/rc.local /etc/rc.d/rc.local 2>/dev/null
echo "(rc.local)"; cat /etc/rc.local 2>/dev/null; cat /etc/rc.d/rc.local 2>/dev/null
echo "(cron)"; ls -la /etc/cron.d 2>/dev/null
crontab -l 2>&1
echo "(pm2)"; which pm2 2>/dev/null; pm2 list 2>&1 | head -10
echo "(panels)"; ls -d /www/server/panel /usr/local/bt /opt/bt /usr/local/nginx 2>/dev/null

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
getsebool httpd_tmp_exec 2>&1 || echo "NEEDS_ROOT_OR_ABSENT"
sestatus -b 2>/dev/null | grep -E 'httpd_tmp_exec|httpd_execmem' || echo "NEEDS_ROOT_OR_ABSENT"
cat /sys/fs/selinux/booleans/httpd_tmp_exec 2>/dev/null || echo "NEEDS_ROOT_OR_ABSENT"

echo "--- [7] worker_uid_gid_caps"
for p in $(pgrep -x nginx 2>/dev/null); do
  echo "== pid $p"
  grep -E '^(Name|Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' /proc/$p/status 2>/dev/null || echo "NEEDS_ROOT"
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
lsmod 2>/dev/null | grep -E '^(algif_aead|algif_skcipher|espintcp|tls|sctp|esp4|esp6)[[:space:]]' || echo "no matching modules"
ls -la /lib/modules/$(uname -r)/kernel/crypto/algif_aead.ko* 2>&1
cat /proc/sys/kernel/kptr_restrict 2>/dev/null
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
grep -E 'CONFIG_CRYPTO_USER_API(_AEAD|_SKCIPHER)?=' /boot/config-$(uname -r) 2>/dev/null || echo "NEEDS_ROOT_OR_ABSENT"

echo "--- [10] sctp_state"
echo -n "sctp_module="; grep -E '^sctp ' /proc/modules 2>/dev/null || echo NOT_LOADED
lsmod 2>/dev/null | grep -E '^sctp[[:space:]]' || echo "lsmod: no sctp"
ls -la /sys/module/sctp 2>&1 | head -5
ls -la /proc/net/sctp 2>&1
echo "(sctp_eps)"; cat /proc/net/sctp/eps 2>&1
echo "(sctp_assocs)"; cat /proc/net/sctp/assocs 2>&1
echo "(sctp_remaddr)"; cat /proc/net/sctp/remaddr 2>&1
echo "(sctp protocols)"; grep -i sctp /proc/net/protocols 2>/dev/null || echo "no sctp in /proc/net/protocols"
echo "(ss sctp)"; (ss -A sctp -a -n 2>&1 || echo "ss not available") | head -40
echo "(sysctl net.sctp)"; sysctl -a 2>/dev/null | grep -E '^net\.sctp\.' || echo "no net.sctp sysctls"
cat /proc/sys/net/sctp/addip_enable 2>&1
cat /proc/sys/net/sctp/auth_enable 2>&1

echo "--- [11] firewall_proto132"
echo "NEEDS_ROOT (iptables -S / ip6tables -S / nft list ruleset / firewall-cmd require root)"
echo -n "firewalld_active="; systemctl is-active firewalld 2>&1
echo "(config files readable by non-root)"; grep -rniE 'sctp|protocol[^a-z0-9]*132' /etc/sysconfig/iptables /etc/sysconfig/ip6tables /etc/firewalld 2>/dev/null | head -30 || echo "none or permission denied"

echo "--- [12] worker_net_caps"
for p in $(pgrep -x nginx 2>/dev/null); do
  ce=$(awk '/^CapEff:/{print $2}' /proc/$p/status 2>/dev/null)
  cb=$(awk '/^CapBnd:/{print $2}' /proc/$p/status 2>/dev/null)
  if [ -n "$ce" ]; then
    echo "pid=$p cap_eff=$ce cap_bnd=$cb cap_net_raw_eff=$(( (16#$ce >> 13) & 1 )) cap_net_raw_bnd=$(( (16#$cb >> 13) & 1 ))"
  else
    echo "pid=$p cap_status=UNREADABLE"
  fi
done
mp=$(pgrep -o -x nginx 2>/dev/null)
if [ -n "${mp:-}" ]; then
  echo "master_pid=$mp"
  echo -n "getcap_sbin_nginx="; getcap /usr/sbin/nginx 2>&1; echo
  echo -n "getpcaps_master="; getpcaps "$mp" 2>&1 | head -2; echo
fi
echo "(selinux booleans packet/sctp)"; getsebool -a 2>/dev/null | grep -iE 'packet|sctp|net_raw|netlink' || echo "none or NEEDS_ROOT"
echo "(sesearch)"; echo "NEEDS_ROOT_OR_SETOOLS (policy file not readable by ordinary user)"
echo "(proc net packet)"; cat /proc/net/packet 2>&1 | head -20
echo "(sysctl raw/ping)"; sysctl net.ipv4.ping_group_range net.ipv4.icmp_echo_ignore_all 2>&1

echo "--- [13] userns_limits"
sysctl user.max_user_namespaces 2>&1
cat /proc/sys/user/max_user_namespaces 2>&1
cat /proc/sys/user/max_*namespace* 2>&1
sysctl kernel.unprivileged_userns_clone 2>&1
cat /proc/sys/kernel/unprivileged_userns_clone 2>&1
sysctl user.max_pid_namespaces user.max_net_namespaces user.max_mnt_namespaces user.max_uts_namespaces user.max_ipc_namespaces 2>&1
sysctl kernel.unprivileged_bpf_disabled kernel.dmesg_restrict kernel.kptr_restrict kernel.perf_event_paranoid kernel.yama.ptrace_scope 2>&1
grep -rn 'max_user_namespaces' /etc/sysctl.conf /etc/sysctl.d 2>/dev/null || echo "no sysctl.conf override"

echo "--- [14] running_nginx_binary"
mp=$(pgrep -o -x nginx 2>/dev/null)
echo "master_pid=${mp:-NONE}"
echo -n "exe_link="; ls -l /proc/$mp/exe 2>&1
echo "NEEDS_ROOT_NOTE: readlink /proc/<root-pid>/exe may be denied for non-root; fall back to ps args and /usr/sbin/nginx"
echo -n "cmdline="; tr '\0' ' ' < /proc/$mp/cmdline 2>/dev/null || echo NEEDS_ROOT; echo
echo -n "usr_sbin_sha256="; sha256sum /usr/sbin/nginx 2>&1
echo -n "usr_sbin_md5="; md5sum /usr/sbin/nginx 2>&1
stat -c 'stat %n size=%s mtime=%y mode=%a owner=%U:%G' /usr/sbin/nginx 2>&1
echo -n "rpm_qf_usr_sbin="; rpm -qf /usr/sbin/nginx 2>&1
echo -n "rpm_qf_fields="; rpm -q --qf '%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}|%{BUILDHOST}|%{BUILDTIME}|%{VENDOR}|%{PACKAGER}\n' -qf /usr/sbin/nginx 2>&1
echo "(rpm -V nginx)"; rpm -V nginx 2>&1 | head -20
echo -n "rpm_nginx="; rpm -q nginx 2>&1
echo -n "rpm_nginx_fields="; rpm -q --qf '%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}|%{BUILDHOST}|%{BUILDTIME}|%{VENDOR}|%{PACKAGER}\n' nginx 2>&1
echo "(nginx changelog head)"; rpm -q --changelog nginx 2>/dev/null | head -40
echo -n "nginx_changelog_cve123633="; rpm -q --changelog nginx 2>/dev/null | grep -c -i 'CVE-2026-123633'
echo -n "nginx_changelog_cve42945="; rpm -q --changelog nginx 2>/dev/null | grep -c -i 'CVE-2026-42945'
echo -n "nginx_changelog_cve9256="; rpm -q --changelog nginx 2>/dev/null | grep -c -i 'CVE-2026-9256'
echo "(running exe -V via /usr/sbin/nginx)"; /usr/sbin/nginx -V 2>&1 | head -20
echo "(running exe -v)"; /usr/sbin/nginx -v 2>&1
echo -n "which_nginx="; which nginx 2>&1

echo "--- [15] nginx_effective_config"
echo -n "nginx_T_lines="; nginx -T 2>&1 | wc -l
echo "(nginx -T filtered: listen/server_name/location/proxy_pass/include/ssl)"; nginx -T 2>&1 | grep -nE '^\s*(listen|server_name|location|proxy_pass|proxy_set_header|include|ssl_|root|alias|upstream|server[[:space:]])' | head -160
echo "(api location/proxy lines)"; nginx -T 2>&1 | grep -nE 'location[^{]*api|proxy_pass' | head -60
echo "(include files)"; ls -la /etc/nginx/conf.d /etc/nginx/sites-enabled /etc/nginx/nginx.conf 2>&1

echo "=== PHASE32B_SNAPSHOT_END $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
