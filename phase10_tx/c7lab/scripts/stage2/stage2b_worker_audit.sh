#!/bin/bash
# Stage II-B: worker->root local audit from the nginx worker perspective (c7nginx container)
# Read-only inventory + access checks. No system state is modified.
# Caveats: c7nginx shares the VPS host kernel (6.x) and runs in a Docker container
# (no systemd/cron/syslog), so kernel sysctls and init/daemon surface are NOT
# representative of the target CentOS 7 host (kernel 3.10). Package file surface
# (setuid, file caps, perms, /etc, /usr) IS representative of stock CentOS 7.9.
set -u
echo "=== 0. environment ==="
date -u
cat /etc/centos-release 2>/dev/null
uname -a
rpm -q glibc 2>&1
id nginx 2>&1
echo "=== 1. mounts (non-cgroup) ==="
mount | grep -v cgroup
echo "=== 2. file capabilities (getcap -r /) ==="
getcap -r / 2>/dev/null | sort
echo "=== 3. setuid/setgid files ==="
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -printf '%m %u:%g %p\n' 2>/dev/null | sort
echo "=== 4. nginx user context ==="
runuser -u nginx -- sh -c 'id; echo PATH=$PATH; grep -E "^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):" /proc/self/status'
echo "=== 5. nginx-owned paths (outside proc/sys/dev/run/tmp/lab) ==="
find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp -o -path /lab \) -prune -o \( -user nginx -o -group nginx \) -print 2>/dev/null | sort | head -120
echo "--- world-writable regular files (outside tmp) ---"
find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp \) -prune -o -type f -perm -0002 -print 2>/dev/null | sort | head -80
echo "--- world-writable dirs without sticky bit (outside tmp) ---"
find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp -o -path /var/tmp \) -prune -o -type d -perm -0002 ! -perm -1000 -print 2>/dev/null | sort | head -80
echo "=== 6. nginx access tests on sensitive paths ==="
for p in /etc/passwd /etc/shadow /etc/gshadow /etc/sudoers /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d /etc/cron.d /var/spool/cron /root /etc/ssh /etc/nginx /etc/subuid /etc/subgid /lab/nginx_src.conf /lab/nginx-1.20.1/objs/nginx /proc/1/mem /proc/kcore /proc/kallsyms /dev/mem; do
  runuser -u nginx -- sh -c "if [ -e '$p' ]; then r=no; w=no; [ -r '$p' ] && r=yes; [ -w '$p' ] && w=yes; echo '$p exists read='\$r' write='\$w; else echo '$p absent'; fi"
done
echo "=== 7. cron / timers / init ==="
ls -la /etc/cron* /var/spool/cron /var/spool/cron/crontabs /etc/crontab 2>&1 | head -30
echo "--- /etc/crontab ---"
cat /etc/crontab 2>/dev/null || echo absent
ls /etc/systemd/system 2>&1 | head -5
echo "=== 8. kernel sysctls (host kernel caveat) ==="
for k in kernel.unprivileged_userns_clone user.max_user_namespaces kernel.perf_event_paranoid kernel.unprivileged_bpf_disabled kernel.dmesg_restrict kernel.kptr_restrict kernel.yama.ptrace_scope fs.protected_symlinks fs.protected_hardlinks fs.protected_fifos fs.protected_regular; do
  printf '%s = ' "$k"; cat "/proc/sys/$(echo "$k" | tr . /)" 2>/dev/null || echo n/a
done
echo "--- /proc/kallsyms as nginx (first 2 lines) ---"
runuser -u nginx -- head -2 /proc/kallsyms 2>&1 | head -2
echo "--- /proc/sysrq-trigger writable by nginx? ---"
runuser -u nginx -- sh -c '[ -w /proc/sysrq-trigger ] && echo WRITABLE || echo not-writable'
echo "=== 9. installed packages ==="
rpm -q shadow-utils util-linux passwd pam dbus libcap 2>&1
echo "=== 10. container runtime surface ==="
ls -la /var/run/docker.sock /run/docker.sock 2>&1
ls -la /lab 2>&1 | head -12
grep -E "^(Name|Uid|Gid|CapEff|CapBnd|Seccomp|NoNewPrivs):" /proc/1/status
echo "=== 11. nginx lab config perms ==="
stat -c '%a %U:%G %n' /lab/nginx_src.conf /lab/nginx-1.20.1/objs/nginx 2>&1
echo "=== 12. setuid binaries importing iconv (recheck) ==="
for b in /usr/bin/chage /usr/bin/chfn /usr/bin/chsh /usr/bin/gpasswd /usr/bin/mount /usr/bin/newgrp /usr/bin/passwd /usr/bin/su /usr/bin/umount /usr/bin/write /usr/sbin/pam_timestamp_check /usr/sbin/unix_chkpwd /usr/bin/newuidmap /usr/bin/newgidmap; do
  if ldd "$b" 2>/dev/null | grep -q iconv; then echo "$b imports iconv"; fi
done
echo "=== 13. newuidmap/newgidmap capability helpers ==="
echo "--- /etc/subuid ---"; cat /etc/subuid 2>&1
echo "--- /etc/subgid ---"; cat /etc/subgid 2>&1
echo "--- newuidmap as nginx with pid 1 map request ---"
runuser -u nginx -- /usr/bin/newuidmap 1 0 0 1 2>&1 | head -3; echo "rc=$?"
echo "--- newgidmap as nginx ---"
runuser -u nginx -- /usr/bin/newgidmap 1 0 0 1 2>&1 | head -3; echo "rc=$?"
echo "=== done ==="
