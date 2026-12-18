#!/bin/bash
# vm310_probe.sh — runs INSIDE the CentOS 7.9 kernel-3.10 VM as root.
# Collects the stock default security surface (sysctls, kernel config, services,
# permissions, non-root capability probes) for PH10-VM310-01.
echo "=== vm310_probe begin $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "--- [1] identity"
uname -a
cat /etc/centos-release 2>/dev/null
rpm -q kernel glibc openssl systemd 2>/dev/null
cat /proc/cmdline
uptime

echo "--- [2] sysctl of interest (live values; <ABSENT> = knob not in this kernel)"
for k in \
  kernel.kptr_restrict kernel.dmesg_restrict kernel.perf_event_paranoid \
  kernel.unprivileged_bpf_disabled kernel.yama.ptrace_scope kernel.randomize_va_space \
  kernel.core_pattern kernel.modules_disabled kernel.kexec_load_disabled \
  kernel.unprivileged_userns_clone kernel.pid_max vm.mmap_min_addr \
  kernel.panic_on_oops kernel.sysrq kernel.perf_event_max_sample_rate \
  fs.suid_dumpable fs.protected_hardlinks fs.protected_symlinks fs.protected_fifos fs.protected_regular \
  user.max_user_namespaces user.max_pid_namespaces user.max_net_namespaces \
  net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv4.conf.all.accept_redirects \
  net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_redirects ; do
  p=/proc/sys/$(echo "$k" | tr . /)
  if [ -e "$p" ]; then printf "%-42s = %s\n" "$k" "$(cat "$p" 2>&1)"; else printf "%-42s = <ABSENT>\n" "$k"; fi
done

echo "--- [2b] full sysctl -a snapshot"
sysctl -a 2>/dev/null | sort

echo "--- [2c] sysctl config files shipped by default"
ls -la /etc/sysctl.conf /etc/sysctl.d /usr/lib/sysctl.d 2>&1
for f in /etc/sysctl.conf /etc/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf; do
  [ -f "$f" ] || continue
  echo "## $f"
  grep -vE '^\s*(#|$)' "$f"
done

echo "--- [3] kernel config flags (/boot/config-$(uname -r))"
CF=/boot/config-$(uname -r)
if [ -f "$CF" ]; then
  grep -E '^(CONFIG_(USER_NS|SECURITY_YAMA|BPF_SYSCALL|PERF_EVENTS|HARDENED_USERCOPY|SLAB_FREELIST_RANDOM|SLUB|STACKPROTECTOR|CC_STACKPROTECTOR|CC_STACKPROTECTOR_STRONG|RANDOMIZE_BASE|X86_SMAP|X86_SMEP|PAGE_TABLE_ISOLATION|RETPOLINE|FORTIFY_SOURCE|STRICT_DEVMEM|DEVMEM|PROC_KCORE|KALLSYMS|KALLSYMS_ALL|KEXEC|MODULE_SIG|MODULE_SIG_FORCE|SECCOMP|SECCOMP_FILTER|AUDIT|SELINUX|LSM|DEFAULT_SECURITY|SECURITY_SELINUX|STATIC_USERMODEHELPER|IKCONFIG|DEBUG_WX|STRICT_KERNEL_RWX|STRICT_MODULE_RWX|VMAP_STACK|LEGACY_VSYSCALL_EMULATE|COMPAT_BRK|DEFAULT_MMAP_MIN_ADDR))=|^# CONFIG_(USER_NS|SECURITY_YAMA|BPF_SYSCALL|HARDENED_USERCOPY|SLAB_FREELIST_RANDOM|X86_SMAP|X86_SMEP|PAGE_TABLE_ISOLATION|RETPOLINE|SECCOMP|SECCOMP_FILTER|MODULE_SIG|MODULE_SIG_FORCE|STRICT_DEVMEM|PROC_KCORE|KALLSYMS_ALL|DEBUG_WX|VMAP_STACK|STRICT_KERNEL_RWX|STRICT_MODULE_RWX) is not set' "$CF"
else
  echo "no $CF"
fi

echo "--- [4] default services / sockets / processes"
systemctl list-unit-files --state=enabled --no-pager 2>&1
echo "## running services"
systemctl list-units --type=service --state=running --no-pager 2>&1
echo "## listening sockets"
ss -lntup 2>&1
echo "## processes"
ps -eo user,pid,ppid,args 2>&1

echo "--- [5] installed package summary"
rpm -qa | wc -l
rpm -qa | sort | grep -Ei '^(polkit|sudo|openssh|openssl|glibc|kernel|systemd|cronie|logrotate|firewalld|selinux|tuned|irqbalance|postfix|NetworkManager|rsyslog|dracut|util-linux|libcap|pam|bash|coreutils|shadow-utils|libuser|dbus|kexec-tools|microcode|authconfig|audit)' 2>&1

echo "--- [6] accounts / auth files / subuid"
ls -la /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/subuid /etc/subgid /etc/ld.so.preload /etc/ld.so.conf /etc/ld.so.conf.d 2>&1
echo "## /etc/subuid"; cat /etc/subuid 2>&1
echo "## /etc/subgid"; cat /etc/subgid 2>&1
echo "## passwd tail"; tail -8 /etc/passwd
echo "## sudo -l -U labuser"; sudo -l -U labuser 2>&1 | tail -8
echo "## getent group wheel"; getent group wheel
echo "## sudo/polkit binaries"; ls -la /usr/bin/sudo /usr/lib/polkit-1/polkitd /usr/libexec/polkit-1/polkit-agent-helper-1 /usr/bin/pkexec 2>&1

echo "--- [7] filesystem permissions"
echo "## suid/sgid files (xdev)"
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -printf '%m %u:%g %p\n' 2>/dev/null | sort -k3
echo "## world-writable non-symlink files/dirs (xdev, excluding /tmp /var/tmp /dev /proc /sys /run)"
find / -xdev \( -path /tmp -o -path /var/tmp -o -path /dev -o -path /proc -o -path /sys -o -path /run -o -path /var/cache -o -path /var/lib -o -path /usr/lib -o -path /usr/share \) -prune -o -type f -perm -0002 -print 2>/dev/null | head -40
find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /tmp -o -path /var/tmp \) -prune -o -type d -perm -0002 -print 2>/dev/null | head -40
echo "## mounts"; mount | grep -vE '^(proc|sysfs|devpts|tmpfs|cgroup|pstore|securityfs|debugfs|hugetlbfs|mqueue|configfs|fusectl|binfmt_misc)' 
echo "## df"; df -hT

echo "--- [8] SELinux / firewalld"
getenforce 2>&1; sestatus 2>&1 | head -12
firewall-cmd --state 2>&1; firewall-cmd --list-all 2>&1 | head -20

echo "--- [9] non-root probes (user labuser, uid $(id -u labuser))"
echo "## labuser id"; id labuser
echo "## /proc/self/status (root)"; grep -E '^(Uid|Gid|Cap|NoNewPrivs|Seccomp)' /proc/self/status
echo "## /proc/1/status caps"; grep -E '^(Name|Uid|Cap)' /proc/1/status
echo "## su -s /bin/sh labuser -c probes"
runuser -u labuser -- sh -c '
echo "## id: $(id)"
echo "## status:"; grep -E "^(Uid|Gid|Cap|NoNewPrivs|Seccomp)" /proc/self/status
echo "## dmesg:"; dmesg 2>&1 | tail -2
echo "## kallsyms:"; head -3 /proc/kallsyms 2>&1
echo "## kcore:"; head -c 4 /proc/kcore 2>&1 | od -An -tx1 | head -1; ls -la /proc/kcore 2>&1
echo "## /dev/mem:"; ls -la /dev/mem /dev/kmem /dev/port 2>&1; head -c 1 /dev/mem 2>&1 | od -An -tx1 | head -1
echo "## sysrq:"; echo x > /proc/sysrq-trigger 2>&1 || true
echo "## unshare -Ur:"; unshare -Ur id 2>&1
echo "## unshare -U true:"; unshare -U true 2>&1; echo rc=$?
echo "## unshare -m true:"; unshare -m true 2>&1; echo rc=$?
echo "## unshare -n true:"; unshare -n true 2>&1; echo rc=$?
echo "## cat /proc/sys/user/max_user_namespaces:"; cat /proc/sys/user/max_user_namespaces 2>&1
echo "## cat /proc/sys/kernel/unprivileged_userns_clone:"; cat /proc/sys/kernel/unprivileged_userns_clone 2>&1
echo "## read /etc/shadow:"; head -1 /etc/shadow 2>&1
echo "## write /etc/ld.so.preload:"; echo /tmp/x.so > /etc/ld.so.preload 2>&1
echo "## /proc/sys write:"; echo 1 > /proc/sys/kernel/kptr_restrict 2>&1
echo "## ptrace of pid 1:"; python3 -c "print(1)" 2>&1 || true
'

echo "--- [10] tail of dmesg"
dmesg | tail -15

echo "=== vm310_probe end ==="
