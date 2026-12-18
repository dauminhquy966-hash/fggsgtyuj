#!/bin/bash
# collect_bbr_runtime_snapshot.sh — read-only runtime snapshot collector (phase39a)
# For the authorizer to run on the bbr host (yjkftzczczc.yjkft.bbroot.com / 206.187.201.175).
# STRICTLY READ-ONLY: no installs, no writes to the system, no restarts, no network access.
# Writes nothing except to stdout. Run as root so /proc/<pid> fields are readable:
#   sudo bash collect_bbr_runtime_snapshot.sh > bbr_runtime_snapshot_$(date +%Y%m%d_%H%M%S).txt 2>&1
# It does NOT read user data, chat content, credentials or environment variables other than the whitelist below.

sec() { printf '\n===== %s =====\n' "$1"; }
run() { printf '\n$ %s\n' "$*"; timeout 15 "$@" 2>&1; }

sec "0. META"
date -Is 2>/dev/null; id; hostname 2>/dev/null
echo "script_version=phase39a-20261219"

sec "A. HOST / KERNEL / PACKAGES"
run uname -a
run cat /etc/os-release
run cat /proc/version
run cat /proc/cmdline
run dpkg-query -W -f='${Package} ${Version} ${Status}\n' 'linux-image*' 'linux-6.1*' 2>/dev/null
echo; echo '$ dpkg -s linux-image-$(uname -r) | grep Version/Status'
dpkg -s "linux-image-$(uname -r)" 2>/dev/null | grep -E '^(Package|Version|Status):'
echo; echo '$ changelog grep (CVE-2026-145930 / CVE-2026-64564 / ASCONF / copy cursor)'
zcat "/usr/share/doc/linux-image-$(uname -r)/changelog.Debian.gz" 2>/dev/null | grep -iE "ASCONF's own transport|copy cursor|CVE-2026-64564|CVE-2026-145930" | head -10
echo; echo '$ /boot/config-$(uname -r) CONFIG_TLS / CONFIG_IP_SCTP / CONFIG_USER_NS / CONFIG_NF_TABLES'
grep -E '^CONFIG_(TLS|IP_SCTP|USER_NS|NF_TABLES)=' "/boot/config-$(uname -r)" 2>/dev/null
echo; echo '$ lsmod | grep -E "^(tls|sctp)"'
lsmod 2>/dev/null | grep -E '^(tls|sctp)\b'
run modinfo tls sctp
echo; echo '$ modprobe blacklist/install for tls/sctp'
grep -rE '^(blacklist|install)[[:space:]]+(tls|sctp)' /etc/modprobe.d/ /etc/modprobe.conf 2>/dev/null
echo; echo '$ sysctls'
sysctl kernel.unprivileged_userns_clone user.max_user_namespaces kernel.unprivileged_bpf_disabled kernel.unprivileged_userns_apparmor_policy 2>/dev/null
echo; echo '$ apparmor'
cat /sys/module/apparmor/parameters/enabled 2>/dev/null; aa-status 2>/dev/null | head -6

sec "B. NODE PROCESS LOCATION"
NODE_PID=""
if command -v ss >/dev/null 2>&1; then
  NODE_PID=$(ss -ltnp 2>/dev/null | grep '127\.0\.0\.1:3000' | sed -n 's/.*pid=\([0-9][0-9]*\).*/\1/p' | head -1)
fi
[ -z "$NODE_PID" ] && NODE_PID=$(pgrep -x node 2>/dev/null | head -1)
[ -z "$NODE_PID" ] && NODE_PID=$(pgrep -f 'node .*\.js' 2>/dev/null | head -1)
echo "NODE_PID=$NODE_PID"
run ss -ltnp
if [ -n "$NODE_PID" ] && [ -d "/proc/$NODE_PID" ]; then
  NODE_EXE=$(readlink -f "/proc/$NODE_PID/exe" 2>/dev/null)
  echo "NODE_EXE=$NODE_EXE"
  run ps -o pid,ppid,user,uid,gid,lstart,args -p "$NODE_PID"
  echo; echo '$ /proc/<pid>/status (selected)'
  grep -E '^(Name|Pid|PPid|Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp|Seccomp_filters|Threads):' "/proc/$NODE_PID/status" 2>/dev/null
  echo; echo '$ /proc/<pid>/cgroup'; cat "/proc/$NODE_PID/cgroup" 2>/dev/null
  echo; echo '$ /proc/<pid>/uid_map'; cat "/proc/$NODE_PID/uid_map" 2>/dev/null
  echo; echo '$ namespace links'; for n in mnt pid net user ipc uts; do printf '%s -> %s\n' "$n" "$(readlink "/proc/$NODE_PID/ns/$n" 2>/dev/null)"; done
  echo; echo '$ mountinfo (overlay/docker/containerd lines)'; grep -E 'overlay|docker|containerd' "/proc/$NODE_PID/mountinfo" 2>/dev/null | head -8
  echo; echo '$ env whitelist (UV_THREADPOOL_SIZE / NODE_* / PORT)'; tr '\0' '\n' < "/proc/$NODE_PID/environ" 2>/dev/null | grep -E '^(UV_THREADPOOL_SIZE|NODE_ENV|NODE_OPTIONS|PORT|HOST)=' 
  echo; echo '$ fd count'; ls "/proc/$NODE_PID/fd" 2>/dev/null | wc -l
  echo; echo '$ systemd unit'; systemctl status "$NODE_PID" --no-pager 2>/dev/null | head -12
  UNIT=$(systemctl status "$NODE_PID" --no-pager 2>/dev/null | awk '/Loaded:/ {print $3}' | tr -d ';')
  [ -n "$UNIT" ] && { echo "\$ systemctl cat $UNIT (filtered)"; systemctl cat "$UNIT" 2>/dev/null | grep -E '^(User|Group|ExecStart|ExecStartPre|Restart|RestartSec|Environment|WorkingDirectory|KillMode)='; }
else
  echo "WARN: node pid not found; skipping per-process fields"
fi

sec "C. NODE BINARY / RUNTIME"
if [ -n "$NODE_EXE" ] && [ -x "$NODE_EXE" ]; then
  echo '$ node -v'; timeout 10 "$NODE_EXE" -v 2>&1
  echo '$ runtime constants probe'
  timeout 10 "$NODE_EXE" -p "JSON.stringify({node:process.versions.node,brotli:process.versions.brotli,zlib:process.versions.zlib,v8:process.versions.v8,arch:process.arch,platform:process.platform,execPath:process.execPath,block_switch:(require('zlib').constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH===undefined?'ABSENT':require('zlib').constants.BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH),v8_pointer_compression:process.config.variables.v8_enable_pointer_compression})" 2>&1
  echo; echo '$ readelf -h (Type/Machine)'; readelf -h "$NODE_EXE" 2>/dev/null | grep -E 'Class:|Machine:|Type:'
  if ! command -v readelf >/dev/null 2>&1; then
    python3 - "$NODE_EXE" <<'PY' 2>&1
import struct,sys
h=open(sys.argv[1],'rb').read(20)
print("elf_type=%s" % {2:"ET_EXEC",3:"ET_DYN"}.get(struct.unpack("<H",h[16:18])[0],"other"))
PY
  fi
  echo; echo '$ readelf -d | grep NEEDED (brotli?)'; readelf -d "$NODE_EXE" 2>/dev/null | grep -E 'NEEDED|FLAGS_1' | head -15
  echo; echo '$ ldd (head)'; ldd "$NODE_EXE" 2>&1 | head -15
  echo; echo '$ dpkg -S (is node apt-packaged?)'; dpkg -S "$NODE_EXE" 2>&1 | head -3
  echo; echo '$ binary size / sha256'; ls -l "$NODE_EXE" 2>/dev/null; sha256sum "$NODE_EXE" 2>/dev/null
  echo; echo '$ brotli string probe'; grep -c 'FORMAT_BLOCK_SWITCH' "$NODE_EXE" 2>/dev/null
else
  echo "WARN: node binary not resolvable"
fi

sec "D. CONTAINER / HOST BOUNDARY"
run docker ps -a --no-trunc
run ls -l /var/run/docker.sock
if [ -n "$NODE_PID" ] && [ -d "/proc/$NODE_PID" ]; then
  CID=$(grep -oE '[0-9a-f]{64}' "/proc/$NODE_PID/cgroup" 2>/dev/null | head -1)
  echo "CONTAINER_ID_HINT=$CID"
  if [ -n "$CID" ] && command -v docker >/dev/null 2>&1; then
    echo '$ docker inspect (identity/restart/caps)'
    timeout 15 docker inspect "$CID" --format '{{.Config.User}} | privileged={{.HostConfig.Privileged}} | capadd={{json .HostConfig.CapAdd}} | binds={{json .HostConfig.Binds}} | restart={{.HostConfig.RestartPolicy.Name}} | network={{.HostConfig.NetworkMode}} | pid={{.HostConfig.PidMode}}' 2>&1
  fi
fi
echo; echo '$ ps tree (node/nginx/docker)'; ps -eo pid,ppid,user,args 2>/dev/null | grep -E 'node|nginx|docker' | grep -v grep | head -15

sec "E. OPTIONAL (only if you choose to share; no secrets)"
APP_DIR=$(dirname "$NODE_EXE" 2>/dev/null)
echo "APP_DIR_HINT=$APP_DIR"
echo '$ find package.json / lockfile near app dir (paths only)'
timeout 10 find "$APP_DIR/.." -maxdepth 3 \( -name 'package.json' -o -name 'package-lock.json' -o -name 'yarn.lock' -o -name 'pnpm-lock.yaml' \) 2>/dev/null | head -10
echo '$ node-fetch version lines in package.json/lockfile (if present)'
for f in $(timeout 10 find "$APP_DIR/.." -maxdepth 3 \( -name 'package.json' -o -name 'package-lock.json' \) 2>/dev/null | head -4); do echo "--- $f"; grep -m3 -nE '"node-fetch"|"version": *"2\.6\.' "$f" 2>/dev/null | head -5; done

echo; echo "===== END ====="
