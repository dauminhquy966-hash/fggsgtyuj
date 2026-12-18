#!/bin/bash
echo "== centos release"; cat /etc/centos-release 2>&1
echo "== package versions"; rpm -q glibc shadow-utils util-linux passwd pam dbus polkit sudo 2>&1
echo "== setuid/setgid files"; find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | sort
echo "== behavior probes as nobody"
run() { echo "--- $1"; timeout 3 su -s /bin/bash nobody -c "$2" 2>&1 | head -8; echo "rc=${PIPESTATUS[0]}"; }
run "mount tmpfs as nobody" "mkdir -p /tmp/mntx; /usr/bin/mount -t tmpfs tmpfs /tmp/mntx"
run "umount nonexistent as nobody" "/usr/bin/umount /tmp/nope_zz"
run "dbus-daemon-launch-helper as nobody" "/usr/libexec/dbus-1/dbus-daemon-launch-helper"
run "pam_timestamp_check -d root as nobody" "/usr/sbin/pam_timestamp_check -d root"
run "newgrp root as nobody" "/usr/bin/newgrp root </dev/null"
echo "== glibc CVE-2024-2961 changelog"; rpm -q --changelog glibc | grep -m2 -i "CVE-2024-2961"
