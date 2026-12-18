#!/bin/bash
# Stage II-C: nginx.org EL7 RPM default install surface audit from the nginx worker perspective (c7rpm)
# Read-only except starting/stopping a test nginx with default RPM paths on 127.0.0.1:19324
# to observe runtime ownership (cache temp dirs, logs, pid).
set -u
echo "=== 0. packages / build ==="
cat /etc/centos-release 2>/dev/null
rpm -q nginx glibc logrotate 2>&1
/usr/sbin/nginx -V 2>&1 | tr ' ' '\n' | sed -n '1,90p'
echo "=== 1. rpm file list (key paths) ==="
rpm -ql nginx | grep -E "^/(etc|usr/sbin|usr/lib/systemd|var|usr/lib64/nginx|usr/share/nginx)" | sort
echo "=== 2. permissions (static, before start) ==="
ls -ld /etc/nginx /etc/nginx/conf.d /usr/share/nginx /usr/share/nginx/html /var/log/nginx /var/cache/nginx /run /var/run 2>&1
ls -la /etc/logrotate.d/nginx /usr/lib/systemd/system/nginx.service /usr/sbin/nginx /etc/nginx/nginx.conf 2>&1
echo "=== 3. logrotate config (nginx.org RPM) ==="
cat /etc/logrotate.d/nginx 2>&1
echo "=== 4. systemd unit ==="
cat /usr/lib/systemd/system/nginx.service 2>&1
echo "=== 5. logrotate daily job + global conf ==="
cat /etc/cron.daily/logrotate 2>&1
grep -v '^#' /etc/logrotate.conf 2>/dev/null | grep -v '^$' | head -20
echo "=== 6. start nginx with default RPM paths (listen 127.0.0.1:19324) ==="
cat > /tmp/nd_test.conf <<'EOF'
user nginx;
worker_processes 1;
error_log /var/log/nginx/error.log notice;
pid /run/nginx.pid;
events { worker_connections 64; }
http {
  client_body_temp_path /var/cache/nginx/client_temp;
  proxy_temp_path /var/cache/nginx/proxy_temp;
  fastcgi_temp_path /var/cache/nginx/fastcgi_temp;
  uwsgi_temp_path /var/cache/nginx/uwsgi_temp;
  scgi_temp_path /var/cache/nginx/scgi_temp;
  access_log /var/log/nginx/access.log;
  server { listen 127.0.0.1:19324; return 200 "ok\n"; }
}
EOF
pkill -x nginx 2>/dev/null; sleep 0.5
/usr/sbin/nginx -c /tmp/nd_test.conf; sleep 0.7
echo "--- runtime perms created by master (root) ---"
find /var/cache/nginx -printf '%m %u:%g %p\n' 2>/dev/null | sort
ls -la /var/log/nginx /run/nginx.pid 2>&1
ps -eo pid,user,args | grep 'nginx:' | grep -v grep
echo "=== 7. nginx user access tests (default surface) ==="
for p in /var/log/nginx /var/log/nginx/access.log /var/log/nginx/error.log /var/cache/nginx /var/cache/nginx/client_temp /run /run/nginx.pid /etc/nginx /etc/nginx/nginx.conf /etc/nginx/conf.d /etc/nginx/conf.d/default.conf /etc/logrotate.d/nginx /usr/lib/systemd/system/nginx.service /usr/sbin/nginx /usr/share/nginx/html; do
  runuser -u nginx -- sh -c "if [ -e '$p' ]; then r=no; w=no; [ -r '$p' ] && r=yes; [ -w '$p' ] && w=yes; echo '$p exists read='\$r' write='\$w; else echo '$p absent'; fi"
done
echo "--- nginx can create new file in /var/log/nginx? ---"
runuser -u nginx -- sh -c 'touch /var/log/nginx/zz_probe 2>&1 && echo CREATED || echo denied'
echo "--- nginx can create new file in /var/cache/nginx/client_temp? ---"
runuser -u nginx -- sh -c 'touch /var/cache/nginx/client_temp/zz_probe 2>&1 && echo CREATED && rm -f /var/cache/nginx/client_temp/zz_probe || echo denied'
echo "--- nginx can create file in /run? ---"
runuser -u nginx -- sh -c 'touch /run/zz_probe 2>&1 && echo CREATED || echo denied'
echo "=== 8. nginx-owned paths (after start) ==="
find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /tmp \) -prune -o \( -user nginx -o -group nginx \) -printf '%m %u:%g %p\n' 2>/dev/null | sort
echo "=== 9. stop test instance ==="
pkill -x nginx 2>/dev/null; sleep 0.4
echo "=== done ==="
