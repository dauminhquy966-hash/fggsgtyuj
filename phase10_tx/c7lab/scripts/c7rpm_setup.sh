#!/bin/bash
# Setup of c7rpm lab container: CentOS 7.9 + nginx.org EL7 RPM build nginx-1.20.1-1.el7.ngx
# Run on VPS 104.248.156.75 as root (docker available). Local lab only; no target traffic.
set -e
cd /root/phase10_tx/c7lab
# 1) package: nginx.org EL7 x86_64 RPM (808,876 B) ; deps satisfied by centos:7 base (openssl-libs 1.0.2k, pcre, zlib, glibc 2.17-317)
[ -f nginx-1.20.1-1.el7.ngx.x86_64.rpm ] || curl -sO https://nginx.org/packages/centos/7/x86_64/RPMS/nginx-1.20.1-1.el7.ngx.x86_64.rpm
# 2) container (host network so 127.0.0.1:19323 is reachable from the host scenario script)
docker rm -f c7rpm >/dev/null 2>&1 || true
docker run -d --name c7rpm --network host centos:7 sleep infinity
# 3) install (rpm -ivh --nodeps: 'openssl' meta-package absent in centos:7 minimal, libssl/libcrypto.so.10 present via openssl-libs)
docker cp nginx-1.20.1-1.el7.ngx.x86_64.rpm c7rpm:/tmp/
docker exec c7rpm rpm -ivh --nodeps /tmp/nginx-1.20.1-1.el7.ngx.x86_64.rpm
# 4) lab config (same trigger shape as c7nginx source-build lab)
docker exec c7rpm mkdir -p /lab
docker cp nginx_src.conf c7rpm:/lab/nginx_src.conf
docker exec c7rpm sh -c 'mkdir -p /tmp/cb /tmp/p /tmp/f /tmp/u /tmp/sc && chmod 777 /tmp/cb /tmp/p /tmp/f /tmp/u /tmp/sc'
# 5) scenario script with container name substituted (c7nginx -> c7rpm)
sed 's/c7nginx/c7rpm/g' scenario_v5.py > scenario_v5r.py
# 6) start / stop (run_v5r.sh restarts nginx on each run)
#    docker exec c7rpm sh -c 'pkill -x nginx; sleep 0.8; cd /lab; (setsid nohup /usr/sbin/nginx -c /lab/nginx_src.conf > /tmp/nginx_src.log 2>&1 < /dev/null &); sleep 1.2'
