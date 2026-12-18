#!/bin/bash
# vm310_selinux_probe3.sh — run INSIDE the CentOS 7.9 VM as root.
# Decisive test: default httpd_tmp_exec=off blocks httpd_t from executing worker-created /tmp files.
# Toggle the boolean ON (runtime only, no -P), re-run the uid-997/httpd_t worker emulation, then restore OFF.
echo "=== vm310_selinux_probe3 begin $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
echo "--- boolean state"
getsebool httpd_tmp_exec
echo "--- rules tied to httpd_tmp_exec"
sesearch -A -b httpd_tmp_exec 2>&1 | head -12
echo "--- httpd_t execute on other writable-by-worker types"
for t in httpd_cache_t httpd_log_t httpd_var_run_t; do echo "## $t"; sesearch -A -s httpd_t -t $t -c file -p execute 2>&1 | head -4; done

echo "--- [E1c] enable httpd_tmp_exec (runtime only)"
setsebool httpd_tmp_exec on
getsebool httpd_tmp_exec

systemctl stop nginx 2>&1
cp -a /usr/sbin/nginx /usr/sbin/nginx.real
cp -f /tmp/pk_httpd/fake_nginx /usr/sbin/nginx
chcon -t httpd_exec_t /usr/sbin/nginx
rm -f /tmp/pk_httpd/root_proof.txt
timeout 20 systemctl start nginx 2>&1 | head -4
sleep 2
echo "## proof file:"
ls -la /tmp/pk_httpd/root_proof.txt 2>&1
cat /tmp/pk_httpd/root_proof.txt 2>&1 | head -3
echo "## latest AVC:"
grep -a avc: /var/log/audit/audit.log | tail -4 | cut -c1-320

echo "--- restore nginx + boolean OFF"
systemctl stop nginx 2>/dev/null
rm -f /usr/sbin/nginx
mv /usr/sbin/nginx.real /usr/sbin/nginx
restorecon -v /usr/sbin/nginx 2>&1
systemctl start nginx 2>&1 | head -3
sleep 1.5
systemctl is-active nginx
ps -eo user,pid,label,args | grep -E "nginx: " | grep -v grep | head -3
setsebool httpd_tmp_exec off
getsebool httpd_tmp_exec
echo "=== vm310_selinux_probe3 end ==="
