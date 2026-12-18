#!/bin/bash
cd /root/phase10_tx/c7lab
mkdir -p /root/phase10_tx/c7lab/evidence
docker exec c7nginx bash -c 'rm -f /tmp/rce_proof; pkill -x nginx 2>/dev/null; sleep 0.8; cd /lab/nginx-1.20.1; (setsid nohup ./objs/nginx -c /lab/nginx_src.conf > /tmp/nginx_src.log 2>&1 < /dev/null &); sleep 1.2'
docker cp /root/phase10_tx/c7lab/bp5.gdb c7nginx:/lab/bp5.gdb
docker cp /root/phase10_tx/c7lab/scenario_v5.py c7nginx:/lab/scenario_v5.py
docker exec c7nginx bash -c 'rm -f /lab/gdb_v5.log; MP=$(cat /tmp/nginx_src.pid); W=$(ps -eo pid,ppid | awk -v m=$MP "\$2==m {print \$1}" | head -1); echo "master=$MP worker=$W"; setsid nohup gdb -q -batch -x /lab/bp5.gdb -p $W > /lab/gdb_v5.log 2>&1 < /dev/null & sleep 3; echo gdb_started'
MODE=${MODE:-complete} CLOSE_V=${CLOSE_V:-0} HOLD=${HOLD:-2} SNAP=${SNAP:-0} LAB_PORT=19323 DUMP_OUT=/root/phase10_tx/c7lab/heapdump_v5.bin python3 scenario_v5.py
sleep 1
echo "===== GDB ====="
grep -E "^(RH|SCRIPT)" /root/phase10_tx/c7lab/gdb_v5.log | tail -25
cp /root/phase10_tx/c7lab/gdb_v5.log /root/phase10_tx/c7lab/evidence/gdb_v5.log 2>/dev/null
