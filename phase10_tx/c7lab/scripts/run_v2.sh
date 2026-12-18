#!/bin/bash
cd /root/phase10_tx/c7lab
docker exec c7nginx bash -c 'pkill -x nginx 2>/dev/null; sleep 0.8; cd /lab/nginx-1.20.1; (setsid nohup ./objs/nginx -c /lab/nginx_src.conf > /tmp/nginx_src.log 2>&1 < /dev/null &); sleep 1.2'
docker cp /root/phase10_tx/c7lab/bp3.gdb c7nginx:/lab/bp3.gdb
docker cp /root/phase10_tx/c7lab/scenario_v2.py c7nginx:/lab/scenario_v2.py
docker exec c7nginx bash -c 'rm -f /lab/gdb_v2.log; MP=$(cat /tmp/nginx_src.pid); W=$(ps -eo pid,ppid | awk -v m=$MP "\$2==m {print \$1}" | head -1); echo "master=$MP worker=$W"; setsid nohup gdb -q -batch -x /lab/bp3.gdb -p $W > /lab/gdb_v2.log 2>&1 < /dev/null & sleep 3; echo gdb_started'
MODE=${MODE:-complete} CLOSE_V=${CLOSE_V:-0} HOLD=${HOLD:-2} LAB_PORT=19323 DUMP_OUT=/root/phase10_tx/c7lab/heapdump_v2.bin python3 scenario_v2.py
sleep 1
echo "===== GDB ====="
grep -E "^(RH|LIMIT|SCRIPT)" /root/phase10_tx/c7lab/gdb_v2.log | tail -40
cp /root/phase10_tx/c7lab/gdb_v2.log /root/phase10_tx/c7lab/evidence/gdb_v2.log 2>/dev/null
