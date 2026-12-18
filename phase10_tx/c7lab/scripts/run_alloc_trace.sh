#!/bin/bash
cd /root/phase10_tx/c7lab
docker exec c7nginx bash -c 'pkill -x nginx 2>/dev/null; sleep 0.8; cd /lab/nginx-1.20.1; (setsid nohup ./objs/nginx -c /lab/nginx_src.conf > /tmp/nginx_src.log 2>&1 < /dev/null &); sleep 1.2'
docker cp /root/phase10_tx/c7lab/bp_alloc.gdb c7nginx:/lab/bp_alloc.gdb
docker exec c7nginx bash -c 'rm -f /lab/gdb_alloc.log; MP=$(cat /tmp/nginx_src.pid); W=$(ps -eo pid,ppid | awk -v m=$MP "\$2==m {print \$1}" | head -1); echo "master=$MP worker=$W"; setsid nohup gdb -q -batch -x /lab/bp_alloc.gdb -p $W > /lab/gdb_alloc.log 2>&1 < /dev/null & sleep 3; echo gdb_started'
HOLD=6 LAB_PORT=19323 MODE=benign_complete python3 scenario_measure2.py
sleep 1
echo "===== ALLOC TRACE ====="
grep -E "^(RH|PALLOC|PNALLOC|PCALLOC|SCRIPT)" /root/phase10_tx/c7lab/gdb_alloc.log
