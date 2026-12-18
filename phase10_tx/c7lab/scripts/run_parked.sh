#!/bin/bash
cd /root/phase10_tx/c7lab
docker exec c7nginx bash -c 'pkill -x nginx 2>/dev/null; sleep 0.8; cd /lab/nginx-1.20.1; (setsid nohup ./objs/nginx -c /lab/nginx_src.conf > /tmp/nginx_src.log 2>&1 < /dev/null &); sleep 1.2'
MODE=parked HOLD=2 LAB_PORT=19323 DUMP_OUT=/root/phase10_tx/c7lab/heapdump_parked.bin python3 scenario_measure3.py
cp /root/phase10_tx/c7lab/heapdump_parked.bin /root/phase10_tx/c7lab/heapdump_parked.bin.json /root/phase10_tx/c7lab/evidence/ 2>/dev/null
