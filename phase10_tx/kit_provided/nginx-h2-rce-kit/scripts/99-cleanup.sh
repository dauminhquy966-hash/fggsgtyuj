#!/bin/bash
# 清理：容器 / 监听端 / exploit / streamer（保留 evidence 日志）
set -uo pipefail
KIT=$(cd "$(dirname "$0")/.." && pwd)

echo "[*] 停止监听与利用进程"
pkill -f "[n]ginx_shell\.py"            2>/dev/null
pkill -f "[e]xploit/exploit\.py"        2>/dev/null
pkill -f "[n]ginx-rce-streamer"         2>/dev/null
sleep 1

echo "[*] 移除靶标容器"
for n in rapid7-nginx-h2-default rapid7-nginx-h2-root rapid7-nginx-h2-vendor; do
  docker rm -f "$n" >/dev/null 2>&1 && echo "    removed: $n"
done

echo "[*] 结果"
echo "    运行中容器数: $(docker ps -q | wc -l)"
echo "    残留进程数:   $(ps -eo args= 2>/dev/null | grep -cE '[n]ginx_shell\.py|[e]xploit/exploit\.py|[n]ginx-rce-streamer')"
echo "    证据保留于:   $KIT/evidence/"
ls -1 "$KIT/evidence" 2>/dev/null | sed 's/^/      /'
