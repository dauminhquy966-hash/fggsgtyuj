#!/bin/bash
# 部署靶标：镜像优先从本地 vendor/images 载入（离线），否则联网拉取
# 用法: [VERIFY=0|1] [PORT=19445] [NAME=...] bash 10-setup-target.sh
set -euo pipefail
KIT=$(cd "$(dirname "$0")/.." && pwd)
IMG=${IMG:-nginx@sha256:5ab5b0b01097420873a3f3330f44248e34a3c2a3e8d5ee30658aeae8cb7435da}
TAR="$KIT/vendor/images/nginx-1.31.8-debian13-amd64.tar.gz"
NAME=${NAME:-rapid7-nginx-h2-default}
PORT=${PORT:-19445}
VERIFY=${VERIFY:-1}

echo "=== 1) 导入靶标镜像（离线包自带 tag） ==="
RUN_IMG=${RUN_IMG:-nginx-rce-target:1.31.8}
TAR="$KIT/vendor/images/nginx-rce-target-1.31.8.tar.gz"
DIGEST='nginx@sha256:5ab5b0b01097420873a3f3330f44248e34a3c2a3e8d5ee30658aeae8cb7435da'

if docker image inspect "$RUN_IMG" >/dev/null 2>&1; then
  echo "[*] 镜像已存在: $RUN_IMG"
elif [ -f "$TAR" ]; then
  echo "[*] docker load <- vendor/images/$(basename "$TAR")"
  docker load -i "$TAR" | tail -1
  docker image inspect "$RUN_IMG" >/dev/null 2>&1 || { echo "!! 导入后仍找不到 $RUN_IMG"; exit 1; }
  echo "[+] 导入完成: $RUN_IMG (ID $(docker image inspect "$RUN_IMG" --format '{{.Id}}' | cut -c1-19))"
else
  echo "[!] 无离线镜像包，联网拉取 digest 并打 tag"
  docker pull --platform linux/amd64 "$DIGEST" 2>&1 | tail -2
  docker tag "$DIGEST" "$RUN_IMG"
fi
echo "[*] 内容校验: 与官方 digest 同一镜像 = $(docker image inspect "$RUN_IMG" --format '{{.Id}}' | cut -c1-19) (期望 1ebe58b0003b24dba)"

echo "=== 2) 检查配置（不得含 daemon on;） ==="
if grep -qE '^daemon on;' "$KIT/conf/nginx.conf"; then
  echo "!! conf/nginx.conf 含 'daemon on;'，会与镜像 entrypoint 冲突（duplicate directive）"; exit 1
fi
grep -m1 '^user' "$KIT/conf/nginx.conf" || true

echo "=== 3) 重建容器 ==="
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker run -d --name "$NAME" --platform linux/amd64 -p "127.0.0.1:$PORT:443" \
  --mount type=bind,src="$KIT/conf/nginx.conf",dst=/etc/nginx/nginx.conf,readonly \
  --entrypoint sh "$RUN_IMG" -c '
    set -e
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
      -keyout /tmp/nginx-h2.key -out /tmp/nginx-h2.crt -subj /CN=localhost \
      -addext subjectAltName=DNS:localhost,IP:127.0.0.1
    exec nginx -g "daemon off;"' >/dev/null

sleep 5
echo "=== 4) 校验 ==="
docker exec "$NAME" nginx -t 2>&1 | tail -1
echo -n "[*] 版本: "; docker exec "$NAME" nginx -v 2>&1
echo "[*] worker 运行用户（读 /proc，镜像无 ps）:"
docker exec "$NAME" sh -c 'for p in /proc/[0-9]*; do
    [ -r "$p/cmdline" ] || continue
    if tr "\0" " " < "$p/cmdline" 2>/dev/null | grep -q "nginx: worker"; then
      uid=$(awk "/^Uid:/{print \$2}" "$p/status" 2>/dev/null)
      name=$(awk -F: -v u="$uid" "\$3==u{print \$1}" /etc/passwd 2>/dev/null)
      echo "    worker uid=$uid user=${name:-unknown}"; break
    fi
  done' || true

if [ "$VERIFY" = "1" ]; then
  echo "[*] HTTP/2 探测（注意：这会让 worker 处理请求、改变堆状态；利用前请用 VERIFY=0 重新部署）:"
  curl -sk --http2 -D- -o /dev/null "https://127.0.0.1:$PORT/index.html" | head -3
else
  echo "[*] 已跳过 HTTP 探测（VERIFY=0，保持 worker 堆状态纯净，供利用使用）"
fi

cat <<EOF

[+] 靶标就绪: https://127.0.0.1:$PORT/
    验证靶标可用性: VERIFY=1 bash scripts/10-setup-target.sh
    判定要求: 应出现 "HTTP/2 200" 且 content-length: 896
    ⚠ 利用前请重新部署（VERIFY=0），否则健康检查请求会导致 leak profile 失配
    下一步:  python3 nginx2pwn.py -u https://127.0.0.1:$PORT/ --cmd "id"
         或  bash scripts/20-exploit.sh 'touch /tmp/pwn-proof'
EOF
