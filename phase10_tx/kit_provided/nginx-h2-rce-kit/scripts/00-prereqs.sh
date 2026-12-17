#!/bin/bash
# 环境自检：Docker / 编译器 / Python / CPU 特性 / 磁盘 / 网络
set -uo pipefail
KIT=$(cd "$(dirname "$0")/.." && pwd)
ok=0; bad=0
chk () { printf "  %-40s %s\n" "$1" "$2"; }
pass () { ok=$((ok+1));  chk "$1" "✅ $2"; }
fail () { bad=$((bad+1)); chk "$1" "❌ $2"; }

echo "=== 1. 容器运行时 ==="
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  pass "docker" "$(docker info --format '{{.ServerVersion}}' 2>/dev/null)"
else fail "docker" "未安装或守护进程不可用"; fi

echo "=== 2. 编译与运行时 ==="
command -v cc >/dev/null && pass "cc (编译 streamer.c)" "$(cc --version | head -1 | cut -c1-40)" || fail "cc" "缺失"
PY=$(command -v python3 || true)
if [ -n "$PY" ]; then
  v=$($PY -c 'import sys;print("%d.%d"%sys.version_info[:2])')
  case "$v" in
    3.1[0-9]|3.[2-9][0-9]) pass "python3 >= 3.10" "$v ($PY)" ;;
    *) fail "python3 >= 3.10" "当前 $v" ;;
  esac
else fail "python3" "缺失"; fi
python3 -c "import ssl;print('  %-40s %s' % ('OpenSSL(client)', ssl.OPENSSL_VERSION))" 2>/dev/null

echo "=== 3. CPU 特性（硬约束） ==="
for f in avx512f avx512vl; do
  if grep -qm1 -w "$f" /proc/cpuinfo; then pass "CPU $f" "支持"; else fail "CPU $f" "不支持 → RCE 无法完成（仅能跑 --quick oracle）"; fi
done
chk "CPU 型号" "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')"

echo "=== 4. 资源 ==="
avail=$(df -Pk . | awk 'NR==2{print int($4/1024)}')
[ "$avail" -ge 5120 ] && pass "磁盘可用" "${avail} MB" || fail "磁盘可用" "${avail} MB（建议 ≥5 GB）"
chk "提示" "单次利用上行约 100–120 GiB，注意带宽/流量监控"

echo "=== 5. 网络可达性 ==="
curl -sI --max-time 10 https://nginx.org/download/ >/dev/null 2>&1 \
  && pass "nginx.org" "可达" || fail "nginx.org" "不可达（第 2 步仅用于原理比对，可跳过）"
IMG_TAG='nginx-rce-target:1.31.8'
TAR="$KIT/vendor/images/nginx-rce-target-1.31.8.tar.gz"
if docker image inspect "$IMG_TAG" >/dev/null 2>&1; then
  pass "靶标镜像" "已导入（$IMG_TAG）"
elif [ -f "$TAR" ]; then
  pass "靶标镜像" "离线包可用（部署时 docker load，$(du -h "$TAR" | cut -f1)）"
else
  fail "靶标镜像" "本地无 tag 镜像且无离线包"
fi

echo "=== 6. 离线包（全程不联网所需） ==="
EXP="$KIT/vendor/exploit/CVE-2026-123007"
WL="$KIT/vendor/wheels"
[ -d "$EXP" ] && pass "利用源码离线副本" "$(find "$EXP" -type f | wc -l) 个文件" || fail "利用源码离线副本" "缺失（05 脚本将联网 clone）"
if [ -d "$WL" ] && [ -n "$(ls -A "$WL" 2>/dev/null)" ]; then
  pass "Python wheel 离线包" "$(ls "$WL" | wc -l) 个文件, $(du -sh "$WL" | cut -f1)"
else fail "Python wheel 离线包" "缺失（pip 将联网）"; fi
[ -f "$TAR" ] && pass "镜像离线包" "$(du -h "$TAR" | cut -f1)" || fail "镜像离线包" "缺失（将联网 pull）"

echo
echo "=== 结果：通过 $ok 项，失败 $bad 项 ==="
[ "$bad" -eq 0 ] || { echo "存在失败项，请先解决再继续（见 docs/03-troubleshooting.md）"; exit 1; }
echo "环境就绪。下一步: bash scripts/05-fetch-exploit.sh"
