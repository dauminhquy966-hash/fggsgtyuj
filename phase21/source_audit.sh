#!/usr/bin/env bash
# source_audit.sh — 对授权方交付的 BBR 后端源码做「执行边界」初步定位（只读、不改文件）
# 用法: bash source_audit.sh <源码目录> [输出文件]
set -u
SRC="${1:?usage: source_audit.sh <src_dir> [out_file]}"
OUT="${2:-source_audit_report.txt}"
GREP="grep -rnE --include=*.js --include=*.mjs --include=*.cjs --include=*.ts"
if command -v rg >/dev/null 2>&1; then
  GREP="rg -n --glob *.js --glob *.mjs --glob *.cjs --glob *.ts --no-heading"
fi

section() { printf '\n\n==================== %s ====================\n' "$1" | tee -a "$OUT"; }
run() { printf '\n--- %s ---\n' "$1" | tee -a "$OUT"; shift; ( cd "$SRC" && eval "$@" ) 2>/dev/null | head -120 | tee -a "$OUT"; }

: > "$OUT"
{
  echo "source_audit.sh  target=$SRC  date=$(date '+%F %T')"
  echo "grep tool: $GREP"
} | tee -a "$OUT"

section "0. 清单: 关键文件是否在仓库里"
ls -la "$SRC" 2>/dev/null | head -40 | tee -a "$OUT"
for f in package.json package-lock.json pnpm-lock.yaml yarn.lock .env .env.production ecosystem.config.js Dockerfile docker-compose.yml nginx.conf; do
  [ -e "$SRC/$f" ] && echo "FOUND $f" | tee -a "$OUT" || echo "missing $f" | tee -a "$OUT"
done

section "A. 路由与中间件"
run "A1 router/app mount" "$GREP 'express\.Router|Router\(' -e 'app\.(use|get|post|put|delete|all|patch)\(' . || true"
run "A2 auth middlewares" "$GREP 'requireAuth|authMiddleware|verifyToken|jwt\.verify|authenticate' . | head -80 || true"
run "A3 static / sendFile / download" "$GREP 'express\.static|sendFile|res\.download' . || true"

section "B. child_process / 构建任务 / 后台任务"
run "B1 child_process" "$GREP 'child_process|execSync|exec\(|spawnSync|spawn\(|execFile|fork\(' . || true"
run "B2 shell true" "$GREP 'shell[[:space:]]*:[[:space:]]*true' . || true"
run "B3 timers/cron" "$GREP 'node-cron|cron\.schedule|setInterval|setTimeout|schedule\(' . | head -60 || true"
run "B4 meeting-app build" "$GREP '打包环境未就绪|meeting-app|apk|gradle|android|javaHome|ANDROID_HOME' . | head -100 || true"

section "C. 文件上传 / 解压 / 写入 / 路径"
run "C1 multer/upload" "$GREP 'multer|diskStorage|memoryStorage|originalname|destination|filename' . | head -80 || true"
run "C2 unzip/extract" "$GREP 'unzip|adm-zip|yauzl|tar\.|extract|DecompressionStream|zlib\.' . || true"
run "C3 fs write/rename/chmod" "$GREP 'fs\.(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|rename|renameSync|copyFile|copyFileSync|unlink|unlinkSync|rm|rmSync|mkdir|mkdirSync|chmod)' . | head -100 || true"
run "C4 fs read" "$GREP 'fs\.(readFile|readFileSync|createReadStream)' . | head -80 || true"
run "C5 path.join/resolve" "$GREP 'path\.(join|resolve)\(' . | head -120 || true"

section "D. 数据库 / settings"
run "D1 db drivers" "$GREP 'sqlite3|better-sqlite3|knex|sequelize|typeorm|prisma|mysql2?|require\(.pg.\)' . | head -40 || true"
run "D2 raw query calls" "$GREP '(db|pool|conn|connection)\.(run|get|all|exec|prepare|query)\(' . | head -120 || true"
run "D3 dangerous sqlite" "$GREP 'ATTACH|VACUUM INTO|load_extension|\.backup\(|readfile\(|writefile\(|load_file\(' . || true"
run "D4 settings usage" "$GREP 'settings|getSetting|setSetting|saveSetting' . | head -80 || true"

section "E. 代码里硬编码的部署线索（路径/用户/端口）"
run "E1 abs paths" "$GREP '(/www/|/opt/|/srv/|/root/|/home/|/var/www|/usr/local|/tmp/|/run/)' . | head -100 || true"
run "E2 users/ports" "$GREP '(uid|gid|chown|listen\(|PORT|127\.0\.0\.1|0\.0\.0\.0|localhost)' . | head -60 || true"

section "F. 运行态快照命令（在目标主机上跑，需授权）"
cat >> "$OUT" <<'EOF'
# 在目标主机上执行并把输出贴回（只读）:
#   ps -eo user,pid,ppid,args | grep -E 'node|pm2' | grep -v grep
#   cat /proc/<node_pid>/status | grep -E '^(Uid|Gid|Groups)'
#   ss -lntp
#   systemctl cat <service> 2>/dev/null; ls -la /etc/systemd/system/*.service
#   crontab -l; ls -la /etc/cron.d /etc/cron.* 2>/dev/null
#   ls -la <webroot> <webroot>/uploads <webroot>/uploads/common
#   cat /proc/1/cgroup; ls -la /var/run/docker.sock 2>/dev/null
#   node -v; npm ls --depth=0
EOF
cat >> "$OUT" <<'EOF'

--- 判读提示 ---
1) B 组: 出现 exec/execFile/spawn + shell:true 且参数里含 req./body/query/params/DB 字段 → 高优先。
2) C 组: path.join/resolve 直接拼 req.* 或 DB 可写字段、writeFile 目标在 webroot、解压 entry 未校验 ../ → 高优先。
3) D 组: 任何 SQL 字符串拼接 + sqlite ATTACH/VACUUM INTO 可达 → 可写文件。
4) 结合 E 组/Runtime: node 以 root 跑或 uploads 对 node 可写 → 文件写即可升级 RCE。
EOF
echo "done -> $OUT"
