#!/usr/bin/env bash
# source_audit.sh v2 — read-only execution-boundary locator for Node/Express source trees.
#
# Usage:
#   bash source_audit.sh <SRC_DIR> [OUT_FILE]
#
# Design rules (v2):
#   * No eval / no string-built commands. All ripgrep/grep arguments are passed as arrays.
#   * Hidden files and .gitignored files are included (rg: --hidden --no-ignore; grep -r already does).
#   * Explicit directory excludes: node_modules .git dist build coverage vendor ...
#   * Coverage: js/mjs/cjs/jsx/ts/tsx + json + sh + sql + yaml/yml + toml/ini/conf/cfg +
#     systemd .service/.timer/.socket + .env* + Dockerfile*/docker-compose* + xml.
#   * Git history is checked in a separate section (deleted files, -G pattern search, secret paths).
#   * DB engine is DETECTED before choosing SQLite-only (ATTACH/VACUUM INTO) or MySQL-only
#     (INTO OUTFILE/LOAD_FILE/UDF) checks. Never assume SQLite from a 3306 listener or vice versa.
set -uo pipefail

SRC="${1:?usage: source_audit.sh <src_dir> [out_file]}"
OUT="${2:-source_audit_report.txt}"

if [ ! -d "$SRC" ]; then
  echo "ERROR: not a directory: $SRC" >&2
  exit 2
fi
SRC="$(cd "$SRC" && pwd -P)" || exit 2
OUT_DIR="$(dirname -- "$OUT")"
mkdir -p -- "$OUT_DIR" || exit 2
OUT="$(cd "$OUT_DIR" && pwd -P)/$(basename -- "$OUT")"
: > "$OUT" || exit 2

HAVE_RG=0
if command -v rg >/dev/null 2>&1; then HAVE_RG=1; fi

EXCL_DIRS=(node_modules .git dist build coverage vendor bower_components .next .nuxt .cache .parcel-cache)
INC_GLOBS=(
  '*.js' '*.mjs' '*.cjs' '*.jsx' '*.ts' '*.tsx'
  '*.json' '*.jsonc' '*.json5'
  '*.sh' '*.bash' '*.zsh'
  '*.sql'
  '*.yaml' '*.yml' '*.toml' '*.ini' '*.conf' '*.cfg' '*.properties'
  '*.service' '*.timer' '*.socket'
  '*.env' '.env*' '*.xml'
  'Dockerfile' 'Dockerfile.*' 'docker-compose*'
)
EXCL_GLOBS=('!*.min.js' '!*.min.mjs' '!*.map' '!package-lock.json' '!yarn.lock' '!pnpm-lock.yaml')

RG_INC=()
for g in "${INC_GLOBS[@]}"; do RG_INC+=("-g" "$g"); done
RG_EXCL=()
for d in "${EXCL_DIRS[@]}"; do RG_EXCL+=("-g" "!$d/**"); done
for g in "${EXCL_GLOBS[@]}"; do RG_EXCL+=("-g" "$g"); done

GREP_EXCL=()
for d in "${EXCL_DIRS[@]}"; do GREP_EXCL+=("--exclude-dir=$d"); done
GREP_EXCL+=("--exclude=*.min.js" "--exclude=*.min.mjs" "--exclude=*.map" \
            "--exclude=package-lock.json" "--exclude=yarn.lock" "--exclude=pnpm-lock.yaml")

PRUNE_EXPR=()
for d in "${EXCL_DIRS[@]}"; do
  if [ "${#PRUNE_EXPR[@]}" -gt 0 ]; then PRUNE_EXPR+=("-o"); fi
  PRUNE_EXPR+=("-name" "$d")
done

usage_header() {
  {
    echo "source_audit.sh v2  target=$SRC  date=$(date '+%F %T')"
    if [ "$HAVE_RG" -eq 1 ]; then
      echo "engine: ripgrep (arrays; --hidden --no-ignore; explicit includes/excludes)"
    else
      echo "engine: grep -rInEH fallback (all text files except excluded dirs)"
    fi
    echo "excluded dirs: ${EXCL_DIRS[*]}"
    echo "included types: ${INC_GLOBS[*]}"
  } >> "$OUT"
}

section() {
  printf '\n\n==================== %s ====================\n' "$1" >> "$OUT"
  printf '\n[%s]\n' "$1"
}

# audit_pattern TITLE REGEX [LIMIT]
# Never uses eval: pattern and paths are separate argv entries.
audit_pattern() {
  local title="$1" pat="$2" limit="${3:-120}"
  local tmp n
  tmp="$(mktemp 2>/dev/null || printf '%s/sa.%s.%s' "${TMPDIR:-/tmp}" "$$" "$RANDOM")"
  : > "$tmp" 2>/dev/null || { echo "mktemp failed" >&2; return 0; }
  if [ "$HAVE_RG" -eq 1 ]; then
    ( cd "$SRC" && rg --hidden --no-ignore --no-messages --no-heading --line-number \
        --with-filename --color never "${RG_INC[@]}" "${RG_EXCL[@]}" -e "$pat" . ) > "$tmp" 2>/dev/null
  else
    ( cd "$SRC" && grep -rInEH "${GREP_EXCL[@]}" -e "$pat" . ) > "$tmp" 2>/dev/null
  fi
  n="$(wc -l < "$tmp" 2>/dev/null | tr -d ' ')"
  [ -z "$n" ] && n=0
  {
    printf '\n--- %s ---\n' "$title"
    sed -n "1,${limit}p" "$tmp"
    if [ "$n" -gt "$limit" ]; then
      printf '... [truncated: %s total matches, showing first %s]\n' "$n" "$limit"
    fi
  } >> "$OUT"
  printf '  %-62s %s hits\n' "$title" "$n"
  rm -f -- "$tmp"
}


# raw_search REGEX [LIMIT] — unlabeled bounded search (no eval; array argv; if/else rg|grep).
raw_search() {
  local pat="$1" limit="${2:-60}"
  if [ "$HAVE_RG" -eq 1 ]; then
    ( cd "$SRC" && rg --hidden --no-ignore --no-messages --no-heading --line-number \
        --with-filename --color never "${RG_INC[@]}" "${RG_EXCL[@]}" -e "$pat" . ) 2>/dev/null | head -n "$limit"
  else
    ( cd "$SRC" && grep -rInEH "${GREP_EXCL[@]}" -e "$pat" . ) 2>/dev/null | head -n "$limit"
  fi
}

# ---------------------------------------------------------------------------
usage_header

section "0. 文件清单（含隐藏文件/忽略文件）"
{
  echo "[top-level]"
  ls -A -- "$SRC" 2>/dev/null | sed 's/^/  /' | head -60
  echo
  echo "[key files present]"
  for f in package.json package-lock.json pnpm-lock.yaml yarn.lock .env .env.production \
           .env.local .env.development ecosystem.config.js ecosystem.config.cjs \
           Dockerfile docker-compose.yml docker-compose.yaml nginx.conf; do
    if [ -e "$SRC/$f" ]; then echo "  FOUND   $f"; else echo "  missing $f"; fi
  done
  echo
  echo "[file count by extension (excluded dirs pruned)]"
  ( cd "$SRC" && find . \( "${PRUNE_EXPR[@]}" \) -prune -o -type f -print 2>/dev/null \
    | awk -F/ '{ n=$NF; if (n ~ /\./) { sub(/^.*\./, "", n) } else { n="(no-ext)" } c[n]++ }
               END { for (k in c) printf "%6d %s\n", c[k], k }' | sort -rn | head -30 ) | sed 's/^/  /'
  echo
  echo "[hidden files (excluding .git)]"
  ( cd "$SRC" && find . \( -name .git -o -name node_modules \) -prune -o -type f \( -name '.*' -o -path './.*' \) -print 2>/dev/null | head -40 ) | sed 's/^/  /'
  echo
  echo "[env key NAMES only — values are intentionally not printed]"
  ( cd "$SRC" && find . \( -name .git -o -name node_modules \) -prune -o -type f -name '.env*' -print 2>/dev/null ) \
    | while IFS= read -r f; do
        echo "  == $f"
        sed -nE 's/^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=.*/\2/p' "$SRC/$f" 2>/dev/null | sort -u | head -60 | sed 's/^/     /'
      done
  echo
  echo "[top-level JS/TS files — the case that broke the old unquoted --glob *.js]"
  ( cd "$SRC" && find . -maxdepth 1 -type f \( -name '*.js' -o -name '*.mjs' -o -name '*.cjs' -o -name '*.ts' \) -print 2>/dev/null ) | sed 's/^/  /'
} >> "$OUT"

# ---------------------------------------------------------------------------
section "0b. 依赖与数据库引擎判定（先定引擎，再选分支）"
{
  echo "[package.json scripts/deps]"
  if [ -f "$SRC/package.json" ]; then
    grep -nE '"(scripts|dependencies|devDependencies|engines)"|"(build|start|postinstall|preinstall|prepare)"|"node"' "$SRC/package.json" 2>/dev/null | head -40 | sed 's/^/  /'
  else
    echo "  no package.json"
  fi
  DL_FILES=()
  for f in package.json package-lock.json pnpm-lock.yaml yarn.lock; do
    [ -f "$SRC/$f" ] && DL_FILES+=("$f")
  done
  MYSQL_HINT=0; SQLITE_HINT=0; PG_HINT=0; MONGO_HINT=0; MSSQL_HINT=0; ORM_HINT=0
  check_dep() {
    local key="$1" pat="$2" var="$3" hits
    if [ "${#DL_FILES[@]}" -eq 0 ]; then return 0; fi
    hits="$( cd "$SRC" && grep -nE -m 4 -- "$pat" "${DL_FILES[@]}" 2>/dev/null | head -4 )"
    if [ -n "$hits" ]; then
      printf '  DEP_HINT[%s]:\n' "$key" >> "$OUT"
      printf '%s\n' "$hits" | sed 's/^/    /' >> "$OUT"
    fi
  }
  check_dep "mysql/mariadb" '"mysql2"|"mysql"|"mariadb"' MYSQL
  check_dep "sqlite" '"sqlite3"|"better-sqlite3"|"sqlite"|"sqlite-async"' SQLITE
  check_dep "postgres" '"pg"|"pg-pool"|"postgres"' PG
  check_dep "mongodb" '"mongodb"|"mongoose"' MONGO
  check_dep "mssql" '"mssql"|"tedious"' MSSQL
  check_dep "orm/query-builder" '"knex"|"sequelize"|"typeorm"|"prisma"|"drizzle-orm"|"@prisma/client"' ORM

  # Direct requires / connection setup (only decisive when paired with runtime config).
  printf '\n[driver usage in code]\n' >> "$OUT"
  raw_search "require\(['\"](mysql2?|mariadb|sqlite3|better-sqlite3|pg|mongodb|mongoose|mssql)['\"]\)|from ['\"](mysql2?|sqlite3|better-sqlite3|pg|mongodb|mongoose)['\"]" 40 >> "$OUT"
  printf '\n[connection config markers]\n' >> "$OUT"
  raw_search "createPool|createConnection|mysql\.create|new Pool|new Database\(|better-sqlite3|MongoClient|DATABASE_URL|DB_HOST|DB_PORT|MYSQL_HOST|MYSQL_PORT|dialect|3306|5432" 60 >> "$OUT"

  # Derive hint flags from the lock/package files (transitive lock entries are still hints only).
  dep_count() {
    [ "${#DL_FILES[@]}" -eq 0 ] && { echo 0; return; }
    ( cd "$SRC" && grep -hE -c -- "$1" "${DL_FILES[@]}" 2>/dev/null | awk '{s+=$1} END {print s+0}' )
  }
  [ "$(dep_count '"mysql2"|"mariadb"')" -gt 0 ] && MYSQL_HINT=1
  [ "$(dep_count '"mysql"')" -gt 0 ] && MYSQL_HINT=1
  [ "$(dep_count '"sqlite3"|"better-sqlite3"')" -gt 0 ] && SQLITE_HINT=1
  [ "$(dep_count '"pg"')" -gt 0 ] && PG_HINT=1
  [ "$(dep_count '"mongodb"|"mongoose"')" -gt 0 ] && MONGO_HINT=1
  [ "$(dep_count '"mssql"')" -gt 0 ] && MSSQL_HINT=1

  VERDICT="UNCONFIRMED"
  COUNT=$((MYSQL_HINT + SQLITE_HINT + PG_HINT + MONGO_HINT + MSSQL_HINT))
  if [ "$COUNT" -eq 1 ]; then
    [ "$MYSQL_HINT" -eq 1 ] && VERDICT="MYSQL"
    [ "$SQLITE_HINT" -eq 1 ] && VERDICT="SQLITE"
    [ "$PG_HINT" -eq 1 ] && VERDICT="POSTGRES"
    [ "$MONGO_HINT" -eq 1 ] && VERDICT="MONGODB"
    [ "$MSSQL_HINT" -eq 1 ] && VERDICT="MSSQL"
  elif [ "$COUNT" -gt 1 ]; then
    VERDICT="AMBIGUOUS"
  fi
  {
    echo
    echo "DB_DEP_HINTS: mysql=$MYSQL_HINT sqlite=$SQLITE_HINT pg=$PG_HINT mongo=$MONGO_HINT mssql=$MSSQL_HINT"
    echo "DB_ENGINE_VERDICT=$VERDICT"
    echo "NOTE: lockfile hits can be transitive. Confirm with direct require(), connection config and schema before selecting a DB-specific branch."
    echo "      - SQLITE confirmed  -> use SQLite branches: ATTACH / VACUUM INTO / load_extension"
    echo "      - MYSQL confirmed   -> use MySQL branches: INTO OUTFILE / INTO DUMPFILE / LOAD_FILE / LOAD DATA / UDF"
  } >> "$OUT"
} >> "$OUT"
printf '  DB_ENGINE_VERDICT=%s\n' "$(grep -m1 '^DB_ENGINE_VERDICT=' "$OUT" | cut -d= -f2)"

# ---------------------------------------------------------------------------
section "A. 路由与中间件"
audit_pattern "A1 express app/router mount" 'express\.Router|Router\(' 100
audit_pattern "A2 app.use/get/post/..." 'app\.(use|get|post|put|delete|all|patch)\(' 120
audit_pattern "A3 auth middleware refs" 'requireAuth|authMiddleware|verifyToken|jwt\.verify|authenticate|isAdmin|role.*admin' 100
audit_pattern "A4 static / sendFile / download" 'express\.static|sendFile|res\.download' 80

section "B. child_process / 构建任务 / 后台任务"
audit_pattern "B1 child_process + exec/spawn/fork" 'child_process|execSync|exec\(|spawnSync|spawn\(|execFile|fork\(' 120
audit_pattern "B2 shell:true" 'shell[[:space:]]*:[[:space:]]*true' 60
audit_pattern "B3 timers/cron/queues" 'node-cron|cron\.schedule|setInterval|setTimeout|schedule\(|agenda|bull|kue|worker_threads' 80
audit_pattern "B4 meeting-app/build chain" '打包环境未就绪|meeting-app|apk|gradle|javaHome|ANDROID_HOME|aapt2|apksigner|zipalign|buildCmd|buildCommand' 120

section "C. 上传 / 解压 / 文件写入 / 路径"
audit_pattern "C1 multer/upload/storage" 'multer|diskStorage|memoryStorage|originalname|destination|filename' 80
audit_pattern "C2 unzip/extract/archive" 'unzip|adm-zip|yauzl|yazl|tar\.|extract|DecompressionStream|zlib\.|jszip|archiver|unzipper|extract-zip' 80
audit_pattern "C3 fs write/rename/copy/chmod/rm" 'fs\.(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|rename|renameSync|copyFile|copyFileSync|unlink|unlinkSync|rm|rmSync|mkdir|mkdirSync|chmod|chmodSync|chown|chownSync)' 120
audit_pattern "C4 fs read" 'fs\.(readFile|readFileSync|createReadStream)' 80
audit_pattern "C5 path.join/resolve" 'path\.(join|resolve)\(' 120
audit_pattern "C6 shell/config dangerous ops" 'chmod[[:space:]]+[0-7]*4[0-7]{3}|chmod[[:space:]]+\+s|rm[[:space:]]+-rf|curl[^|]*\|[[:space:]]*(ba)?sh|wget[^|]*\|[[:space:]]*(ba)?sh|rsync[[:space:]]|find[[:space:]].*-exec' 100

section "D. 数据库 / settings（先看 0b 的引擎判定）"
audit_pattern "D1 db query calls" '(db|pool|conn|connection|mysql|client)\.(query|execute|run|get|all|exec|prepare)\(' 120
audit_pattern "D2 SQL string building" '\$\{[^}]*(req\.|body|query|params|file\.)|(SELECT|INSERT|UPDATE|DELETE|ORDER BY|LIMIT)[^"'"'"'`]*["'"'"'`][[:space:]]*\+' 80
audit_pattern "D3a SQLITE-ONLY: ATTACH/VACUUM INTO/load_extension" 'ATTACH[[:space:]]+DATABASE|VACUUM[[:space:]]+INTO|load_extension\(' 40
audit_pattern "D3b MYSQL-ONLY: OUTFILE/DUMPFILE/LOAD_FILE/UDF" 'INTO[[:space:]]+(OUTFILE|DUMPFILE)|LOAD_FILE\(|LOAD[[:space:]]+DATA[[:space:]]+LOCAL?[[:space:]]+INFILE|lib_mysqludf|sys_exec' 40
audit_pattern "D4 settings get/set" 'settings|getSetting|setSetting|saveSetting|system_settings' 80
audit_pattern "D5 SQL schema objects" 'CREATE[[:space:]]+TABLE|ALTER[[:space:]]+TABLE|CREATE[[:space:]]+INDEX|CREATE[[:space:]]+DATABASE' 60

section "E. 部署线索（路径/用户/端口/代管）"
audit_pattern "E1 absolute paths" '(/www/|/opt/|/srv/|/root/|/home/|/var/www|/usr/local|/tmp/|/run/|/etc/)' 100
audit_pattern "E2 users/ports/listen" '(uid|gid|chown|listen\(|PORT|127\.0\.0\.1|0\.0\.0\.0|localhost)' 80
audit_pattern "E3 docker/systemd/pm2 deploy" 'PM2|User=|ExecStart=|EnvironmentFile=|docker\.sock|--privileged|network_mode|CAP_SYS_ADMIN|read_only' 80
audit_pattern "E4 nginx config directives" '(proxy_pass|alias[[:space:]]|root[[:space:]]|client_max_body_size|location[[:space:]]|try_files)' 80

section "F. Git 历史（与工作树分开检查）"
if git -C "$SRC" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  {
    echo "[repo]"
    echo "  HEAD: $(git -C "$SRC" rev-parse --short HEAD 2>/dev/null)"
    echo "  commits(all refs): $(git -C "$SRC" rev-list --all --count 2>/dev/null)"
    echo "  branches: $(git -C "$SRC" branch -a 2>/dev/null | tr '\n' ' ')"
    echo
    echo "[F1 deleted / renamed files in history]"
    git -C "$SRC" log --all --diff-filter=DR --name-status --pretty=format:'COMMIT %h %ad %s' --date=short 2>/dev/null | head -80 | sed 's/^/  /'
    echo
    echo "[F2 secret-like paths ever committed (paths only, no values)]"
    git -C "$SRC" log --all --name-only --pretty=format:'COMMIT %h %ad %s' --date=short -E \
      -G'(JWT_SECRET|SECRET_KEY|DB_PASSWORD|DB_PASS|MYSQL_PASSWORD|PRIVATE KEY|AKIA[0-9A-Z]{16})' 2>/dev/null | head -60 | sed 's/^/  /'
    echo
    echo "[F3 history pattern hits — commit list]"
    for pat in 'child_process|execSync|spawnSync|execFile' 'ATTACH[[:space:]]+DATABASE|VACUUM[[:space:]]+INTO|INTO[[:space:]]+(OUTFILE|DUMPFILE)' 'verify-second-password|backdoor|debug/exec|/api/debug' 'shell[[:space:]]*:[[:space:]]*true'; do
      echo "  PATTERN: $pat"
      git -C "$SRC" log --all --no-color -E -G"$pat" --format='    COMMIT %h %ad %s' --date=short 2>/dev/null | head -20
      git -C "$SRC" log --all -p --no-color -E -G"$pat" 2>/dev/null \
        | grep -E '^\+[^+]' | head -12 | sed 's/^/      /'
    done
  } >> "$OUT"
  printf '  git history scanned (separate from working tree)\n'
else
  echo "  not a git work tree; skipped" >> "$OUT"
  printf '  not a git work tree; skipped\n'
fi

# ---------------------------------------------------------------------------
section "G. 判读与运行态检查清单"
cat >> "$OUT" <<'EOF'
--- 静态判读规则（v2）---
1) B 组命中：必须回答「参数是否含 req.*/body/query/params/DB 字段」+「是否 shell:true/exec 拼接」。
   仅 execFile/spawn 数组形式且参数白名单 → 降级。
2) C 组命中：
   - 上传落盘 ≠ RCE。必须进一步证明（a）攻击者能控制写入路径/目标（非服务端随机名），且
     （b）该文件会被服务端加载/执行/解压，或被高权限任务（cron/builder/清理脚本/备份）消费。
   - 只有 "uploads 对 Node 可写" 只能说明可写文件，不能推出代码执行。
3) D 组命中：先看 0b 的 DB_ENGINE_VERDICT。
   - VERDICT=MYSQL  → 只看 D3b（OUTFILE/DUMPFILE/LOAD_FILE/LOAD DATA/UDF）。
   - VERDICT=SQLITE → 只看 D3a（ATTACH/VACUUM INTO/load_extension）。
   - VERDICT=UNCONFIRMED/AMBIGUOUS → 两条都只列待验证，不能写成"可写文件"结论。
4) E 组命中：/opt 等绝对路径用于定位实际部署目录，仍需运行态权限证据。
5) F 组命中：历史里被删除的调试路由/密钥文件可能仍在数据库/备份/旧版本里有效。

--- 运行态快照（目标主机只读；需授权）---
# 系统/内核
cat /etc/os-release; uname -a; cat /proc/version
# Node 进程身份
ps -eo pid,ppid,user,group,lstart,args | grep -E 'node|pm2' | grep -v grep
NODE_PID=<pid>
cat /proc/$NODE_PID/status | grep -E '^(Name|Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp)'
readlink /proc/$NODE_PID/exe; readlink /proc/$NODE_PID/cwd
tr '\0' '\n' < /proc/$NODE_PID/environ | sed -E 's/(SECRET|TOKEN|PASSWORD|PASS|KEY)=.*/\1=<redacted>/'
# 容器/命名空间判定
cat /proc/1/cgroup; cat /proc/$NODE_PID/cgroup
ls -l /proc/$NODE_PID/ns/; cat /proc/$NODE_PID/uid_map; cat /proc/$NODE_PID/gid_map
ls -la /.dockerenv /run/.containerenv 2>/dev/null
mount | grep -E 'overlay|docker|kube|containerd' ; findmnt -T <站点根>
# 目录属主/权限/挂载
namei -l <站点根>/uploads; stat -c '%U %G %a %n' <站点根> <站点根>/uploads <站点根>/uploads/common <源码目录>
findmnt -T <站点根>; getfacl <站点根>/uploads 2>/dev/null
# systemd 运行用户与环境文件
systemctl show -p User,Group,ExecStart,EnvironmentFiles,FragmentPath,MainPID <service>
ls -la /etc/systemd/system/<service>.service.d 2>/dev/null
systemctl cat <service>
stat -c '%U %G %a %n' /etc/app.env 2>/dev/null
# 其它服务用户
ps -eo user,pid,args | grep -E 'nginx|mysql|mariadbd|sshd|docker' | grep -v grep
ss -lntup
crontab -l; ls -la /etc/cron.d /etc/cron.* 2>/dev/null
EOF

echo "done -> $OUT"
