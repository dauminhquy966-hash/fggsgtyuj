#!/usr/bin/env bash
# verify_scan.sh — regression tests for phase21/source_audit.sh v2.
# Builds no files except temporary argv log; uses the synthetic tree in phase22/testtree.
set -u

HERE="$(cd "$(dirname "$0")" && pwd -P)"
ROOT="$(cd "$HERE/.." && pwd -P)"
SRC="${1:-$HERE/testtree}"
SCANNER="$ROOT/phase21/source_audit.sh"
OUT="$HERE/verify_scan.txt"
ARGV_LOG="$HERE/verify_rg_argv.log"
FAIL=0

pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAIL=$((FAIL + 1)); }

has() { # has FILE PATTERN DESC
  if grep -Fq -- "$2" "$1"; then pass "$3"; else fail "$3 (missing: $2)"; fi
}
hasnt() { # hasnt FILE PATTERN DESC
  if grep -Fq -- "$2" "$1"; then fail "$3 (found: $2)"; else pass "$3"; fi
}

echo "== 0. static checks on scanner =="
if bash -n "$SCANNER" 2>/dev/null; then pass "bash -n syntax"; else fail "bash -n syntax"; fi
hasnt "$SCANNER" 'eval "$@"' "no eval \"\$@\""
if grep -Eq '^[[:space:]]*eval[[:space:]]' "$SCANNER"; then fail "no eval command line"; else pass "no eval command line"; fi

echo
echo "== 1. normal run (grep fallback, or ripgrep if installed) =="
bash "$SCANNER" "$SRC" "$OUT" > "$HERE/verify_scan_stdout.log" 2> "$HERE/verify_scan_stderr.log"
rc=$?
if [ "$rc" -eq 0 ]; then pass "scanner exit 0"; else fail "scanner exit $rc"; fi
[ -s "$OUT" ] && pass "report non-empty" || fail "report empty"

has "$OUT" "./server.js" "top-level server.js is scanned"
has "$OUT" "./routes/users.js" "nested route routes/users.js is scanned"
has "$OUT" "./routes/admin/panel.js" "deep nested route routes/admin/panel.js is scanned"
has "$OUT" "./.config/secrets.yaml" "hidden-dir config .config/secrets.yaml is scanned"
has "$OUT" "DB_HOST" ".env key names extracted (DB_HOST)"
has "$OUT" "JWT_SECRET" ".env key names extracted (JWT_SECRET)"
has "$OUT" "./scripts/build.sh" "build script scripts/build.sh is scanned"
has "$OUT" "chmod 4755" "shell build script dangerous op found"
has "$OUT" "./db/schema.sql" "SQL schema db/schema.sql is scanned"
has "$OUT" "ATTACH DATABASE" "SQLite syntax in SQL file found"
has "$OUT" "CREATE TABLE users" "CREATE TABLE in SQL file found"
has "$OUT" "DB_ENGINE_VERDICT=MYSQL" "DB engine detected as MYSQL"
has "$OUT" "mysql2" "mysql2 dependency/driver marker present"

echo
echo "== 2. git history checks =="
has "$OUT" "routes/debug.js" "history: deleted routes/debug.js listed"
has "$OUT" ".env.bak" "history: deleted .env.bak listed"
has "$OUT" "db.query('SELECT * FROM users WHERE id=' + req.params.id" "working tree SQL concat found"
if grep -Fq "routes/debug.js" "$OUT" && grep -Fq "child_process" "$OUT"; then pass "history scan ran"; else fail "history scan"; fi

echo
echo "== 3. exclusion checks =="
hasnt "$OUT" "MARKER_NODE_MODULES_SHOULD_NOT_APPEAR" "node_modules excluded from working-tree scan"
hasnt "$OUT" "MARKER_DIST_SHOULD_NOT_APPEAR" "dist excluded from working-tree scan"
hasnt "$OUT" "node_modules/evil" "no node_modules/evil paths in output"

echo
echo "== 4. ripgrep argv check (shim; reproduces the top-level *.js case) =="
SHIM_DIR="$HERE/.rg_shim_tmp"
mkdir -p "$SHIM_DIR"
cat > "$SHIM_DIR/rg" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" >> "$RG_ARGV_LOG"
exit 1
EOF
chmod +x "$SHIM_DIR/rg"
: > "$ARGV_LOG"
PATH="$SHIM_DIR:$PATH" RG_ARGV_LOG="$ARGV_LOG" bash "$SCANNER" "$SRC" "$HERE/verify_scan_shim.txt" > "$HERE/verify_scan_shim_stdout.log" 2>&1
rc=$?
[ "$rc" -eq 0 ] && pass "shim run exit 0" || fail "shim run exit $rc"
if grep -Fxq -- "*.js" "$ARGV_LOG"; then pass "rg receives literal glob *.js"; else fail "rg does not receive literal *.js"; fi
if grep -Fxq -- "server.js" "$ARGV_LOG"; then fail "glob expanded to server.js"; else pass "glob was NOT expanded to server.js"; fi
if grep -Fxq -- "--hidden" "$ARGV_LOG"; then pass "rg uses --hidden"; else fail "rg missing --hidden"; fi
if grep -Fxq -- "--no-ignore" "$ARGV_LOG"; then pass "rg uses --no-ignore"; else fail "rg missing --no-ignore"; fi
if grep -Fxq -- "!node_modules/**" "$ARGV_LOG"; then pass "rg excludes node_modules/**"; else fail "rg missing !node_modules/**"; fi
if grep -Fxq -- "!dist/**" "$ARGV_LOG"; then pass "rg excludes dist/**"; else fail "rg missing !dist/**"; fi
if grep -Fxq -- "*.sql" "$ARGV_LOG"; then pass "rg includes *.sql"; else fail "rg missing *.sql"; fi
if grep -Fxq -- "*.yaml" "$ARGV_LOG"; then pass "rg includes *.yaml"; else fail "rg missing *.yaml"; fi
if grep -Fxq -- "*.sh" "$ARGV_LOG"; then pass "rg includes *.sh"; else fail "rg missing *.sh"; fi
if grep -Fxq -- ".env*" "$ARGV_LOG"; then pass "rg includes hidden .env*"; else fail "rg missing .env*"; fi
if awk 'prev=="-g" && $0=="*.js" {found=1} {prev=$0} END{exit !found}' "$ARGV_LOG"; then pass "-g followed by literal *.js pair"; else fail "missing -g *.js pair"; fi

echo
if [ "$FAIL" -eq 0 ]; then
  echo "ALL CHECKS PASSED"
  exit 0
else
  echo "FAILED CHECKS: $FAIL"
  exit 1
fi
