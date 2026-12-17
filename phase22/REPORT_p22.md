# 阶段二十二：扫描器 v2 修复与回归验证 + Playbook 判据收紧 + 目标主机画像

> 目标：`yjkftzczczc.yjkft.bbroot.com`（`206.187.201.175`）
> 本轮**没有源码/部署材料交付**；工作内容是审计工具修复、合成源码树验证、审计判据收紧，以及汇总目标主机现有全部观测。

---

## 1. `source_audit.sh` v2 修复（`phase21/source_audit.sh`）

| 原问题 | v2 修复 |
|---|---|
| `eval "$@"` + 未加引号 `--glob *.js`，源码根存在顶层 JS 时 Shell 会做路径展开 | **完全移除 `eval`**；所有 `rg`/`grep` 参数通过 Bash 数组（`RG_INC`/`RG_EXCL`/`GREP_EXCL`）与独立 argv 传递；模式参数统一加引号。测试用 `rg` shim 记录真实 argv，确认收到字面量 `*.js` 而非 `server.js` |
| ripgrep 默认忽略隐藏文件和 `.gitignore` 内文件 | `rg` 增加 `--hidden --no-ignore`（并显式 `-g '!.git/**'` 排除仓库元数据，Git 历史另行检查）；grep 回退本身递归隐藏文件。`.env` 即使被 `.gitignore` 忽略也能被扫到（测试树已放入 `.gitignore` 中的 `.env`） |
| 只搜 `.js/.mjs/.cjs/.ts`，漏配置/构建/数据库/部署文件 | 覆盖 `js/mjs/cjs/jsx/ts/tsx`、`json/jsonc/json5`、`sh/bash/zsh`、`sql`、`yaml/yml`、`toml/ini/conf/cfg/properties`、`service/timer/socket`、`.env*`、`Dockerfile*`、`docker-compose*`、`xml`；显式排除 `node_modules .git dist build coverage vendor bower_components .next .nuxt .cache .parcel-cache` 与 `*.min.js/*.map/*lock`（锁文件单独在 §0b 检查依赖） |
| 没有单独检查 Git 历史 | 新增 **§F**，独立于工作树：仓库摘要、`--diff-filter=DR` 删除/改名文件、`-G` 密钥类路径（只输出路径/提交，不打印密钥值）、`-E -G` 焦点模式（`child_process/execSync`、SQLite/MySQL 写文件原语、`verify-second-password/backdoor/debug`、`shell:true`）命中提交与新增行摘录 |
| 未确认数据库引擎就按 SQLite 分支审计 | 新增 **§0b**：扫描 `package.json` + lockfile 依赖、代码 `require()`、连接配置、端口/驱动标记，输出 `DB_ENGINE_VERDICT=MYSQL|SQLITE|POSTGRES|MONGODB|MSSQL|AMBIGUOUS|UNCONFIRMED`；D 组拆为 `D3a SQLITE-ONLY` 与 `D3b MYSQL-ONLY`，附强制说明 |
| 其它 | `.env` 仅输出 **键名** 不输出值；清单新增隐藏文件（含隐藏目录内文件）与顶层 JS 列表；G 组替换为扩展后的运行态清单（见 Playbook §E） |

## 2. 合成源码树与回归验证（`phase22/`）

- **测试树**：`phase22/testtree/`（生成器：`phase22/make_testtree.sh <dir>`）
  - 顶层 `server.js`（`child_process.execSync`、`app.use`）；嵌套 `routes/users.js`（`express.Router` + SQL 拼接）、`routes/admin/panel.js`（鉴权中间件）；`db/mysql.js`（`mysql2` 连接池）；`db/schema.sql`（`CREATE TABLE` + 故意放入 `ATTACH DATABASE` 用于验证分支标记）；`scripts/build.sh`（`rsync`/`chmod 4755`/`curl | bash`）；隐藏配置 `.env`（被 `.gitignore` 忽略）与 `.config/secrets.yaml`；`package.json`/`package-lock.json`（`mysql2`）；`Dockerfile`；`deploy/app.service`；被排除的 `node_modules/evil/index.js`、`dist/bundle.js`（带唯一 marker）。
  - **Git 历史**：3 个提交——base → 加入 `routes/debug.js`（`execSync('ls -la ' + req.query.dir)`）与 `.env.bak`（`JWT_SECRET/DB_PASSWORD`）→ 删除二者。
- **验证脚本**：`phase22/verify_scan.sh [tree]`，运行 `source_audit.sh` 并断言 37 项；结果 `phase22/verify_result.txt`：**37 PASS / 0 FAIL**。
  - 关键断言：顶层+嵌套+深层路由均命中；隐藏目录配置 `.config/secrets.yaml` 与 `.env` 键名命中；`scripts/build.sh`、`db/schema.sql` 命中；`DB_ENGINE_VERDICT=MYSQL`；Git 历史列出被删除的 `routes/debug.js`/`.env.bak` 并命中 `child_process`/`JWT_SECRET` 历史；`node_modules`/`dist` 的 marker 不出现在工作树结果；`server.js` 在源码根时 `rg` 仍收到字面量 `*.js`。
  - 注：本机未安装 `rg`，功能覆盖测试走 `grep -rInEH` 回退路径；`rg` 路径用 shim 记录 argv 验证（`--hidden --no-ignore`、含/排除 glob、无展开）。在装有 `rg` 的主机运行同一脚本即可覆盖真实 `rg` 执行。
- 运行方式：
  ```bash
  bash phase21/source_audit.sh <SRC_DIR> audit_report.txt
  bash phase22/make_testtree.sh /tmp/audit_tree && bash phase22/verify_scan.sh /tmp/audit_tree
  ```

## 3. Playbook 判据收紧（`phase21/STATIC_AUDIT_PLAYBOOK.md`）

1. **C 组（上传/写入）**：明确「uploads 对 Node 可写 ≠ RCE」。升级为 RCE 必须同时证明：
   - 攻击者可控制写入目标/路径/覆盖对象（非服务端随机名）；
   - 该文件会被服务端 `require/import`、模板渲染、解压执行，或被高权限任务（cron/builder/清理/备份）消费；
   - 写入身份与消费进程权限闭环。
   随机名 + 严格白名单 + 仅静态返回 → 仅文件托管/存储型 XSS 面，不是 RCE。
2. **D 组（数据库→文件系统）**：新增 D0 引擎判定门禁与分支表。明确 **127.0.0.1:3306 仅为非 HTTP 开放端口，疑似 MySQL 但未确认，应用是否使用亦未确认**；先由 `package.json` 直接依赖、`require()`、连接配置、schema 方言确认引擎，再选择 MySQL 分支（`INTO OUTFILE/DUMPFILE`、`LOAD_FILE`、`LOAD DATA`、UDF）或 SQLite 分支（`ATTACH`、`VACUUM INTO`、`load_extension`）；`UNCONFIRMED/AMBIGUOUS` 只记录不结论。
3. **E 组（运行态）**：从原 8 条命令扩展为 E1–E6：
   - E1 发行版/内核；E2 进程 `Uid/Gid/Groups/CapInh/Prm/Eff/Bnd/Amb/NoNewPrivs/Seccomp`、`loginuid`、exe/cwd/root、环境变量脱敏、capability 解码；
   - E3 cgroup/namespace/`uid_map`/`gid_map`/overlay/mountinfo/`docker.sock`；
   - E4 目录属主/权限/ACL/是否只读挂载（`namei/stat/findmnt`）；
   - E5 systemd `User/Group/ExecStart/EnvironmentFiles/FragmentPath/MainPID` + hardening 字段 + drop-in + 环境文件权限 + cron/其它服务用户；
   - E6 **容器内 UID 0 ≠ 宿主机 root** 判据（映射、初始 user namespace、capabilities、可写宿主路径、`docker.sock`、内核共享、结论格式）。
4. 更新 §3 可达面表：3306 标注为未确认；§4 triage 顺序改为先定引擎、C 组逐条套 RCE 门槛、E6 先行区分容器/宿主。

## 4. 目标主机画像（`phase22/TARGET_HOST_PROFILE.md`）

- **资产**：`yjkftzczczc.yjkft.bbroot.com` → `206.187.201.175`，香港 AS401701；公网仅 22/80/443（全端口扫描 + 控制集）。
- **主机指纹**：`OpenSSH_8.4p1 Debian-5+deb11u7`（仅密码认证）；Debian 11 + glibc 推断；nginx 隐藏版本，TLS1.3 + h2；Let's Encrypt YR1。
- **内部**：经 DNS 重绑定 SSRF 观测 `127.0.0.1` 与 `172.17.0.1` 开放 22/80/443/3000/3306；3306 非 HTTP、疑似 MySQL 未确认；3000 为 Express；主机存在 **docker0** 但无 Docker API（2375/2376 关闭）、172.17.0.2–.6 无存活容器；无云元数据响应。
- **应用**：Vue 3.5.39 + Express；JWT（iss=YujiWeb，role，tokenVersion，7d）；34 用户、管理员仅 `kftzc`（id=7）；`/uploads` 匿名可读不执行；隐藏 `/api/license*` 内部 401。
- **未知项**：内核、Node/Express 精确版本、Node UID/GID/Caps/Seccomp、systemd/容器状态、DB 引擎与 3306 归属、站点/上传目录属主与挂载、nginx 版本/配置、防火墙策略等（详见画像 §7）。

## 5. 产物与结论

- 修改：`phase21/source_audit.sh`（v2）、`phase21/STATIC_AUDIT_PLAYBOOK.md`（C/D/E/§3/§4）。
- 新增：`phase22/TARGET_HOST_PROFILE.md`、`phase22/REPORT_p22.md`、`phase22/findings_p22.json`、`phase22/make_testtree.sh`、`phase22/verify_scan.sh`、`phase22/testtree/`、`phase22/_tt_generated/`、验证报告 `verify_scan.txt` / `verify_result.txt`、rg argv 记录 `verify_rg_argv.log`。
- **结论**：扫描器缺陷已修复并通过 37 项回归；判据已收紧；目标主机黑盒画像已成型。**由于未交付源码/部署材料，静态执行边界审计仍无法对真实代码运行，仍未获 shell/root。**
