# 服务端源码 / 部署材料：索取清单 + 静态执行边界审计手册（BBR 后端执行边界审计）

> 配套：`phase21/REPORT_p21.md`（线上主动获取尝试与阴性结论）。本文件是拿到材料后的**静态审计作业单**，以及给授权方的**材料索取清单**。
> 核心原则：只报告「外部可控输入 → 高权限执行/文件操作 → 当前部署真实可达」三者同时成立的链路；单点可疑函数不计。

---

## 0. 一句话结论

线上可得渠道（463 条静态/备份/源码路径、source map、错误栈、公开代码库检索）**均未拿到** Express 后端源码或部署材料；前端 bundle 里也没有 `sourceMappingURL`。要继续该方向，只能由授权方交付下列材料包，然后按 §2 的检查矩阵静态审计 + 用 `phase21/source_audit.sh` 辅助定位。

---

## 1. 向授权方索取的材料清单（按优先级）

| 级别 | 材料 | 用途 / 为什么需要 |
|---|---|---|
| **P0** | 后端完整源码树（含 `.git`，保留历史） | 路由/中间件顺序、child_process、fs、SQL 全部调用链；git 历史可看是否曾有调试接口/被删路由 |
| **P0** | `package.json` + `package-lock.json`（或 pnpm/yarn 锁文件） | 精确依赖版本（已知 CVE、模板引擎、解压库）、`scripts` 里的构建命令、`engines` |
| **P0** | 线上配置：`.env`（secret 脱敏但保留 KEY 名）、`config/*` 实际加载文件 | 找出所有「路径/命令/开关」型配置，及未在 settings 表里的隐藏配置 |
| **P0** | 进程管理：`pm2 ecosystem.config.js`（或 systemd `.service`） | `User=`、`ExecStart`、`WorkingDirectory`、环境变量、集群模式；node 是否以 root 运行 |
| **P0** | nginx 站点完整 vhost + 全局 `nginx.conf` 关键片段 | `root/alias`、`location` 匹配顺序、`client_max_body_size`、`proxy_pass`、被屏蔽前缀（已知 `/api/license*`） |
| **P1** | `Dockerfile` / `docker-compose.yml` / 构建脚本（如有） | 容器边界、挂载卷（是否挂 `docker.sock`）、容器内 user |
| **P1** | `meeting-app` 打包功能全部代码与依赖的 builder（脚本、模板、`打包环境未就绪` 判定函数） | 当前唯一「命令拼接」嫌疑面；判定函数查什么路径/可执行文件决定它是否可能被"造条件"满足 |
| **P1** | 数据库 schema（`sqlite_master` 导出 / migrations）+ 数据文件位置 | 哪些表存路径/JSON；是否有 `ATTACH`/备份/导出接口 |
| **P1** | 运行态快照：`ps -eo user,pid,ppid,args`、`ss -lntp`、`crontab -l`、`ls -la` 站点目录与 uploads | 进程实际用户、监听面、定时任务权限、目录属主/权限 |
| **P2** | 日志目录与轮转配置、备份脚本、运维脚本 | 以 root 跑且会处理上传目录/用户可控文件名的脚本是常见提权点 |
| **P2** | Node 版本（`node -v`）与 `npm ls --depth=0` | 版本级 CVE 对照 |

---

## 2. 静态审计矩阵（五大边界）

> 工具：`rg`（ripgrep）或 `grep -rnE`；下文命令在源码根目录执行。对应自动化辅助：`bash phase21/source_audit.sh <SRC_DIR>`。

### A. 路由与中间件完整实现

```bash
rg -n "express\.Router|Router\(" -g '*.js' -g '*.ts'
rg -n "app\.(use|get|post|put|delete|all|patch)\(" -g '*.js' -g '*.ts'
rg -n "requireAuth|authMiddleware|verifyToken|jwt\.verify|authenticate" -g '*.js' | head -40
rg -n "express\.static|sendFile|res\.download" -g '*.js'
```

检查点：
- `app.use('/api/xxx', router)` 的**挂载顺序**：是否存在 router 在鉴权中间件之前挂载（已知 `/api/license/*`、`/api/admin/license/*` 被 nginx 外部屏蔽但内部 401——看鉴权是不是 router 级 `use` 早于路由匹配）。
- 每个 `router.xxx` 的处理器是否都能追溯到某个前置 `requireAuth`；有没有"忘了挂"的路由。
- 公开白名单（`/api/settings/public`、`/api/auth/*` 等）是否有副作用路由混入。
- `express.static` 的根目录：是否暴露了源码目录/`.env`/数据库文件；`index:false` 与 fallback 规则。

### B. child_process、构建任务与后台任务

```bash
rg -n "require\(['\"]child_process|from ['\"]child_process" -g '*.js'
rg -n "execSync|exec\(|spawnSync|spawn\(|execFile|fork\(" -g '*.js'
rg -n "shell\s*:\s*true" -g '*.js'
rg -n "node-cron|setInterval|setTimeout|schedule\(|agenda|bull|kue" -g '*.js'
rg -n "打包环境未就绪|meeting-app|apk|gradle|java|android" -g '*.js' | head -60
```

检查点（逐调用点回答）：
1. 命令字符串是否由模板拼接/字符串拼接拼入任何 `req.body|query|params|headers|file.originalname|DB 字段`？
2. 参数是否走 `execFile/spawn` 数组形式（无 shell）→ 风险降级；`exec`/`shell:true` + 任意用户可控片段 → 命中。
3. 入参是否被严格白名单（枚举值/正则 `^[a-z0-9-]+$`/`path.basename`）？校验发生在拼接之前还是之后？
4. `打包环境未就绪` 判定函数：查的是 `fs.existsSync(x)`、`which xxx`、还是 `execSync('which gradle')`？**判定用到的路径/二进制能否由攻击面创建**（上传目录、`settings` 可写键、`/uploads` 写入、tmp 写入）→ 若能，即"造条件"让构建进入命令拼接。
5. 定时/后台任务：是否以更高权限运行、是否处理用户上传内容（解压、转码、清理）。

### C. 文件上传 / 解压 / 生成 / 路径处理

```bash
rg -n "multer|diskStorage|memoryStorage|originalname|destination|filename" -g '*.js'
rg -n "unzip|adm-zip|yauzl|yazl|tar\.|extract|DecompressionStream|zlib\." -g '*.js'
rg -n "fs\.(writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|rename|renameSync|copyFile|copyFileSync|unlink|unlinkSync|rm|rmSync|mkdir|mkdirSync|chmod)" -g '*.js'
rg -n "fs\.(readFile|readFileSync|createReadStream)" -g '*.js'
rg -n "path\.(join|resolve)\(" -g '*.js' | head -80
```

检查点：
- 上传：扩展名白名单 vs 魔数；`filename` 是否由服务端随机生成（已知 `/uploads/common` 随机、`/uploads/app-icons` 保留原扩展名）；落盘目录是否在 web 根且能被 nginx 以活动类型（html/js/svg）返回——已知 BBR-24/BBR-26 两处活动文档面，看是否有**落到可执行上下文**的路径（如 `.js` 被 Node `require`、nginx `include`）。
- 解压类：zip-slip（entry 名含 `../` 或绝对路径）、解压目标目录与覆盖策略、解压后是否执行（安装包/插件/模板）。
- 路径拼接：`path.join(root, req.*)` 且未 `path.basename`/未校验 `startsWith(root)`；`res.sendFile(req.*)`；`res.download`。
- 文件读接口：哪些字段来自 DB 且 DB 字段可被 admin/低权写（settings、domain.landingFile、meeting-app config、icon 路径）→ 组合成 LFI 链。
- 生成任务（报告导出、二维码、打包）：输出文件名/目录是否含用户可控片段。

### D. 数据库操作 → 文件系统

```bash
rg -n "sqlite3|better-sqlite3|knex|sequelize|typeorm|prisma|mysql2?|pg\b" -g '*.js' | head -30
rg -n "(db|pool|conn|connection)\.(run|get|all|exec|prepare|query)\(" -g '*.js' | head -80
rg -n "ATTACH|VACUUM INTO|load_extension|\.backup\(|readfile\(|writefile\(|load_file\(" -g '*.js'
rg -n "db\.exec\(|execSync.*sqlite|sqlite3 .*\.backup" -g '*.js'
rg -n "settings|getSetting|setSetting|saveSetting" -g '*.js' | head -60
```

检查点：
- 任何 SQL 字符串拼接（模板字面量含 `req.*`）→ 已知 9 个列表端点已测无注入；静态复核全覆盖，重点看 ORDER BY / 表名 / LIMIT / 路径参数。
- 若存在 SQLi：SQLite 的 `ATTACH DATABASE '/path' AS x` + 建表可**写文件**，`VACUUM INTO` 可写库副本，`load_extension` 可加载 .so → 这是"数据库→文件"最直接的升级点。
- `settings` 写入：键是否白名单？已知 `POST /api/settings` 任意键可写；静态追踪每个 `settings` 键的消费点，找**被 `fs`/`exec`/URL 取用的键**（已知 `oss_*` 是死配置、`huobi_api_host` 死配置、`custom_admin_path` 仅前端注入）。检查 `ai_api_key/ai_provider` 是否用于出站请求（SSRF 带 key?）、telegram_proxy_host 是否进网络请求（已测空转）。
- 数据库文件本身的位置与权限：是否在 web 根、是否可被下载。

### E. Node 进程身份、权限与容器边界

（需要运行态快照）

```bash
ps -eo user,pid,ppid,args | grep -E 'node|pm2' | grep -v grep
cat /proc/<node_pid>/status | grep -E '^(Uid|Gid|Groups)'
cat /proc/<node_pid>/environ | tr '\0' '\n' | sed -E 's/(KEY|SECRET|TOKEN|PASSWORD)=.*/\1=<redacted>/'
cat /proc/1/cgroup; ls -la /var/run/docker.sock 2>/dev/null
systemctl cat <service> ; ls /etc/systemd/system/*.service
crontab -l; ls -la /etc/cron.* /etc/cron.d 2>/dev/null
ls -la <站点根> <站点根>/uploads <站点根>/uploads/common
```

检查点：
- node 进程 user 是否 root 或与 nginx 同用户；`uploads` 是否对 node 可写、代码目录是否对 node 可写（若可写 → 任何文件写漏洞都变 RCE：覆写入口 js / 模板）。
- 容器内是否挂载 `docker.sock`（有则容器逃逸面）；`User` 是否非 root。
- systemd unit 的 `ExecStart` 是否用 shell 包装、`EnvironmentFile` 是否可被非 root 改写。
- **root 级 cron/清理脚本**：是否 `find /uploads -mtime` + `rm`/`tar` 处理用户可控文件名（文件名注入/通配符注入）；备份脚本是否打包 uploads。
- 已知事实（供比对）：目标主机有 Docker（docker0 172.17.0.1 存在）但无 2375/2376 API、无存活容器；nginx:80/443 与 Node:3000 监听 0.0.0.0；MySQL 仅 127.0.0.1:3306；OpenSSH 8.4p1 Debian-5+deb11u7。

---

## 3. 已证「外部可控入口」清单（把静态发现映射到可达性）

| 可达面 | 谁可用 | 已证能力 | 审计时重点 |
|---|---|---|---|
| `POST /api/caiji/xianyu`、`/api/caiji/jiaoyiyou`、`/api/order/upload-remote-image` | **任意登录用户**（低权 `@xk5520` 即可） | 服务端 fetch 任意 URL；DNS 重绑定可打 `127.0.0.1:*` 与 `172.17.0.1:*`（GET、无自定义头、只回显 title/价格/图片字段） | 新发现任何 fetch 入口 → 是否支持 headers/body/方法 → 能否把 SSRF 升级为带 `Authorization` 的内部 API 调用 |
| `POST /api/meeting-app/config`（icon） | 任意登录用户（需自建 meetingId 或任意字符串——已知无校验） | 任意扩展名文件写入 `/uploads/app-icons/`，同源可执行 HTML/SVG（BBR-24） | 静态看 icon 文件名是否进入任何 `exec/fetch` 或构建流程 |
| `POST /api/upload` | 任意登录用户 | 严格白名单上传（BBR-29） | 白名单文件类型是否被后续逻辑当作配置/数据读取 |
| `POST /api/admin/upload` | 管理员 | `.xhtml/.shtml` 活动文档（BBR-26） | 同上；能否以 `.xhtml` 触发内部浏览器（无 bot 则否） |
| `POST /api/settings` | 管理员 | 任意键写入（无白名单） | 哪些键进入 `fs/exec/网络请求`（静态全量追） |
| `POST /api/meeting-app/config` | 任意登录用户 | 任意 JSON 字段整体入库（BBR-31） | 字段是否被任何 `fs/exec` 读取 |
| 内部 `:3000`（仅经 SSRF 可达） | 任意登录用户（盲） | nginx 外部屏蔽的 `/api/license*`、`/api/admin/license*`（内部 401） | 源码到手后确认 license 模块是否读文件/调命令 → SSRF 只能 GET 无头，但若有 `?token=` 之类可试 |
| MySQL `127.0.0.1:3306` | 仅本机进程 | 仅 SSRF 盲探（HTTP 打到 MySQL 端口无效） | 凭据是否在 `.env`、是否有 `ATTACH`/导出接口 |

---

## 4. 拿到源码后的 30 分钟 Triage 顺序

1. `npm ls --depth=0` / lockfile → 对照已知 CVE（express/multer/unzip/tar/jsonwebtoken/sqlite3/axios/fetch 版本）。
2. `source_audit.sh` 第一段输出（child_process + shell）→ 对每个调用点回答 B 组 5 问。
3. `fs.write/exec` 语义拼接（C 组）→ 找用户输入直达参数的位置。
4. 路由挂载顺序（A 组）→ 确认没有"未鉴权但有副作用"的路由；对比已枚举的 216+1144 条路由清单找**新**路由。
5. settings 键消费全图（D 组）→ 与 E 组运行身份/权限交叉：node 是否 root / uploads 是否可写 → 判定任一文件写/命令注入是否已达 RCE。
6. 把每个候选按「输入可控性 × 校验强度 × 目录/权限可达性」打分，只把**当前部署可达**的写成结论。
