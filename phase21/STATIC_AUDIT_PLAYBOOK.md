# 服务端源码 / 部署材料：索取清单 + 静态执行边界审计手册（BBR 后端执行边界审计）

> 配套：`phase21/REPORT_p21.md`（线上主动获取尝试与阴性结论）。本文件是拿到材料后的**静态审计作业单**，以及给授权方的**材料索取清单**。
> 核心原则：只报告「外部可控输入 → 高权限执行/文件操作 → 当前部署真实可达」三者同时成立的链路；单点可疑函数不计。
> 工具版本：`phase21/source_audit.sh` **v2**（已去掉 `eval`、参数数组传递、`--hidden --no-ignore`、显式排除目录、覆盖 js/ts/json/sh/sql/yaml/env/service/Dockerfile、独立 Git 历史检查、先判定 DB 引擎再选分支）。回归验证：`bash phase22/verify_scan.sh`（合成源码树见 `phase22/testtree/`）。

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
- **不要把「uploads 对 Node 可写」等同于 RCE。** 单凭目录可写只能说明"能落文件"。要升级为 RCE 必须同时证明两条：
  1. **写入目标可控**：攻击者能控制落盘路径/文件名（穿越、可指定目录、覆盖已有可执行文件、可写 `node_modules`/模板/配置/启动脚本），而不是仅拿到一个服务端随机名文件；
  2. **文件会被消费**：服务端会 `require/import`、模板引擎渲染、解压后直接执行/安装，或被高权限任务（cron、builder、清理/备份脚本、watcher）加载或当脚本运行。
  另外还要证明**权限闭环**：写入身份与消费进程身份（同一 Node 用户、root systemd、cron 用户）之间的可写/可读关系。
  反例：随机文件名 + 扩展名白名单 + 只被当静态资源返回 → 只是文件托管/存储型 XSS 面，不是 RCE。
- 解压类：zip-slip（entry 名含 `../` 或绝对路径）、解压目标目录与覆盖策略、解压后是否执行（安装包/插件/模板）。仅存在解压库（如 jszip）不等于触发 zip-slip，必须看到 entry 名直接拼路径且无规范化校验。
- 路径拼接：`path.join(root, req.*)` 且未 `path.basename`/未校验 `startsWith(root)`；`res.sendFile(req.*)`；`res.download`。
- 文件读接口：哪些字段来自 DB 且 DB 字段可被 admin/低权写（settings、domain.landingFile、meeting-app config、icon 路径）→ 组合成 LFI 链。
- 生成任务（报告导出、二维码、打包）：输出文件名/目录是否含用户可控片段。

### D. 数据库操作 → 文件系统（**先确认引擎，再选分支**）

> 前置门禁：**不要因为看到 3306 监听就认定应用用 MySQL，也不要默认应用用 SQLite。**
> 目标主机 127.0.0.1:3306 只被观测到「非 HTTP 服务端口开放」（嗅探无 HTTP 响应），既未确认是 MySQL，更未确认 Express 实际连接它；它也可能是无关服务。先用下面四类证据定引擎，再进入对应分支；引擎未确认时只写"待验证"，不得把 `ATTACH`/`OUTFILE` 写成可利用结论。

**D0. 引擎判定（按证据强度从高到低）**
```bash
# 1) 直接依赖（package.json dependencies，优先于 lockfile 的传递依赖）
grep -nE '"(mysql2?|mariadb|sqlite3|better-sqlite3|pg|mongodb|mongoose|mssql|knex|sequelize|typeorm|prisma)"' package.json
# 2) 直接 require/import
rg -n "require\(['\"](mysql2?|mariadb|sqlite3|better-sqlite3|pg|mongodb|mongoose|mssql)['\"]\)"
# 3) 连接配置：host/port/user 来自哪里；DB_HOST/DB_PORT/MYSQL_* /mysql.createPool/new Database(...)
rg -n "createPool|createConnection|mysql\.create|new Database\(|DATABASE_URL|DB_HOST|DB_PORT|MYSQL_HOST|MYSQL_PORT|dialect" -g '*.js' -g '.env*' -g '*.yaml' -g '*.json'
# 4) schema/migrations 方言：AUTO_INCREMENT / ENGINE=InnoDB / backtick、PRAGMA / AUTOINCREMENT / sqlite_master
rg -n "AUTO_INCREMENT|ENGINE=InnoDB|PRAGMA|AUTOINCREMENT|sqlite_master|mysql" -g '*.sql' -g '*.js'
```
判定与分支选择：

| D0 结论 | 才允许检查的分支 | 说明 |
|---|---|---|
| **MYSQL / MARIADB** | D3b | `INTO OUTFILE` / `INTO DUMPFILE`（需 `FILE` 权限且受 `secure_file_priv` 限制）、`LOAD_FILE()`、`LOAD DATA LOCAL INFILE`、UDF（`lib_mysqludf`/`sys_exec`，需插件目录可写或已有 UDF）。SQLite 的 `ATTACH`/`VACUUM INTO` 与 MySQL 无关，不要作为结论。 |
| **SQLITE** | D3a | `ATTACH DATABASE '/path'` + 建表写文件、`VACUUM INTO`、`load_extension`（默认禁用）、`readfile()/writefile()`（CLI/扩展）。 |
| **POSTGRES / 其它** | 各自分支 | PG：`COPY ... TO PROGRAM` / `pg_write_file` 需超级用户；Mongo 无 SQL 文件写分支。 |
| **UNCONFIRMED / AMBIGUOUS** | 只记录，不判定 | 写明"引擎未确认（lockfile 传递依赖/端口监听不作为证据）"，列为待补证项。 |

**D1. 通用查询面**
```bash
rg -n "(db|pool|conn|connection|mysql|client)\.(query|execute|run|get|all|exec|prepare)\(" -g '*.js' | head -80
rg -n "\$\{[^}]*(req\.|body|query|params)|\+\s*(req\.|body|query|params)" -g '*.js'
```

**D2. 分引擎的危险原语（命中后必须回填 D0 结论）**
```bash
# 仅当 D0=MYSQL/MARIADB
rg -n "INTO\s+(OUTFILE|DUMPFILE)|LOAD_FILE\(|LOAD\s+DATA\s+(LOCAL\s+)?INFILE|lib_mysqludf|sys_exec" -g '*.js' -g '*.sql'
# 仅当 D0=SQLITE
rg -n "ATTACH\s+DATABASE|VACUUM\s+INTO|load_extension\(" -g '*.js' -g '*.sql'
```

**D3. settings / 配置消费**
```bash
rg -n "settings|getSetting|setSetting|saveSetting" -g '*.js' | head -60
```

检查点：
- 任何 SQL 字符串拼接（模板字面量含 `req.*`）→ 已知 9 个列表端点已测无注入；静态复核全覆盖，重点看 ORDER BY / 表名 / LIMIT / 路径参数。
- 若确认 SQLITE 且存在 SQLi：SQLite 的 `ATTACH DATABASE '/path' AS x` + 建表可**写文件**，`VACUUM INTO` 可写库副本，`load_extension` 可加载 .so → 这是 SQLite 下"数据库→文件"最直接的升级点。
- 若确认 MYSQL 且存在 SQLi：看 `FILE` 权限与 `secure_file_priv`（`SELECT @@secure_file_priv`）；`INTO OUTFILE` 不能覆盖已存在文件、导出内容受转义限制；`LOAD_FILE` 是读文件。`sys_exec` 需 UDF 已存在或插件目录可写。**先确认引擎和权限，再评估能否写 webroot/可执行目录。**
- `settings` 写入：键是否白名单？已知 `POST /api/settings` 任意键可写；静态追踪每个 `settings` 键的消费点，找**被 `fs`/`exec`/URL 取用的键**（已知 `oss_*` 是死配置、`huobi_api_host` 死配置、`custom_admin_path` 仅前端注入）。检查 `ai_api_key/ai_provider` 是否用于出站请求（SSRF 带 key?）、`telegram_proxy_host` 是否进网络请求（已测空转）。
- 数据库文件本身的位置与权限：是否在 web 根、是否可被下载；MySQL 数据目录（`/var/lib/mysql`）是否对 Node 用户可写（通常不可写，除非同机 root 或特别配置）。

### E. Node 进程身份、权限与容器边界

> 仅有源码/静态结果**不能**得出 root 结论：必须结合运行态快照。下面的检查必须区分「进程在容器内 UID 0」和「宿主机 root」，二者不是同一个结论（见 E6 判据）。

**E1. 主机真实发行版/内核**
```bash
cat /etc/os-release; uname -a; cat /proc/version
hostnamectl 2>/dev/null | head -12
systemd-detect-virt 2>/dev/null || true
```

**E2. Node 进程的真实身份与权限能力**
```bash
ps -eo pid,ppid,user,group,lstart,args | grep -E 'node|pm2' | grep -v grep
NODE_PID=<pid>
cat /proc/$NODE_PID/status | grep -E '^(Name|Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp)'
cat /proc/$NODE_PID/loginuid 2>/dev/null
readlink -f /proc/$NODE_PID/exe; readlink -f /proc/$NODE_PID/cwd; readlink -f /proc/$NODE_PID/root
tr '\0' '\n' < /proc/$NODE_PID/environ | sed -E 's/(SECRET|TOKEN|PASSWORD|PASS|KEY)=.*/\1=<redacted>/'
# 解码 CapEff（若 capsh 不存在，按 bit 表手算：CAP_SYS_ADMIN=21, CAP_DAC_OVERRIDE=1, CAP_SETUID=7, CAP_SETGID=6）
capsh --decode=$(grep -E '^CapEff:' /proc/$NODE_PID/status | awk '{print $2}') 2>/dev/null || true
```
判读要点：
- `Uid` 四列是 real/effective/saved/fs；`CapEff` 非 0 说明有 capability（容器默认常保留一组受限 cap，**不等于**宿主 root）。
- `NoNewPrivs=1`、`Seccomp=2`（filter）说明降权/沙箱。`Groups` 是否含 `docker`/`adm`/`sudo` 等特权组。
- `loginuid` 为 4294967295（unset）常见于服务/容器进程，不是用户登录会话。

**E3. 容器 / 命名空间 / UID 映射 / 内存挂载方式**
```bash
cat /proc/1/cgroup; cat /proc/$NODE_PID/cgroup        # v1: /docker/<id> 或 v2: 0::/
ls -l /proc/$NODE_PID/ns/; ls -l /proc/1/ns/          # mnt/pid/user/net/ipc/uts/cgroup 是否与 1 号相同
cat /proc/$NODE_PID/uid_map; cat /proc/$NODE_PID/gid_map
ls -la /.dockerenv /run/.containerenv 2>/dev/null
mount | grep -E 'overlay|aufs|docker|containerd|kubelet'
findmnt -T <站点根> -o TARGET,SOURCE,FSTYPE,OPTIONS
cat /proc/$NODE_PID/mountinfo | head -30
```
判读要点：
- `uid_map` 第一行 `0 1000 1` 表示容器内 UID 0 映射到宿主 UID 1000（非宿主 root）；`0 0 1` 才是映射到宿主 UID 0，但仍要结合 namespace/capabilities。
- `overlay` 根文件系统 + `/.dockerenv` 或 cgroup 含 docker/containerd → 在容器里；`mnt` namespace 与 PID 1 相同 ≠ 一定在宿主机（PID 1 可能本身就是容器 init）。
- `/proc/<pid>/root` 可能指向容器内 rootfs；`mountinfo` 里看是否出现宿主路径（如 `/var/lib/docker/...`）或 `docker.sock` 挂载。

**E4. 服务目录、配置目录、上传目录的属主/权限/挂载**
```bash
namei -l <站点根>/uploads
stat -c '%U %G %a %U:%G %n' <站点根> <站点根>/uploads <站点根>/uploads/common <源码目录> <数据目录>
findmnt -T <站点根> -o TARGET,SOURCE,FSTYPE,OPTIONS
findmnt -T <站点根>/uploads -o TARGET,SOURCE,FSTYPE,OPTIONS
getfacl -p <站点根>/uploads 2>/dev/null | head -20
lsattr -d <站点根>/uploads 2>/dev/null || true
```
必须以「进程实际 effective uid + 该目录 owner/mode/ACL」判断是否可写，不能只看 `ls -l` 的显示用户；也要看是否只读 bind mount。

**E5. systemd 单元实际运行用户、启动方式、环境文件权限**
```bash
systemctl show -p User -p Group -p ExecStart -p EnvironmentFiles -p FragmentPath -p MainPID \
  -p NoNewPrivileges -p ProtectSystem -p ProtectHome -p PrivateTmp -p CapabilityBoundingSet <service>
systemctl cat <service>
ls -la /etc/systemd/system/<service>.service.d 2>/dev/null
stat -c '%U %G %a %n' /etc/app.env /etc/systemd/system/<service>.service 2>/dev/null
ps -o pid,user,group,args -p $(systemctl show -p MainPID --value <service>) 2>/dev/null
crontab -l; ls -la /etc/cron.d /etc/cron.daily /etc/cron.hourly 2>/dev/null
ps -eo pid,user,group,args | grep -E 'nginx|mysql|mariadbd|sshd|docker|containerd' | grep -v grep
```
判读要点：
- `User=` 缺失通常意味着 systemd 以 root 启动（需 `systemctl show -p User` 输出为空 + `MainPID` 对应 `ps` 为 root 才能确认）。
- `EnvironmentFile=` 文件若对非 root 可写/可读，可注入环境变量影响服务；`ExecStart=` 是否 `/bin/sh -c` 包装。
- `CapabilityBoundingSet`/`NoNewPrivileges`/`ProtectSystem` 等 hardening 决定即便进程是 root 也未必能做宿主级操作。

**E6. 判据：容器内 UID 0 ≠ 宿主机 root**
必须分开记录并下结论：
1. **在哪个命名空间**：`uid_map` 是否 `0 0 1`；`/proc/PID/ns/{mnt,pid,user,net}` 与宿主 init（或 `/proc/1`）是否相同；是否在容器 rootfs（overlay + cgroup 容器 ID）。
2. **实际能力**：`CapEff` 是否包含 `CAP_SYS_ADMIN`/`CAP_DAC_OVERRIDE`/`CAP_SETUID` 等；`NoNewPrivs`/`Seccomp` 状态；`docker.sock` 是否挂载（有则另算容器逃逸面，不等于直接 root）。
3. **可写目标**：能否写宿主挂载的目录/卷、宿主进程可读的配置、`/etc` systemd unit、root cron 脚本；只写容器内临时层不算宿主 root。
4. **进程身份**：`ps` 显示的 `USER=root` 只代表 namespace 内；必须结合 `uid_map`/cgroup/`/proc/PID/root` 判定。
5. 记录内核：`uname -a` 是宿主内核（容器共享内核），`/etc/os-release` 是容器用户态发行版；两者不一致是容器线索。
6. 结论必须写成：`容器内 root（映射宿主 UID x，caps ...，无 docker.sock）` 或 `宿主机 root（uid 0，caps ...，可写 ...）`；不要用单个 `id`/`whoami` 输出写"已 root"。

检查点：
- node 进程 user 是否 root 或与 nginx 同用户；`uploads` 是否对 node 可写、代码目录是否对 node 可写。**注意：仅在「攻击者可控制写入目标 + 文件被服务端/高权限任务消费」时才升级为 RCE（见 §2 C）；仅 `uploads` 可写只是文件写入面。**
- 容器内是否挂载 `docker.sock`（有则容器逃逸面）；`User` 是否非 root。
- systemd unit 的 `ExecStart` 是否用 shell 包装、`EnvironmentFile` 是否可被非 root 改写。
- **root 级 cron/清理脚本**：是否 `find /uploads -mtime` + `rm`/`tar` 处理用户可控文件名（文件名注入/通配符注入）；备份脚本是否打包 uploads。
- 已知事实（供比对）：目标主机有 Docker（docker0 172.17.0.1 存在）但无 2375/2376 API、无存活容器；nginx:80/443 与 Node:3000 监听 0.0.0.0；127.0.0.1:3306 非 HTTP 服务（疑似 MySQL，**未确认**；应用实际数据库引擎亦未确认）；OpenSSH 8.4p1 Debian-5+deb11u7。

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
| `127.0.0.1:3306`（非 HTTP 服务，疑似 MySQL，**未确认**） | 仅本机进程 | 端口开放经 SSRF 盲探确认；非 HTTP 协议，HTTP 盲打无意义 | 先用 D0 确认应用是否真的用 MySQL/该端口；若确认 MySQL 再查凭据是否在 `.env`、是否有 `INTO OUTFILE`/导出接口 |

---

## 4. 拿到源码后的 30 分钟 Triage 顺序

1. `npm ls --depth=0` / lockfile → 对照已知 CVE（express/multer/unzip/tar/jsonwebtoken/axios/fetch 版本）；**先看 `source_audit.sh` §0b 的 `DB_ENGINE_VERDICT`**，用 package.json 直接依赖 + `require()` + 连接配置 + schema 定引擎（3306 端口不构成证据）。
2. `source_audit.sh` B 组输出（child_process + shell）→ 对每个调用点回答 B 组 5 问。
3. C 组输出 → 找用户输入直达路径/写入参数的位置，并逐条套用 C 的 RCE 两条门槛（写入目标可控 + 文件被消费）；仅 uploads 可写不升级。
4. 路由挂载顺序（A 组）→ 确认没有"未鉴权但有副作用"的路由；对比已枚举的 216+1144 条路由清单找**新**路由。
5. D 组按 0b 引擎结论选分支（SQLite vs MySQL）；settings 键消费全图 → 与 E 组运行态交叉：先区分容器内 UID 0 与宿主 root（E6），再看写入/执行权限闭环，判定是否达 RCE。
6. 把每个候选按「输入可控性 × 校验强度 × 目录/权限可达性」打分，只把**当前部署可达**的写成结论；历史（F 组）里删除的路由/密钥单列，需验证当前是否仍可用（旧 token、旧配置、备份）。
