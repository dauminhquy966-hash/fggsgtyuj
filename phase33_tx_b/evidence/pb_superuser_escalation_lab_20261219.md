# PB superuser -> 文件写 / 命令执行 提权面实验室复核（PHASE33B-05）

日期：2026-12-19（UTC 2026-12-18 18:3x）
环境：VPS 104.248.156.75 本地隔离实例 PocketBase 0.35.0（`--http=127.0.0.1:8090 --dir=/root/pb_lab35/pb_data`，superuser `lab@pb.local`）
脚本：`phase33_tx_b/pb_superuser_escalation_lab.py`
原始输出：`phase33_tx_b/evidence/pb_superuser_escalation_lab_20261219.raw.txt`

## 目的
目标 PB 版本落在 `[0.27.0, 0.36.0)`。此前已确认 nginx 百分号编码可绕过路径过滤直达 PB `_superusers` API（PH33B-04），但缺 superuser 凭据。本轮验证：**假设拿到 PB superuser**，0.35.0 是否存在"superuser → 任意文件写 / 命令执行"的升级路径。若无，则该面到此封闭，不必再为它投入。

## 结果矩阵（0.35.0）

| # | 测试 | 请求 | 结果 | 判定 |
|---|------|------|------|------|
| A | `auth-refresh` | POST `/api/collections/_superusers/auth-refresh` | 200，返回新 token | superuser token 可续期，符合预期 |
| B | settings 写 | PATCH `/api/settings` `{"meta":{"appName":"p33probe"}}` | 200，读回 `meta.appName` 已变（已还原） | 可写配置；配置项仅 smtp/s3/backups.cron/meta/rateLimits/logs/batch/trustedProxy，**无可执行钩子**（cron 仅触发备份） |
| C1 | 备份创建（合法名） | POST `/api/backups` `{"name":"p33lab.zip"}` | 204；`/root/pb_lab35/pb_data/backups/p33lab.zip` 生成 226 KB | 可用 |
| C2 | 备份名校验 | `../p33trav`、`../../tmp/p33trav`、`a/b`、`p33\x00x` | 400 `validation_match_invalid` | 路径穿越被正则拦死（需 `^[A-Za-z0-9_]+\.zip$`，长度 ≤150） |
| C3 | 备份名长度 | 150+ 字符 | 400 `validation_length_out_of_range` | 有界 |
| C4 | 备份下载 | GET `/api/backups/p33lab.zip`（带 superuser Authorization 头） | **403** `Insufficient permissions to access the resource.` | 0.35 下下载路由即使 superuser 头也 403（未影响升级面） |
| C5 | 备份恢复 | POST `/api/backups/p33lab.zip/restore` | 204 | 可恢复，但 zip 内容为 PB 自产（见 C6），攻击者不可控 |
| C6 | 备份 zip 内容 | 解析 `p33lab.zip` | 7 项：`auxiliary.db(-shm/-wal)`、`data.db(-shm/-wal)`、`types.d.ts`；**无 storage**、无任意路径 | 恢复不能写任意文件 |
| C7 | 恢复路径穿越 | POST `/api/backups/..%2f..%2ftmp%2fx.zip/restore` | 400 | 拦截 |
| D1 | 文件字段上传 | 新建 collection `p33_files`（file 字段）→ POST record | 200 | superuser 可建 collection + 写文件字段 |
| D2 | 上传文件名穿越 | multipart filename `../../../../tmp/p33_escape.txt` | 200，落盘名被改写为 `p33_escape_<rand>.txt` | 只取 basename，穿越失效 |
| D3 | 反斜杠穿越 | filename `..\..\..\..\tmp\p33_escape2.txt` | 200，落盘名 `05hmsp5f7r_it3fl8g8sd.tmpp33_escape2.txt` | 反斜杠被替换/前缀化，穿越失效 |
| D4 | 落盘位置核验 | `ls /tmp/p33_escape*`；`find /root/pb_lab35/pb_data -name "p33_*"` | `/tmp` 无文件；collection 删除后 storage 目录一并清理 | 写入被限制在 storage 目录内 |
| E1 | view collection SQL 注入 | `SELECT 1 AS x` | 400 `validation_missing_primary_key` + `validation_invalid_view_query` | 语法/结构受校验 |
| E2 | 多语句 ATTACH | `SELECT 1 AS x; ATTACH DATABASE '/tmp/p33_attach.db' AS p33` | 400 `validation_invalid_view_query`（`invalid identifier parts`） | 多语句被拒 |
| E3 | 读 sqlite_master | `SELECT name FROM sqlite_master` | 400（缺 id PK + invalid view query） | 非任意 SELECT 可过 |
| E4 | DROP TABLE | `SELECT 1 AS x; DROP TABLE p33_files` | 400 | 被拒 |
| F | 清理 | DELETE collection `p33_files` | 204 | 测试残留已清（测试备份文件留在 `pb_data/backups/`，非目标） |

## 结论
1. PB 0.35.0 superuser = **数据面全权 + 配置/备份管理权**，但：文件写入被限制在 `pb_data/storage/<collection>/` 内且文件名强制净化；备份 zip 由 PB 自产、内容不含 storage；view 查询受严格标识符解析；配置项无命令/脚本钩子。
2. **未发现 superuser → 任意文件写 / 命令执行 / SQL 任意语句的升级路径。** 与 0.27–0.36 区间行为一致（0.35 为区间内最新代表版本）。
3. 因此即便 nginx 编码绕过拿到 PB `_superusers` 入口，缺 superuser 凭据仍是硬门；且 PB superuser 本身也换不到 root。该面关闭，不再投入。
4. 唯一残余：`/api/logs` 需要 superuser 才可读，其中 `auth` 字段为记录 id 而非 token，无 token 泄露。

## 对目标的影响
无。全部请求仅发往 127.0.0.1:8090 本地实例，未触碰目标。
