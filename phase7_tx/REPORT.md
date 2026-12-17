# 阶段七：主机面复核（慢速 naabu 全端口 + 分段 nmap connect 并集 + 端口指纹）

目标：`txzxkf.com` → `38.55.99.8`（香港东涌，AS42960 VH Global）  
时间：2026-12-17 19:07–19:30 GMT+8（11:07–11:30 UTC）  
出口：**全部从 VPS `104.248.156.75` 发出**，本机未直连目标。  
范围：主机层只读复扫；应用层暂停（仅在阶段六结论上收口，未再发应用请求）。

## 1. 为什么重扫（上一轮结论不可靠）

- 阶段六用的是 `masscan` 全端口（SYN 模式，`--rate 2500`），而历史对照测试里 masscan 对同类主机 9 个开放端口一个都没扫到 → SYN 扫描结果不可信。
- 另一次 `nmap -sS -Pn -p-` 跑了约 8 分钟未出结果，被中途终止，没有可用结论。
- 因此本轮改用**两种基于 TCP connect 的独立方法**并取并集：naabu connect（慢速）＋ nmap `-sT` 分段扫描。

## 2. 扫描 1：naabu connect 慢速全端口

命令（VPS，root）：

```
/root/tools/pscan/naabu -host 38.55.99.8 -p - -s connect -rate 250 -timeout 900 -retries 2 -silent -no-color -o /tmp/tx_naabu_slow.txt
```

- 用时约 6 分钟（11:10–11:16 UTC），输出 5 行，全部命中。
- 结果：`38.55.99.8:22 / :80 / :443 / :8443 / :2083`

## 3. 扫描 2：nmap TCP connect 分段复核（6 段覆盖 1–65535）

```
nmap -sT -Pn -n -p <segment> --min-rate 300 --max-retries 1 -T4 --open 38.55.99.8
# 段：1-11000, 11001-22000, 22001-33000, 33001-44000, 44001-55000, 55001-65535
```

- 每段约 28 秒，全部 rc=0，无超时截断；11:24:47–11:27:39 UTC 完成。
- 结果：

```
22/tcp   open  ssh
80/tcp   open  http
443/tcp  open  https
2083/tcp open  radsec
8443/tcp open  https-alt
```

## 4. 并集与结论

| 端口 | 来源 | 服务 | 说明 |
|---|---|---|---|
| 22 | naabu ✓ / nmap ✓ | OpenSSH 7.4 | `SSH-2.0-OpenSSH_7.4` |
| 80 | naabu ✓ / nmap ✓ | nginx 1.20.1 | 301 → `https://txzxkf.com/` |
| 443 | naabu ✓ / nmap ✓ | nginx 1.20.1 (h2) | 本站主入口 |
| 2083 | naabu ✓ / nmap ✓ | nginx（TLS） | **同站同一张证** |
| 8443 | naabu ✓ / nmap ✓ | nginx（TLS） | **同站同一张证** |

**并集 = 与阶段六 masscan 相同的 5 个端口**。两次 connect 扫描在 65,535 个端口上完全一致，没有新增端口；全端口范围内**不存在任何随机分配的宝塔面板端口**（1–65535 已两次连接实测，全部返回 RST/closed）。

## 5. 端口级指纹（TLS 证书 + 响应特征）

### 5.1 TLS 证书（443 / 2083 / 8443 三端口完全一致）

```
subject=CN=txzxkf.com
issuer=C=US, O=Let's Encrypt, CN=YR1
notBefore=Dec  9 10:50:07 2026 GMT / notAfter=Mar  9 10:50:06 2027 GMT
SHA256=29:3C:44:98:E7:C1:B6:90:DE:04:4C:3D:E2:6F:A4:71:83:BB:CF:D0:F3:33:C3:E7:9C:CE:9D:95:5D:52:2D:80
SAN=DNS:txzxkf.com, DNS:www.txzxkf.com
```

- 2083 不是面板端口：它返回的是与 443 完全相同的主体（content-length 33752、etag `"6b216124-83d8"`、title“在线客服中心”、md5 `a2f3cd05d688d413669d5375a434db8f`）。
- 8443 同理。三端口是同一 nginx 的多个 HTTPS listen，不是独立服务。
- 无自签证书、无宝塔默认证书、无 `CN=bt.cn` / `BT-Panel` 之类指纹。

### 5.2 HTTP 响应特征

| 端口 | 状态 | 关键头/内容 | 是否像宝塔 |
|---|---|---|---|
| 80 | 301 | `Server: nginx/1.20.1`，`Location: https://txzxkf.com/` | 否（普通站点跳转） |
| 443 | 200 | `server: nginx`，HSTS、CSP 系列、X-Frame-Options | 否 |
| 2083 | 200 | 同 443 同一 HTML（md5 一致），`strict-transport-security: max-age=0` | 否 |
| 8443 | 200 | 同 443 同一 HTML（md5 一致） | 否 |

- 无 `BT-Panel` / `宝塔` / `安全入口` / `登录面板` 等字样；无 `Server: BT-Panel`；无 8888 默认页；无 `X-Frame-Options: SAMEORIGIN` 之外的宝塔登录页特征；无 `Set-Cookie: bt_*`。

### 5.3 宝塔端口交叉检查

- 常用端口 8888 / 888 / 8889 / 2086 / 2087 / 2095 / 2096 / 8181 在阶段六已逐个手测，全部 closed；本轮全端口扫描进一步排除了**随机端口**的可能。
- 若面板确实安装但只监听 `127.0.0.1` 或仅放行管理 IP，远程扫描无法发现，也无法确认其存在——目前没有任何可观测证据支持“宝塔面板在本机开放”。

## 6. 对“这台机器很像宝塔环境”的判定

| 线索 | 事实 | 解读 |
|---|---|---|
| CentOS 7 / OpenSSH 7.4 | 22 端口 `OpenSSH 7.4`，与 CentOS 7 出厂版本一致 | 支持 CentOS 7，但非宝塔独有；任何 CentOS 7 都这样 |
| nginx 1.20.1 | 80/443 明示 `nginx/1.20.1` | 这是 **EPEL 7 仓库的 nginx 版本**，普通 CentOS 7 装 EPEL 也是 1.20.1；宝塔自带 nginx 亦存在 1.20.x，无法区分 |
| 2083 / 8443 额外 HTTPS 端口 | 同证书、同 html | 更可能是运维多开的 nginx TLS 入口（如为了绕过封锁的备用端口），而非面板 |
| 全端口 1–65535 无面板端口 | 两次 connect 扫描一致 | 与“宝塔面板开放”矛盾；除非面板未装、被防火墙挡或被绑定到本地 |

**结论**：主机类型可确认为 **CentOS 7 系（OpenSSH 7.4）＋ nginx 1.20.1**，但**没有发现宝塔面板的任何开放端口或指纹**。此前“像宝塔”的组合可以继续作为假设，但当前证据不足以认定，且主机层已无可继续枚举的端口面。继续在主机面投入（面板默认口令、安全入口）目前**没有目标端口可打**。

## 7. 后续

- 主机面：除非后续出现新端口/新情报（例如面板被临时开放），否则此方向已收口；SSH 22 只做了 banner 识别，未做口令尝试。
- 应用层：按指示暂停；仅当 `messages` 集合出现新数据时，对 `GET /api/collections/messages/records?filter=ticket='<T1>' || 1=1` 做**一次**复测（访客令牌 `wvnj5nfobf3u6j2`，headers 见阶段五）。
- 本轮**零写入**：只做 TCP 连接、TLS 握手与 4 次 HTTP GET/HEAD（根路径），未发送任何写请求，无副作用。

## 8. 证据文件

- `phase7_tx/evidence/tx_naabu_slow.txt` — naabu 慢速 connect 扫描输出（5 端口）
- `phase7_tx/evidence/tx_seg_scan.txt` — 分段 nmap connect 输出（并集 5 端口）
- `phase7_tx/evidence/tx_port_fingerprint.txt` — nmap -sV、三端口 TLS 指纹、HTTP 头、html md5
- `phase7_tx/findings_phase7.json` — 结构化结论
