# 版本固定清单

本工具包在以下组合下完成端到端复现（未认证 RCE + TTY shell）。

| 组件 | 固定值 | 备注 |
|---|---|---|
| 目标镜像 | `nginx@sha256:5ab5b0b01097420873a3f3330f44248e34a3c2a3e8d5ee30658aeae8cb7435da` | nginx 1.31.8 / Debian 13；**必须用 digest**，tag 会漂移 |
| 漏洞版本 | nginx 1.31.8 | 修复版本 1.31.9（2026-11-18）/ 1.30.7 |
| 利用实现 | `https://github.com/sfewer-r7/CVE-2026-123007` @ `ebff45f1` | 由 `scripts/05-fetch-exploit.sh` 拉取 |
| 堆布局 profile | `golden-nginx-1.31.8-debian13-amd64` | 与镜像 digest 绑定 |
| Python | **CPython 3.13.12**（已验证）；3.11/3.12 可用；**避免 3.14**（leak profile 失配） | 用 venv 隔离 |
| Python 依赖 | 见 `tools/requirements.txt`（含 `cryptography==49.0.0`） | 用 venv 隔离 |
| 编译器 | gcc 15.2（`cc`） | 编译 `streamer.c`，需 `-lcrypto` |
| OpenSSL（客户端） | 3.6.3 | 实测 |
| CPU | 需 `avx512f` + `avx512vl` | 实测 AMD Ryzen 9 9950X |
| Docker | 28.5.2 | 能拉官方镜像 |
| 宿主内核 | 6.19.14+kali-amd64 | 与本漏洞无关（仅容器内 RCE） |

## 网络/资源消耗

| 项 | 值 |
|---|---|
| 单次利用上行流量 | 约 100–120 GiB（15 GiB 载体 + 8,589,934,593 帧 WINDOW_UPDATE） |
| 单次耗时 | 105–115 秒 |
| 首次命中率 | 约 3/4（失败为 `auxiliary pin N failed`） |
| 建议最小磁盘 | 5 GB（源码 + venv + 日志） |
