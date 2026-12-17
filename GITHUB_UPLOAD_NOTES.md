# 工作区上传说明（GitHub: dauminhquy966-hash/fggsgtyuj）

- 来源：`spaces/2026_12_15_22-01-34/recon_20261217/`（渗透测试完整工作区）+ `.workbuddy/memory/` 日志。
- 仓库为 **public**，因此对副本中的活跃 JWT（Bearer token）做了统一脱敏：
  `eyJ...` 仅保留 header 与 payload 前 24 字符，签名段替换为 `<REDACTED_PUBLIC_REPO>`；原工作区文件未改动。
- 未包含：`phase6/wordlists/rockyou.txt`（139 MB，超过 GitHub 单文件 100 MB 硬限制）。
  其余文件（含 `phase10_tx` 内 66 MB 靶场镜像包）均完整上传。
- 目录结构与原工作区一致：`README.md` 为总报告（§1–§25），`phase*/` 为各阶段报告、findings JSON、脚本与证据。
