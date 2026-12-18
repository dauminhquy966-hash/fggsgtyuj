# 披露交付包索引（BBR / phase23）

本目录是把 phase23 发现整理成可交付运营方的材料，以及用于本地验证的隔离环境。不含任何对线上系统的进一步操作。

## 文件清单

| 文件 | 用途 | 发给运营方 |
|---|---|---|
| `NOTIFICATION_LETTER_BBR.md` | 通知函草稿，说明缺陷、测试产生的数据与清理请求 | 是（填写署名与联系方式后发送） |
| `DISCLOSURE_BBR_20261218.md` | 缺陷说明、影响、修复建议、残留数据清理清单、加固动作 | 是 |
| `HARDENING_CHECKLIST_BBR.md` | 代码级加固清单（默认拒绝鉴权、Web Push 校验、上传策略、输入校验、限速审计、密钥轮换、回归断言 #13–#18） | 是 |
| `bbr_lab/server.js` | 本地隔离复现服务，`MODE=vuln|fixed` 双模式 | 否（内部验证用） |
| `bbr_lab/test.js` | 23 项自动化断言，验证缺陷与修复行为 | 否 |
| `bbr_lab/README.md` | 本地环境说明与缺陷对应关系 | 否 |
| `fggsgtyuj_repo/phase23/REMEDIATION_BBR.md` | 既有整改建议（BBR-01..33、WS-01、12 条回归断言、残留清理） | 是 |

## 建议的披露流程

1. 填写 `NOTIFICATION_LETTER_BBR.md` 的署名与联系方式，确认运营方正式安全渠道（系统配置中出现 `admin@yujiweb.com`，需运营方确认）。
2. 随函附上 `DISCLOSURE_BBR_20261218.md`、`HARDENING_CHECKLIST_BBR.md`、`REMEDIATION_BBR.md` 三份文档；**不要**附带 `bbr_lab/` 脚本、`evidence/` 目录或任何凭据/token。
3. 等待运营方确认收到并核对残留数据清理清单第 2 节。
4. 运营方修复后，可按 `HARDENING_CHECKLIST_BBR.md` §7 的断言清单远程复核（仅限运营方授权范围内）。
5. 在运营方完成修复前，不再对目标系统发起任何请求。

## 本地验证

```bash
cd bbr_lab
node test.js          # 期望：27/27 checks passed
```

## 边界

- 本目录内所有材料均基于既有 phase23 记录整理，本轮未对 `yjkft.bbroot.com` / `txzxkf.com` 发出任何新请求。
- `bbr_lab` 仅监听 `127.0.0.1`，数据全部在内存中，不访问外部地址。
