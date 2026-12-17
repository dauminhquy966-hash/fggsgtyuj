# 第三方利用仓库后门审计结论

> 审计对象：`github.com/sfewer-r7/CVE-2026-123007`（本地克隆 @ `ebff45f1`）
> 结论：**未发现后门**。以下为判据与可复核命令。

---

## 1. 结论摘要

| 判据 | 结果 | 说明 |
|---|---|---|
| 预编译二进制夹带 | **无** | 仓库只有 328 行 `streamer.c`，由 `cc` 本地编译；无 ELF/脚本载荷 |
| 外部回连/C2 | **无** | 全部网络目标为 `127.0.0.1` 或用户 `--target` 指定值 |
| 数据外传 | **无** | 无 `requests`/`urllib`/`http.client`；无 DNS/ICMP 通道 |
| 凭据窃取 | **无** | 仓库代码 0 命中 `~/.ssh`、`~/.aws`、`/etc/shadow`、`authorized_keys` |
| 持久化 | **无** | 无 crontab/systemd/bashrc/注册表写入 |
| 混淆执行 | **无** | 无 `eval/exec/pickle/marshal/b64decode`；无可疑超长字节串 |
| 下载后执行 | **无** | 无 `curl|bash`、`wget` 落地执行 |
| 伪装文件 | **无** | 仓库内 GIF 为纯 GIF：无 `PK\x03\x04`、无 `\x7fELF`、无 `<script>` 夹带 |
| 子进程滥用 | **低风险** | 仅调用本地编译的 `streamer` 与 profile 校验工具 |

---

## 2. 可复核命令（只读）

```bash
cd third_party/CVE-2026-123007

# 2.1 危险调用
grep -rnE "os\.system|subprocess|eval\(|exec\(|compile\(|__import__|pickle|marshal|b64decode|fromhex" \
     --include='*.py' . | grep -v '^./.git'

# 2.2 外联主机（应只有 127.0.0.1 与文档站点）
grep -rhoE "https?://[A-Za-z0-9._-]+" --include='*.py' --include='*.md' --include='*.c' . \
  | sort | uniq -c | sort -rn | head -20

# 2.3 凭据/持久化
grep -rnE "\.ssh|\.aws|authorized_keys|crontab|bashrc|/etc/shadow" --include='*.py' --include='*.c' . \
  | grep -v '^./.git'            # 期望：0 命中

# 2.4 是否夹带二进制
find . -path ./.git -prune -o -type f -print0 | xargs -0 file \
  | grep -viE "text|ASCII|UTF-8|JSON|empty"     # 期望：仅图片/无可执行

# 2.5 GIF 多态检查
python3 - <<'EOF'
d = open('nginx-http2-rce-720p-8x.gif','rb').read()
print('size', len(d), 'head', d[:6])
print('zip:', d.find(b'PK\x03\x04'), 'elf:', d.find(b'\x7fELF'), 'script:', d.lower().find(b'<script'))
EOF
# 期望：head 为 GIF89a，三个 find 均返回 -1
```

---

## 3. 使用建议（供应链卫生）

1. **固定 commit**：`git checkout ebff45f1`，不要跟随 `main` 分支漂移。
2. **只用源码编译**：不要下载任何“release 二进制”；仓库文档里提到的 supplied binary 若存在，先用 `sha256sum` 与文档比对，不匹配则拒绝使用。
3. **Python 依赖固定**：按 `tools/requirements.txt` 安装，避免 `pip install` 浮动版本。
4. **隔离运行**：在一次性容器/VM 中执行，不要在生产网段直接跑（利用本身会产生 100+ GiB 上行流量）。
5. **审计范围声明**：本审计为**静态代码审计 + 运行行为观察**，不能排除上游依赖（PyPI 包本身）被投毒的可能；生产使用前建议对 `cryptography` 等依赖做哈希校验。

---

## 4. 与另一个仓库的区分（易混淆）

| 仓库/资料 | 性质 | 本工具包是否依赖 |
|---|---|---|
| `xint.io/blog/nginx2root-remote-code-execution` | 原理公告，**明确省略**最终利用步骤 | 仅作原理参考 |
| `lqvp/nginx2root` | 10 个 nginx CVE 的 lab/PoC 集合；内核 LPE 仅到 TRIGGERED，无武器化 | 不依赖（可选对照） |
| `sfewer-r7/CVE-2026-123007` | **完整可利用实现**（含地址泄露与函数指针覆盖） | **依赖**，已审计 |
