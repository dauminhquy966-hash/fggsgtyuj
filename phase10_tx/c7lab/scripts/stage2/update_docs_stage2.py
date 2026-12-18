#!/usr/bin/env python3
# Update docs for stage-II local evaluation round (2026-12-18 02:00-02:35 UTC).
# Appends: REPORT.md §3.16 + 产物清单 bullets; findings PH10-STAGE2-01; README §21 bullet;
# memory log; HANDOVER table rows + §8 rows. Run from recon_20261217 root.
import json, io, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
# script path: recon_20261217/phase10_tx/c7lab/scripts/stage2/update_docs_stage2.py
# -> dirname x5 = recon_20261217
print('ROOT=', ROOT)

# ---------- REPORT.md ----------
report_path = os.path.join(ROOT, 'phase10_tx', 'REPORT.md')
report = open(report_path, encoding='utf-8').read()
sec = '''## 3.16 阶段 II（worker → root）本地评估：CVE-2026-136270 穷举为阴性、setuid 面与内核 LPE 复核（2026-12-18 02:00–02:35 UTC，目标零请求）

承接 §3.15（阶段 I worker 级 `system()` 已在本地 1.20.1/glibc 2.17 证明），本轮在同一容器 `c7nginx` 内做阶段 II 候选验证，全部本地、目标 0 请求。

### 3.16.1 CVE-2026-136270（OUTPUT_CHARSET 格式串）穷举：无可达 `%n` 写原语（阴性）

- **方法**（脚本 `c7lab/scripts/stage2/`：`extract_mo_all.py`、`scan_iconv.py`、`warn_sites.py`、`sink_conv.py`、`xref_scan.py`、`probe_setuid.sh`、`dyn_demo.sh`；证据 `c7lab/evidence/stage2_*`）：
  - 从 CentOS 7.9.2009 RPM（glibc-common / shadow-utils / util-linux / pam）提取 **79 种语言、167 个 .mo、96,774 条 msgstr**；用**容器内 glibc 2.17 的 iconv**（ctypes 直调 `libc.so.6`）对 `iconv -l` 的 **1,178 个字符集**做逐字符探测（探测串排除 `%` 本身 → 0x25 只能由转换产生），按逐字符输出签名去重得 **232 种字符集行为**；对每条可能产出 0x25 的 msgstr 逐条转换（`msgstr+NUL`，取首个 NUL 前的 C 串，与 `printf` 所见一致），用 printf 语法正则匹配写指令（`%n`/`%hn`/`%hhn`/`%1$n` 等，正确处理 `%%` 转义与 plural NUL 分段）。
  - **结果 1（转换生成 `%n`）**：全库仅 **32 条 (charset, catalog, msgid) 组合**：`ISO-2022-KR` **24 条**（zh_CN/zh_TW 目录：KSC5601 把"不"等字编码为 `0x25 0x6e`，如 libc.mo `Operation not permitted`→`不支持的操作`、shadow.mo/util-linux.mo 多条）；`ISO-2022-CN-EXT`/`ISO-2022-CN` **2 条**（ja shadow.mo，转换串含 `%j8n` 形式的 `%n`）；`UCS-2BE/UTF-16BE` **1 条**（ja libc.mo）；其余 0。另有 3 条 ISO-2022-JP 系命中为 libc.mo 原文自带 `%n` 的断言串（`...\n%n`），非转换生成。**这 32 条消息的 msgid 与全部 setuid 非 FORTIFY sink msgid 精确比对 0 命中**（且多数 msgid 根本不出现在任何 setuid 二进制中）。
  - **结果 2（反向：可达 sink）**：对 15 个 setuid/setgid 二进制（chage/chfn/chsh/gpasswd/mount/newgrp/passwd/su/umount/write/groups/dbus-daemon-launch-helper/utempter/pam_timestamp_check/unix_chkpwd）反汇编，抽出 **146 个 `warn/warnx/err/errx/vwarn` 调用点**，其中 **128 个**由 `gettext/dcgettext/dcngettext` 提供格式串（去重 **91 个 msgid**；其余 setuid 的格式串走 `__printf_chk/__fprintf_chk`，含 `%n` 时被 FORTIFY 直接 SIGABRT）。91 个 sink msgid 中 **87 个有翻译**；在 9 个关键字符集（ISO-2022-JP / JP-2 / KR / CN / CN-EXT、UTF-16LE / BE、UCS-2BE、EBCDIC-CP-US）下转换统计指令：`%s` 134/358/140/188/188、`%d` 20/54/20/25/25、`%X` 8、`%u`/`%x`/`%a`/`%e` 少量，**`%n` 恒为 0**（含 plural 与 zh_CN/zh_TW/ja/ko 全部语言）。
  - **动态复核**（`stage2_dyn_demo.txt`）：容器内 `localedef -i zh_TW -f UTF-8 zh_TW.UTF-8` 并装入 zh_TW 四个目录，以 `nobody` 运行 setuid `umount/chsh/su`，`LANG=zh_TW.UTF-8 OUTPUT_CHARSET=ISO-2022-KR` 时 stderr 确实输出转换字节（AT_SECURE 下 OUTPUT_CHARSET 生效，与 §3.10 的 ja 结论一致），但所选路径消息翻译不含可生成 `%n` 的字符，无写/崩溃。
  - **附带排除 CVE-2024-2961**（iconv→ISO-2022-CN-EXT 越界写，可经 OUTPUT_CHARSET 触达）：容器 glibc `2.17-326.el7_9.3` 已含修复（changelog：`CVE-2024-2961 ... (RHEL-31803)`，2.17-326.1，2024-04-16）；且 glibc 2.17 `dcigettext.c` 的转换块尾部保留 `sizeof(size_t)`=8 字节余量（`outend = freemem + freemem_size - sizeof(size_t)`，满则 realloc 重来），该类小越界落于余量内。目标若为更老 glibc（如 2.17-317）理论上存在该越界，但本靶已修、未验证可利用性，仅记录为依赖目标补丁级的待证线索。
- **判定**：CVE-2026-136270 在 CentOS 7 stock setuid 上仍只有 `%s/%d` 错位泄露/崩溃级效果，**无可达 `%n` 写原语**；阶段 II 该候选关闭。

### 3.16.2 setuid 面与内核 LPE 复核（本地容器，阴性）

- **容器基线**（`stage2_setuid_probe.txt`）：CentOS 7.9.2009；glibc 2.17-326.el7_9.3、shadow-utils 4.6-5.el7、util-linux 2.23.2-65.el7、passwd 0.79-6.el7、pam 1.1.8-23.el7、dbus 1.10.24-15.el7；**无 polkit、无 sudo**（PwnKit CVE-2021-4034 / sudo CVE-2021-3156 不适用）。setuid/setgid 共 14 个：chage/chfn/chsh/gpasswd/mount/newgrp/passwd/su/umount/write/dbus-daemon-launch-helper/utempter/pam_timestamp_check/unix_chkpwd。
- **`nobody` 行为探测**：`mount -t tmpfs` → `only root can use "--types" option`（setuid mount 仅放行 fstab `user` 项）；`umount` 仅报错；`dbus-daemon-launch-helper` 权限 4750 root:dbus → `nobody` Permission denied（不可达）；`pam_timestamp_check -d root` 返回 PAM 码 `7` 无写效果；`newgrp root` 需组口令（crypt 失败）；`su` 需口令；`write`/`utempter` 仅 setgid tty/utmp；`unix_chkpwd` 仅校验口令；`groups` 非 setuid。
- **内核 LPE**：容器与 VPS 共享宿主 6.x 内核，**3.10 内核候选无法在本靶忠实复现**；公开资料中 3.10 未提权路径（DirtyCow 类）在 2016 年后内核已修，userns/netfilter 系需未提权 user namespace（CentOS 7 默认关闭，未在目标验证），GhostLock el7 需 root-in-namespace、nginx2root SCTP 需 4.15+、Fragnesia 需 espintcp(5.6+)、CopyFail 需 algif_aead。目标具体内核小版本/配置未知，暂无可用链。
- **判定**：阶段 II（worker→root）在当前公开信息与本地验证下无可用链；阶段 I 已可稳定拿到 worker `system()`，但目标线上配置不命中（§3.13），root 端缺原语。

'''
anchor = '## 4. 产物清单'
assert anchor in report
assert '## 3.16 阶段 II' not in report
report = report.replace(anchor, sec + anchor, 1)

prod_anchor = '- `phase10_tx/evidence/`：全部原始 JSON/日志（见各节）。'
assert prod_anchor in report
prod_add = prod_anchor + '''
- `phase10_tx/c7lab/scripts/stage2/`（`extract_mo_all.py`、`scan_iconv.py`、`warn_sites.py`、`sink_conv.py`、`xref_scan.py`、`probe_setuid.sh`、`dyn_demo.sh`）、`phase10_tx/c7lab/evidence/stage2_scan_result.json`/`.log`、`stage2_warn_sites_all.json`、`stage2_sink_stats.json`、`stage2_xref_result.json`、`stage2_setuid_probe.txt`、`stage2_dyn_demo.txt`：阶段 II 本地评估（136270 穷举阴性 + setuid/内核面复核，2026-12-18，目标零请求）。'''
report = report.replace(prod_anchor, prod_add, 1)
open(report_path, 'w', encoding='utf-8', newline='\n').write(report)
print('REPORT.md updated; has 3.16:', '## 3.16 阶段 II' in report)

# ---------- findings ----------
fpath = os.path.join(ROOT, 'phase10_tx', 'findings_phase10.json')
fd = json.load(open(fpath, encoding='utf-8'))
ids = [f['id'] for f in fd['findings']]
assert 'PH10-STAGE2-01' not in ids
finding = {
    'id': 'PH10-STAGE2-01',
    'title': 'Stage-II (worker->root) local evaluation on CentOS 7: CVE-2026-136270 OUTPUT_CHARSET exhaustive scan (79 langs / 167 .mo / 96,774 msgstr x 1,178 charsets) yields 32 conversion-created %n combos, none reachable from the 146 warn/warnx/err/errx (non-FORTIFY) sink sites of setuid binaries (91 gettext msgids, 87 translated -> %n = 0 in all 9 key charsets); no polkit/sudo in CentOS 7 stock; CVE-2024-2961 patched in glibc 2.17-326.el7_9.3; kernel LPE not faithfully testable in container -> no stage-II chain',
    'ts_utc': '2026-12-18T02:00Z/02:35Z',
    'target_requests': 0,
    'writes': 'none on target; local lab container c7nginx on VPS 104.248.156.75 only',
    'lab': {
        'host': 'VPS 104.248.156.75 docker container c7nginx (CentOS 7.9.2009, glibc 2.17-326.el7_9.3)',
        'catalogs': 'glibc-common / shadow-utils / util-linux / pam RPMs from vault.centos.org 7.9.2009: 79 languages, 167 .mo files, 96,774 msgstr entries',
        'charsets': 'iconv -l 1,178 names -> 232 unique per-char behaviors; 78 with chars emitting 0x25',
        'n_hits_total': 32,
        'n_hits_by_charset': {'ISO-2022-KR': 24, 'ISO-2022-CN-EXT': 2, 'ISO-2022-CN': 2, 'UCS-2BE/UTF-16BE': 1, 'ISO-2022-JP/JP-2/JP-3': '3 pre-existing (libc.mo assertion %n, not conversion-created)'},
        'n_hits_examples': [
            'zh_CN libc.mo: "Operation not permitted" -> "不支持的操作" (不 -> KSC5601 0x25 0x6e = %n)',
            'zh_TW util-linux.mo: "unknown direction \'%s\'" -> "不明的命令" etc.',
            'ja shadow.mo + ISO-2022-CN-EXT: "メモリ割当に失敗しました" -> contains %j8n'
        ],
        'n_hits_reaching_setuid_sink': 0,
        'setuid_sinks': {'binaries': 15, 'non_fortify_sites': 146, 'gettext_sites': 128, 'unique_msgids': 91, 'msgids_with_translations': 87,
                          'directive_tally_key_charsets': {'ISO-2022-JP': {'s': 134, 'd': 20, 'n': 0}, 'ISO-2022-JP-2': {'s': 358, 'd': 54, 'n': 0},
                                                            'ISO-2022-KR': {'s': 140, 'd': 20, 'n': 0}, 'ISO-2022-CN': {'s': 188, 'd': 25, 'n': 0},
                                                            'ISO-2022-CN-EXT': {'s': 188, 'd': 25, 'n': 0}, 'UTF-16LE/BE/UCS-2BE': {'n': 0}, 'EBCDIC-CP-US': {'n': 0}}},
        'cve_2024_2961': 'fixed in glibc 2.17-326.el7_9.3 (RHEL-31803, 2024-04-16); glibc 2.17 dcigettext conversion block keeps 8-byte (sizeof(size_t)) tail slack (outend = freemem + freemem_size - 8, realloc on FULL_OUTPUT); older target glibc (e.g. 2.17-317) would be unpatched but untested',
        'setuid_inventory': ['chage', 'chfn', 'chsh', 'gpasswd', 'mount', 'newgrp', 'passwd', 'su', 'umount', 'write', 'dbus-daemon-launch-helper', 'utempter', 'pam_timestamp_check', 'unix_chkpwd'],
        'no_polkit_no_sudo': True,
        'kernel_lpe': 'not testable in container (shares VPS 6.x kernel); 3.10 candidates need userns/caps/root-in-ns or newer kernels per public info; target kernel build unknown'
    },
    'conclusion': 'CVE-2026-136270 remains leak/crash-only on CentOS 7 stock setuid (no reachable %n write primitive); stage II has no usable chain from local evidence; stage I (worker system()) stands but target config does not match (REPORT §3.13)',
    'evidence': ['phase10_tx/c7lab/evidence/stage2_scan_result.json', 'phase10_tx/c7lab/evidence/stage2_scan_result.log', 'phase10_tx/c7lab/evidence/stage2_warn_sites_all.json',
                 'phase10_tx/c7lab/evidence/stage2_sink_stats.json', 'phase10_tx/c7lab/evidence/stage2_xref_result.json', 'phase10_tx/c7lab/evidence/stage2_setuid_probe.txt',
                 'phase10_tx/c7lab/evidence/stage2_dyn_demo.txt'],
    'scripts': ['phase10_tx/c7lab/scripts/stage2/extract_mo_all.py', 'phase10_tx/c7lab/scripts/stage2/scan_iconv.py', 'phase10_tx/c7lab/scripts/stage2/warn_sites.py',
                'phase10_tx/c7lab/scripts/stage2/sink_conv.py', 'phase10_tx/c7lab/scripts/stage2/xref_scan.py', 'phase10_tx/c7lab/scripts/stage2/probe_setuid.sh', 'phase10_tx/c7lab/scripts/stage2/dyn_demo.sh']
}
fd['findings'].append(finding)
json.dump(fd, open(fpath, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
print('findings updated; count=', len(fd['findings']))

# ---------- README ----------
rpath = os.path.join(ROOT, 'README.md')
rd = open(rpath, encoding='utf-8').read()
ranchor = '\n## 21. 阶段十四（bbr 专线）'
assert ranchor in rd
bullet = '''
- **PH10-STAGE2-01（阶段 II 本地评估阴性：136270 穷举无可达 `%n` 写原语，目标零请求）**：容器 `c7nginx`（CentOS 7.9 / glibc 2.17-326.el7_9.3）内对 79 语言、167 个 .mo、96,774 条 msgstr × `iconv -l` 1,178 字符集（232 种行为）用 glibc iconv 逐条转换，仅 32 条由转换生成 `%n`（ISO-2022-KR 24 条 zh_CN/zh_TW 的"不"字→KSC5601 `0x25 0x6e`；ISO-2022-CN(-EXT) 2 条 ja shadow.mo；UCS-2BE 1 条），**均不落入任何 setuid 非 FORTIFY 槽位**；反向：15 个 setuid/setgid 二进制反汇编得 146 个 `warn/warnx/err/errx/vwarn` 调用点（128 个 gettext 槽位 / 91 msgid，87 有翻译），9 个关键字符集转换后 `%s/%d` 若干、**`%n`=0**；容器无 polkit/sudo；CVE-2024-2961 在该 glibc 已修且 gettext 转换块尾部有 8B 余量；内核 LPE 无法在容器忠实复现。阶段 II（worker→root）无可用链；`phase10_tx/REPORT.md §3.16`、`phase10_tx/c7lab/evidence/stage2_*`、脚本 `c7lab/scripts/stage2/`。'''
rd = rd.replace(ranchor, bullet + ranchor, 1)
open(rpath, 'w', encoding='utf-8', newline='\n').write(rd)
print('README updated:', 'PH10-STAGE2-01' in rd)

# ---------- memory ----------
mpath = 'C:/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34/.workbuddy/memory/2026-12-17.md'
mem = open(mpath, encoding='utf-8').read()
entry = '''
## 2026-12-18 10:30 CST 阶段 II（worker→root）本地评估：136270 穷举阴性、setuid/内核面复核（目标零请求）
- 环境：VPS `c7nginx`（CentOS 7.9，glibc 2.17-326.el7_9.3）；从 vault.centos.org 的 glibc-common/shadow-utils/util-linux/pam RPM 提取 79 语言 167 .mo 96,774 msgstr。
- 136270 穷举（`c7lab/scripts/stage2/scan_iconv.py`，ctypes 调容器 glibc iconv，1,178 字符集→232 行为）：仅 32 条转换生成 `%n`（ISO-2022-KR 24：zh_CN/zh_TW "不"→0x25 0x6e；ISO-2022-CN(-EXT) 2 ja shadow.mo；UCS-2BE 1）；全部不匹配 setuid 非 FORTIFY 槽位。
- 反向：15 个 setuid/setgid 二进制 146 个 warn/warnx/err/errx/vwarn 点，128 个 gettext 槽位=91 msgid（87 有翻译），9 关键字符集转换：%s/%d 若干、%n=0（`sink_conv.py`/`xref_scan.py`）。
- 动态：zh_TW.utf8 + OUTPUT_CHARSET=ISO-2022-KR 下 setuid umount/chsh/su 输出转换字节（AT_SECURE 生效），无 %n/无崩溃。
- 附带：CVE-2024-2961 在容器 glibc 已修（RHEL-31803）；dcigettext 转换块尾部 8B 余量（outend=freemem+freemem_size-8）。
- setuid 清单 14 个，无 polkit/sudo；mount/umount 仅 fstab、dbus helper 4750 root:dbus、pam_timestamp_check 返回 7、newgrp/su 需口令；内核 LPE 容器不可忠实复现。
- 产物：REPORT §3.16、findings `PH10-STAGE2-01`、README §21、HANDOVER 行；evidence `c7lab/evidence/stage2_*`；脚本 `c7lab/scripts/stage2/`。线上零请求。
'''
assert 'PH10-STAGE2-01' not in mem
open(mpath, 'w', encoding='utf-8', newline='\n').write(mem + entry)
print('memory updated')

# ---------- HANDOVER ----------
hpath = os.path.join(ROOT, 'HANDOVER.md')
hd = open(hpath, encoding='utf-8').read()
hanchor = '、`REPORT §3.14` |\n\n#### 3.1.2 tx 当前能力与边界'
assert hanchor in hd
newrows = ('、`REPORT §3.14` |\n'
           '| PH10-RIFT-LAB-01 | 能力证明（本地） | 本地同构靶（CentOS 7 + nginx 1.20.1 源码 + glibc 2.17）PoolSlip×Rift 链 worker 级 `system()` 连续 2 次成功（`uid=999(nginx)`，随后 worker 在 `pool->large` 处 SIGSEGV 属预期）；目标零请求；线上配置不命中（§3.13） | 已证明，本地 `phase10_tx/REPORT.md §3.15`、`c7lab/evidence/v5f_run.log` |\n'
           '| PH10-STAGE2-01 | 阴性（本地评估） | 阶段 II（worker→root）本地评估：136270 OUTPUT_CHARSET 穷举（79 语言 / 167 .mo / 96,774 msgstr × 1,178 字符集 / 232 行为）仅 32 条转换生成 `%n`，均不在 setuid 非 FORTIFY warn/err 槽位（146 调用点 / 128 gettext 槽位 / 91 msgid）；91 个 sink msgid 转换后 `%n`=0；容器无 polkit/sudo；CVE-2024-2961 已修且转换块有 8B 余量；内核 LPE 容器内不可忠实复现 | 阴性，阶段 II 无可用链；`phase10_tx/REPORT.md §3.16`、`c7lab/evidence/stage2_*` |\n\n#### 3.1.2 tx 当前能力与边界')
hd = hd.replace(hanchor, newrows, 1)

r1_old = '| tx PoolSlip×Rift 移植到 nginx 1.20.1 / glibc 2.17 | 未开始（只有参考仓库与 1.20.1 崩溃单原语） | 本地同构靶开发（不碰线上），操作者批准即可开工 |'
r1_new = '| tx PoolSlip×Rift 移植到 nginx 1.20.1 / glibc 2.17 | **已完成（本地）**：`c7nginx` 上 worker 级 `system()` 连续 2 次成功（PH10-RIFT-LAB-01，REPORT §3.15）；目标零请求 | 线上配置不命中（§3.13），无线上动作；后续仅在操作者批准窗口内讨论 |'
assert r1_old in hd
hd = hd.replace(r1_old, r1_new, 1)
r2_old = '| tx 136270 写原语 | 卡住（`__printf_chk` 阻断 `%n`；ja 目录无 `%n`） | 需探索其他 locale/catalog 或非 FORTIFY warn 路径，价值低 |'
r2_new = '| tx 136270 写原语 | **已穷举关闭（本地阴性）**：79 语言 167 .mo × 1,178 字符集仅 32 条转换生成 `%n`，均不达 setuid 非 FORTIFY sink；91 个 sink msgid 转换 `%n`=0（PH10-STAGE2-01，REPORT §3.16） | 阶段 II 无可用链；CVE-2024-2961 仅在目标 glibc 未打 2.17-326.1+ 时作为未验证线索保留 |'
assert r2_old in hd
hd = hd.replace(r2_old, r2_new, 1)
open(hpath, 'w', encoding='utf-8', newline='\n').write(hd)
print('HANDOVER updated:', 'PH10-STAGE2-01' in hd)
