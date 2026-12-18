#!/usr/bin/env python3
# Update docs: close the CVE-2024-2961 x OUTPUT_CHARSET lead (REPORT 3.16.3, findings PH10-STAGE2-02,
# README, memory, HANDOVER). Run from recon_20261217 root.
import json, os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
print('ROOT=', ROOT)

# ---------- REPORT ----------
report_path = os.path.join(ROOT, 'phase10_tx', 'REPORT.md')
report = open(report_path, encoding='utf-8').read()
sec = '''### 3.16.3 线索收尾：CVE-2024-2961 × OUTPUT_CHARSET 组合本地验证（glibc 2.17-317 未修 / 2.17-326 已修）

针对 §3.16.1 留的待证线索（目标若为未打 2.17-326.1+ 的 CentOS 7 glibc，`OUTPUT_CHARSET=ISO-2022-CN-EXT` 的 gettext 转换会进入 `iso-2022-cn-ext` 转换器），新建干净容器 `c7old`（`centos:7` 镜像，glibc **2.17-317.el7**，未修）与已修的 `c7nginx`（2.17-326.el7_9.3）对照；探针 `c7lab/scripts/stage2/cve2961_probe.c`（在 c7nginx 编译、动态链接，分别拷入两容器运行），证据 `c7lab/evidence/stage2_cve2961_glibc317_unpatched.txt` / `stage2_cve2961_glibc326_patched.txt`：

- **触发字符**（UTF-8→ISO-2022-CN-EXT）：SS2 用 `U+4E0F`（输出 `1b 24 2a 48 1b 4e`），SS3 用 `U+3400`（输出 `1b 24 2b 4c 1b 4f`）。
- **未修 2.17-317**：精确尺寸输出缓冲（N=4096，outptr 停在 outend-1 后处理 SS2/SS3 字符）→ `written=4099`，缓冲区后 canary 被写 `24 2a 48`（SS2）/ `24 2b 4c`（SS3）→ **3 字节越界写确认**（源码 `iconvdata/iso-2022-cn-ext.c`：SS2/SS3 分支写 4 字节 `ESC $ * H` / `ESC $ + I..M` 转义时缺 `outptr + 4 > outend` 检查；`iconv/loop.c` 只保证 `MIN_NEEDED_OUTPUT`=1 字节，故最大越界 3 字节）。
- **gettext 路径吸收**：按 glibc 2.17 `intl/dcigettext.c` 的转换循环复刻（块 4080B，`outend = freemem + freemem_size - sizeof(size_t)`，`FULL_OUTPUT` 则 realloc 重来）：outptr=outend-1 处越界 3 字节落在块内偏移 4072..4074（块尾 8 字节余量内），**块外 canary 保持 `cc`×8**；随后 FULL_OUTPUT → 扩到 8160B 重转成功（outptr=4079）。即 OUTPUT_CHARSET 可触达的 gettext 转换路径中越界不越过分配块，**不能形成堆破坏**。
- **已修 2.17-326.el7_9.3**：同样输入 `written=4095`、canary 与块内 outend 后字节均未变（无越界），gettext 复刻同样干净。
- **判定**：CVE-2024-2961 在未修 glibc 2.17 上确可经 `OUTPUT_CHARSET=ISO-2022-CN-EXT` 触发 3 字节越界写，但被 gettext 转换块 8 字节尾部余量完全吸收；setuid 二进制也不直接 import iconv → **该线索关闭，不构成阶段 II 写原语**。

'''
anchor = '## 4. 产物清单'
assert anchor in report and '3.16.3 线索收尾' not in report
report = report.replace(anchor, sec + anchor, 1)
prod_anchor = '`stage2_setuid_probe.txt`、`stage2_dyn_demo.txt`：阶段 II 本地评估（136270 穷举阴性 + setuid/内核面复核，2026-12-18，目标零请求）。'
assert prod_anchor in report
report = report.replace(prod_anchor, prod_anchor + '\n- `phase10_tx/c7lab/scripts/stage2/cve2961_probe.c`、`phase10_tx/c7lab/evidence/stage2_cve2961_glibc317_unpatched.txt`、`stage2_cve2961_glibc326_patched.txt`：CVE-2024-2961 × OUTPUT_CHARSET 组合验证（glibc 2.17-317 未修 3B 越界 vs gettext 8B 余量吸收；2.17-326 已修无越界；2026-12-18，目标零请求）。', 1)
open(report_path, 'w', encoding='utf-8', newline='\n').write(report)
print('REPORT updated:', '3.16.3 线索收尾' in report)

# ---------- findings ----------
fpath = os.path.join(ROOT, 'phase10_tx', 'findings_phase10.json')
fd = json.load(open(fpath, encoding='utf-8'))
assert 'PH10-STAGE2-02' not in [f['id'] for f in fd['findings']]
finding = {
    'id': 'PH10-STAGE2-02',
    'title': 'CVE-2024-2961 x OUTPUT_CHARSET closure: unpatched glibc 2.17-317 (fresh centos:7) ISO-2022-CN-EXT converter has a 3-byte OOB write (SS2 U+4E0F -> 24 2a 48, SS3 U+3400 -> 24 2b 4c) at outptr=outend-1, but glibc gettext conversion loop (dcigettext.c, 4080-byte block, outend = freemem+freemem_size-8) absorbs it inside the block (offsets 4072..4074, beyond-block canary intact) and retries after realloc; patched 2.17-326.el7_9.3 has no overflow; setuid binaries do not import iconv -> no stage-II write primitive',
    'ts_utc': '2026-12-18T02:36Z/02:45Z',
    'target_requests': 0,
    'writes': 'none on target; local containers c7old (centos:7, glibc 2.17-317) and c7nginx (2.17-326.el7_9.3) on VPS 104.248.156.75 only',
    'lab': {
        'unpatched': {'container': 'c7old (docker run centos:7)', 'glibc': 'glibc-2.17-317.el7.x86_64',
                      'raw_iconv_SS2': 'written=4099 for N=4096; canary 24 2a 48 (3-byte OOB)', 'raw_iconv_SS3': 'written=4099; canary 24 2b 4c',
                      'gettext_like_round1': 'outend_off=4072, outptr_off=4075; overflow bytes 24 2a 48 at block offsets 4072..4074 (inside 4080 block); beyond-block canary cc x8 intact',
                      'gettext_like_round2': 'realloc to 8160 -> ret=0 outptr_off=4079'},
        'patched': {'container': 'c7nginx', 'glibc': 'glibc-2.17-326.el7_9.3.x86_64', 'raw_iconv': 'written=4095, canary intact', 'gettext_like': 'no overflow, clean'},
        'trigger_chars': {'SS2': 'U+4E0F -> 1b 24 2a 48 1b 4e', 'SS3': 'U+3400 -> 1b 24 2b 4c 1b 4f'},
        'root_cause': 'iso-2022-cn-ext.c SS2/SS3 escape-sequence writes (4 bytes) lack the outptr+4>outend check present in the SO branch; loop.c only guarantees MIN_NEEDED_OUTPUT=1 byte -> max 3-byte overflow',
        'why_not_exploitable_via_gettext': 'dcigettext.c conversion block keeps sizeof(size_t)=8 tail slack (outend = freemem + freemem_size - 8) and realloc/restarts on FULL_OUTPUT; 3-byte overflow stays inside the block; no setuid binary imports iconv directly'
    },
    'conclusion': 'CVE-2024-2961 lead closed: reachable via OUTPUT_CHARSET on unpatched glibc 2.17 but absorbed by gettext slack; not a stage-II write primitive',
    'evidence': ['phase10_tx/c7lab/evidence/stage2_cve2961_glibc317_unpatched.txt', 'phase10_tx/c7lab/evidence/stage2_cve2961_glibc326_patched.txt'],
    'scripts': ['phase10_tx/c7lab/scripts/stage2/cve2961_probe.c']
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
- **PH10-STAGE2-02（CVE-2024-2961 × OUTPUT_CHARSET 线索关闭，目标零请求）**：干净 `centos:7` 容器 `c7old`（glibc 2.17-317，未修）上以 `U+4E0F`（SS2）/`U+3400`（SS3）触发 ISO-2022-CN-EXT 转换器 3 字节越界写（`written=4099`/N=4096，canary `24 2a 48`/`24 2b 4c`）；按 `dcigettext.c` 复刻 gettext 转换循环（4080B 块、`outend=freemem+freemem_size-8`）越界落在块内 4072..4074、块外 canary 完好，FULL_OUTPUT 后 realloc 重转成功 → **被 8B 尾部余量吸收**；已修 `2.17-326.el7_9.3` 无越界；setuid 二进制不直接 import iconv → 不构成阶段 II 写原语；`phase10_tx/REPORT.md §3.16.3`、`c7lab/evidence/stage2_cve2961_*`、`c7lab/scripts/stage2/cve2961_probe.c`。'''
rd = rd.replace(ranchor, bullet + ranchor, 1)
open(rpath, 'w', encoding='utf-8', newline='\n').write(rd)
print('README updated:', 'PH10-STAGE2-02' in rd)

# ---------- memory ----------
mpath = 'C:/Users/austin/WorkBuddy/spaces/2026_12_15_22-01-34/.workbuddy/memory/2026-12-17.md'
mem = open(mpath, encoding='utf-8').read()
entry = '''
## 2026-12-18 10:36 CST CVE-2024-2961 × OUTPUT_CHARSET 线索关闭（本地，目标零请求）
- 新建 `c7old`（centos:7，glibc 2.17-317 未修）与 `c7nginx`（2.17-326.el7_9.3 已修）对照；探针 `c7lab/scripts/stage2/cve2961_probe.c`（c7nginx 编译，动态链接）。
- 未修 317：SS2 U+4E0F / SS3 U+3400 在 outptr=outend-1 触发 3B 越界写（N=4096 written=4099，canary 24 2a 48 / 24 2b 4c）；源码根因 iso-2022-cn-ext.c SS2/SS3 分支 4 字节转义写缺 outptr+4>outend 检查，loop.c 仅保证 1 字节。
- gettext 路径（dcigettext.c 4080B 块、outend=freemem+freemem_size-8）：越界落块内 4072..4074、块外 canary cc×8 完好，FULL_OUTPUT→realloc 8160 重转成功（outptr=4079）→ 8B 余量吸收，无堆破坏；已修 326 无越界（written=4095）。
- setuid 二进制不直接 import iconv → 线索关闭。产物：REPORT §3.16.3、findings PH10-STAGE2-02、README、HANDOVER、evidence stage2_cve2961_*。
'''
assert 'PH10-STAGE2-02' not in mem
open(mpath, 'w', encoding='utf-8', newline='\n').write(mem + entry)
print('memory updated')

# ---------- HANDOVER ----------
hpath = os.path.join(ROOT, 'HANDOVER.md')
hd = open(hpath, encoding='utf-8').read()
hanchor = '、`c7lab/evidence/stage2_*` |\n\n#### 3.1.2 tx 当前能力与边界'
assert hanchor in hd
newrow = ('、`c7lab/evidence/stage2_*` |\n'
          '| PH10-STAGE2-02 | 阴性（本地评估） | CVE-2024-2961 × OUTPUT_CHARSET 收尾：未修 glibc 2.17-317（`c7old`）SS2 `U+4E0F`/SS3 `U+3400` 触发 3B 越界写（`written=4099`/N=4096）；gettext 转换块（4080B，`outend=freemem+freemem_size-8`）内 4072..4074 被写、块外 canary 完好，FULL_OUTPUT 后 realloc 重转成功 → 被 8B 余量吸收；已修 2.17-326 无越界；setuid 不直接 import iconv | 线索关闭，无阶段 II 写原语；`phase10_tx/REPORT.md §3.16.3`、`c7lab/evidence/stage2_cve2961_*` |\n\n#### 3.1.2 tx 当前能力与边界')
hd = hd.replace(hanchor, newrow, 1)
old_tail = '阶段 II 无可用链；CVE-2024-2961 仅在目标 glibc 未打 2.17-326.1+ 时作为未验证线索保留 |'
new_tail = '阶段 II 无可用链；CVE-2024-2961 已本地验证关闭（未修 2.17-317 有 3B 越界但被 gettext 8B 余量吸收，PH10-STAGE2-02） |'
assert old_tail in hd
hd = hd.replace(old_tail, new_tail, 1)
open(hpath, 'w', encoding='utf-8', newline='\n').write(hd)
print('HANDOVER updated:', 'PH10-STAGE2-02' in hd)
