#!/usr/bin/env python3
"""Regenerate the SVG figures in docs/figures/ (run: python3 docs/figures/make_figures.py).

The values below were measured on the repository tree with `git ls-tree -r HEAD` and
`git ls-tree -r -l HEAD` (file counts and blob sizes) plus line counts of the nt32 source
files. Because the kernel/GDB trees hold 30k+ files, this script keeps the measured values
instead of walking the tree. Uses the vendored svgchart.py (standard library only).
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
import svgchart as S
from svgchart import E

BLUE, GREEN, AMBER, RED, GREY, PURPLE, CYAN, PINK = '#2563eb', '#16a34a', '#d97706', '#dc2626', '#64748b', '#7c3aed', '#0891b2', '#db2777'
EXTRA = ('<style>.pt{font-size:13px;font-weight:700}.tag{font-size:10px;fill:#6b7280}'
         '.big{font-size:26px;font-weight:800}.kl{font-size:12px}'
         '.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:10px}'
         '@media (prefers-color-scheme: dark){.tag{fill:#9ca3af}}</style>')
ARROW = ('<defs><marker id="ar" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">'
         '<path d="M0,0 L6,3 L0,6 z" fill="#64748b"/></marker></defs>')

TOTAL_FILES = 30319
TREES = [('source/nt32-kernel-goldfish-2629', 21132, 'goldfish 2.6.29 커널 트리 (nt32 포함)'),
         ('source/nt32-gdb', 9170, 'binutils-gdb 트리 (gdb/, sim/, bfd/, opcodes/ …)'),
         ('source/lldb', 1, 'test.txt 자리만 있음'),
         ('bin', 8, '스크립트 4 · busybox 1 · goldfish 바이너리 3'),
         ('doc', 5, 'PDF · zip · tar.bz2 · 빠른 안내 2'),
         ('루트 · assets', 3, 'README.md · README.txt · assets/repo-logo.svg')]
NT32 = [('lib/nt32.c', 8805, 190158), ('lib/nt32_rb.c', 530, 12488), ('lib/nt32-variables.h', None, 8932),
        ('lib/nt32-structure.h', None, 5017), ('lib/nt32-special.h', None, 1600),
        ('lib/nt32-framework.h', None, 1372), ('lib/nt32-arch.h', None, 1198), ('lib/nt32-kprobe.h', None, 609)]
DEFCONFIGS = [('goldfish_nt32_defconfig_20120408', 28228), ('goldfish_nt32_defconfig_20120411', 28792),
              ('goldfish_nt32_defconfig_20120419', 28781), ('goldfish_nt32_defconfig_20120610', 28781)]
PREBUILT = [('vmlinux', 37586980), ('zImage', 1737900), ('nt32.ko', 292860)]
TOOLS_BIN = [('busybox-nt32', 1912612)]
DOCS = [('lldb.tar.bz2', 59970060), ('DWARF4.pdf', 2735869), ('LLDB_manual.zip', 25939),
        ('nt32-quick-guide-20120602.txt', 3072), ('nt32-quick-guide-20120518.txt', 2952)]
SCRIPTS = [('nt32-server.sh', 222), ('nt32-client.sh', 84), ('usb-host.sh', 66), ('usb-target.sh', 112)]


def _mb(b):
    return f'{b / 1e6:,.1f} MB' if b >= 1e6 else f'{b / 1e3:,.1f} KB'


def dashboard():
    W = 760
    kpis = [
        (f'{TOTAL_FILES:,}', '추적 파일', 'git ls-tree -r HEAD'),
        (f'{TREES[0][1]:,}', '커널 트리 파일', 'source/nt32-kernel-goldfish-2629'),
        (f'{TREES[1][1]:,}', 'GDB 트리 파일', 'source/nt32-gdb'),
        ('8,805', 'nt32.c 줄 수', '190,158 B — 트레이스포인트 구현'),
        ('4', 'defconfig 스냅샷', '2012-04-08 · 04-11 · 04-19 · 06-10'),
        ('4', 'bin/ 실행 스크립트', 'nt32-server/client · usb-host/target'),
        ('2012', '작업 연도', 'README.txt 2012.06.10'),
        ('0', 'GitHub stars', 'gh repo view leemgs/notrace32'),
    ]
    colors = [BLUE, PURPLE, CYAN, GREEN, AMBER, PINK, RED, GREY]
    o = [EXTRA]
    y = 44
    per, gap = 4, 10
    cw = (W - 28 - (per - 1) * gap) / per
    for i, (val, lab, tag) in enumerate(kpis):
        r, c = divmod(i, per)
        x = 14 + c * (cw + gap)
        yy = y + r * 84
        col = colors[i % len(colors)]
        o.append(f'<rect class="card" x="{x:.1f}" y="{yy}" width="{cw:.1f}" height="74" rx="10"/>'
                 f'<rect x="{x:.1f}" y="{yy}" width="4" height="74" rx="2" fill="{col}"/>'
                 f'<text class="big" x="{x+12:.1f}" y="{yy+34}" style="fill:{col}">{E(val)}</text>'
                 f'<text class="kl" x="{x+12:.1f}" y="{yy+53}">{E(lab)}</text>'
                 f'<text class="tag" x="{x+12:.1f}" y="{yy+68}">{E(tag)}</text>')
    y += 2 * 84 + 6
    # tree breakdown
    o.append(f'<rect class="card" x="14" y="{y}" width="{W-28}" height="{40 + len(TREES) * 34 + 16}" rx="10"/>'
             f'<text class="pt" x="28" y="{y+24}">파일 트리 구성 — {TOTAL_FILES:,}개 (git ls-tree -r HEAD)</text>')
    mx = max(t[1] for t in TREES)
    for i, (name, n, desc) in enumerate(TREES):
        ry = y + 40 + i * 34
        bw = 330 * n / mx
        o.append(f'<text class="mono" x="260" y="{ry+12}" text-anchor="end">{E(name)}</text>'
                 f'<rect x="268" y="{ry+1}" width="330" height="14" rx="4" fill="#e5e7eb"/>'
                 f'<rect x="268" y="{ry+1}" width="{max(bw,2):.1f}" height="14" rx="4" fill="{[BLUE, PURPLE, GREY, GREEN, AMBER, CYAN][i % 6]}"/>'
                 f'<text class="v" x="{274+bw:.1f}" y="{ry+12}">{n:,}</text>'
                 f'<text class="tag" x="268" y="{ry+28}">{E(desc)}</text>')
    y += 40 + len(TREES) * 34 + 16
    return S._wrap(W, y + 22, 'notrace32 저장소 현황 — 30,319파일 아카이브 구성 실측',
                   ''.join(o),
                   'git ls-tree -r HEAD · git ls-tree -r -l HEAD · README.md · README.txt',
                   'notrace32 (Android/ARM NOTRACE32, Google Code export) 저장소의 파일 구성 현황')


def architecture():
    W, H = 760, 640
    o = [EXTRA, ARROW,
         '<text class="s" x="14" y="46">doc/nt32-quick-guide-20120602.txt의 절차와 bin/*.sh 스크립트, README.md 기준 — Android ICS 4.0.3 goldfish 에뮬레이터 + 원격 Linux 호스트.</text>']
    # two lane headers
    o.append(f'<rect x="24" y="60" width="348" height="30" rx="8" fill="{AMBER}" opacity="0.15"/>'
             f'<text class="pt" x="36" y="80" style="fill:{AMBER}">Target — Android goldfish 에뮬레이터</text>')
    o.append(f'<rect x="388" y="60" width="348" height="30" rx="8" fill="{BLUE}" opacity="0.15"/>'
             f'<text class="pt" x="400" y="80" style="fill:{BLUE}">Host — 원격 Linux PC (nt32-gdb)</text>')
    left = [
        ('1 · nt32 모듈 적재', ['adb push bin/* /dev/ → mount debugfs /sys/kernel/debug/',
                             'insmod /dev/nt32.ko → nt32d 스레드 확인'], AMBER),
        ('2 · debugfs 노출', ['/sys/kernel/debug/nt32 — 커널 트레이스포인트 버퍼'], AMBER),
        ('3 · TCP 1234로 내보내기', ['bin/nt32-server.sh: busybox nc -l 1234 < /sys/kernel/debug/nt32',
                                 '> /sys/kernel/debug/nt32 & · netstat으로 LISTEN 확인'], AMBER),
        ('4 · USB 네트워크 (선택)', ['bin/usb-host.sh: ifconfig usb0 192.168.155.1/24 up',
                                  'bin/usb-target.sh: usb0 192.168.155.25 + default gw .1'], GREEN),
    ]
    right = [
        ('A · 포트 포워딩', ['adb forward tcp:1234 tcp:1234 — 에뮬레이터 1234 포트를 호스트로'], BLUE),
        ('B · nt32-gdb 접속', ['bin/nt32-client.sh: ./gdb-release -ex "set gnutarget elf32-littlearm"',
                             '-ex "file ./vmlinux" → (GDB) target remote <device>:1234'], BLUE),
        ('C · 트레이스포인트 설정', ['(GDB) trace vfs_readdir → actions: connection $reg → end'], PURPLE),
        ('D · 수집 · 조회', ['(GDB) tstart → 타깃에서 ls 등 실행 → tstop → tfind → p $reg'], PURPLE),
    ]
    y = 100
    for i in range(4):
        lt, ld, lc = left[i]
        rt, rd, rc = right[i]
        rows = max(len(ld), len(rd))
        h = 34 + 17 * rows
        o.append(f'<rect class="card" x="24" y="{y}" width="348" height="{h}" rx="9"/>'
                 f'<rect x="24" y="{y}" width="5" height="{h}" rx="2" fill="{lc}"/>'
                 f'<text class="pt" x="38" y="{y+22}">{E(lt)}</text>')
        for j, line in enumerate(ld):
            o.append(f'<text class="tag" x="38" y="{y+41+j*17}">{E(line)}</text>')
        o.append(f'<rect class="card" x="388" y="{y}" width="348" height="{h}" rx="9"/>'
                 f'<rect x="388" y="{y}" width="5" height="{h}" rx="2" fill="{rc}"/>'
                 f'<text class="pt" x="402" y="{y+22}">{E(rt)}</text>')
        for j, line in enumerate(rd):
            o.append(f'<text class="tag" x="402" y="{y+41+j*17}">{E(line)}</text>')
        if i < 3:
            o.append(f'<line x1="198" y1="{y+h}" x2="198" y2="{y+h+10}" stroke="#64748b" stroke-width="1.8" marker-end="url(#ar)"/>')
            o.append(f'<line x1="562" y1="{y+h}" x2="562" y2="{y+h+10}" stroke="#64748b" stroke-width="1.8" marker-end="url(#ar)"/>')
        y += h + 10
    o.append(f'<text class="tag" x="24" y="{y+6}">연결: 에뮬레이터 TCP 1234 ↔ (adb forward tcp:1234) ↔ nt32-gdb target remote :1234 — 좌측 1→4는 타깃 준비, 우측 A→D는 호스트 GDB 절차</text>')
    y += 18
    o.append(f'<rect class="card" x="24" y="{y}" width="712" height="92" rx="10"/>'
             f'<text class="pt" x="40" y="{y+24}">아이디어 (README.txt 2012.06.10)</text>'
             f'<text class="s" x="40" y="{y+44}">"NoTrace32: Tracepoints based software debugger for debugging ARM/Linux binary on Android without any H/W equipment"</text>'
             f'<text class="s" x="40" y="{y+62}">H/W Trace32 장비 없이 실행 중 Linux 바이너리를 분석하는 순수 소프트웨어 트레이싱 도구 — nt32 트레이스포인트 커널 모듈 + 수정 GDB(nt32-gdb)</text>'
             f'<text class="tag" x="40" y="{y+82}">Members: Geunsik Lim, Andrein Ahn · 필요 지식: DWARF, ELF, Linkers &amp; Loaders, Tracepoint · 주제: android, arm, debugger, tracepoints</text>')
    return S._wrap(W, y + 92 + 24, 'NOTRACE32 구조 — goldfish 타깃의 nt32 모듈 ↔ TCP 1234 ↔ 호스트 nt32-gdb',
                   ''.join(o),
                   'doc/nt32-quick-guide-20120602.txt · bin/nt32-server.sh · nt32-client.sh · usb-host.sh · usb-target.sh · README.txt · README.md',
                   'Android goldfish 에뮬레이터의 nt32 트레이스포인트를 원격 GDB로 수집하는 흐름')


def components():
    W = 760
    o = [EXTRA,
         f'<text class="s" x="14" y="46">git ls-tree -r -l HEAD 의 blob 크기와 nt32 소스 줄 수 (wc -l) 실측</text>']
    y = 62
    # nt32 files bar (size)
    o.append(f'<rect class="card" x="14" y="{y}" width="360" height="{40 + len(NT32) * 30 + 12}" rx="10"/>'
             f'<text class="pt" x="26" y="{y+24}">nt32 커널 모듈 소스 (lib/) — 크기</text>')
    mx = max(n[2] for n in NT32)
    for i, (name, lines, size) in enumerate(NT32):
        ry = y + 40 + i * 30
        bw = 150 * size / mx
        extra = f' · {lines:,}줄' if lines else ''
        o.append(f'<text class="mono" x="122" y="{ry+13}" text-anchor="end">{E(name[4:])}</text>'
                 f'<rect x="130" y="{ry+2}" width="150" height="14" rx="4" fill="#e5e7eb"/>'
                 f'<rect x="130" y="{ry+2}" width="{max(bw,2):.1f}" height="14" rx="4" fill="{[RED, AMBER, PURPLE, PURPLE, CYAN, CYAN, GREEN, GREEN][i % 8]}"/>'
                 f'<text class="tag" x="130" y="{ry+27}">{_mb(size)}{extra}</text>')
    # prebuilt + docs right column
    x2 = 386
    o.append(f'<rect class="card" x="{x2}" y="{y}" width="{W-14-x2}" height="154" rx="10"/>'
             f'<text class="pt" x="{x2+12}" y="{y+24}">bin/goldfish-emulator-binary 사전 빌드 (3)</text>')
    for i, (name, size) in enumerate(PREBUILT):
        ry = y + 40 + i * 24
        o.append(f'<text class="mono" x="{x2+12}" y="{ry+13}">{E(name)}</text>'
                 f'<text class="v" x="{W-26}" y="{ry+13}" text-anchor="end">{_mb(size)}</text>')
    o.append(f'<line class="ax" x1="{x2+12}" y1="{y+112}" x2="{W-26}" y2="{y+112}"/>'
             f'<text class="mono" x="{x2+12}" y="{y+130}">busybox-nt32</text>'
             f'<text class="v" x="{W-26}" y="{y+130}" text-anchor="end">{_mb(TOOLS_BIN[0][1])}</text>'
             f'<text class="tag" x="{x2+12}" y="{y+146}">타깃용 정적 busybox (insmod · nc · netstat 용)</text>')
    # defconfig card
    y2 = y + 40 + len(NT32) * 30 + 12 + 12
    o.append(f'<rect class="card" x="14" y="{y2}" width="360" height="166" rx="10"/>'
             f'<text class="pt" x="26" y="{y2+24}">goldfish_nt32_defconfig 스냅샷 4개</text>')
    for i, (name, size) in enumerate(DEFCONFIGS):
        ry = y2 + 40 + i * 24
        o.append(f'<text class="mono" x="26" y="{ry+13}">{E(name)}</text>'
                 f'<text class="tag" x="{360}" y="{ry+13}" text-anchor="end">{size:,} B</text>')
    o.append(f'<text class="tag" x="26" y="{y2+146}">build.sh: 20120419 복사 후 make ARCH=arm CROSS_COMPILE=arm-eabi-</text>'
             f'<text class="tag" x="26" y="{y2+159}">(툴체인 arm-eabi-4.4.3)</text>')
    # docs card right
    o.append(f'<rect class="card" x="{x2}" y="{y2}" width="{W-14-x2}" height="166" rx="10"/>'
             f'<text class="pt" x="{x2+12}" y="{y2+24}">doc/ — 참고 문서 5개</text>')
    for i, (name, size) in enumerate(DOCS):
        ry = y2 + 40 + i * 21
        o.append(f'<text class="mono" x="{x2+12}" y="{ry+13}">{E(name)}</text>'
                 f'<text class="tag" x="{W-26}" y="{ry+13}" text-anchor="end">{_mb(size) if size >= 1e6 else f"{size:,} B"}</text>')
    y3 = y2 + 166 + 12
    # scripts card
    o.append(f'<rect class="card" x="14" y="{y3}" width="{W-28}" height="86" rx="10"/>'
             f'<text class="pt" x="26" y="{y3+24}">bin/ 실행 스크립트 4개</text>')
    for i, (name, size) in enumerate(SCRIPTS):
        x = 26 + i * 178
        o.append(f'<text class="mono" x="{x}" y="{y3+46}">{E(name)}</text>'
                 f'<text class="tag" x="{x}" y="{y3+62}">{size} B</text>')
    o.append(f'<text class="tag" x="26" y="{y3+80}">nt32-server.sh(타깃 서버) · nt32-client.sh(호스트 GDB 실행) · usb-host.sh / usb-target.sh(USB 네트워크)</text>')
    y3 += 86
    return S._wrap(W, y3 + 26, 'notrace32 구성 요소 — nt32 커널 모듈 · 사전 빌드 바이너리 · defconfig · 문서',
                   ''.join(o),
                   'git ls-tree -r -l HEAD (blob 크기) · nt32.c/nt32_rb.c 줄 수 · README.md · bin/*.sh · build.sh',
                   'notrace32의 nt32 모듈 소스, 사전 빌드 에뮬레이터 바이너리, defconfig 스냅샷과 문서 구성')


if __name__ == '__main__':
    S.save(os.path.join(HERE, 'notrace32-dashboard.svg'), dashboard())
    S.save(os.path.join(HERE, 'notrace32-architecture.svg'), architecture())
    S.save(os.path.join(HERE, 'notrace32-components.svg'), components())
    print('wrote 3 SVGs to', HERE)
