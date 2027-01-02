# notrace32 docs

> Entry point for the `docs/` folder. **NOTRACE32**는 H/W Trace32 장비 없이 Android/ARM 실행 바이너리를 디버깅하려던 트레이스포인트 기반 소프트웨어 디버거 프로젝트입니다. 2012년 Google Code에서 자동 내보내기(export)된 **보관용 저장소**이며, 원본 안내는 [`README.txt`](../README.txt)(2012.06.10)에 있습니다.

![notrace32 저장소 현황: 추적 파일 30,319 — 커널 트리 21,132 · GDB 트리 9,170 · bin 8 · doc 5 · 루트 3; nt32.c 8,805줄, defconfig 스냅샷 4개, bin 실행 스크립트 4개, 2012년 작업, GitHub stars 0](figures/notrace32-dashboard.svg)

<sub>📊 그림은 [`figures/make_figures.py`](figures/make_figures.py)가 `git ls-tree`로 측정한 값으로 생성합니다.</sub>

## 한눈에 보기

| 항목 | 값 | 근거 |
| --- | --: | --- |
| 추적 파일 | **30,319** | `git ls-tree -r HEAD` |
| `source/nt32-kernel-goldfish-2629` | **21,132파일** — goldfish 2.6.29 커널 + `lib/nt32*.c/h` | 트리 |
| `source/nt32-gdb` | **9,170파일** — binutils-gdb 트리 (gdb, sim, bfd, opcodes …) | 트리 |
| `source/lldb` | **1파일** (`test.txt`) — 자리만 있음 | 트리 |
| `bin/` · `doc/` | **8** · **5** 파일 | 트리 |
| nt32 구현 | `lib/nt32.c` **8,805줄 · 190,158 B** + `nt32_rb.c` 530줄 + 헤더 6개 | `wc -l`, `git ls-tree -l` |
| defconfig | **4개 스냅샷** (2012-04-08 · 04-11 · 04-19 · 06-10) + `.config` | `source/nt32-kernel-goldfish-2629/` |
| 작성 | Geunsik Lim, Andrein Ahn — 2012 (Google Code export) | `README.txt`; README |
| GitHub stars | **0** | `gh repo view leemgs/notrace32` |

## 구성 요소

![notrace32 구성: nt32 커널 모듈 소스(lib/ — nt32.c 190.2 KB·8,805줄, nt32_rb.c 12.5 KB·530줄, 헤더 6개), bin/goldfish-emulator-binary 사전 빌드(vmlinux 37.6 MB, zImage 1.7 MB, nt32.ko 292.9 KB), busybox-nt32 1.9 MB, defconfig 스냅샷 4개, doc/ 문서 5개, bin/ 실행 스크립트 4개](figures/notrace32-components.svg)

| 경로 | 내용 |
| --- | --- |
| `source/nt32-kernel-goldfish-2629/lib/` | `nt32.c` · `nt32_rb.c` · `nt32-{arch,framework,kprobe,special,structure,variables}.h` — nt32 트레이스포인트 커널 모듈 |
| `source/nt32-kernel-goldfish-2629/` | `build.sh`(20120419 defconfig 복사 후 `make ARCH=arm CROSS_COMPILE=arm-eabi-`), defconfig 4개, `.config` |
| `source/nt32-gdb/` | 수정된 GDB 트리 (binutils-gdb: `gdb/`, `sim/`, `bfd/`, `opcodes/`, `readline/` …) |
| `source/lldb/` | `test.txt` 한 파일만 있는 자리 |
| `bin/goldfish-emulator-binary/` | 사전 빌드 `vmlinux` 37.6 MB · `zImage` 1.7 MB · `nt32.ko` 292.9 KB |
| `bin/` | `busybox-nt32` 1.9 MB · `nt32-server.sh` · `nt32-client.sh` · `usb-host.sh` · `usb-target.sh` |
| `doc/` | `nt32-quick-guide-20120602.txt`(최신) · `nt32-quick-guide-20120518.txt` · `DWARF4.pdf` · `LLDB_manual.zip` · `lldb.tar.bz2` 60 MB |

<sub>근거: `git ls-tree -r -l HEAD`, README §디렉터리 구조, `README.txt`. `doc/`(원본 문서 폴더)와 이 `docs/`(허브)는 서로 다른 폴더입니다.</sub>

## 디버깅 흐름

![NOTRACE32 흐름: 타깃 goldfish 에뮬레이터에서 adb push → debugfs 마운트 → insmod nt32.ko → /sys/kernel/debug/nt32 → busybox nc -l 1234; 호스트에서 adb forward tcp:1234 → nt32-gdb target remote :1234 → trace vfs_readdir → tstart/tstop/tfind/p $reg](figures/notrace32-architecture.svg)

| 단계 | 타깃 (goldfish 에뮬레이터) | 호스트 (Linux PC) |
| --- | --- | --- |
| 준비 | `adb push bin/* /dev/` → `mount -t debugfs none /sys/kernel/debug/` → `insmod /dev/nt32.ko` | `adb forward tcp:1234 tcp:1234` |
| 연결 | `bin/nt32-server.sh`: `busybox nc -l 1234 < /sys/kernel/debug/nt32 > /sys/kernel/debug/nt32 &` | `bin/nt32-client.sh`: `./gdb-release -ex "set gnutarget elf32-littlearm" -ex "file ./vmlinux"` → `target remote <device>:1234` |
| 트레이스 | — | `trace vfs_readdir` → `actions` → `connection $reg` → `end` → `tstart` → `tstop` → `tfind` → `p $reg` |
| USB 네트워크(선택) | `bin/usb-target.sh`: `usb0 192.168.155.25` + default gw `.1` | `bin/usb-host.sh`: `ifconfig usb0 192.168.155.1/24 up` |

<sub>근거: `doc/nt32-quick-guide-20120602.txt`, `bin/*.sh`, README §사용 방법.</sub>

## 빌드 (README 기준)

```bash
# nt32 커널 (goldfish 2.6.29)
cd source/nt32-kernel-goldfish-2629
cp goldfish_nt32_defconfig_20120610 .config
make ARCH=arm CROSS_COMPILE=<arm-toolchain-prefix>- zImage modules

# nt32-gdb (binutils-gdb 트리)
cd source/nt32-gdb
./configure --target=<arm-target-triplet>
make
```

미리 빌드된 결과물은 `bin/goldfish-emulator-binary/`(`zImage`, `vmlinux`, `nt32.ko`)에 있습니다.

## 그림 목록

| 그림 | 보여 주는 내용 | 근거 |
| --- | --- | --- |
| [저장소 현황](figures/notrace32-dashboard.svg) | 30,319파일 트리 구성과 핵심 수치 | `git ls-tree -r HEAD` |
| [구성 요소](figures/notrace32-components.svg) | nt32 소스·사전 빌드·defconfig·문서·스크립트 | `git ls-tree -r -l HEAD` |
| [디버깅 흐름](figures/notrace32-architecture.svg) | 타깃 nt32 ↔ TCP 1234 ↔ 호스트 nt32-gdb | `doc/nt32-quick-guide-20120602.txt`; `bin/*.sh` |

```bash
python3 docs/figures/make_figures.py
```

## 참고 (정확성 메모)

- 이 저장소는 **2012년 Google Code에서 내보낸 보관용 아카이브**입니다. `.config`는 `goldfish_nt32_defconfig_20120419`/`20120610`과 같은 내용(동일 blob)이고, `build.sh`는 20120419를 복사합니다.
- `source/nt32-gdb`는 표준 GDB 테스트 스위트(`gdb/testsuite`, DejaGnu)를 포함하지만, 자동화된 프로젝트 테스트는 없습니다(README §테스트).
- `source/lldb`에는 `test.txt`만 있어 LLDB 관련 구현은 저장소에 없고, `doc/lldb.tar.bz2`(60 MB)에 자료가 들어 있습니다.
- 라이선스: 커널 GPL-2.0(`source/nt32-kernel-goldfish-2629/COPYING`), GDB GPL(`source/nt32-gdb/COPYING`, `COPYING3` 등).
- 이 저장소는 파일이 3만 개가 넘어 클론 시 `--filter=blob:none --sparse`가 필요합니다.
