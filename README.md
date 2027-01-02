<p align="center">
  <img src="assets/repo-logo.svg" alt="notrace32 logo" width="100%">
</p>

# notrace32

> 📊 **Docs & visual dashboard:** [docs/README.md](docs/README.md) — repository tree map, component breakdown, debug flow and dashboard charts generated from this repository's own files.

Automatically exported from code.google.com/p/notrace32

## 개요

Android/ARM 에뮬레이터용 **NOTRACE32** 도구입니다. Google Code의 `notrace32` 프로젝트를 자동으로 내보낸 아카이브로,
원본 안내는 `README.txt` 파일(2012.06.10)에 보관되어 있습니다.

**NoTrace32: Tracepoints based software debugger for debugging ARM/Linux binary on Android without any H/W equipment.**
H/W Trace32 장비 없이 실행 중인 Linux 바이너리를 분석하는 순수 소프트웨어 트레이싱 도구를 만드는 것이 목표이며,
Android goldfish(에뮬레이터) 커널에 들어가는 `nt32` 트레이스포인트 모듈과, 이에 접속하는 수정된 GDB(`nt32-gdb`)로 구성됩니다.

- **Members**: Geunsik Lim, Andrein Ahn
- **필요 지식**: DWARF, ELF, Linkers & Loaders, Tracepoint
- **주요 언어**: C
- **주제**: `android`, `arm`, `debugger`, `google-code-export`, `tracepoints`
- **상태**: Google Code에서 내보낸 보관용 저장소 (2012년 작업)

## 디렉터리 구조

```
notrace32/
├── README.txt                         # 원본 프로젝트 설명
├── bin/
│   ├── nt32-server.sh, nt32-client.sh # nt32 서버 / 클라이언트 실행 스크립트
│   ├── usb-host.sh, usb-target.sh     # 호스트 / 타깃 USB 관련 스크립트
│   ├── busybox-nt32                   # 타깃용 busybox 바이너리
│   └── goldfish-emulator-binary/      # 미리 빌드된 zImage, vmlinux, nt32.ko
├── doc/
│   ├── nt32-quick-guide-20120518.txt  # 빠른 사용 안내
│   ├── nt32-quick-guide-20120602.txt
│   ├── DWARF4.pdf                     # 참고 문서
│   └── LLDB_manual.zip, lldb.tar.bz2
└── source/
    ├── nt32-kernel-goldfish-2629/     # nt32가 들어간 goldfish 2.6.29 커널
    │   ├── lib/nt32.c, lib/nt32_rb.c, lib/nt32-*.h   # nt32 트레이스포인트 구현
    │   ├── goldfish_nt32_defconfig_20120408 ... _20120610
    │   ├── .config, build.sh
    │   └── (표준 커널 트리)
    ├── nt32-gdb/                      # nt32용 GDB (binutils-gdb 트리: gdb/, bfd/, opcodes/, readline/ ...)
    └── lldb/                          # LLDB 자리 (test.txt)
```

## 요구 사항

- Linux 호스트, Android goldfish 에뮬레이터 환경
- 커널 빌드용 ARM 크로스 컴파일러
- `nt32-gdb` 빌드용 GCC, `make` (GNU autoconf 기반 `configure`)

## 빌드

### nt32 커널 (goldfish 2.6.29)

```bash
cd source/nt32-kernel-goldfish-2629
cp goldfish_nt32_defconfig_20120610 .config   # 날짜별 defconfig 중 선택
make ARCH=arm CROSS_COMPILE=<arm-toolchain-prefix>- oldconfig
make ARCH=arm CROSS_COMPILE=<arm-toolchain-prefix>- zImage modules
```

같은 디렉터리에 `build.sh` 빌드 스크립트도 있습니다. 미리 빌드된 결과물은
`bin/goldfish-emulator-binary/` (`zImage`, `vmlinux`, `nt32.ko`)에 있습니다.

### nt32-gdb

GNU binutils-gdb 트리이므로 표준 방식으로 빌드합니다. 대상(`--target`)은 디버깅할 ARM 환경에 맞게 지정합니다.

```bash
cd source/nt32-gdb
./configure --target=<arm-target-triplet>
make
```

## 사용 방법

사용 순서는 `doc/nt32-quick-guide-20120602.txt` (최신)과 `doc/nt32-quick-guide-20120518.txt` 에 정리되어 있습니다.
실행에 쓰이는 스크립트는 `bin/` 에 있습니다: `nt32-server.sh`, `nt32-client.sh`, `usb-host.sh`, `usb-target.sh`.

## 테스트

자동화된 테스트는 없습니다. `nt32-gdb` 트리에는 GDB 표준 테스트 스위트(`gdb/testsuite`, `make check`, DejaGnu 필요)가 포함되어 있습니다.

## 라이선스

- 커널: GPL-2.0 (`source/nt32-kernel-goldfish-2629/COPYING`)
- GDB: GPL (`source/nt32-gdb/COPYING`, `COPYING3` 등)
