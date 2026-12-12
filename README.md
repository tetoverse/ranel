# ranel

`ranel` is a bare-metal `x86_64` sandbox micro-kernel written in `#![no_std]` Rust, paired with a host CLI runner (`ranel`). It executes and inspects untrusted Linux ELF64 and Windows PE32+ (`.exe`) binaries inside an isolated QEMU VM with hardware Ring 3 + `SMEP`/`SMAP` isolation, a Linux syscall ABI, an in-memory Win32 shim, a RAM-backed temporary filesystem (`tmpfs`), structured JSON audit telemetry, and hard memory/execution-time limits.

It builds and runs natively on Windows (without WSL) as well as Linux.

## Architecture

```text
+-------------------------------------------------------------------+
| Host CLI (ranel-cli)                                              |
|  - Parses --ram, --timeout, --env, --mount, --output, --stdin       |
|  - Packages guest binary + RNL2 config/mounts/stdin into ramdisk    |
|  - Builds BIOS boot image (bootloader crate) and spawns QEMU      |
+---------------------------------+---------------------------------+
                                  | -serial stdio / isa-debug-exit (0xf4)
+---------------------------------v---------------------------------+
| QEMU VM (x86_64)                                                  |
|                                                                   |
|  Ring 0: ranel-kernel                                             |
|   - GDT/TSS (RSP0 privilege stack + Double Fault IST)             |
|   - IDT exception handlers (#PF, #GP, #DE, #UD, #DF)              |
|   - 8259 PIC + 100 Hz PIT hardware timer (--timeout)              |
|   - 4-level paging (OffsetPageTable) + 8 MiB kernel heap          |
|   - ELF64 loader (W^X segments, PIE + ET_EXEC)                    |
|   - syscall/sysretq gate + RAM-only tmpfs + brk/mmap accounting   |
|                                 |                                 |
|  Ring 3: Guest Binary           | syscall / CPU fault / IRQ0      |
|   - Runs unprivileged (IF=1)    +-------------------------------> |
|   - No host disk, no NIC, no direct hardware I/O                  |
+-------------------------------------------------------------------+
```

## Current Capabilities

- **Hardware Ring 3 Isolation & Kernel Hardening:** Enables `CR4.SMEP` and `CR4.SMAP`, routes all Ring 0 <-> Ring 3 memory transfers through SMAP-safe fault-tolerant `usercopy` (`-EFAULT` on unmapped pointers), detects stack-guard overflows, and supports `--policy default|strict|readonly`, `--no-rwx`, and `--audit-json`.
- **Hardware Acceleration, SMP & Pre-Warmed Snapshots:** Auto-probes `-accel whpx` / `kvm` / `hvf` (clean TCG fallback), uses a 1000 Hz x2APIC timer + calibrated TSC clock, brings up multi-core APs via ACPI MADT + INIT-SIPI-SIPI (`--cpus N`), injects `RNL2` payloads via QEMU `fw_cfg` DMA over a cached `--release` base image, and supports `ranel snapshot` / `--snapshot` for ~500 ms end-to-end restores.
- **Dual Binary Format Support (Linux ELF64 & Windows PE32+):** Auto-detects `\x7fELF` and `MZ` binaries. Loads static Linux ELF64 (`ET_EXEC` and PIE `ET_DYN`) as well as standalone 64-bit Windows console `.exe` (PE32+) binaries with `.reloc` base relocations, TEB/PEB (`IA32_GS_BASE`), and an in-memory `kernel32.dll` Ring 3 trampoline shim.
- **Real Rust `std` Guests (`musl`):** Statically linked `x86_64-unknown-linux-musl` binaries compiled directly on Windows via bundled `rust-lld` run inside `ranel` with heap allocation, thread-local storage (`ARCH_SET_FS`), and filesystem I/O.
- **Hard Resource Limits:**
  - `--timeout <duration>`: Enforced in hardware via 100 Hz PIT timer interrupts (preempts tight infinite loops in Ring 3).
  - `--ram <size>`: Enforced across ELF segment pages, the 256 KiB user stack, `brk`, anonymous `mmap`, and `tmpfs` file storage.
- **RAM-Only `tmpfs` & Host I/O:** File operations (`openat`, `read`, `write`, `lseek`, `close`, `fstat`, `newfstatat`, `unlinkat`) operate exclusively inside kernel memory and vanish on VM exit. Host files/directories can be injected via `--mount host:/guest[:ro|:rw]`, piped or file `stdin` forwarded to `fd 0`, guest `argv`/`--env` passed on the startup stack, and generated files exported via `--output /guest:host`.
- **Deterministic Execution:** `--deterministic` fixes `AT_RANDOM`, `getrandom`, and monotonic `clock_gettime` for reproducible runs.
- **Clean CLI Output:** Suppresses bootloader and kernel diagnostic logs by default, printing only guest stdout/stderr and a one-line exit summary. Pass `--verbose` for full boot diagnostics.

## Quick Start

### Prerequisites

- **Rust toolchain:** Managed automatically via `rust-toolchain.toml` (`nightly`, `rust-src`, `llvm-tools`, `x86_64-unknown-none`, plus `x86_64-unknown-linux-musl` for `std-demo`).
- **QEMU:** `qemu-system-x86_64` in `PATH` or installed at `C:\Program Files\qemu\qemu-system-x86_64.exe`.

### Run the Rust `std` + `tmpfs` Demo

```bash
cargo run -- std-demo
```

Output:

```text
Hello from real Rust std inside ranel!
Allocator vec check: ring3 + musl + tmpfs
Read back from /tmp/ranel_test.txt: tmpfs in RAM works!
All std + tmpfs checks passed!
[ranel] result: OK (exit 0) (elapsed 40 ms, ram 712 KiB)
```

### Run Any Static Linux x86_64 ELF (e.g. BusyBox)

```bash
cargo run -- run path\to\busybox -- sh -c "echo hello from busybox sh; pwd"
cargo run -- run path\to\busybox --mount notes.txt:/in/notes.txt:ro -- grep ranel /in/notes.txt
```

### Run the Embedded WebAssembly Runtime (`wasmi`)

```bash
cargo run -- wasm-demo --policy strict --no-rwx --audit-json -
```

### Launch Live Linux & Windows GUI Windows (`--gui` / `--screenshot`)

```bash
# Interactive Linux /dev/fb0 + PS/2 evdev GUI window
cargo run -- gui-demo --gui -- --interactive

# Interactive Native Windows PE32+ (user32 + gdi32) GUI window
cargo run -- win-gui-demo --gui --ram 32M -- --interactive

# Headless PNG screenshot capture
cargo run -- win-gui-demo --ram 32M --screenshot win-gui.png

# Multi-DLL PE32+ guest (static + runtime LoadLibraryA / GetProcAddress / DllMain / .pdata)
cargo run -- win-dll-demo

# 32-bit i686 Windows (WoW64) PE32 compatibility guest
cargo run -- wow64-demo
```

### Inspect an Untrusted Windows `.exe` (`ranel inspect`)

```bash
cargo run -- inspect path\to\suspect.exe --ram 32M --report report.json
```

`inspect` enables in-memory Registry, network C2 sinkhole, process-spawn/injection, and anti-analysis traps plus dynamic fallback stubs (`--allow-unknown-apis`, `--stealth`), printing a risk score (`0..100`) and behavioral verdict (`BENIGN`, `SUSPICIOUS`, `MALICIOUS`) without touching the host.

### CLI Reference

```text
Usage:
	ranel [demo] [options] [-- <guest-args>...]
	ranel std-demo [options] [-- <guest-args>...]
	ranel win-demo [options] [-- <guest-args>...]
	ranel wasm-demo [options] [-- <guest-args>...]
	ranel gui-demo [options] [-- <guest-args>...]
	ranel win-gui-demo [options] [-- <guest-args>...]
	ranel win-dll-demo [options] [-- <guest-args>...]
	ranel wow64-demo [options] [-- <guest-args>...]
	ranel snapshot [options]
	ranel inspect <path-to-exe-or-elf> [options] [-- <guest-args>...]
	ranel run <path-to-elf-or-exe> [options] [-- <guest-args>...]

Options:
	--ram <size>              Guest RAM limit (e.g. 512K, 16M; default: 16M)
	--timeout <duration>      Guest timeout (e.g. 500ms, 5s; default: 5s)
	--env KEY=VAL             Set guest environment variable (repeatable)
	--mount host:/guest[:ro]  Mount host file or directory (default: ro)
	--output /guest:host      Export guest file to host path after exit
	--stdin <file|->          Provide file or piped stdin ('-') as guest stdin
	--deterministic           Fixed random seed and monotonic clock
	--policy <mode>           Syscall policy: default, strict, readonly
	--no-rwx                  Reject simultaneous PROT_WRITE | PROT_EXEC
	--audit-json <file|->     Emit structured JSON execution audit
	--accel <mode>            Accelerator: auto, whpx, kvm, hvf, tcg (default: auto)
	--cpus <n>                Number of virtual CPUs (1..64; default: 1)
	--snapshot                Restore from pre-warmed snapshot (ranel snapshot)
	--allow-unknown-apis      Synthesize tracked fallback stubs for unknown Win32 DLL exports
	--stealth                 Enable anti-analysis decoy responses
	--report <file|->         Save behavioral inspection JSON report
	--gui[=sdl|gtk|vnc:PORT]  Open live QEMU graphical display window
	--screenshot <file.png>   Capture final framebuffer to a PNG file
	-v, --verbose             Show bootloader and kernel diagnostic logs
	-h, --help                Show this help message
```

### Security & Resource Limit Test Guests

```bash
# Build all bare-metal test guests
cargo build -p ranel-guest-hello -p ranel-guest-fault -p ranel-guest-loop -p ranel-guest-oom --target x86_64-unknown-none

# 1. Timeout enforcement (exits 124)
cargo run -- run --timeout 500ms target\x86_64-unknown-none\debug\ranel-guest-loop

# 2. RAM limit enforcement via sys_brk (exits 137)
cargo run -- run --ram 512K target\x86_64-unknown-none\debug\ranel-guest-oom

# 3. Ring 3 privileged instruction fault via hlt (exits 139)
cargo run -- run target\x86_64-unknown-none\debug\ranel-guest-fault
```

## Exit Codes

| CLI Exit Code | QEMU Debug Code | Meaning |
| --- | --- | --- |
| `0` | `0x10` (`33`) | Guest exited with status `0` |
| `1` | `0x11` (`35`) | Guest exited with non-zero status |
| `124` | `0x12` (`37`) | Killed: `--timeout` exceeded |
| `137` | `0x13` (`39`) | Killed: `--ram` limit exceeded |
| `139` | `0x14` (`41`) | Killed: Ring 3 CPU fault (`#GP`, `#PF`, `#DE`, `#UD`) |
| `1` | `0x15` (`43`) | Kernel panic or Ring 0 fault |

## Virtual Memory Layout

| Region | Address Range | Purpose |
| --- | --- | --- |
| User null guard | `0x0000_0000_0000_0000 .. 0x0000_0000_0000_1000` | Unmapped null-pointer guard |
| Guest ELF (`ET_DYN` base) | `0x0000_0000_0040_0000+` | Loaded `PT_LOAD` segments |
| Guest `brk` heap | `0x0000_0000_1000_0000 .. 0x0000_0000_2000_0000` | Growable `SYS_BRK` region |
| Guest `mmap` region | `0x0000_0000_2000_0000 .. 0x0000_0000_6000_0000` | Anonymous `SYS_MMAP` bump region |
| Guest user stack | `0x0000_0000_6FFC_0000 .. 0x0000_0000_7000_0000` | 256 KiB stack (`RSP` top at `0x7000_0000`) |
| User address ceiling | `0x0000_0080_0000_0000` | Upper bound enforced on all user pointers |
| Kernel heap | `0x0000_4444_4444_0000 .. +8 MiB` | Ring 0 allocator (`tmpfs`, mounts, kernel structures) |

## Implemented Linux `x86_64` Syscalls

- **Memory:** `mmap` (9, anonymous, `MAP_FIXED`, and file-backed), `mprotect` (10), `munmap` (11), `brk` (12)
- **Filesystem & I/O:** `read` (0), `write` (1), `open` (2), `close` (3), `stat` (4), `fstat` (5), `lstat` (6), `poll` (7), `lseek` (8), `ioctl` (16, `-ENOTTY`), `pread64` (17), `pwrite64` (18), `readv` (19), `writev` (20), `access` (21), `pipe` (22), `dup` (32), `dup2` (33), `sendfile` (40), `fcntl` (72), `ftruncate` (77), `getcwd` (79), `chdir` (80), `fchdir` (81), `rename` (82), `mkdir` (83), `rmdir` (84), `unlink` (87), `readlink` (89), `statfs` (137), `fstatfs` (138), `getdents64` (217), `epoll_wait` (232), `epoll_ctl` (233), `openat` (257), `mkdirat` (258), `newfstatat` (262), `unlinkat` (263), `renameat` (264), `readlinkat` (267), `faccessat` (269), `ppoll` (271), `epoll_pwait` (281), `eventfd` (284), `eventfd2` (290), `epoll_create1` (291), `dup3` (292), `pipe2` (293), `renameat2` (316), `statx` (332, `-ENOSYS` fallback)
- **Process, Signals, TLS & System:** `rt_sigaction` (13), `rt_sigprocmask` (14), `rt_sigreturn` (15), `getpid` (39), `exit` (60), `kill` (62), `uname` (63), `umask` (95), `gettimeofday` (96), `getrlimit` (97), `getuid` (102), `getgid` (104), `geteuid` (107), `getegid` (108), `getppid` (110), `getpgrp` (111), `getpgid` (121), `getsid` (124), `sigaltstack` (131), `arch_prctl` (158, `ARCH_SET_FS`/`ARCH_GET_FS`), `gettid` (186), `time` (201), `sched_getaffinity` (204), `set_tid_address` (218), `clock_gettime` (228), `exit_group` (231), `tgkill` (234), `prlimit64` (302), `getrandom` (318)

Unsupported syscalls are logged in `--verbose` mode and return `-ENOSYS` (`-38`).

## Repository Layout

```text
.
├── .cargo/config.toml        # Windows-native static musl cross-linking via rust-lld
├── Cargo.toml                # Workspace manifest
├── rust-toolchain.toml       # Pinned nightly toolchain and bare-metal targets
├── kernel/                   # #![no_std] x86_64 kernel (ranel-kernel)
├── ranel-cli/                # Host runner CLI and RNL2 image builder (ranel)
└── guests/
    ├── hello/                # Minimal Ring 3 write + exit test
    ├── fault/                # Privileged hlt isolation test (#GP)
    ├── loop/                 # Infinite loop timeout test
    ├── oom/                  # sys_brk RAM exhaustion test
    ├── std-app/              # Full Rust std + tmpfs musl test binary
    ├── phase5-test/          # argv, env, stdin, mount, output, deterministic test
    ├── phase6-test/          # dirs, file mmap, pipe/dup2, eventfd/epoll, signals test
    ├── wasm-runner/          # Embedded wasmi WebAssembly runtime guest (ranel wasm-demo)
    ├── win-hello/            # Standalone Windows PE32+ console .exe test guest
    ├── win-std/              # Standard Rust std Windows console .exe guest
    ├── win-behav-sim/        # Synthetic Windows behavioral malware-simulation guest
    ├── gui-demo/             # Linux /dev/fb0 + evdev graphical GUI guest
    ├── win-gui-demo/         # Native Win32 user32/gdi32 graphical GUI guest
    ├── win-dll-helper/       # PE32+ cdylib DLL guest (DllMain + exports)
    ├── win-dll-app/          # Multi-DLL PE32+ app (static + LoadLibraryA + .pdata)
    ├── win32-wow64/          # 32-bit i686 PE32 WoW64 compatibility guest
    ├── phase13-linux/        # Multi-thread std::thread, CoW fork, AF_UNIX SCM_RIGHTS, memfd, timerfd
    ├── phase13-win/          # Win32 CreateThread, Event, Mutex, WaitForMultipleObjects
    └── phase8-sec/           # SMEP/SMAP, EFAULT, no-rwx, readonly, stack guard tests
```

## Roadmap

See [ROADMAP.md](./ROADMAP.md) for the full 18-phase engineering plan:

- **Completed (Phases 0–13):** Bare-metal boot, Ring 3 ELF64, PE32+, and 32-bit `WoW64` PE32 loaders, recursive PE DLL loader (`LoadLibraryA/W`, `GetProcAddress`, Ring 3 `DllMain`, TLS callbacks, x64 `.pdata` `RtlLookupFunctionEntry`), preemptive multi-process scheduler (`CoW` `fork`, `clone`/`clone3`, `execve` with `#!` shebang, `wait4`, `futex`, `timerfd`, `AF_UNIX` + `SCM_RIGHTS`, `memfd_create`/`MAP_SHARED`, Win32 `CreateThread`/Event/Mutex), `tmpfs` & host mounts, extended Linux ABI (`epoll`, signals, static BusyBox pipelines, embedded `wasmi`), hardware `SMEP`/`SMAP`, fault-safe `usercopy`, stack guard pages, `--policy`, `--no-rwx`, `--audit-json`, `WHPX`/`KVM`/`HVF` auto-probe, `fw_cfg` DMA fast boot, 1000 Hz x2APIC timer, SMP (`--cpus N`), pre-warmed snapshots, `ranel inspect` real-world `.exe` behavioral detonation, and `--gui` / `--screenshot` with Linux `/dev/fb0` + PS/2 `evdev` + Win32 `user32`/`gdi32` GUI.
- **Upcoming Flagship Milestones (Phases 14–17):**
  - Dynamic ELF/Alpine/Arch rootfs, VirtIO-GPU 2D/3D + Wayland/X11, isolated networking & time-travel forensics, and a Host Desktop Control Center + SDKs.

## Current Limitations

- **Static binaries only:** No dynamic linker (`ld-linux` / `PT_INTERP`) or shared `.so` loading yet (planned in Phase 14).
- **No networking:** Network syscalls are unimplemented by design; opt-in VirtIO networking is planned for a later phase.
- **Windows PE32+ scope:** Covers standalone console `.exe` binaries using core `kernel32` APIs; full GUI, `.NET`, and multi-DLL MSVC UCRT graphs are out of scope.
- **Software emulation:** QEMU currently launches with TCG (`-accel` auto-detection for WHPX/KVM is planned).

See [ROADMAP.md](ROADMAP.md) for the full technical plan from initial boot to production packaging.
