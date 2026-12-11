# ranel

`ranel` is a bare-metal `x86_64` sandbox micro-kernel written in `#![no_std]` Rust, paired with a host CLI runner (`ranel`). It executes untrusted `x86_64` binaries inside an isolated QEMU VM with hardware Ring 3 privilege separation, a Linux syscall ABI, a RAM-backed temporary filesystem (`tmpfs`), and hard memory and execution-time limits.

It builds and runs natively on Windows (without WSL) as well as Linux.

## Architecture

```text
+-------------------------------------------------------------------+
| Host CLI (ranel-cli)                                              |
|  - Parses --ram, --timeout, --verbose                             |
|  - Packages guest binary + 32-byte RNL1 config header as ramdisk  |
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
|   - 4-level paging (OffsetPageTable) + 4 MiB kernel heap          |
|   - ELF64 loader (W^X segments, PIE + ET_EXEC)                    |
|   - syscall/sysretq gate + RAM-only tmpfs + brk/mmap accounting   |
|                                 |                                 |
|  Ring 3: Guest Binary           | syscall / CPU fault / IRQ0      |
|   - Runs unprivileged (IF=1)    +-------------------------------> |
|   - No host disk, no NIC, no direct hardware I/O                  |
+-------------------------------------------------------------------+
```

## Current Capabilities

- **Hardware Ring 3 Isolation:** Guest code executes at `CPL=3`. Privileged instructions (`hlt`, port I/O, MSR writes) and invalid memory accesses trap into Ring 0 exception handlers (`#GP`, `#PF`, `#DE`, `#UD`) and terminate the sandbox without crashing the kernel.
- **Static Linux ELF64 Support:** Loads `ET_EXEC` and PIE (`ET_DYN`) binaries, enforces per-segment `WRITABLE` and `NO_EXECUTE` page flags, and constructs a System V AMD64 startup stack (`argc`, `argv`, `envp`, `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_RANDOM`).
- **Real Rust `std` Guests (`musl`):** Statically linked `x86_64-unknown-linux-musl` binaries compiled directly on Windows via bundled `rust-lld` run inside `ranel` with heap allocation, thread-local storage (`ARCH_SET_FS`), and filesystem I/O.
- **Hard Resource Limits:**
  - `--timeout <duration>`: Enforced in hardware via 100 Hz PIT timer interrupts (preempts tight infinite loops in Ring 3).
  - `--ram <size>`: Enforced across ELF segment pages, the 256 KiB user stack, `brk`, anonymous `mmap`, and `tmpfs` file storage.
- **RAM-Only `tmpfs`:** File operations (`openat`, `read`, `write`, `lseek`, `close`, `fstat`, `newfstatat`, `unlinkat`) operate exclusively inside kernel memory and vanish on VM exit.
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

### Run Any Static Linux x86_64 ELF

```bash
cargo run -- run path\to\binary --ram 16M --timeout 3s
```

### CLI Reference

```text
Usage:
	ranel [demo] [--ram <size>] [--timeout <duration>] [--verbose]
	ranel std-demo [--ram <size>] [--timeout <duration>] [--verbose]
	ranel run <path-to-elf> [--ram <size>] [--timeout <duration>] [--verbose]

Options:
	--ram <size>         Guest RAM limit (e.g. 512K, 16M; default: 16M)
	--timeout <duration> Guest timeout (e.g. 500ms, 5s; default: 5s)
	-v, --verbose        Show bootloader and kernel diagnostic logs
	-h, --help           Show this help message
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
| Kernel heap | `0x0000_4444_4444_0000 .. +4 MiB` | Ring 0 allocator (`tmpfs`, kernel structures) |

## Implemented Linux `x86_64` Syscalls

- **Memory:** `mmap` (9, anonymous/fixed), `mprotect` (10), `munmap` (11), `brk` (12)
- **Filesystem & I/O:** `read` (0), `write` (1), `open` (2), `close` (3), `fstat` (5), `poll` (7), `lseek` (8), `ioctl` (16, `-ENOTTY`), `readv` (19), `writev` (20), `fcntl` (72), `getcwd` (79), `unlink` (87), `openat` (257), `newfstatat` (262), `unlinkat` (263), `statx` (332, `-ENOSYS` fallback)
- **Process, TLS & System:** `rt_sigaction` (13), `rt_sigprocmask` (14), `getpid` (39), `exit` (60), `uname` (63), `getuid` (102), `getgid` (104), `geteuid` (107), `getegid` (108), `sigaltstack` (131), `arch_prctl` (158, `ARCH_SET_FS`/`ARCH_GET_FS`), `gettid` (186), `sched_getaffinity` (204), `set_tid_address` (218), `clock_gettime` (228), `exit_group` (231), `getrandom` (318)

Unsupported syscalls are logged in `--verbose` mode and return `-ENOSYS` (`-38`).

## Repository Layout

```text
.
├── .cargo/config.toml        # Windows-native static musl cross-linking via rust-lld
├── Cargo.toml                # Workspace manifest
├── rust-toolchain.toml       # Pinned nightly toolchain and bare-metal targets
├── kernel/                   # #![no_std] x86_64 kernel (ranel-kernel)
├── ranel-cli/                # Host runner CLI and RNL1 image builder (ranel)
└── guests/
    ├── hello/                # Minimal Ring 3 write + exit test
    ├── fault/                # Privileged hlt isolation test (#GP)
    ├── loop/                 # Infinite loop timeout test
    ├── oom/                  # sys_brk RAM exhaustion test
    └── std-app/              # Full Rust std + tmpfs musl test binary
```

## Current Limitations

- **Single-process, static binaries only:** No `fork`/`clone` scheduler, no dynamic linker (`ld-linux`), and no shared `.so` loading.
- **No host I/O forwarding yet:** No `stdin` forwarding or host directory mounting (`--mount`).
- **No networking:** Network syscalls are unimplemented by design; opt-in VirtIO networking is planned for a later phase.
- **No Windows PE (`.exe`) support yet:** Only Linux ELF64 binaries are loaded; PE32+ + minimal Win32 shim support is scoped in [ROADMAP.md](ROADMAP.md).
- **Software emulation:** QEMU currently launches with TCG (`-accel` auto-detection for WHPX/KVM is planned).

See [ROADMAP.md](ROADMAP.md) for the full technical plan from initial boot to production packaging.
