# ranel Engineering Roadmap

This document tracks the technical architecture and milestone plan for `ranel` from initial bare-metal bring-up to a production-grade isolated execution engine.

---

## Phase 0: Bare-Metal Boot & Toolchain [Completed]

- [x] Configure `x86_64-unknown-none` bare-metal Rust build (`rust-toolchain.toml`) without WSL dependencies.
- [x] Build bootable BIOS disk images in pure Rust via `bootloader` (`0.11`).
- [x] Initialize COM1 (`0x3F8`) serial output and QEMU `isa-debug-exit` (`0xf4`) teardown.

## Phase 1: CPU Tables & Kernel Memory [Completed]

- [x] Interrupt-safe serial logging macros (`serial_print!`, `serial_println!`).
- [x] Global Descriptor Table (GDT) and Task State Segment (TSS) with a dedicated 20 KiB IST0 stack for Double Faults.
- [x] Interrupt Descriptor Table (IDT) handlers for `#BP`, `#DF`, `#PF`, `#GP`, `#DE`, and `#UD`.
- [x] Physical frame allocator (`BootInfoFrameAllocator`) and 4-level virtual page mapper (`OffsetPageTable`).
- [x] Kernel heap allocator (`linked_list_allocator`) enabling `alloc` collections in Ring 0.

## Phase 2: Ring 3 Isolation, `syscall`/`sysret` & ELF64 Loader [Completed]

- [x] Ring 3 user code/data segments ordered for `IA32_STAR` and 32 KiB `RSP0` privilege stack in TSS.
- [x] Fast `syscall`/`sysretq` entry via `global_asm!` (`EFER.SCE`, `STAR`, `LSTAR`, `SFMASK`).
- [x] Bounds-checked ELF64 loader (`ET_EXEC` and PIE `ET_DYN`) enforcing `USER_ADDR_MIN..USER_ADDR_MAX` and per-segment `W^X` page flags.
- [x] Clean register-scrubbed `iretq` transition to Ring 3.
- [x] Verified Ring 3 fault isolation (`ranel-guest-fault` executing privileged `hlt` caught via `#GP`).

## Phase 3: Resource Enforcement & Sandbox Engine [Completed]

- [x] 32-byte `RNL1` ramdisk configuration envelope passing `--timeout` and `--ram` limits from host CLI to kernel.
- [x] 8259 PIC remapping (vectors `32..47`) and 100 Hz PIT hardware timer (`IRQ0`) preempting Ring 3 (`IF=1`).
- [x] Hard `--timeout` termination with distinct QEMU exit code (`124`).
- [x] Guest physical page accounting across ELF pages, stack, and `SYS_BRK` heap with hard `--ram` termination (`137`).
- [x] Ring 3 vs Ring 0 fault classification (`SecurityFault` exit `139` vs `KernelPanic`).

## Phase 4: Static Linux (`musl`) Compatibility & RAM `tmpfs` [Completed]

- [x] Enable CPU SSE (`CR0`/`CR4`) for standard compiled `x86_64` codegen.
- [x] Increase kernel heap to 4 MiB and implement RAM-only VFS (`tmpfs`) bounded by `--ram`.
- [x] Upgrade `syscall_entry` to preserve caller-saved registers across `syscall` (matching Linux `entry_64.S` ABI) and pass 6th syscall argument.
- [x] Implement `mmap` (anonymous + `MAP_FIXED`), `munmap`, `mprotect`, `arch_prctl` (`IA32_FS_BASE`), `readv`/`writev`, `openat`, `newfstatat`, `fstat`, `lseek`, `unlinkat`, `uname`, `clock_gettime`, and `getrandom`.
- [x] Populate System V AMD64 startup stack (`argc`, `argv`, `envp`, `auxv`) on a 256 KiB user stack.
- [x] Cross-compile and execute a full Rust `std` (`x86_64-unknown-linux-musl`) binary on Windows (`ranel std-demo`).
- [x] Filter QEMU/bootloader noise in `ranel-cli` by default (`--verbose` for full diagnostic output).

---

## Phase 5: Host I/O, File Injection & Deterministic Execution [Completed]

Make `ranel` practical for CLI pipelines, automated grading, and AI tool execution:

- [x] **Guest CLI Args & Environment:** Extend `RNL1` header (`RNL2`) to pass custom `argv` (`ranel run ./app -- arg1 arg2`) and `--env KEY=VAL` into the Ring 3 startup stack.
- [x] **Host `stdin` Forwarding:** Forward piped host stdin (`--stdin -`) or `--stdin <file>` into guest `fd 0` (`SYS_READ`).
- [x] **Read-Only Host File Injection (`--mount`):** Bundle host files/directories (`--mount ./input:/data:ro`) into the `RNL2` ramdisk and enforce read-only protection (`-EROFS`) in `vfs.rs`.
- [x] **Artifact Extraction (`--output`):** Structured serial framing (`---RANEL-EXPORT-*---`) to export generated sandbox files (`--output /tmp/out.json:./out.json`) to the host after guest exit.
- [x] **Deterministic Mode (`--deterministic`):** Fixed seed for `AT_RANDOM` / `getrandom` and deterministic monotonic clock.

## Phase 6: Extended Linux ABI (BusyBox, Go, C/musl & Embedded Runtimes)

Expand syscall and VFS coverage so unmodified static Linux tooling runs out of the box:

- [x] **Full Directory & Pipe Semantics:** `getdents64`, `mkdir`/`mkdirat`, `rmdir`, `chdir`, `fchdir`, `rename`/`renameat`/`renameat2`, `ftruncate`, `statfs`/`fstatfs`, `pipe`/`pipe2`, `dup`/`dup2`/`dup3`, `pread64`/`pwrite64`, `fcntl(F_DUPFD)`.
- [x] **File-Backed `mmap`:** Support `mmap` with valid `fd` and page-aligned `offset` (`MAP_PRIVATE` / read-only mappings) bounded by `--ram`.
- [x] **Polling & Event Readiness:** `poll`/`ppoll`, `eventfd`/`eventfd2`, `epoll_create1`, `epoll_ctl`, `epoll_wait`/`epoll_pwait`.
- [x] **Signal Delivery:** Per-task signal dispositions and masks (`rt_sigaction`, `rt_sigprocmask`), `kill`/`tgkill`, Ring 3 `UserSignalFrame` stack delivery, and `rt_sigreturn`.
- **Verified Runtime Targets:**
  - [x] Static BusyBox (`sh`, `ls`, `cat`, `grep`, `awk`) running inside `ranel` (verified with BusyBox 1.35.0 `x86_64-linux-musl`).
  - [x] Embedded scripting / Wasm runtime: pure-Rust `wasmi` WebAssembly interpreter packaged as `guests/wasm-runner` (`ranel wasm-demo`) executing `.wat`/`.wasm` modules under `--policy strict --no-rwx`.
  - [ ] Static Go CLI binary compiled with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64` (deferred to Phase 10: standard Go runtime requires `clone`/`futex` multi-threading at startup).

## Phase 7: Windows Console `.exe` Support (PE32+ Loader & Minimal Win32 Shim) [Completed]

Support standalone Windows console executables alongside Linux ELF64 binaries:

- [x] **Format Auto-Detection & PE32+ Loader (`kernel/src/pe.rs`):** Detect `MZ`/`PE\0\0` headers alongside `\x7fELF`, map PE sections (`.text`, `.rdata`, `.data`, `.bss`) with `W^X` flags, and apply `.reloc` base relocations when not loaded at preferred `ImageBase`.
- [x] **TEB/PEB & `GS` Segment Setup:** Configure `IA32_GS_BASE` MSR and allocate a minimal Process Environment Block (PEB) and Thread Environment Block (TEB) in user address space for Windows CRT initialization.
- [x] **Import Address Table (IAT) Resolver & Ring 3 Win32 Shim:** Resolve imports against an embedded Ring 3 shim trampoline table translating Win32 API calls into `ranel` syscalls:
  - Console/File I/O: `GetStdHandle`, `WriteFile`, `WriteConsoleA`, `ReadFile`, `CreateFileA`, `CloseHandle`, `GetFileSizeEx`, `SetFilePointerEx`, `DeleteFileA`.
  - Memory: `VirtualAlloc`, `VirtualFree`, `VirtualProtect`, `GetProcessHeap`, `HeapAlloc`, `HeapFree`.
  - Process/System: `GetCommandLineA`, `GetModuleHandleA`, `GetProcAddress`, `QueryPerformanceCounter`, `QueryPerformanceFrequency`, `GetSystemTimeAsFileTime`, `GetCurrentProcessId`, `GetCurrentThreadId`, `ExitProcess`, `TerminateProcess`, `GetLastError`, `SetLastError`, `IsDebuggerPresent`.
- [x] **Verification Guest:** Compile a standalone Windows console `.exe` (`guests/win-hello`) and execute it under `--ram` and `--timeout` guards (`ranel win-demo`).

## Phase 8: Security Hardening & Kernel Self-Defense [Completed]

Harden the Ring 0 / Ring 3 boundary against malicious guest binaries:

- [x] **Hardware `SMEP` & `SMAP`:** Enable `CR4.SMEP` (prevent Ring 0 from executing user pages) and `CR4.SMAP` (prevent accidental Ring 0 reads/writes of user pages outside explicit `stac`/`clac` sections).
- [x] **Fault-Safe User Copy (`copy_from_user` / `copy_to_user`):** Replace direct user pointer dereferences in `syscall.rs`, `signal.rs`, and `win32.rs` with an assembly copy routine (`kernel/src/usercopy.rs`) registered in the `#PF` fixup handler so an unmapped or guard-page pointer passed to a syscall cleanly returns `-EFAULT` instead of triggering a Ring 0 `#PF`.
- [x] **Stack Guard Pages:** Leave an unmapped 4 KiB guard page immediately below the user stack bottom and classify guard-page faults as `Stack Overflow` (`exit 139`).
- [x] **Syscall Policy Profiles (`--policy`):** Configurable capability profiles:
  - `strict`: stdout/stderr + memory allocation only (no filesystem writes or `PROT_EXEC` mmap).
  - `default`: RAM `tmpfs` + standard static binary syscalls.
  - `readonly`: `tmpfs` writes disabled (`-EROFS`).
- [x] **Strict `W^X` Enforcement (`--no-rwx`):** Reject `mmap`/`mprotect` requests combining `PROT_WRITE` and `PROT_EXEC` with `-EACCES`.
- [x] **Structured Audit Trail (`--audit-json`):** Emit machine-readable JSON telemetry (syscalls invoked/blocked, policy denials, peak mapped RAM, `tmpfs` bytes written, `SMEP`/`SMAP` status, fault address/reason, elapsed time).

## Phase 9: Performance, Hardware Virtualization & Sub-10ms Cold Start

Eliminate software-emulation and boot-image bottlenecks:

- [ ] **Hardware Acceleration Auto-Detection:** Probe and enable `-accel whpx` (Windows Hypervisor Platform), `-accel kvm` (Linux), and `-accel hvf` (macOS) in `ranel-cli`, falling back cleanly to TCG when nested virtualization is unavailable.
- [ ] **Direct Kernel Boot:** Replace per-run BIOS/FAT disk image generation with direct QEMU `-kernel` / PVH boot (or a fixed cached base image + separate ramdisk block device) to cut host-side startup overhead to near zero.
- [ ] **Local APIC / TSC-Deadline Timer:** Replace legacy 8259 PIC + 100 Hz PIT with x2APIC/LAPIC timer for sub-millisecond timeout precision and lower interrupt overhead.
- [ ] **Pre-Warmed VM Snapshots:** Save initialized kernel state (post-GDT/IDT/heap setup) as a QEMU/microVM snapshot and restore directly into ELF loading for sub-10ms cold-start latency.

## Phase 10: Concurrency, Opt-In Networking & Distribution

Scale to multi-threaded workloads and zero-setup end-user installation:

- [ ] **Multi-Threading & Multi-Process Scheduler:** Implement per-process L4 page tables, `clone` (threads and processes), `futex` (`FUTEX_WAIT`/`FUTEX_WAKE`), `wait4`, `execve`, and preemptive round-robin scheduling on timer ticks.
- [ ] **Opt-In Isolated Networking (`--net`):** Disabled by default (`--net none`); add VirtIO-net or VirtIO-vsock driver supporting `--net loopback` (in-guest `127.0.0.1` only) and `--net vsock` (controlled host-guest RPC without internet access).
- [ ] **Single-Binary Distribution:** Embed prebuilt release `ranel-kernel` inside `ranel-cli` via `include_bytes!` so end users download a single `ranel.exe` / `ranel` binary without needing Rust nightly installed.
- [ ] **Automated CI & Releases:** GitHub Actions matrix running unit tests and the full QEMU integration suite (`std-demo`, timeout, OOM, security faults) on Windows and Linux runners, publishing tagged release binaries.
