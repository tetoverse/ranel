# ranel Engineering Roadmap

This document tracks the technical architecture and milestone plan for `ranel` — a zero-WSL, bare-metal `#![no_std]` Rust micro-kernel sandbox for safely executing and inspecting untrusted Windows `.exe` and Linux ELF binaries, from initial boot to real-world behavioral detonation, GUI sandboxing, and a native Desktop Control Center.

## Milestone Overview

| Phase | Focus | Status |
| --- | --- | --- |
| Phase 0–4 | Bare-metal boot, GDT/IDT, Ring 3, ELF64, PIC/PIT, `tmpfs`, Rust `std` (`musl`) | Completed |
| Phase 5 | Host I/O (`argv`, `--env`, `--stdin`, `--mount`, `--output`, `--deterministic`) | Completed |
| Phase 6 | Extended Linux ABI, signals, `epoll`, static BusyBox & embedded `wasmi` | Core Verified (Go deferred to Phase 13) |
| Phase 7 | Windows Console `.exe` support (PE32+ loader, TEB/PEB, Ring 3 Win32 shim) | Completed |
| Phase 8 | Security hardening (`SMEP`/`SMAP`, `usercopy`, stack guard, `--policy`, `--no-rwx`, `--audit-json`) | Completed |
| Phase 9 | Hardware virtualization (`WHPX`/`KVM`/`HVF`), direct boot, x2APIC, SMP, snapshots | Completed |
| Phase 10 | Real-world Windows `.exe` engine (`CRT`, `*W`, dynamic stubs, honeypot `ranel inspect`) | Completed |
| Phase 11 | Display, framebuffer (`/dev/fb0`), PS/2 `evdev` input, `--gui` & Win32 GUI (`user32`/`gdi32`) | Completed |
| Phase 12 | Real PE DLL loader (`LoadLibrary`/`GetProcAddress`, SEH) & 32-bit Windows (`WoW64`) | Planned |
| Phase 13 | Preemptive multi-process scheduler, threads (`clone`/`futex`/`CreateThread`) & IPC (`AF_UNIX`/`shm`) | Planned |
| Phase 14 | Dynamic ELF linking (`ld-musl`/`glibc`), `vDSO`, PTYs, `procfs`/`sysfs` & distro rootfs | Planned |
| Phase 15 | VirtIO-GPU 2D/3D, DRM/KMS & Linux Wayland / X11 GUI stack | Planned |
| Phase 16 | Isolated networking (`--net`), virtual audio (`--audio`), deep forensics & time-travel replay | Planned |
| Phase 17 | Host Desktop Control Center, SDKs (`ranel-sdk`/`pyranel`), OCI & single-binary distribution | Planned |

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
  - [ ] Static Go CLI binary compiled with `CGO_ENABLED=0 GOOS=linux GOARCH=amd64` (deferred to Phase 13: standard Go runtime requires `clone`/`futex` multi-threading at startup).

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

## Phase 9: Performance, Hardware Virtualization, SMP & Sub-10ms Cold Start [Completed]

Eliminate software-emulation, legacy-interrupt, and boot-image bottlenecks:

- [x] **Hardware Acceleration Auto-Detection:** Probe and enable `-accel whpx` (Windows Hypervisor Platform), `-accel kvm` (Linux), and `-accel hvf` (macOS) in `ranel-cli`, falling back cleanly to TCG when nested virtualization is unavailable.
- [x] **Direct Kernel Boot & Fast Ramdisk Injection:** Cache the ramdisk-free BIOS base image (`target/ranel-bios-base.img`), build `ranel-kernel` in `--release` (`~303 KiB`), and inject the `RNL2` payload directly via QEMU `fw_cfg` DMA (`kernel/src/fw_cfg.rs`) with an O(1) physical frame allocator (`kernel/src/memory.rs`).
- [x] **x2APIC / Local APIC & Calibrated TSC Timer:** Replace legacy 8259 PIC + 100 Hz PIT with a PIT-calibrated 1000 Hz (1 ms) x2APIC periodic timer (`kernel/src/apic.rs`) and calibrated TSC microsecond clock (`clock_gettime`, `gettimeofday`) with clean PIC/PIT fallback.
- [x] **Symmetric Multi-Processing (SMP / `--cpus N`):** Parse ACPI MADT tables, bring up Application Processors via a 16->32->64-bit INIT-SIPI-SIPI trampoline (`kernel/src/smp.rs`), enable SSE/SMEP/SMAP/x2APIC per AP, and report online CPU masks via `sched_getaffinity`.
- [x] **Pre-Warmed VM Snapshots (`ranel snapshot` / `--snapshot`):** Save post-init kernel state via QMP `savevm prewarm` into `target/ranel-prewarm.qcow2` and restore directly with `-loadvm prewarm` + `fw_cfg` payload injection (`~500 ms` total host wall-clock).

## Phase 10: Real-World Windows `.exe` Engine & Behavioral Malware Inspection (`ranel inspect`) [Completed]

Turn `ranel` into a practical, zero-risk detonation engine capable of running unmodified third-party Windows `.exe` binaries and catching malicious behavior before it can touch the host:

- [x] **Full Windows CRT & Unicode (`*W`) API Surface:** Implement `CreateFileW`, `DeleteFileW`, `GetFileAttributesW/ExW`, `FindFirstFileW`/`FindNextFileW`, `GetCommandLineW`, `GetModuleFileNameA/W`, `GetEnvironmentStringsW`, `GetEnvironmentVariableA/W`, `ExpandEnvironmentStringsW`, `GetTempPathW`, `GetSystemDirectoryW`, `GetWindowsDirectoryW`, `GetVersionExW`, `GetSystemInfo`, `GetNativeSystemInfo`, `WideCharToMultiByte`, `MultiByteToWideChar`, `TlsAlloc`/`TlsGetValue`/`TlsSetValue`/`TlsFree`, `FlsAlloc`/`FlsGetValue`/`FlsSetValue`, `InitializeCriticalSection`/`EnterCriticalSection`/`LeaveCriticalSection`/`DeleteCriticalSection`, `EncodePointer`/`DecodePointer`, `SetUnhandledExceptionFilter`, `RtlCaptureContext`, `RtlLookupFunctionEntry`, and `RtlVirtualUnwind`.
- [x] **Core `ntdll.dll` & C Runtime (`ucrtbase.dll` / `msvcrt.dll`):** Implement `NtQuerySystemInformation`, `NtQueryInformationProcess`, `NtAllocateVirtualMemory`, `NtProtectVirtualMemory`, `NtCreateFile`, `NtOpenKey`/`NtQueryValueKey`, and standard C runtime imports so unmodified MSVC, MinGW, and Rust `std` `.exe` binaries run without `/NODEFAULTLIB`.
- [x] **Smart Dynamic Fallback Stubs (`--allow-unknown-apis`):** Synthesize tracked Ring 3 trampolines for unimplemented DLL exports instead of aborting on load; record `(dll, export, args)` and return heuristic non-crashing defaults so suspicious binaries keep executing and expose downstream payloads.
- [x] **In-Memory Honeypot Traps (Zero Host Exposure):**
  - **Virtual Registry Hive (`advapi32.dll`):** RAM-only `HKLM`/`HKCU`/`HKCR` (`RegOpenKeyExA/W`, `RegCreateKeyExA/W`, `RegQueryValueExA/W`, `RegSetValueExA/W`, `RegDeleteValueA/W`, `RegEnumKeyExW`) pre-populated with realistic Windows decoy keys; flag autorun/service persistence (`...\CurrentVersion\Run`, `RunOnce`, `Services`, `Winlogon`, `IFEO`) as `[ALERT: PERSISTENCE]`.
  - **Network Sinkhole Traps (`ws2_32.dll`, `wininet.dll`, `winhttp.dll`, `urlmon.dll`):** Zero host egress; intercept `WSAStartup`, `getaddrinfo`/`gethostbyname`, `connect`, `send`, `InternetOpenA/W`, `InternetOpenUrlA/W`, `HttpOpenRequestA/W`, `WinHttpConnect`, and `URLDownloadToFileA/W` to extract target domains, IPs, ports, URLs, and User-Agents as `[ALERT: NETWORK_C2]` with optional synthetic decoy responses (`--fake-net`).
  - **Process & Injection Traps:** Intercept `CreateProcessA/W`, `ShellExecuteA/W`, `ShellExecuteExW`, `WinExec`, `OpenProcess`, `WriteProcessMemory`, and `CreateRemoteThread` to capture attempted command lines (`powershell.exe -enc ...`, `cmd.exe /c ...`, `schtasks`, `vssadmin`) and injection sequences as `[ALERT: PROCESS_SPAWN]` / `[ALERT: INJECTION]`.
  - **Anti-Analysis & Stealth Decoys (`--stealth`):** Detect `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess(ProcessDebugPort)`, `Sleep`/`GetTickCount64` stall loops, and `GetUserNameW`/`GetComputerNameW` fingerprinting as `[ALERT: ANTI_ANALYSIS]` while feeding realistic non-sandbox decoy values.
- [x] **Behavioral Verdict CLI (`ranel inspect <target.exe> [--report report.json]`):** Compute a structured risk score, list triggered alert categories (Persistence, Network C2, Process Spawn, Injection, RWX Memory, Anti-Analysis, mass-write/ransomware heuristics), extract dropped RAM `tmpfs` artifacts (`--dump-artifacts <dir>`), and print Registry diffs.
- [x] **Verification Targets:**
  - Standard Rust `std` / MSVC Windows `.exe` compiled without `/NODEFAULTLIB` (`guests/win-std`, `Verdict: BENIGN`, `exit 0`).
  - Synthetic benign malware-behavior simulator guest (`guests/win-behav-sim`) exercising persistence, C2 URL fetch, PowerShell spawn, RWX allocation, file drops, and anti-debug checks — caught with `Verdict: MALICIOUS (Risk Score: 100/100)` and zero host impact.

## Phase 11: Display, Framebuffer, Input, `--gui` & Win32 GUI (`user32` / `gdi32`) [Completed]

Bring graphical Linux and Windows applications to life inside `ranel` windows and automated headless screenshots:

- [x] **Linear Framebuffer (`/dev/fb0`, `kernel/src/fb.rs`):** Expose the bootloader 1280x720 GOP/VESA framebuffer (`FBIOGET_VSCREENINFO`, `FBIOGET_FSCREENINFO`, `FBIOPUT_VSCREENINFO`) and direct physical Ring 3 `mmap`, plus an embedded 8x8 bitmap font and 2D drawing primitives.
- [x] **Input Subsystem (`kernel/src/input.rs`):** PS/2 keyboard + mouse polled on timer ticks and exposed through Linux `evdev` (`/dev/input/event0`, `poll`/`epoll`) and internal GUI event queues.
- [x] **Host Display & Automated Screenshot Capture (`--gui`, `--gui=vnc:5900`, `--screenshot out.png`):** Native QEMU SDL/GTK window on Windows/Linux or headless RLE-encoded PNG capture for automated visual inspection of GUI binaries.
- [x] **Win32 Window Manager & 2D GDI (`user32.dll` + `gdi32.dll`, `kernel/src/wingui.rs`):**
  - Window classes and per-thread message queues (`RegisterClassExA/W`, `CreateWindowExA/W`, `ShowWindow`, `UpdateWindow`, `GetMessageA/W`, `PeekMessageA/W`, `TranslateMessage`, `DispatchMessageA/W` via SMEP-safe Ring 3 trampoline, `DefWindowProcA/W`, `PostQuitMessage`, `MessageBoxA/W`) wired to `ranel`'s framebuffer and input queue.
  - 2D GDI rasterizer (`BeginPaint`/`EndPaint`, `FillRect`, `TextOutA/W` with embedded 8x8 font, `CreateSolidBrush`, `SelectObject`, `Rectangle`, `SetPixel`, `MoveToEx`/`LineTo`).
- [x] **Verification Targets:** Interactive Linux `/dev/fb0` GUI app (`guests/gui-demo`, `ranel gui-demo`), interactive native Windows GUI `.exe` (`guests/win-gui-demo`, `ranel win-gui-demo`), and headless `--screenshot` PNG verification.

## Phase 12: Real PE DLL Loader & 32-Bit Windows (`WoW64`) [Completed]

Support multi-DLL Windows applications and legacy 32-bit `.exe` binaries:

- [x] **Recursive PE32+ DLL Loader (`kernel/src/pe.rs`):** VFS DLL search paths, Export Address Table parsing (by name, ordinal, and forwarders), `LoadLibraryA/W/ExW`, `GetProcAddress`, SMEP-safe Ring 3 `DllMain` attach lifecycle, TLS callbacks, and x64 `.pdata` SEH unwind (`RtlLookupFunctionEntry`, `RtlAddFunctionTable`).
- [x] **32-Bit Windows Compatibility (`WoW64`, `kernel/src/wow64.rs`):** PE32 (`IMAGE_NT_OPTIONAL_HDR32_MAGIC`) `i386` loader, 32-bit compatibility GDT code segment (`L=0, D=1`) + `FS` TEB32 segment, `int 0x81` DPL=3 gate, TEB32/PEB32, `stdcall` Ring 3 trampolines, and 32->64 Win32 API thunking wired into `vfs`, `winreg`, and `inspect`.
- [x] **Verification Targets:** Multi-DLL PE32+ Windows guest (`guests/win-dll-app` loading `guests/win-dll-helper`, `ranel win-dll-demo`) and 32-bit `i686-pc-windows-msvc` `.exe` guest (`guests/win32-wow64`, `ranel wow64-demo`) verified under both `ranel run` and `ranel inspect`.

## Phase 13: Preemptive Multi-Process Scheduler, Threads & IPC [Completed]

Scale from single-thread execution to full preemptive multi-processing, threads, and GUI-grade IPC:

- [x] **Per-Process Address Spaces & CoW `fork` (`kernel/src/memory.rs`, `kernel/src/vfs.rs`):** Per-process L4 (`CR3`) page tables, reference-counted physical frames, per-PID FD tables with `O_CLOEXEC`, and Copy-on-Write (`CoW`) `#PF` handling for fast `fork`.
- [x] **Thread & Process Lifecycle (`kernel/src/sched.rs`, `kernel/src/syscall.rs`):** `clone` / `clone3`, `vfork`, `execve` / `execveat` (including `#!` shebang resolution), `wait4` / `waitid`, `setsid`, `setpgid`, process groups, sessions, and preemptive round-robin scheduling on timer ticks.
- [x] **Synchronization & Event Timers:** `futex` (`FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_REQUEUE`, `FUTEX_WAIT_BITSET`), `sched_yield`, `nanosleep` / `clock_nanosleep`, `timerfd_create`/`settime`/`gettime`, and `signalfd4`.
- [x] **Unix Domain Sockets & Shared Memory (`kernel/src/ipc.rs`):** `AF_UNIX` (`SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_SEQPACKET`, abstract namespace, `SCM_RIGHTS` fd passing for Wayland/X11), `memfd_create`, `MAP_SHARED` file/memfd mappings, `/dev/shm`, and SysV `shmget`/`shmat`.
- [x] **Win32 Threading Primitives (`kernel/src/win32.rs`):** `CreateThread`, `ExitThread`, `WaitForSingleObject`, `WaitForMultipleObjects`, `CreateEventA/W`, `SetEvent`/`ResetEvent`, `CreateMutexA/W`, `ReleaseMutex`, and `Sleep` mapped onto the kernel scheduler.
- [ ] **Verification Targets:**
  - [ ] Unmodified static Go CLI binary (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64`) with full Goroutine + GC runtime *(deferred: Go toolchain not installed on host)*.
  - [x] BusyBox `sh` pipelines and subshells (`sh -c "ls / | grep tmp | wc -l"`, verified `1`, exit 0 in 6 ms).
  - [x] Multi-threaded Rust `std::thread` + `Condvar` + CoW `fork` + `AF_UNIX` `SCM_RIGHTS` + `memfd` (`guests/phase13-linux`, `--cpus 2`, exit 0 in 18 ms) and Win32 `CreateThread` (`guests/phase13-win`, exit 0 in 5 ms).

## Phase 14: Dynamic ELF Linking, Virtual Filesystems & Distro Rootfs (Alpine / Arch)

Run unmodified dynamically linked Linux userlands and full distribution root filesystems:

- [ ] **Dynamic ELF64 Loader (`PT_INTERP` & `vDSO`):** Parse `PT_INTERP` to load `/lib/ld-musl-x86_64.so.1` or `/lib64/ld-linux-x86-64.so.2`, populate full `auxv` (`AT_BASE`, `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_ENTRY`, `AT_SYSINFO_EHDR`), and map a minimal kernel `vDSO` page (`clock_gettime`, `gettimeofday`, `getcpu`).
- [ ] **Pseudo-Filesystems & Interactive PTYs:**
  - `devtmpfs`: `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty`, `/dev/ptmx` & `/dev/pts/*` (full PTY master/slave + `termios` / `TIOCGWINSZ` line discipline for interactive TUIs like `vim`, `htop`, `tmux`).
  - `procfs`: `/proc/self/{exe,cmdline,maps,status,fd,stat,auxv}`, `/proc/cpuinfo`, `/proc/meminfo`, `/proc/uptime`, `/proc/mounts`.
  - `sysfs`: `/sys/devices`, `/sys/class/drm`, `/sys/class/input`, `/sys/devices/system/cpu`.
- [ ] **Layered Virtual Block Storage (`--rootfs`):** VirtIO-blk PCI driver supporting read-only SquashFS/EROFS base images, writable ext4/FAT32 volumes, and ephemeral Copy-on-Write `overlayfs` (`ranel run --rootfs alpine.img` / `arch.img` with optional `--commit`).
- [ ] **Verification Targets:** Unmodified dynamic `glibc`/`musl` binaries (`python3`, `node`, `gcc`, `git`), and interactive Alpine & Arch Linux shell sessions inside `ranel`.

## Phase 15: VirtIO-GPU 2D/3D, DRM/KMS & Linux Wayland / X11 GUI Stack

Enable hardware-accelerated 2D/3D graphics and multi-window Linux desktop toolkits inside `ranel`:

- [ ] **VirtIO-GPU 2D & 3D (`--gpu 3d`):** PCI VirtIO-GPU 2D scanouts + hardware cursor + DMA-BUF, plus VirGL (OpenGL) and Venus (Vulkan) command forwarding via QEMU `virglrenderer`, alongside Windows `opengl32.dll` / `vulkan-1.dll` forwarding.
- [ ] **Minimal DRM/KMS Subsystem (`/dev/dri/card0`, `/dev/dri/renderD128`):** Dumb buffers (`DRM_IOCTL_MODE_CREATE_DUMB`, `DRM_IOCTL_MODE_MAP_DUMB`), CRTC/connector/encoder enumeration, atomic page-flipping with vblank events, and `PRIME`/`dma-buf` fd sharing over `SCM_RIGHTS`.
- [ ] **Wayland Display Server & X11/XWayland:** Ring 3 Wayland compositor (`wl_compositor`, `wl_shm`, `xdg_wm_base`, `wl_seat`, `wl_output`), optional host-bridged `virtio-wl` seamless windows, and `/tmp/.X11-unix/X0` + `MIT-SHM` + `XWayland` compatibility.
- [ ] **Verification Targets:**
  - SDL2 / Doom-class 2D-3D Linux and Windows graphical apps in `--gui` mode.
  - Native Wayland clients (`weston-simple-shm`, terminal emulators, lightweight browsers like NetSurf/Dillo) and multi-window sandboxed desktop sessions. *(Heavyweight browser engines such as Firefox/Chromium remain a long-term stretch goal given their large glibc/DBus/Mesa surface.)*

## Phase 16: Isolated Networking, Virtual Audio, Deep Forensics & Time-Travel Replay

Add controlled external I/O channels and deep reverse-engineering / detonation tooling:

- [ ] **Opt-In Isolated Networking (`--net`, default `--net none`):** VirtIO-net PCI driver + TCP/IPv4/IPv6 stack (`smoltcp`) + BSD sockets (`loopback`, `vsock`, `nat`/`allowlist <domains|cidrs>` + `--pcap <file>`).
- [ ] **Virtual Audio (`--audio`, disabled by default):** VirtIO-sound / Intel HDA driver exposing Linux `/dev/snd/*` (ALSA/OSS) and Windows `winmm.dll` / WASAPI audio streams.
- [ ] **Live Host Directory Sharing (`--share-dir`):** VirtIO-fs / 9p passthrough for large workspaces without pre-packing files into the ramdisk, enforced under `--policy` RO/RW rules.
- [ ] **Deep Forensics & Time-Travel Debugging:**
  - Full syscall + Win32 JSONL trace (`--trace trace.jsonl`), automatic OEP/unpacker memory dump on `W -> X` transitions (`--dump-unpacked`), and full guest RAM dump (`--dump-mem`).
  - Video recording (`--record-video out.mp4`), synthetic mouse/keyboard interaction (`--auto-interact`) to trigger anti-sandbox payloads, and GDB remote debugging stub (`--gdb :1234`).
  - Deterministic time-travel replay: record non-deterministic inputs (timer ticks, input events, network packets, RNG) with periodic VM snapshots to rewind and replay crashes or malware execution deterministically.

## Phase 17: Host Desktop Control Center, SDKs & Production Distribution

Package `ranel` for everyday end users, security researchers, and automated pipelines:

- [ ] **Host Desktop Control Center (GUI App):** Native Windows/Linux/macOS application with drag-and-drop `.exe`/ELF detonation, live VM display canvas, real-time behavioral alert feed, Registry/filesystem diff viewer, snapshot browser, and one-click sandbox profiles (Malware Detonation, Windows `.exe`, Linux GUI App, AI Code Runner).
- [ ] **Embeddable SDKs & OCI Support:** Rust (`ranel-sdk`), Python (`pyranel`), and TypeScript/Node packages for driving `ranel` micro-VMs programmatically, plus `ranel run oci://alpine:latest` container image execution.
- [ ] **Single-Binary Zero-Setup Distribution:** Embed prebuilt release `ranel-kernel` inside `ranel-cli` via `include_bytes!`; distribute via `winget`, `scoop`, `brew`, `cargo-binstall`, and signed GitHub Releases.
- [ ] **Continuous Verification & Fuzzing:** GitHub Actions Windows + Linux matrix running unit tests, full QEMU regression suite (ELF, PE32+, BusyBox, `wasmi`, headless GUI screenshot verification, SMEP/SMAP/fault tests), and `cargo-fuzz` harnesses for ELF, PE, RNL2, and VFS parsers.
