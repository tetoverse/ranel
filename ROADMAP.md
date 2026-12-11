# ranel Engineering Roadmap

This document tracks the technical architecture and milestone plan for `ranel` from initial bare-metal bring-up to a full-featured Linux & Windows GUI sandbox, distro runner, and malware-analysis platform.

## Milestone Overview

| Phase | Focus | Status |
| --- | --- | --- |
| Phase 0–4 | Bare-metal boot, GDT/IDT, Ring 3, ELF64, PIC/PIT, `tmpfs`, Rust `std` (`musl`) | Completed |
| Phase 5 | Host I/O (`argv`, `--env`, `--stdin`, `--mount`, `--output`, `--deterministic`) | Completed |
| Phase 6 | Extended Linux ABI, signals, `epoll`, static BusyBox & embedded `wasmi` | Core Verified (Go deferred to Phase 10) |
| Phase 7 | Windows Console `.exe` support (PE32+ loader, TEB/PEB, Ring 3 Win32 shim) | Completed |
| Phase 8 | Security hardening (`SMEP`/`SMAP`, `usercopy`, stack guard, `--policy`, `--no-rwx`, `--audit-json`) | Completed |
| Phase 9 | Hardware virtualization (`WHPX`/`KVM`/`HVF`), direct boot, x2APIC, SMP, snapshots | Planned |
| Phase 10 | Preemptive multi-process scheduler, CoW `fork`, `clone`, `futex`, `AF_UNIX`, `shm` | Planned |
| Phase 11 | Dynamic ELF (`ld-musl`/`glibc`), `vDSO`, PTYs, `procfs`/`sysfs`, Alpine/Arch rootfs | Planned |
| Phase 12 | Display, `/dev/fb0`, VirtIO-GPU 2D/3D (VirGL/Venus), PS/2 & VirtIO `evdev` input | Planned |
| Phase 13 | Linux GUI stack (DRM/KMS, Wayland compositor, `XWayland` / X11) | Planned |
| Phase 14 | Windows GUI subsystem (DLL loader, Registry, `user32`/`gdi32`, DXVK, WoW64) | Planned |
| Phase 15 | Isolated networking (`--net`), virtual audio (`--audio`), live host shares (`--share-dir`) | Planned |
| Phase 16 | Malware detonation, behavioral forensics, anti-evasion `--stealth`, time-travel replay | Planned |
| Phase 17 | Host Desktop Control Center, Rust/Python/TS SDKs, OCI support, single-binary CI/releases | Planned |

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

## Phase 9: Performance, Hardware Virtualization, SMP & Sub-10ms Cold Start

Eliminate software-emulation, legacy-interrupt, and boot-image bottlenecks:

- [ ] **Hardware Acceleration Auto-Detection:** Probe and enable `-accel whpx` (Windows Hypervisor Platform), `-accel kvm` (Linux), and `-accel hvf` (macOS) in `ranel-cli`, falling back cleanly to TCG when nested virtualization is unavailable.
- [ ] **Direct Kernel Boot & Fast Ramdisk Injection:** Replace per-run BIOS/FAT disk image generation with direct QEMU `-kernel` / PVH boot (or a fixed cached base image + separate VirtIO-blk / `fw_cfg` ramdisk) to cut host-side startup overhead to near zero.
- [ ] **x2APIC / Local APIC & TSC-Deadline Timer:** Replace legacy 8259 PIC + 100 Hz PIT with x2APIC/LAPIC + calibrated TSC-deadline timer for sub-millisecond timeout precision and monotonic wall-clock accuracy.
- [ ] **Symmetric Multi-Processing (SMP / `--cpus N`):** Parse ACPI MADT tables, bring up Application Processors via INIT-SIPI-SIPI trampoline, initialize per-CPU GDT/TSS/GS kernel-local storage, and enforce interrupt-safe spinlock/lock-free kernel hygiene.
- [ ] **Pre-Warmed VM Snapshots (`ranel snapshot`):** Save initialized kernel state (post-GDT/IDT/SMP/heap setup) as a QEMU/microVM snapshot and restore directly into guest loading for sub-10ms cold-start latency.

## Phase 10: Preemptive Multi-Process Scheduler, Threads & IPC

Scale from single-thread execution to full preemptive multi-processing, threads, and GUI-grade IPC:

- [ ] **Per-Process Address Spaces & CoW `fork`:** Allocate per-process L4 (`CR3`) page tables, reference-counted physical frames, and Copy-on-Write (`CoW`) `#PF` handling for fast `fork`.
- [ ] **Thread & Process Lifecycle:** Implement `clone` / `clone3`, `vfork`, `execve` / `execveat` (including `#!` shebang resolution), `wait4` / `waitid`, `setsid`, `setpgid`, process groups, sessions, and preemptive round-robin/CFS-style scheduling on timer ticks.
- [ ] **Synchronization & Event Timers:** Implement `futex` (`FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_REQUEUE`, `FUTEX_WAIT_BITSET`), `sched_yield`, `nanosleep` / `clock_nanosleep`, `timerfd_create`/`settime`/`gettime`, and `signalfd4`.
- [ ] **Unix Domain Sockets & Shared Memory:** Implement `AF_UNIX` (`SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_SEQPACKET`, abstract namespace, `SCM_RIGHTS` fd passing for Wayland/X11), `memfd_create`, `MAP_SHARED` file/memfd mappings, POSIX `/dev/shm`, and SysV `shmget`/`shmat`.
- [ ] **Verification Targets:**
  - Unmodified static Go CLI binary (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64`) with full Goroutine + GC runtime.
  - BusyBox `sh` pipelines and subshells (`sh -c "ls / | grep tmp | wc -l"`).
  - Multi-threaded Rust `std::thread` + `Condvar` + `mpsc` stress test under `--cpus 2`.

## Phase 11: Dynamic Linking, Virtual Filesystems & Distro Rootfs (Alpine / Arch)

Run unmodified dynamically linked Linux userlands and full distribution root filesystems:

- [ ] **Dynamic ELF64 Loader (`PT_INTERP` & `vDSO`):** Parse `PT_INTERP` to load `/lib/ld-musl-x86_64.so.1` or `/lib64/ld-linux-x86-64.so.2`, populate full `auxv` (`AT_BASE`, `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_ENTRY`, `AT_SYSINFO_EHDR`), and map a minimal kernel `vDSO` page (`clock_gettime`, `gettimeofday`, `getcpu`).
- [ ] **Pseudo-Filesystems & Interactive PTYs:**
  - `devtmpfs`: `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty`, `/dev/ptmx` & `/dev/pts/*` (full PTY master/slave + `termios` / `TIOCGWINSZ` line discipline for interactive TUIs like `vim`, `htop`, `tmux`).
  - `procfs`: `/proc/self/{exe,cmdline,maps,status,fd,stat,auxv}`, `/proc/cpuinfo`, `/proc/meminfo`, `/proc/uptime`, `/proc/mounts`.
  - `sysfs`: `/sys/devices`, `/sys/class/drm`, `/sys/class/input`, `/sys/devices/system/cpu`.
- [ ] **Layered Virtual Block Storage (`--rootfs`):** VirtIO-blk PCI driver supporting read-only SquashFS/EROFS base images, writable ext4/FAT32 volumes, and ephemeral Copy-on-Write `overlayfs` (`ranel run --rootfs alpine.img` / `arch.img` with optional `--commit`).
- [ ] **Verification Targets:** Unmodified dynamic `glibc`/`musl` binaries (`python3`, `node`, `gcc`, `git`), and interactive Alpine & Arch Linux shell sessions inside `ranel`.

## Phase 12: Display, Framebuffer, Input & VirtIO-GPU Hardware Pipeline

Build the kernel graphics and input foundation required for both Linux and Windows GUIs:

- [ ] **Linear Framebuffer (`/dev/fb0`, `kernel/src/fb.rs`):** Expose GOP/VESA + Bochs VBE (`BGA`) dynamic modesetting via `FBIOGET_VSCREENINFO`, `FBIOGET_FSCREENINFO`, `FBIOPUT_VSCREENINFO`, and Ring 3 `mmap`.
- [ ] **VirtIO-GPU 2D Driver (`kernel/src/virtio_gpu.rs`):** PCI VirtIO transport, 2D scanouts, resource attach/transfer/flush, hardware cursor plane, dynamic window resize, and DMA-BUF memory backing.
- [ ] **VirtIO-GPU 3D Acceleration (`--gpu 3d`):** VirGL (OpenGL) and Venus (Vulkan) command forwarding from guest Mesa drivers to host GPU via QEMU `virglrenderer`.
- [ ] **Input Subsystem (`kernel/src/input.rs`):** PS/2 + VirtIO-input (keyboard, relative mouse, absolute tablet pointer, scroll wheel) exposed through Linux `evdev` (`/dev/input/event*`, `EVIOCGBIT`, `EVIOCGABS`, `poll`/`epoll`).
- [ ] **Host Display & Clipboard Bridges (`--gui`):** Native QEMU SDL/GTK window (`--gui`), remote VNC/SPICE (`--gui vnc:5900`), headless offscreen rendering (`--gui headless`), and opt-in VirtIO-serial clipboard sync.

## Phase 13: Linux GUI Stack (DRM/KMS, Wayland Compositor & X11 / XWayland)

Run full graphical Linux desktop apps, browsers, and window managers inside `ranel`:

- [ ] **Minimal DRM/KMS Subsystem (`/dev/dri/card0`, `/dev/dri/renderD128`):** Implement dumb buffers (`DRM_IOCTL_MODE_CREATE_DUMB`, `DRM_IOCTL_MODE_MAP_DUMB`), CRTC/connector/encoder enumeration, atomic page-flipping with vblank events, and `PRIME`/`dma-buf` fd sharing over `SCM_RIGHTS`.
- [ ] **Wayland Display Server & Seamless Windowing:** Run a lightweight Ring 3 Wayland compositor (`wl_compositor`, `wl_shm`, `xdg_wm_base`, `wl_seat`, `wl_output`) for full sandboxed desktop sessions, plus optional host-bridged `virtio-wl` / seamless window mode.
- [ ] **X11 & XWayland Compatibility:** Full `/tmp/.X11-unix/X0` Unix socket transport, `MIT-SHM`, and `XWayland` support for legacy X11 graphical toolkits.
- [ ] **Verification Targets:**
  - Direct framebuffer / SDL2 graphical apps and Doom-class software renderers in `--gui` mode.
  - Native Wayland & GTK/Qt desktop apps (`weston-simple-shm`, `foot`/`alacritty`, `mpv`, `firefox`/`chromium` with `--gpu` and `--net`).

## Phase 14: Windows GUI Subsystem (Win32 `user32`/`gdi32`, DLL Loader, DirectX/OpenGL & WoW64)

Run standalone graphical Windows `.exe` applications, installers, and legacy 32-bit binaries natively inside `ranel`:

- [ ] **Real PE32+ Dynamic DLL Loader (`kernel/src/pe.rs`):** Recursive DLL dependency graph resolution, `LoadLibraryA/W`, `GetProcAddress`, `DllMain` attach/detach lifecycle, TLS callbacks, x64 SEH (`.pdata` / `RtlAddFunctionTable`), and full UTF-16 (`*W`) API support.
- [ ] **Extended Windows Runtime & In-Memory Registry:** Implement `ntdll.dll` (`NtCreateFile`, `NtAllocateVirtualMemory`, `NtQuerySystemInformation`), `ucrtbase.dll` / `msvcrt.dll`, `advapi32.dll` (ephemeral RAM Registry hives `HKLM`/`HKCU` with snapshot diffing), `shell32.dll`, `ole32.dll`, and `ws2_32.dll` (Winsock).
- [ ] **Win32 Window Manager & GDI (`user32.dll` + `gdi32.dll` + `dwmapi.dll`):**
  - Window classes, per-thread message queues (`RegisterClassExW`, `CreateWindowExW`, `ShowWindow`, `GetMessageW`/`PeekMessageW`, `TranslateMessage`, `DispatchMessageW`, `DefWindowProcW`, `MessageBoxA/W`) wired to `ranel`'s display and `evdev` input.
  - 2D GDI rasterizer (`BeginPaint`/`EndPaint`, `CreateCompatibleDC`, `BitBlt`/`StretchBlt`, `FillRect`, DIB sections, `TextOutW` with embedded bitmap/TrueType font rasterization).
- [ ] **Hardware 3D & 32-Bit WoW64:**
  - `opengl32.dll` + `vulkan-1.dll` forwarding to VirtIO-GPU 3D (enabling DXVK for Direct3D 9/11/12 apps and games).
  - WoW64 32-bit PE (`i386`) loader, 32-bit compatibility GDT code segment (`L=0, D=1`), and 32->64 Win32/syscall thunking for legacy 32-bit `.exe` programs and malware samples.
- [ ] **Verification Targets:** Interactive Win32 `CreateWindowExW` + GDI guest (`ranel win-gui-demo`), Notepad-class Win32 app, 2D SDL2 Windows game, and standalone Windows GUI installers.

## Phase 15: Isolated Networking, Virtual Audio & Live Host Shares

Add controlled external I/O channels while preserving default-deny isolation:

- [ ] **Opt-In Isolated Networking (`--net`, default `--net none`):** VirtIO-net PCI driver + TCP/IPv4/IPv6 stack (`smoltcp`) + BSD sockets (`socket`, `bind`, `listen`, `accept4`, `connect`, `sendto`/`recvfrom`, `setsockopt`/`getsockopt`, `shutdown`):
  - `--net loopback`: in-guest `127.0.0.1` / `::1` only.
  - `--net vsock`: VirtIO-vsock host<->guest RPC without internet access.
  - `--net nat` / `--net allowlist <domains|cidrs>`: controlled egress with DNS/IP policy rules, bandwidth caps, and `--pcap <file>` packet capture.
- [ ] **Virtual Audio (`--audio`, disabled by default):** VirtIO-sound / Intel HDA driver exposing Linux `/dev/snd/*` (ALSA/OSS) and Windows `winmm.dll` / WASAPI audio streams.
- [ ] **Live Host Directory Sharing (`--share-dir`):** VirtIO-fs / 9p passthrough for large workspaces without pre-packing into the ramdisk, enforced under `--policy` RO/RW rules.

## Phase 16: Malware Analysis, Behavioral Forensics & Time-Travel Debugging

Turn `ranel` into a deep security detonation chamber and deterministic reverse-engineering sandbox:

- [ ] **Full Behavioral Trace Engine:** Structured syscall + Win32 API timeline (`--trace trace.jsonl`), in-memory Windows Registry diff, dropped/modified file extractor (`--dump-artifacts <dir>`), and process tree graph.
- [ ] **Visual Detonation & Auto-Interaction:** Automated headless GUI screenshot timeline (`--screenshots <dir>`), screen video recording (`--record-video out.mp4`), and scripted synthetic mouse/keyboard clicks (`--auto-interact`) to trigger anti-sandbox payloads.
- [ ] **Anti-Evasion & Stealth Profiles (`--stealth`):** Configurable realistic SMBIOS/CPUID/MAC/username/uptime values and decoy files/registry keys to defeat VM/sandbox detection.
- [ ] **Memory Forensics & Debugging:** Full guest RAM dump (`--dump-mem`), automatic unpacker/OEP trigger (dump pages on `W -> X` transition or self-modifying code), and GDB remote debugging stub (`--gdb :1234`).
- [ ] **Deterministic Time-Travel Replay:** Record non-deterministic inputs (timer ticks, input events, network packets, RNG) with periodic VM snapshots to rewind and replay crashes or malware execution deterministically.

## Phase 17: Host Desktop Control Center, SDKs & Production Distribution

Make `ranel` effortless for end users, security researchers, and AI agent pipelines:

- [ ] **Host Desktop Control Center (GUI App):** Native Windows/Linux/macOS application embedding live VM display canvas, real-time CPU/RAM/syscall flamegraph, dropped-file/registry diff inspector, snapshot browser, and one-click sandbox profiles (Malware Detonation, Linux GUI App, Windows `.exe`, AI Code Runner).
- [ ] **Embeddable SDKs & OCI Support:** Rust (`ranel-sdk`), Python (`pyranel`), and TypeScript/Node packages for driving `ranel` micro-VMs programmatically, plus `ranel run oci://alpine:latest` container image execution.
- [ ] **Single-Binary Zero-Setup Distribution:** Embed prebuilt release `ranel-kernel` inside `ranel-cli` via `include_bytes!`; distribute via `winget`, `scoop`, `brew`, `cargo-binstall`, and signed GitHub Releases.
- [ ] **Continuous Verification & Fuzzing:** GitHub Actions Windows + Linux matrix running unit tests, full QEMU regression suite (ELF, PE32+, BusyBox, `wasmi`, headless GUI screenshot verification, SMEP/SMAP/fault tests), and `cargo-fuzz` harnesses for ELF, PE, RNL2, and VFS parsers.
