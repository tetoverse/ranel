use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_RAM_LIMIT_BYTES: u64 = 16 * 1024 * 1024;

enum Mode {
    Demo,
    StdDemo,
    Run(PathBuf),
}

struct CliOptions {
    mode: Mode,
    timeout_ms: u64,
    ram_limit_bytes: u64,
    verbose: bool,
    help: bool,
}

fn build_target(
    workspace_root: &Path,
    package: &str,
    target: &str,
    verbose: bool,
) -> Result<(), ExitCode> {
    if verbose {
        println!("[ranel] building {} ({})...", package, target);
    }
    let mut cmd = Command::new("cargo");
    cmd.current_dir(workspace_root)
        .args(["build", "-p", package, "--target", target]);
    if !verbose {
        cmd.arg("--quiet");
    }
    let status = cmd.status().expect("failed to invoke cargo");

    if !status.success() {
        eprintln!("[ranel] {} build failed", package);
        return Err(ExitCode::FAILURE);
    }
    Ok(())
}

fn parse_size(s: &str) -> Result<u64, String> {
    let lower = s.trim().to_ascii_lowercase();
    let (num_str, mult) = if let Some(n) = lower.strip_suffix("kib") {
        (n, 1024u64)
    } else if let Some(n) = lower.strip_suffix("kb") {
        (n, 1024u64)
    } else if let Some(n) = lower.strip_suffix('k') {
        (n, 1024u64)
    } else if let Some(n) = lower.strip_suffix("mib") {
        (n, 1024u64 * 1024)
    } else if let Some(n) = lower.strip_suffix("mb") {
        (n, 1024u64 * 1024)
    } else if let Some(n) = lower.strip_suffix('m') {
        (n, 1024u64 * 1024)
    } else if let Some(n) = lower.strip_suffix("gib") {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("gb") {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix('g') {
        (n, 1024u64 * 1024 * 1024)
    } else {
        (lower.as_str(), 1u64)
    };

    let val: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid size: {}", s))?;
    val.checked_mul(mult)
        .ok_or_else(|| format!("size overflow: {}", s))
}

fn parse_duration_ms(s: &str) -> Result<u64, String> {
    let lower = s.trim().to_ascii_lowercase();
    let (num_str, mult) = if let Some(n) = lower.strip_suffix("ms") {
        (n, 1u64)
    } else if let Some(n) = lower.strip_suffix('s') {
        (n, 1000u64)
    } else {
        (lower.as_str(), 1u64)
    };

    let val: u64 = num_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid duration: {}", s))?;
    val.checked_mul(mult)
        .ok_or_else(|| format!("duration overflow: {}", s))
}

fn parse_cli(args: &[String]) -> Result<CliOptions, String> {
    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    let mut ram_limit_bytes = DEFAULT_RAM_LIMIT_BYTES;
    let mut verbose = false;
    let mut help = false;
    let mut subcmd: Option<&str> = None;
    let mut positional: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--help" || arg == "-h" {
            help = true;
            i += 1;
            continue;
        }
        if arg == "--verbose" || arg == "-v" {
            verbose = true;
            i += 1;
            continue;
        }
        if arg == "--ram" {
            i += 1;
            let val = args.get(i).ok_or("--ram requires a value")?;
            ram_limit_bytes = parse_size(val)?;
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--ram=") {
            ram_limit_bytes = parse_size(val)?;
            i += 1;
            continue;
        }
        if arg == "--timeout" {
            i += 1;
            let val = args.get(i).ok_or("--timeout requires a value")?;
            timeout_ms = parse_duration_ms(val)?;
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--timeout=") {
            timeout_ms = parse_duration_ms(val)?;
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("unknown option: {}", arg));
        }
        if subcmd.is_none() && (arg == "demo" || arg == "std-demo" || arg == "run") {
            subcmd = Some(arg.as_str());
            i += 1;
            continue;
        }
        if positional.is_some() {
            return Err(format!("unexpected argument: {}", arg));
        }
        positional = Some(arg.clone());
        i += 1;
    }

    let mode = match subcmd {
        Some("run") => {
            let path = positional.ok_or("run requires <path-to-elf>")?;
            Mode::Run(PathBuf::from(path))
        }
        Some("std-demo") => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {}", extra));
            }
            Mode::StdDemo
        }
        Some("demo") | None => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {} (did you mean `run`?)", extra));
            }
            Mode::Demo
        }
        _ => unreachable!(),
    };

    Ok(CliOptions {
        mode,
        timeout_ms,
        ram_limit_bytes,
        verbose,
        help,
    })
}

fn print_usage() {
    println!(
        "ranel - isolated Ring 3 sandbox micro-kernel\n\
         \n\
         Usage:\n\
         \tranel [demo] [--ram <size>] [--timeout <duration>] [--verbose]\n\
         \tranel std-demo [--ram <size>] [--timeout <duration>] [--verbose]\n\
         \tranel run <path-to-elf> [--ram <size>] [--timeout <duration>] [--verbose]\n\
         \n\
         Options:\n\
         \t--ram <size>         Guest RAM limit (e.g. 512K, 16M; default: 16M)\n\
         \t--timeout <duration> Guest timeout (e.g. 500ms, 5s; default: 5s)\n\
         \t-v, --verbose        Show bootloader and kernel diagnostic logs\n\
         \t-h, --help           Show this help message"
    );
}

fn build_rnl1_payload(timeout_ms: u64, ram_limit_bytes: u64, elf_bytes: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(32 + elf_bytes.len());
    payload.extend_from_slice(b"RNL1");
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&timeout_ms.to_le_bytes());
    payload.extend_from_slice(&ram_limit_bytes.to_le_bytes());
    payload.extend_from_slice(&(elf_bytes.len() as u64).to_le_bytes());
    payload.extend_from_slice(elf_bytes);
    payload
}

fn main() -> ExitCode {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .expect("ranel-cli must be inside workspace root");

    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_cli(&args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("[ranel] error: {}", msg);
            print_usage();
            return ExitCode::FAILURE;
        }
    };

    if opts.help {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let guest_path = match opts.mode {
        Mode::Demo => {
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-hello",
                "x86_64-unknown-none",
                opts.verbose,
            ) {
                return code;
            }
            workspace_root
                .join("target")
                .join("x86_64-unknown-none")
                .join("debug")
                .join("ranel-guest-hello")
        }
        Mode::StdDemo => {
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-std",
                "x86_64-unknown-linux-musl",
                opts.verbose,
            ) {
                return code;
            }
            workspace_root
                .join("target")
                .join("x86_64-unknown-linux-musl")
                .join("debug")
                .join("ranel-guest-std")
        }
        Mode::Run(p) => {
            let resolved = if p.is_absolute() {
                p
            } else {
                std::env::current_dir()
                    .expect("failed to read cwd")
                    .join(p)
            };
            if !resolved.is_file() {
                eprintln!("[ranel] guest ELF not found: {}", resolved.display());
                return ExitCode::FAILURE;
            }
            resolved
        }
    };

    if let Err(code) = build_target(
        workspace_root,
        "ranel-kernel",
        "x86_64-unknown-none",
        opts.verbose,
    ) {
        return code;
    }

    let elf_bytes = fs::read(&guest_path).expect("failed to read guest ELF");
    let payload = build_rnl1_payload(opts.timeout_ms, opts.ram_limit_bytes, &elf_bytes);

    let kernel_path = workspace_root
        .join("target")
        .join("x86_64-unknown-none")
        .join("debug")
        .join("ranel-kernel");

    let bios_img = workspace_root.join("target").join("ranel-bios.img");
    if opts.verbose {
        println!(
            "[ranel] creating boot image with guest {} (timeout={}ms, ram={}KiB)...",
            guest_path.display(),
            opts.timeout_ms,
            opts.ram_limit_bytes / 1024
        );
    }
    let mut builder = bootloader::DiskImageBuilder::new(kernel_path);
    builder.set_file_contents("ramdisk".to_string(), payload);
    builder
        .create_bios_image(&bios_img)
        .expect("failed to create BIOS disk image");

    let qemu = find_qemu().unwrap_or_else(|| {
        eprintln!("[ranel] qemu-system-x86_64 not found in PATH or Program Files");
        std::process::exit(1);
    });

    let vm_ram_mib = ((opts.ram_limit_bytes / (1024 * 1024)) + 64).max(128);
    if opts.verbose {
        println!("[ranel] booting kernel in QEMU...");
    }

    let mut child = Command::new(&qemu)
        .args([
            "-m",
            &format!("{}M", vm_ram_mib),
            "-drive",
            &format!("format=raw,file={}", bios_img.display()),
            "-serial",
            "stdio",
            "-display",
            "none",
            "-no-reboot",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to launch qemu-system-x86_64");

    let stdout = child.stdout.take().expect("QEMU stdout not piped");
    let mut reader = BufReader::new(stdout);
    let mut line_buf = String::new();
    let mut guest_started = false;
    let mut exit_stats: Option<String> = None;

    loop {
        line_buf.clear();
        let n = reader
            .read_line(&mut line_buf)
            .expect("failed to read QEMU output");
        if n == 0 {
            break;
        }
        let line = line_buf.trim_end_matches(&['\r', '\n'][..]);

        if opts.verbose {
            println!("{}", line);
            continue;
        }

        if line == "---RANEL-GUEST-START---" {
            guest_started = true;
            continue;
        }
        if line.starts_with("[ranel] guest exited with status ") {
            if let Some(idx) = line.find('(') {
                exit_stats = Some(line[idx..].to_string());
            }
            continue;
        }
        if line.starts_with("[ranel] SANDBOX KILLED:")
            || line.starts_with("[ranel] PANIC:")
            || line.starts_with("[ranel] KERNEL EXCEPTION:")
        {
            eprintln!("{}", line);
            continue;
        }
        if guest_started {
            println!("{}", line);
        }
    }

    let qemu_status = child.wait().expect("failed waiting for QEMU");
    let stats_suffix = exit_stats
        .as_deref()
        .map(|s| format!(" {}", s))
        .unwrap_or_default();

    // QEMU isa-debug-exit exits with (code << 1) | 1.
    match qemu_status.code() {
        Some(33) => {
            println!("[ranel] result: OK (exit 0){}", stats_suffix);
            ExitCode::SUCCESS
        }
        Some(35) => {
            eprintln!("[ranel] result: GUEST ERROR (non-zero exit){}", stats_suffix);
            ExitCode::FAILURE
        }
        Some(37) => {
            eprintln!("[ranel] result: KILLED (Timeout)");
            ExitCode::from(124)
        }
        Some(39) => {
            eprintln!("[ranel] result: KILLED (Out of Memory)");
            ExitCode::from(137)
        }
        Some(41) => {
            eprintln!("[ranel] result: KILLED (Security / CPU Fault)");
            ExitCode::from(139)
        }
        Some(43) => {
            eprintln!("[ranel] result: KERNEL PANIC");
            ExitCode::FAILURE
        }
        other => {
            eprintln!("[ranel] result: UNKNOWN QEMU EXIT ({:?})", other);
            ExitCode::FAILURE
        }
    }
}

fn find_qemu() -> Option<PathBuf> {
    if let Ok(status) = Command::new("qemu-system-x86_64").arg("--version").output() {
        if status.status.success() {
            return Some(PathBuf::from("qemu-system-x86_64"));
        }
    }
    let default_win = Path::new(r"C:\Program Files\qemu\qemu-system-x86_64.exe");
    if default_win.exists() {
        return Some(default_win.to_path_buf());
    }
    None
}
