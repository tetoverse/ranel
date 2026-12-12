use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::UNIX_EPOCH;

const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_RAM_LIMIT_BYTES: u64 = 16 * 1024 * 1024;
const FLAG_DETERMINISTIC: u64 = 1 << 0;
const FLAG_POLICY_STRICT: u64 = 1 << 1;
const FLAG_POLICY_READONLY: u64 = 1 << 2;
const FLAG_NO_RWX: u64 = 1 << 3;
const FLAG_AUDIT: u64 = 1 << 4;
const FLAG_INSPECT: u64 = 1 << 5;
const FLAG_ALLOW_UNKNOWN_APIS: u64 = 1 << 6;
const FLAG_STEALTH: u64 = 1 << 7;
const FLAG_SCREENSHOT: u64 = 1 << 8;
const FLAG_GUI: u64 = 1 << 9;

#[derive(Clone, Copy)]
enum PolicyArg {
    Default,
    Strict,
    ReadOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AccelArg {
    Auto,
    Whpx,
    Kvm,
    Hvf,
    Tcg,
}

impl AccelArg {
    fn as_str(self) -> &'static str {
        match self {
            AccelArg::Auto => "auto",
            AccelArg::Whpx => "whpx",
            AccelArg::Kvm => "kvm",
            AccelArg::Hvf => "hvf",
            AccelArg::Tcg => "tcg",
        }
    }
}

enum Mode {
    Demo,
    StdDemo,
    WinDemo,
    WasmDemo,
    GuiDemo,
    WinGuiDemo,
    WinDllDemo,
    Wow64Demo,
    Snapshot,
    Inspect(PathBuf),
    Run(PathBuf),
}

struct MountSpec {
    host_path: PathBuf,
    guest_path: String,
    readonly: bool,
}

struct OutputSpec {
    guest_path: String,
    host_path: PathBuf,
}

struct HostMount {
    guest_path: String,
    data: Vec<u8>,
    readonly: bool,
}

struct CliOptions {
    mode: Mode,
    timeout_ms: u64,
    ram_limit_bytes: u64,
    verbose: bool,
    help: bool,
    deterministic: bool,
    policy: PolicyArg,
    no_rwx: bool,
    audit_json: Option<PathBuf>,
    accel: AccelArg,
    cpus: u32,
    use_snapshot: bool,
    allow_unknown_apis: bool,
    stealth: bool,
    report_json: Option<PathBuf>,
    gui_mode: Option<String>,
    screenshot_path: Option<PathBuf>,
    stdin_file: Option<PathBuf>,
    env: Vec<String>,
    mounts: Vec<MountSpec>,
    outputs: Vec<OutputSpec>,
    guest_args: Vec<String>,
}

fn build_target(
    workspace_root: &Path,
    package: &str,
    target: &str,
    release: bool,
    verbose: bool,
) -> Result<(), ExitCode> {
    if verbose {
        println!("[ranel] building {} ({})...", package, target);
    }
    let mut cmd = Command::new("cargo");
    cmd.current_dir(workspace_root)
        .args(["build", "-p", package, "--target", target]);
    if package == "ranel-guest-win-gui" {
        cmd.env("RUSTFLAGS", "-C target-feature=+crt-static");
    }
    if release {
        cmd.arg("--release");
    }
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

fn parse_mount_spec(raw: &str) -> Result<MountSpec, String> {
    let (rest, readonly) = if let Some(r) = raw.strip_suffix(":ro") {
        (r, true)
    } else if let Some(r) = raw.strip_suffix(":rw") {
        (r, false)
    } else {
        (raw, true)
    };

    let idx = rest
        .rfind(":/")
        .ok_or_else(|| format!("invalid --mount '{}' (expected host:/guest[:ro|:rw])", raw))?;
    let host_part = &rest[..idx];
    let guest_part = &rest[idx + 1..];
    if host_part.is_empty() || !guest_part.starts_with('/') {
        return Err(format!("invalid --mount '{}'", raw));
    }
    Ok(MountSpec {
        host_path: PathBuf::from(host_part),
        guest_path: normalize_guest_path(guest_part),
        readonly,
    })
}

fn parse_output_spec(raw: &str) -> Result<OutputSpec, String> {
    let (guest_part, host_part) = raw
        .split_once(':')
        .ok_or_else(|| format!("invalid --output '{}' (expected /guest/path:host_path)", raw))?;
    if !guest_part.starts_with('/') || host_part.is_empty() {
        return Err(format!("invalid --output '{}'", raw));
    }
    Ok(OutputSpec {
        guest_path: normalize_guest_path(guest_part),
        host_path: PathBuf::from(host_part),
    })
}

fn normalize_guest_path(raw: &str) -> String {
    let parts: Vec<&str> = raw.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if parts.is_empty() {
        String::from("/")
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn parse_cli(args: &[String]) -> Result<CliOptions, String> {
    let mut timeout_ms = DEFAULT_TIMEOUT_MS;
    let mut explicit_timeout = false;
    let mut ram_limit_bytes = DEFAULT_RAM_LIMIT_BYTES;
    let mut verbose = false;
    let mut help = false;
    let mut deterministic = false;
    let mut policy = PolicyArg::Default;
    let mut no_rwx = false;
    let mut audit_json = None;
    let mut accel = AccelArg::Auto;
    let mut cpus = 1u32;
    let mut use_snapshot = false;
    let mut allow_unknown_apis = false;
    let mut stealth = false;
    let mut report_json = None;
    let mut gui_mode: Option<String> = None;
    let mut screenshot_path: Option<PathBuf> = None;
    let mut stdin_file = None;
    let mut env = Vec::new();
    let mut mounts = Vec::new();
    let mut outputs = Vec::new();
    let mut guest_args = Vec::new();
    let mut subcmd: Option<&str> = None;
    let mut positional: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            guest_args.extend(args[i + 1..].iter().cloned());
            break;
        }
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
        if arg == "--deterministic" {
            deterministic = true;
            i += 1;
            continue;
        }
        if arg == "--no-rwx" {
            no_rwx = true;
            i += 1;
            continue;
        }
        if arg == "--snapshot" {
            use_snapshot = true;
            i += 1;
            continue;
        }
        if arg == "--allow-unknown-apis" {
            allow_unknown_apis = true;
            i += 1;
            continue;
        }
        if arg == "--stealth" {
            stealth = true;
            i += 1;
            continue;
        }
        if arg == "--gui" {
            gui_mode = Some(String::from("sdl"));
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--gui=") {
            gui_mode = Some(val.to_string());
            i += 1;
            continue;
        }
        if arg == "--screenshot" {
            i += 1;
            let val = args.get(i).ok_or("--screenshot requires <path.png>")?;
            screenshot_path = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--screenshot=") {
            screenshot_path = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if arg == "--report" {
            i += 1;
            let val = args.get(i).ok_or("--report requires <file|->")?;
            report_json = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--report=") {
            report_json = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if arg == "--accel" {
            i += 1;
            let val = args
                .get(i)
                .ok_or("--accel requires auto|whpx|kvm|hvf|tcg")?;
            accel = parse_accel(val)?;
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--accel=") {
            accel = parse_accel(val)?;
            i += 1;
            continue;
        }
        if arg == "--cpus" {
            i += 1;
            let val = args.get(i).ok_or("--cpus requires a positive integer")?;
            cpus = val
                .parse::<u32>()
                .ok()
                .filter(|&n| n >= 1 && n <= 64)
                .ok_or_else(|| format!("invalid --cpus '{}' (expected 1..64)", val))?;
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--cpus=") {
            cpus = val
                .parse::<u32>()
                .ok()
                .filter(|&n| n >= 1 && n <= 64)
                .ok_or_else(|| format!("invalid --cpus '{}' (expected 1..64)", val))?;
            i += 1;
            continue;
        }
        if arg == "--policy" {
            i += 1;
            let val = args
                .get(i)
                .ok_or("--policy requires default|strict|readonly")?;
            policy = parse_policy(val)?;
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--policy=") {
            policy = parse_policy(val)?;
            i += 1;
            continue;
        }
        if arg == "--audit-json" {
            i += 1;
            let val = args.get(i).ok_or("--audit-json requires <file|->")?;
            audit_json = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--audit-json=") {
            audit_json = Some(PathBuf::from(val));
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
            explicit_timeout = true;
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--timeout=") {
            timeout_ms = parse_duration_ms(val)?;
            explicit_timeout = true;
            i += 1;
            continue;
        }
        if arg == "--stdin" {
            i += 1;
            let val = args.get(i).ok_or("--stdin requires a file path")?;
            stdin_file = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--stdin=") {
            stdin_file = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if arg == "--env" {
            i += 1;
            let val = args.get(i).ok_or("--env requires KEY=VAL")?;
            if !val.contains('=') {
                return Err(format!("invalid --env '{}' (expected KEY=VAL)", val));
            }
            env.push(val.clone());
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--env=") {
            if !val.contains('=') {
                return Err(format!("invalid --env '{}' (expected KEY=VAL)", val));
            }
            env.push(val.to_string());
            i += 1;
            continue;
        }
        if arg == "--mount" {
            i += 1;
            let val = args.get(i).ok_or("--mount requires host:/guest[:ro|:rw]")?;
            mounts.push(parse_mount_spec(val)?);
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--mount=") {
            mounts.push(parse_mount_spec(val)?);
            i += 1;
            continue;
        }
        if arg == "--output" {
            i += 1;
            let val = args.get(i).ok_or("--output requires /guest:host")?;
            outputs.push(parse_output_spec(val)?);
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--output=") {
            outputs.push(parse_output_spec(val)?);
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("unknown option: {}", arg));
        }
        if subcmd.is_none()
            && (arg == "demo"
                || arg == "std-demo"
                || arg == "win-demo"
                || arg == "wasm-demo"
                || arg == "gui-demo"
                || arg == "win-gui-demo"
                || arg == "win-dll-demo"
                || arg == "wow64-demo"
                || arg == "snapshot"
                || arg == "inspect"
                || arg == "run")
        {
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
        Some("inspect") => {
            let path = positional.ok_or("inspect requires <path-to-exe-or-elf>")?;
            Mode::Inspect(PathBuf::from(path))
        }
        Some("std-demo") => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {}", extra));
            }
            Mode::StdDemo
        }
        Some("win-demo") => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {}", extra));
            }
            Mode::WinDemo
        }
        Some("wasm-demo") => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {}", extra));
            }
            Mode::WasmDemo
        }
        Some("gui-demo") => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {}", extra));
            }
            Mode::GuiDemo
        }
        Some("win-gui-demo") => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {}", extra));
            }
            Mode::WinGuiDemo
        }
        Some("win-dll-demo") => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {}", extra));
            }
            Mode::WinDllDemo
        }
        Some("wow64-demo") => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {}", extra));
            }
            Mode::Wow64Demo
        }
        Some("snapshot") => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {}", extra));
            }
            Mode::Snapshot
        }
        Some("demo") | None => {
            if let Some(extra) = positional {
                return Err(format!("unexpected argument: {} (did you mean `run`?)", extra));
            }
            Mode::Demo
        }
        _ => unreachable!(),
    };

    if gui_mode.is_some() && !explicit_timeout {
        timeout_ms = 0;
    }

    Ok(CliOptions {
        mode,
        timeout_ms,
        ram_limit_bytes,
        verbose,
        help,
        deterministic,
        policy,
        no_rwx,
        audit_json,
        accel,
        cpus,
        use_snapshot,
        allow_unknown_apis,
        stealth,
        report_json,
        gui_mode,
        screenshot_path,
        stdin_file,
        env,
        mounts,
        outputs,
        guest_args,
    })
}

fn parse_accel(s: &str) -> Result<AccelArg, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(AccelArg::Auto),
        "whpx" => Ok(AccelArg::Whpx),
        "kvm" => Ok(AccelArg::Kvm),
        "hvf" => Ok(AccelArg::Hvf),
        "tcg" => Ok(AccelArg::Tcg),
        _ => Err(format!(
            "invalid --accel '{}' (expected auto|whpx|kvm|hvf|tcg)",
            s
        )),
    }
}

fn parse_policy(s: &str) -> Result<PolicyArg, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "default" => Ok(PolicyArg::Default),
        "strict" => Ok(PolicyArg::Strict),
        "readonly" => Ok(PolicyArg::ReadOnly),
        _ => Err(format!("invalid --policy '{}' (expected default|strict|readonly)", s)),
    }
}

fn print_usage() {
    println!(
        "ranel - isolated Ring 3 sandbox micro-kernel\n\
         \n\
         Usage:\n\
         \tranel [demo] [options] [-- <guest-args>...]\n\
         \tranel std-demo [options] [-- <guest-args>...]\n\
         \tranel win-demo [options] [-- <guest-args>...]\n\
         \tranel wasm-demo [options] [-- <guest-args>...]\n\
         \tranel gui-demo [options] [-- <guest-args>...]\n\
         \tranel win-gui-demo [options] [-- <guest-args>...]\n\
         \tranel win-dll-demo [options] [-- <guest-args>...]\n\
         \tranel wow64-demo [options] [-- <guest-args>...]\n\
         \tranel snapshot [options]\n\
         \tranel inspect <path-to-exe-or-elf> [options] [-- <guest-args>...]\n\
         \tranel run <path-to-elf-or-exe> [options] [-- <guest-args>...]\n\
         \n\
         Options:\n\
         \t--ram <size>              Guest RAM limit (e.g. 512K, 16M; default: 16M)\n\
         \t--timeout <duration>      Guest timeout (e.g. 500ms, 5s; default: 5s)\n\
         \t--env KEY=VAL             Set guest environment variable (repeatable)\n\
         \t--mount host:/guest[:ro]  Mount host file or directory (default: ro)\n\
         \t--output /guest:host      Export guest file to host path after exit\n\
         \t--stdin <file|->          Provide file or piped stdin ('-') as guest stdin\n\
         \t--deterministic           Fixed random seed and monotonic clock\n\
         \t--policy <mode>           Syscall policy: default, strict, readonly\n\
         \t--no-rwx                  Reject simultaneous PROT_WRITE | PROT_EXEC\n\
         \t--audit-json <file|->     Emit structured JSON execution audit\n\
         \t--accel <mode>            Accelerator: auto, whpx, kvm, hvf, tcg (default: auto)\n\
         \t--cpus <n>                Number of virtual CPUs (1..64; default: 1)\n\
         \t--snapshot                Restore from pre-warmed snapshot (ranel snapshot)\n\
         \t--allow-unknown-apis      Synthesize tracked fallback stubs for unknown Win32 DLL exports\n\
         \t--stealth                 Enable anti-analysis decoy responses\n\
         \t--report <file|->         Save behavioral inspection JSON report\n\
         \t--gui[=sdl|gtk|vnc:PORT]  Open live QEMU graphical display window\n\
         \t--screenshot <file.png>   Capture final framebuffer to a PNG file\n\
         \t-v, --verbose             Show bootloader and kernel diagnostic logs\n\
         \t-h, --help                Show this help message"
    );
}

fn collect_mounts(spec: &MountSpec, out: &mut Vec<HostMount>) -> Result<(), String> {
    let host_path = resolve_path(&spec.host_path);
    if host_path.is_file() {
        let data = fs::read(&host_path)
            .map_err(|e| format!("failed to read mount {}: {}", host_path.display(), e))?;
        out.push(HostMount {
            guest_path: spec.guest_path.clone(),
            data,
            readonly: spec.readonly,
        });
        return Ok(());
    }
    if host_path.is_dir() {
        collect_dir_recursive(&host_path, &spec.guest_path, spec.readonly, out)?;
        return Ok(());
    }
    Err(format!("mount path not found: {}", host_path.display()))
}

fn collect_dir_recursive(
    dir: &Path,
    guest_prefix: &str,
    readonly: bool,
    out: &mut Vec<HostMount>,
) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("failed to read dir {}: {}", dir.display(), e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed reading dir entry: {}", e))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let guest_child = if guest_prefix == "/" {
            format!("/{}", name)
        } else {
            format!("{}/{}", guest_prefix, name)
        };
        if path.is_dir() {
            collect_dir_recursive(&path, &guest_child, readonly, out)?;
        } else if path.is_file() {
            let data = fs::read(&path)
                .map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
            out.push(HostMount {
                guest_path: guest_child,
                data,
                readonly,
            });
        }
    }
    Ok(())
}

fn resolve_path(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .expect("failed to read cwd")
            .join(p)
    }
}

fn push_meta_str(meta: &mut Vec<u8>, s: &str) {
    meta.extend_from_slice(&(s.len() as u32).to_le_bytes());
    meta.extend_from_slice(s.as_bytes());
}

fn build_rnl2_payload(
    timeout_ms: u64,
    ram_limit_bytes: u64,
    flags: u64,
    elf_bytes: &[u8],
    stdin_bytes: &[u8],
    argv: &[String],
    env: &[String],
    mounts: &[HostMount],
    exports: &[String],
) -> Vec<u8> {
    let mut meta = Vec::new();
    meta.extend_from_slice(&(argv.len() as u32).to_le_bytes());
    for a in argv {
        push_meta_str(&mut meta, a);
    }
    meta.extend_from_slice(&(env.len() as u32).to_le_bytes());
    for e in env {
        push_meta_str(&mut meta, e);
    }
    meta.extend_from_slice(&(mounts.len() as u32).to_le_bytes());
    for m in mounts {
        push_meta_str(&mut meta, &m.guest_path);
        meta.extend_from_slice(&(m.data.len() as u64).to_le_bytes());
        meta.extend_from_slice(&m.data);
        meta.push(if m.readonly { 1 } else { 0 });
    }
    meta.extend_from_slice(&(exports.len() as u32).to_le_bytes());
    for ex in exports {
        push_meta_str(&mut meta, ex);
    }

    let mut payload = Vec::with_capacity(64 + elf_bytes.len() + stdin_bytes.len() + meta.len());
    payload.extend_from_slice(b"RNL2");
    payload.extend_from_slice(&2u32.to_le_bytes());
    payload.extend_from_slice(&timeout_ms.to_le_bytes());
    payload.extend_from_slice(&ram_limit_bytes.to_le_bytes());
    payload.extend_from_slice(&flags.to_le_bytes());
    payload.extend_from_slice(&(elf_bytes.len() as u64).to_le_bytes());
    payload.extend_from_slice(&(stdin_bytes.len() as u64).to_le_bytes());
    payload.extend_from_slice(&(meta.len() as u64).to_le_bytes());
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(elf_bytes);
    payload.extend_from_slice(stdin_bytes);
    payload.extend_from_slice(&meta);
    payload
}

fn decode_hex_into(hex: &str, dst: &mut Vec<u8>) -> Result<(), String> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(String::from("odd hex length in export"));
    }
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| String::from("invalid hex digit"))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| String::from("invalid hex digit"))?;
        dst.push(((hi << 4) | lo) as u8);
    }
    Ok(())
}

fn main() -> ExitCode {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .expect("ranel-cli must be inside workspace root");

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = match parse_cli(&args) {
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

    let qemu = find_qemu().unwrap_or_else(|| {
        eprintln!("[ranel] qemu-system-x86_64 not found in PATH or Program Files");
        std::process::exit(1);
    });

    if matches!(opts.mode, Mode::Snapshot) {
        return create_prewarm_snapshot(workspace_root, &qemu, &opts);
    }

    let guest_path = match opts.mode {
        Mode::Snapshot => unreachable!(),
        Mode::Demo => {
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-hello",
                "x86_64-unknown-none",
                false,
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
                false,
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
        Mode::WinDemo => {
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-win",
                "x86_64-pc-windows-msvc",
                false,
                opts.verbose,
            ) {
                return code;
            }
            workspace_root
                .join("target")
                .join("x86_64-pc-windows-msvc")
                .join("debug")
                .join("ranel-guest-win.exe")
        }
        Mode::WasmDemo => {
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-wasm",
                "x86_64-unknown-linux-musl",
                true,
                opts.verbose,
            ) {
                return code;
            }
            workspace_root
                .join("target")
                .join("x86_64-unknown-linux-musl")
                .join("release")
                .join("ranel-guest-wasm")
        }
        Mode::GuiDemo => {
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-gui",
                "x86_64-unknown-linux-musl",
                true,
                opts.verbose,
            ) {
                return code;
            }
            workspace_root
                .join("target")
                .join("x86_64-unknown-linux-musl")
                .join("release")
                .join("ranel-guest-gui")
        }
        Mode::WinGuiDemo => {
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-win-gui",
                "x86_64-pc-windows-msvc",
                true,
                opts.verbose,
            ) {
                return code;
            }
            workspace_root
                .join("target")
                .join("x86_64-pc-windows-msvc")
                .join("release")
                .join("ranel-guest-win-gui.exe")
        }
        Mode::WinDllDemo => {
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-win-dll-helper",
                "x86_64-pc-windows-msvc",
                true,
                opts.verbose,
            ) {
                return code;
            }
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-win-dll-app",
                "x86_64-pc-windows-msvc",
                true,
                opts.verbose,
            ) {
                return code;
            }
            let dll_path = workspace_root
                .join("target")
                .join("x86_64-pc-windows-msvc")
                .join("release")
                .join("ranel_guest_dll_helper.dll");
            opts.mounts.push(MountSpec {
                host_path: dll_path.clone(),
                guest_path: String::from("/ranel_guest_dll_helper.dll"),
                readonly: true,
            });
            opts.mounts.push(MountSpec {
                host_path: dll_path,
                guest_path: String::from("/helper2.dll"),
                readonly: true,
            });
            workspace_root
                .join("target")
                .join("x86_64-pc-windows-msvc")
                .join("release")
                .join("ranel-guest-win-dll-app.exe")
        }
        Mode::Wow64Demo => {
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-win32-wow64",
                "i686-pc-windows-msvc",
                true,
                opts.verbose,
            ) {
                return code;
            }
            workspace_root
                .join("target")
                .join("i686-pc-windows-msvc")
                .join("release")
                .join("ranel-guest-win32-wow64.exe")
        }
        Mode::Run(ref p) | Mode::Inspect(ref p) => {
            let resolved = resolve_path(p);
            if !resolved.is_file() {
                eprintln!("[ranel] guest binary not found: {}", resolved.display());
                return ExitCode::FAILURE;
            }
            resolved
        }
    };

    let stdin_bytes = if let Some(ref stdin_path) = opts.stdin_file {
        if stdin_path == Path::new("-") {
            let mut buf = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut buf) {
                eprintln!("[ranel] failed to read piped stdin: {}", e);
                return ExitCode::FAILURE;
            }
            buf
        } else {
            let resolved = resolve_path(stdin_path);
            match fs::read(&resolved) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[ranel] failed to read --stdin {}: {}", resolved.display(), e);
                    return ExitCode::FAILURE;
                }
            }
        }
    } else {
        Vec::new()
    };

    let mut host_mounts = Vec::new();
    for spec in &opts.mounts {
        if let Err(msg) = collect_mounts(spec, &mut host_mounts) {
            eprintln!("[ranel] {}", msg);
            return ExitCode::FAILURE;
        }
    }

    let mut argv = Vec::with_capacity(1 + opts.guest_args.len());
    let argv0 = guest_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ranel-guest")
        .to_string();
    argv.push(argv0);
    argv.extend(opts.guest_args.iter().cloned());

    let mut export_paths = Vec::new();
    let mut output_map: HashMap<String, PathBuf> = HashMap::new();
    for out_spec in &opts.outputs {
        export_paths.push(out_spec.guest_path.clone());
        output_map.insert(out_spec.guest_path.clone(), resolve_path(&out_spec.host_path));
    }

    if let Err(code) = build_target(
        workspace_root,
        "ranel-kernel",
        "x86_64-unknown-none",
        true,
        opts.verbose,
    ) {
        return code;
    }

    let mut rnl_flags = 0u64;
    if opts.deterministic {
        rnl_flags |= FLAG_DETERMINISTIC;
    }
    match opts.policy {
        PolicyArg::Default => {}
        PolicyArg::Strict => rnl_flags |= FLAG_POLICY_STRICT,
        PolicyArg::ReadOnly => rnl_flags |= FLAG_POLICY_READONLY,
    }
    if opts.no_rwx {
        rnl_flags |= FLAG_NO_RWX;
    }
    if opts.audit_json.is_some()
        || matches!(opts.mode, Mode::Inspect(_))
        || opts.screenshot_path.is_some()
    {
        rnl_flags |= FLAG_AUDIT;
    }
    if opts.screenshot_path.is_some() {
        rnl_flags |= FLAG_SCREENSHOT;
    }
    if opts.gui_mode.is_some() {
        rnl_flags |= FLAG_GUI;
    }
    if matches!(opts.mode, Mode::Inspect(_)) {
        rnl_flags |= FLAG_INSPECT | FLAG_ALLOW_UNKNOWN_APIS | FLAG_STEALTH;
    } else {
        if opts.allow_unknown_apis {
            rnl_flags |= FLAG_ALLOW_UNKNOWN_APIS;
        }
        if opts.stealth {
            rnl_flags |= FLAG_STEALTH;
        }
    }

    let elf_bytes = fs::read(&guest_path).expect("failed to read guest ELF");
    let payload = build_rnl2_payload(
        opts.timeout_ms,
        opts.ram_limit_bytes,
        rnl_flags,
        &elf_bytes,
        &stdin_bytes,
        &argv,
        &opts.env,
        &host_mounts,
        &export_paths,
    );

    let kernel_path = workspace_root
        .join("target")
        .join("x86_64-unknown-none")
        .join("release")
        .join("ranel-kernel");

    let base_img = ensure_base_bios_image(workspace_root, &kernel_path, opts.verbose);
    let payload_path = workspace_root
        .join("target")
        .join(format!("ranel-payload-{}.rnl2", std::process::id()));
    fs::write(&payload_path, &payload).expect("failed to write fw_cfg payload");

    let (accel_name, cpu_model) = probe_and_select_accel(workspace_root, &qemu, opts.accel, opts.verbose);
    let vm_ram_mib = ((opts.ram_limit_bytes / (1024 * 1024)) + 64).max(128);
    if opts.verbose {
        println!(
            "[ranel] booting kernel in QEMU (accel={}, cpus={}, snapshot={}, payload={}B)...",
            accel_name,
            opts.cpus,
            opts.use_snapshot,
            payload.len()
        );
    }

    let accel_arg = qemu_accel_arg(&accel_name);
    let mut qemu_args = vec![
        String::from("-accel"),
        accel_arg,
        String::from("-cpu"),
        cpu_model,
        String::from("-smp"),
        opts.cpus.to_string(),
        String::from("-m"),
        format!("{}M", vm_ram_mib),
        String::from("-no-user-config"),
        String::from("-boot"),
        String::from("menu=off"),
    ];

    if opts.use_snapshot {
        let qcow2 = workspace_root.join("target").join("ranel-prewarm.qcow2");
        if !qcow2.is_file() {
            let _ = fs::remove_file(&payload_path);
            eprintln!(
                "[ranel] pre-warmed snapshot not found: {} (run `ranel snapshot` first)",
                qcow2.display()
            );
            return ExitCode::FAILURE;
        }
        qemu_args.extend([
            String::from("-drive"),
            format!("format=qcow2,file={}", qcow2.display()),
            String::from("-loadvm"),
            String::from("prewarm"),
        ]);
    } else {
        qemu_args.extend([
            String::from("-drive"),
            format!("format=raw,snapshot=on,file={}", base_img.display()),
        ]);
    }

    qemu_args.extend([
        String::from("-fw_cfg"),
        format!("name=opt/ranel.payload,file={}", payload_path.display()),
        String::from("-serial"),
        String::from("stdio"),
    ]);
    match opts.gui_mode.as_deref() {
        Some("gtk") => {
            qemu_args.extend([String::from("-display"), String::from("gtk")]);
        }
        Some(v) if v.starts_with("vnc:") => {
            let port_num: u16 = v[4..].parse().unwrap_or(5900);
            let disp = port_num.saturating_sub(5900);
            qemu_args.extend([
                String::from("-display"),
                String::from("none"),
                String::from("-vnc"),
                format!("127.0.0.1:{}", disp),
            ]);
        }
        Some(_) => {
            qemu_args.extend([String::from("-display"), String::from("sdl")]);
        }
        None => {
            qemu_args.extend([String::from("-display"), String::from("none")]);
        }
    }
    qemu_args.extend([
        String::from("-no-reboot"),
        String::from("-device"),
        String::from("isa-debug-exit,iobase=0xf4,iosize=0x04"),
    ]);

    let mut child = Command::new(&qemu)
        .args(&qemu_args)
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to launch qemu-system-x86_64");

    let stdout = child.stdout.take().expect("QEMU stdout not piped");
    let mut reader = BufReader::new(stdout);
    let mut line_buf = String::new();
    let mut guest_started = false;
    let mut exit_stats: Option<String> = None;
    let mut active_export: Option<(String, Vec<u8>)> = None;
    let mut audit_json_line: Option<String> = None;
    let mut inspect_json_line: Option<String> = None;
    let mut screenshot_dims: Option<(u32, u32)> = None;
    let mut screenshot_rle: Vec<u8> = Vec::new();

    loop {
        line_buf.clear();
        let n = reader
            .read_line(&mut line_buf)
            .expect("failed to read QEMU output");
        if n == 0 {
            break;
        }
        let line = line_buf.trim_end_matches(&['\r', '\n'][..]);

        if let Some(rest) = line
            .strip_prefix("---RANEL-EXPORT-BEGIN ")
            .and_then(|s| s.strip_suffix("---"))
        {
            if let Some((path, _len)) = rest.rsplit_once(' ') {
                active_export = Some((path.to_string(), Vec::new()));
            }
            if opts.verbose {
                println!("{}", line);
            }
            continue;
        }
        if let Some(hex) = line
            .strip_prefix("---RANEL-EXPORT-DATA ")
            .and_then(|s| s.strip_suffix("---"))
        {
            if let Some((_, ref mut buf)) = active_export {
                if let Err(e) = decode_hex_into(hex, buf) {
                    eprintln!("[ranel] export decode error: {}", e);
                }
            }
            if opts.verbose {
                println!("{}", line);
            }
            continue;
        }
        if line == "---RANEL-EXPORT-END---" {
            if let Some((guest_p, data)) = active_export.take() {
                if let Some(host_p) = output_map.get(&guest_p) {
                    if let Some(parent) = host_p.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    if let Err(e) = fs::write(host_p, &data) {
                        eprintln!(
                            "[ranel] failed to write exported file {}: {}",
                            host_p.display(),
                            e
                        );
                    }
                }
            }
            if opts.verbose {
                println!("{}", line);
            }
            continue;
        }
        if let Some(missing_path) = line
            .strip_prefix("---RANEL-EXPORT-MISSING ")
            .and_then(|s| s.strip_suffix("---"))
        {
            eprintln!("[ranel] warning: --output file not found in sandbox: {}", missing_path);
            if opts.verbose {
                println!("{}", line);
            }
            continue;
        }

        if let Some(json_payload) = line
            .strip_prefix("---RANEL-AUDIT-JSON ")
            .and_then(|s| s.strip_suffix("---"))
        {
            audit_json_line = Some(json_payload.to_string());
            if opts.verbose {
                println!("{}", line);
            }
            continue;
        }
        if let Some(json_payload) = line
            .strip_prefix("---RANEL-INSPECT-JSON ")
            .and_then(|s| s.strip_suffix("---"))
        {
            inspect_json_line = Some(json_payload.to_string());
            if opts.verbose {
                println!("{}", line);
            }
            continue;
        }
        if let Some(dims) = line
            .strip_prefix("---RANEL-SCREENSHOT-BEGIN ")
            .and_then(|s| s.strip_suffix("---"))
        {
            if let Some((ws, hs)) = dims.split_once(' ') {
                if let (Ok(w), Ok(h)) = (ws.parse::<u32>(), hs.parse::<u32>()) {
                    screenshot_dims = Some((w, h));
                    screenshot_rle.clear();
                }
            }
            continue;
        }
        if let Some(hex) = line
            .strip_prefix("---RANEL-SCREENSHOT-RLE ")
            .and_then(|s| s.strip_suffix("---"))
        {
            let _ = decode_hex_into(hex, &mut screenshot_rle);
            continue;
        }
        if line == "---RANEL-SCREENSHOT-END---" {
            continue;
        }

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
        if line.starts_with("[ranel] [ALERT:")
            || line.starts_with("[ranel] dynamic stub:")
        {
            continue;
        }
        if guest_started {
            println!("{}", line);
        }
    }

    let qemu_status = child.wait().expect("failed waiting for QEMU");
    let _ = fs::remove_file(&payload_path);
    if let (Some(ref target_path), Some(ref json_str)) = (&opts.audit_json, &audit_json_line) {
        if target_path == Path::new("-") {
            println!("[ranel] audit: {}", json_str);
        } else {
            let resolved = resolve_path(target_path);
            if let Some(parent) = resolved.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(e) = fs::write(&resolved, format!("{}\n", json_str)) {
                eprintln!(
                    "[ranel] failed to write --audit-json {}: {}",
                    resolved.display(),
                    e
                );
            }
        }
    }
    if let Some(ref json_str) = inspect_json_line {
        if let Some(ref report_path) = opts.report_json {
            if report_path == Path::new("-") {
                println!("[ranel] inspect: {}", json_str);
            } else {
                let resolved = resolve_path(report_path);
                if let Some(parent) = resolved.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Err(e) = fs::write(&resolved, format!("{}\n", json_str)) {
                    eprintln!(
                        "[ranel] failed to write --report {}: {}",
                        resolved.display(),
                        e
                    );
                }
            }
        }
        if matches!(opts.mode, Mode::Inspect(_)) {
            render_inspect_report(json_str);
        }
    }
    if let (Some(ref png_path), Some((w, h))) = (&opts.screenshot_path, screenshot_dims) {
        let rgb = decode_rle_rgb24(&screenshot_rle, w, h);
        let resolved = resolve_path(png_path);
        if let Some(parent) = resolved.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = write_png_rgb24(&resolved, w, h, &rgb) {
            eprintln!("[ranel] failed to write --screenshot {}: {}", resolved.display(), e);
        } else {
            println!("[ranel] screenshot saved to {} ({}x{})", resolved.display(), w, h);
        }
    }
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

fn find_qemu_img(qemu: &Path) -> Option<PathBuf> {
    if let Some(parent) = qemu.parent() {
        let sibling = parent.join(if cfg!(windows) {
            "qemu-img.exe"
        } else {
            "qemu-img"
        });
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    if let Ok(status) = Command::new("qemu-img").arg("--version").output() {
        if status.status.success() {
            return Some(PathBuf::from("qemu-img"));
        }
    }
    None
}

fn kernel_stamp(kernel_path: &Path) -> String {
    let meta = fs::metadata(kernel_path).expect("failed to stat ranel-kernel");
    let len = meta.len();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}:{}", len, mtime)
}

fn ensure_base_bios_image(workspace_root: &Path, kernel_path: &Path, verbose: bool) -> PathBuf {
    let base_img = workspace_root.join("target").join("ranel-bios-base.img");
    let stamp_path = workspace_root.join("target").join("ranel-bios-base.stamp");
    let current_stamp = kernel_stamp(kernel_path);

    if base_img.is_file() {
        if let Ok(saved) = fs::read_to_string(&stamp_path) {
            if saved.trim() == current_stamp {
                return base_img;
            }
        }
    }

    if verbose {
        println!("[ranel] building cached base BIOS image...");
    }
    let builder = bootloader::DiskImageBuilder::new(kernel_path.to_path_buf());
    builder
        .create_bios_image(&base_img)
        .expect("failed to create base BIOS disk image");
    let _ = fs::write(&stamp_path, current_stamp);
    base_img
}

fn qemu_accel_arg(accel: &str) -> String {
    if accel == "whpx" {
        String::from("whpx,kernel-irqchip=off")
    } else {
        accel.to_string()
    }
}

fn test_hw_accel(qemu: &Path, accel: &str) -> bool {
    let accel_arg = qemu_accel_arg(accel);
    let mut child = match Command::new(qemu)
        .args(["-accel", &accel_arg, "-M", "pc", "-m", "32M", "-display", "none", "-S"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    for _ in 0..10 {
        std::thread::sleep(std::time::Duration::from_millis(30));
        match child.try_wait() {
            Ok(Some(_)) => return false,
            Ok(None) => {}
            Err(_) => return false,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    true
}

fn probe_and_select_accel(
    workspace_root: &Path,
    qemu: &Path,
    requested: AccelArg,
    verbose: bool,
) -> (String, String) {
    let chosen = match requested {
        AccelArg::Auto => {
            let cache_path = workspace_root.join("target").join("ranel-accel-cache.txt");
            if let Ok(cached) = fs::read_to_string(&cache_path) {
                let c = cached.trim();
                if matches!(c, "whpx" | "kvm" | "hvf" | "tcg") {
                    c.to_string()
                } else {
                    String::from("tcg")
                }
            } else {
                let candidate = if cfg!(target_os = "windows") {
                    "whpx"
                } else if cfg!(target_os = "linux") {
                    "kvm"
                } else if cfg!(target_os = "macos") {
                    "hvf"
                } else {
                    "tcg"
                };
                let ok = candidate != "tcg" && test_hw_accel(qemu, candidate);
                let result = if ok { candidate } else { "tcg" };
                let _ = fs::write(&cache_path, result);
                if verbose {
                    println!("[ranel] probed hardware accelerator -> {}", result);
                }
                result.to_string()
            }
        }
        other => other.as_str().to_string(),
    };

    let cpu_model = if chosen == "tcg" {
        String::from("qemu64,+smep,+smap,+x2apic")
    } else {
        String::from("max")
    };
    (chosen, cpu_model)
}

fn create_prewarm_snapshot(workspace_root: &Path, qemu: &Path, opts: &CliOptions) -> ExitCode {
    if let Err(code) = build_target(
        workspace_root,
        "ranel-kernel",
        "x86_64-unknown-none",
        true,
        opts.verbose,
    ) {
        return code;
    }
    let kernel_path = workspace_root
        .join("target")
        .join("x86_64-unknown-none")
        .join("release")
        .join("ranel-kernel");
    let base_img = ensure_base_bios_image(workspace_root, &kernel_path, opts.verbose);

    let qemu_img = match find_qemu_img(qemu) {
        Some(p) => p,
        None => {
            eprintln!("[ranel] qemu-img not found");
            return ExitCode::FAILURE;
        }
    };
    let qcow2 = workspace_root.join("target").join("ranel-prewarm.qcow2");
    let status = Command::new(&qemu_img)
        .args([
            "convert",
            "-f",
            "raw",
            "-O",
            "qcow2",
            &base_img.display().to_string(),
            &qcow2.display().to_string(),
        ])
        .status()
        .expect("failed to invoke qemu-img");
    if !status.success() {
        eprintln!("[ranel] qemu-img convert failed");
        return ExitCode::FAILURE;
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind ephemeral port");
    let qmp_port = listener.local_addr().unwrap().port();
    drop(listener);

    let (accel_name, cpu_model) =
        probe_and_select_accel(workspace_root, qemu, opts.accel, opts.verbose);
    let vm_ram_mib = ((opts.ram_limit_bytes / (1024 * 1024)) + 64).max(128);

    let snap_accel_arg = qemu_accel_arg(&accel_name);
    let mut child = Command::new(qemu)
        .args([
            "-accel",
            &snap_accel_arg,
            "-cpu",
            &cpu_model,
            "-smp",
            &opts.cpus.to_string(),
            "-m",
            &format!("{}M", vm_ram_mib),
            "-no-user-config",
            "-boot",
            "menu=off",
            "-drive",
            &format!("format=qcow2,file={}", qcow2.display()),
            "-fw_cfg",
            "name=opt/ranel.snapshot-mode,string=1",
            "-serial",
            "stdio",
            "-display",
            "none",
            "-no-reboot",
            "-qmp",
            &format!("tcp:127.0.0.1:{},server,nowait", qmp_port),
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .expect("failed to launch QEMU for snapshot");

    let stdout = child.stdout.take().expect("QEMU stdout not piped");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if opts.verbose {
            print!("{}", line);
        }
        if line.contains("[ranel] SNAPSHOT-READY") {
            ready = true;
            break;
        }
        line.clear();
    }

    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        eprintln!("[ranel] kernel did not reach SNAPSHOT-READY");
        return ExitCode::FAILURE;
    }

    let mut qmp = match TcpStream::connect(("127.0.0.1", qmp_port)) {
        Ok(s) => s,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            eprintln!("[ranel] failed to connect QMP: {}", e);
            return ExitCode::FAILURE;
        }
    };
    let mut qmp_reader = BufReader::new(qmp.try_clone().unwrap());
    let mut qmp_line = String::new();
    let _ = qmp_reader.read_line(&mut qmp_line); // greeting
    let _ = qmp.write_all(b"{\"execute\":\"qmp_capabilities\"}\r\n");
    qmp_line.clear();
    let _ = qmp_reader.read_line(&mut qmp_line);

    let _ = qmp.write_all(
        b"{\"execute\":\"human-monitor-command\",\"arguments\":{\"command-line\":\"savevm prewarm\"}}\r\n",
    );
    qmp_line.clear();
    let _ = qmp_reader.read_line(&mut qmp_line);

    let _ = qmp.write_all(b"{\"execute\":\"quit\"}\r\n");
    let _ = child.wait();

    println!(
        "[ranel] pre-warmed snapshot 'prewarm' saved to {}",
        qcow2.display()
    );
    ExitCode::SUCCESS
}

fn json_extract_u64(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\":", key);
    let idx = json.find(&pat)? + pat.len();
    let rest = &json[idx..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn json_extract_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\":\"", key);
    let idx = json.find(&pat)? + pat.len();
    let bytes = json[idx..].as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            out.push(bytes[i + 1] as char);
            i += 2;
        } else if bytes[i] == b'"' {
            return Some(out);
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    None
}

fn json_extract_array_raw<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{}\":[", key);
    let idx = json.find(&pat)? + pat.len();
    let bytes = json[idx..].as_bytes();
    let mut depth = 1i32;
    let mut in_str = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(&json[idx..idx + i]);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn json_split_top_items(raw: &str) -> Vec<&str> {
    let mut items = Vec::new();
    if raw.trim().is_empty() {
        return items;
    }
    let bytes = raw.as_bytes();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                b',' if depth == 0 => {
                    items.push(raw[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if start < raw.len() {
        let tail = raw[start..].trim();
        if !tail.is_empty() {
            items.push(tail);
        }
    }
    items
}

fn unquote_json_str(s: &str) -> String {
    let trimmed = s.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        inner.replace("\\\"", "\"").replace("\\\\", "\\")
    } else {
        trimmed.to_string()
    }
}

fn render_inspect_report(json_str: &str) {
    let score = json_extract_u64(json_str, "risk_score").unwrap_or(0);
    let verdict = json_extract_str(json_str, "verdict").unwrap_or_else(|| String::from("UNKNOWN"));
    println!("--- RANEL BEHAVIORAL REPORT ---");
    println!("Verdict: {} (Risk Score: {}/100)", verdict, score);

    if let Some(raw_alerts) = json_extract_array_raw(json_str, "alerts") {
        let alerts = json_split_top_items(raw_alerts);
        if !alerts.is_empty() {
            println!("Alerts ({}):", alerts.len());
            for item in alerts {
                let cat = json_extract_str(item, "category").unwrap_or_default();
                let sev = json_extract_u64(item, "severity").unwrap_or(0);
                let api = json_extract_str(item, "api").unwrap_or_default();
                let detail = json_extract_str(item, "detail").unwrap_or_default();
                println!("  [+{}] {}: {} -> {}", sev, cat, api, detail);
            }
        }
    }

    for (label, key) in [
        ("Registry Writes", "registry_writes"),
        ("Network Targets", "network_targets"),
        ("Spawned Commands", "spawned_commands"),
        ("Unknown APIs (Stubbed)", "unknown_apis"),
    ] {
        if let Some(raw) = json_extract_array_raw(json_str, key) {
            let items = json_split_top_items(raw);
            if !items.is_empty() {
                println!("{} ({}):", label, items.len());
                for it in items {
                    println!("  - {}", unquote_json_str(it));
                }
            }
        }
    }

    if let Some(raw_drops) = json_extract_array_raw(json_str, "dropped_files") {
        let drops = json_split_top_items(raw_drops);
        if !drops.is_empty() {
            println!("Dropped Files ({}):", drops.len());
            for item in drops {
                let p = json_extract_str(item, "path").unwrap_or_default();
                let sz = json_extract_u64(item, "size").unwrap_or(0);
                println!("  - {} ({} B)", p, sz);
            }
        }
    }
}

fn decode_rle_rgb24(rle: &[u8], w: u32, h: u32) -> Vec<u8> {
    let total = (w as usize) * (h as usize) * 3;
    let mut out = Vec::with_capacity(total);
    for chunk in rle.chunks_exact(4) {
        let count = chunk[0] as usize;
        let (r, g, b) = (chunk[1], chunk[2], chunk[3]);
        for _ in 0..count {
            if out.len() + 3 > total {
                break;
            }
            out.push(r);
            out.push(g);
            out.push(b);
        }
    }
    out.resize(total, 0);
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(tag);
    out.extend_from_slice(payload);
    let c = crc32(&out[start..]);
    out.extend_from_slice(&c.to_be_bytes());
}

fn write_png_rgb24(path: &Path, w: u32, h: u32, rgb: &[u8]) -> std::io::Result<()> {
    let row_bytes = (w as usize) * 3;
    let mut raw = Vec::with_capacity((row_bytes + 1) * (h as usize));
    for y in 0..(h as usize) {
        raw.push(0); // filter type 0 (None)
        let start = y * row_bytes;
        raw.extend_from_slice(&rgb[start..start + row_bytes]);
    }

    let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut off = 0usize;
    while off < raw.len() {
        let len = (raw.len() - off).min(65535);
        let is_last = off + len >= raw.len();
        zlib.push(u8::from(is_last));
        let l16 = len as u16;
        zlib.extend_from_slice(&l16.to_le_bytes());
        zlib.extend_from_slice(&(!l16).to_le_bytes());
        zlib.extend_from_slice(&raw[off..off + len]);
        off += len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&w.to_be_bytes());
    ihdr[4..8].copy_from_slice(&h.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // color type: RGB
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", &zlib);
    push_png_chunk(&mut png, b"IEND", &[]);
    fs::write(path, &png)
}
