use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_RAM_LIMIT_BYTES: u64 = 16 * 1024 * 1024;
const FLAG_DETERMINISTIC: u64 = 1 << 0;
const FLAG_POLICY_STRICT: u64 = 1 << 1;
const FLAG_POLICY_READONLY: u64 = 1 << 2;
const FLAG_NO_RWX: u64 = 1 << 3;
const FLAG_AUDIT: u64 = 1 << 4;

#[derive(Clone, Copy)]
enum PolicyArg {
    Default,
    Strict,
    ReadOnly,
}

enum Mode {
    Demo,
    StdDemo,
    WinDemo,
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
    let mut ram_limit_bytes = DEFAULT_RAM_LIMIT_BYTES;
    let mut verbose = false;
    let mut help = false;
    let mut deterministic = false;
    let mut policy = PolicyArg::Default;
    let mut no_rwx = false;
    let mut audit_json = None;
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
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--timeout=") {
            timeout_ms = parse_duration_ms(val)?;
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
            && (arg == "demo" || arg == "std-demo" || arg == "win-demo" || arg == "run")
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
        deterministic,
        policy,
        no_rwx,
        audit_json,
        stdin_file,
        env,
        mounts,
        outputs,
        guest_args,
    })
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
        Mode::WinDemo => {
            if let Err(code) = build_target(
                workspace_root,
                "ranel-guest-win",
                "x86_64-pc-windows-msvc",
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
        Mode::Run(ref p) => {
            let resolved = resolve_path(p);
            if !resolved.is_file() {
                eprintln!("[ranel] guest ELF not found: {}", resolved.display());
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
    if opts.audit_json.is_some() {
        rnl_flags |= FLAG_AUDIT;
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
        .join("debug")
        .join("ranel-kernel");

    let bios_img = workspace_root.join("target").join("ranel-bios.img");
    if opts.verbose {
        println!(
            "[ranel] creating boot image with guest {} (timeout={}ms, ram={}KiB, mounts={}, stdin={}B)...",
            guest_path.display(),
            opts.timeout_ms,
            opts.ram_limit_bytes / 1024,
            host_mounts.len(),
            stdin_bytes.len()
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
            "-cpu",
            "max",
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
    let mut active_export: Option<(String, Vec<u8>)> = None;
    let mut audit_json_line: Option<String> = None;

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
