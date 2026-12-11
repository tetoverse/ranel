use std::arch::asm;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

fn getrandom_8() -> [u8; 8] {
    let mut buf = [0u8; 8];
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            in("rax") 318u64,
            in("rdi") buf.as_mut_ptr(),
            in("rsi") buf.len() as u64,
            in("rdx") 0u64,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    assert_eq!(ret, 8);
    buf
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    println!("argv: {:?}", args);

    let mode = std::env::var("RANEL_MODE").unwrap_or_default();
    println!("RANEL_MODE={}", mode);

    let mut stdin_str = String::new();
    std::io::stdin()
        .read_to_string(&mut stdin_str)
        .expect("failed to read stdin");
    println!("stdin: {}", stdin_str.trim());

    let mount_str = std::fs::read_to_string("/data/input.txt").expect("failed to read mounted file");
    println!("mount: {}", mount_str.trim());

    assert!(std::fs::write("/data/input.txt", "hack").is_err());
    println!("ro_guard: ok");

    let rnd = getrandom_8();
    let rnd_hex: String = rnd.iter().map(|b| format!("{:02x}", b)).collect();
    let clock_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    println!("det_rand: {}", rnd_hex);
    println!("det_clock: {}", clock_ms);

    let out_payload = format!("processed: {} | {}\n", stdin_str.trim(), mount_str.trim());
    std::fs::write("/tmp/out.txt", out_payload).expect("failed to write /tmp/out.txt");
}
