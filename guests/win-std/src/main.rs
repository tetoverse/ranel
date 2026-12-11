use std::collections::HashMap;
use std::env;
use std::fs;

fn main() {
    println!("Hello from real Rust std Windows .exe inside ranel!");
    let args: Vec<String> = env::args().collect();
    println!("win-std args count: {}", args.len());

    let mut map = HashMap::new();
    map.insert("engine", "ranel-pe32+");
    map.insert("isolation", "ring3+smap");
    assert_eq!(map.get("engine"), Some(&"ranel-pe32+"));
    println!("win-std HashMap + allocator: ok");

    fs::write("C:\\tmp\\win_std_check.txt", "windows std tmpfs ok\n")
        .expect("failed to write win tmpfs file");
    let back = fs::read_to_string("C:\\tmp\\win_std_check.txt")
        .expect("failed to read win tmpfs file");
    assert_eq!(back.trim(), "windows std tmpfs ok");
    println!("win-std fs readback: {}", back.trim());
    println!("All Windows Rust std checks passed!");
}
