fn main() {
    println!("Hello from real Rust std inside ranel!");

    let items = vec![
        String::from("ring3"),
        String::from("musl"),
        String::from("tmpfs"),
    ];
    println!("Allocator vec check: {}", items.join(" + "));

    let path = "/tmp/ranel_test.txt";
    std::fs::write(path, "tmpfs in RAM works!").expect("failed to write tmpfs file");

    let contents = std::fs::read_to_string(path).expect("failed to read tmpfs file");
    assert_eq!(contents, "tmpfs in RAM works!");
    println!("Read back from {}: {}", path, contents);

    std::fs::remove_file(path).expect("failed to remove tmpfs file");
    assert!(std::fs::read(path).is_err());

    println!("All std + tmpfs checks passed!");
}
