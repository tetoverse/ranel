use std::env;
use std::fs;
use wasmi::{Engine, Linker, Module, Store};

const DEFAULT_WAT: &str = r#"
(module
  (func (export "add") (param i32 i32) (result i32)
    local.get 0
    local.get 1
    i32.add)
  (func $fib (export "fib") (param $n i32) (result i32)
    (if (result i32) (i32.lt_s (local.get $n) (i32.const 2))
      (then (local.get $n))
      (else
        (i32.add
          (call $fib (i32.sub (local.get $n) (i32.const 1)))
          (call $fib (i32.sub (local.get $n) (i32.const 2)))))))
)
"#;

fn run_builtin() {
    println!("ranel embedded wasmi runtime");
    let engine = Engine::default();
    let module = Module::new(&engine, DEFAULT_WAT).expect("failed to compile built-in WAT");
    let mut store = Store::new(&engine, ());
    let linker = <Linker<()>>::new(&engine);
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .expect("failed to instantiate built-in WAT");

    let add_fn = instance
        .get_typed_func::<(i32, i32), i32>(&store, "add")
        .expect("missing export 'add'");
    let sum = add_fn.call(&mut store, (19, 23)).expect("add trap");
    assert_eq!(sum, 42);
    println!("wasm add(19, 23) = {}", sum);

    let fib_fn = instance
        .get_typed_func::<i32, i32>(&store, "fib")
        .expect("missing export 'fib'");
    let fib20 = fib_fn.call(&mut store, 20).expect("fib trap");
    assert_eq!(fib20, 6765);
    println!("wasm fib(20) = {}", fib20);

    println!("wasmi runtime: ok");
}

fn run_external(path: &str, func_name: &str, args: &[String]) {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("failed to read {}: {}", path, e));
    let engine = Engine::default();
    let module = Module::new(&engine, &bytes).expect("failed to parse/validate wasm module");
    let mut store = Store::new(&engine, ());
    let linker = <Linker<()>>::new(&engine);
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .expect("failed to instantiate wasm module");

    if args.is_empty() {
        let f = instance
            .get_typed_func::<(), i32>(&store, func_name)
            .unwrap_or_else(|e| panic!("missing () -> i32 export '{}': {}", func_name, e));
        let res = f.call(&mut store, ()).expect("wasm call failed");
        println!("{}() = {}", func_name, res);
    } else if args.len() == 2 {
        let a: i32 = args[0].parse().expect("invalid i32 arg 0");
        let b: i32 = args[1].parse().expect("invalid i32 arg 1");
        let f = instance
            .get_typed_func::<(i32, i32), i32>(&store, func_name)
            .unwrap_or_else(|e| panic!("missing (i32, i32) -> i32 export '{}': {}", func_name, e));
        let res = f.call(&mut store, (a, b)).expect("wasm call failed");
        println!("{}({}, {}) = {}", func_name, a, b, res);
    } else {
        panic!("expected 0 or 2 i32 arguments after function name");
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() <= 1 {
        run_builtin();
    } else {
        let path = &args[1];
        let func_name = args.get(2).map(|s| s.as_str()).unwrap_or("compute");
        let call_args = if args.len() > 3 { &args[3..] } else { &[] };
        run_external(path, func_name, call_args);
    }
}
