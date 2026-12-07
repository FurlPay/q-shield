#![forbid(unsafe_code)]

use pqsb_fuzz::run_pqsb_fuzz_suite;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut seed = 0x2026_1206_u64;
    let mut iters = 2000usize;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" if i + 1 < args.len() => {
                seed = args[i + 1].parse().expect("valid u64 seed");
                i += 1;
            }
            "--iters" if i + 1 < args.len() => {
                iters = args[i + 1].parse().expect("valid usize iters");
                i += 1;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            other => {
                eprintln!("Unknown flag: {other}");
                process::exit(2);
            }
        }
        i += 1;
    }

    let rep = run_pqsb_fuzz_suite(seed, iters);
    let json = serde_json::to_string_pretty(&rep).unwrap();
    if let Some(p) = out_path {
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, format!("{json}\n")).unwrap();
    }
    println!("{json}");
    if !rep.all_passed {
        process::exit(1);
    }
}
