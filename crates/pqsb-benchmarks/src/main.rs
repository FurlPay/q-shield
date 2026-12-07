#![forbid(unsafe_code)]

use pqsb_benchmarks::run_phase3_benchmarks;
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut samples = 30usize;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--samples" if i + 1 < args.len() => {
                samples = args[i + 1].parse().expect("valid sample count");
                i += 1;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            other => panic!("Unknown flag: {other}"),
        }
        i += 1;
    }

    let rep = run_phase3_benchmarks(samples);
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
}
