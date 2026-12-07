use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match qshield_cli::run(&args) {
        Ok(execution) => {
            print!("{}", execution.stdout);
            eprint!("{}", execution.stderr);
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            std::process::exit(execution.code);
        }
        Err(error) => {
            eprintln!("qshield: {error}");
            std::process::exit(3);
        }
    }
}
