//! Installed helper. The service only accepts a live CLI port lookup from this image.
#[path = "../runner.rs"]
mod runner;

fn main() {
    match runner::run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        Ok(status) => std::process::exit(status),
        Err(e) => {
            eprintln!("ofvpn-run: {e}");
            std::process::exit(1);
        }
    }
}
