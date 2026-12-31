use ckman::commands::piv::age::Plugin;
use clap::Parser;
use std::process::ExitCode;

fn main() -> ExitCode {
    match Plugin::parse().run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ERROR: {error}");
            ExitCode::FAILURE
        }
    }
}
