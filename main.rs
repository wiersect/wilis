//! Entry point for the `wilis` CLI binary.

use std::env;
use std::process;

fn main() {
    // Best-effort OS hardening: disable core dumps (RLIMIT_CORE=0) & ptrace (PR_SET_DUMPABLE=0)
    wilis::utils::memlock::harden_process_memory();

    let mut args: Vec<String> = env::args().skip(1).collect();
    let res = wilis::cli::run(&args);
    for arg in &mut args {
        // SAFETY: Overwriting UTF-8 bytes with 0x00 preserves UTF-8 validity.
        wilis::utils::zeroize::zeroize_bytes(unsafe { arg.as_bytes_mut() });
    }
    if let Err(err) = res {
        eprintln!("Error: {err}");
        process::exit(1);
    }
}
