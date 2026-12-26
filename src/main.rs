// fangelsi - FreeBSD-style jails on Linux using Alpine.
// Zero third-party crates: only the Rust standard library plus a handful of
// libc functions declared by hand (std already links libc).

macro_rules! bail {
    ($($arg:tt)*) => {
        return Err($crate::util::Error(format!($($arg)*)))
    };
}

macro_rules! sv {
    ($($x:expr),* $(,)?) => {
        vec![$(($x).to_string()),*]
    };
}

mod commands;
mod config;
mod net;
mod runtime;
mod seccomp;
mod sha256;
mod supervisor;
mod util;

use std::process::exit;

fn main() {
    std::env::set_var(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    );
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
        commands::usage();
    }
    if !util::is_root() {
        eprintln!("{}: run as root", util::NAME);
        exit(1);
    }
    util::close_stray_fds();
    if let Err(e) = commands::dispatch(&args[0], &args[1..]) {
        eprintln!("{}: {}", util::NAME, e);
        exit(1);
    }
}
