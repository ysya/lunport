// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use lunport_lib::identity_migration::{self, Entry};

fn main() {
    // As `OsString`s: `std::env::args()` panics on an argument that is not UTF-8, whatever the mode.
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(result) = lunport_lib::native_workspace::dispatch(&args[1..]) {
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    let entry = identity_migration::entry_for(args.get(1).map(|mode| mode.as_os_str()));
    match entry {
        Entry::Connect => {
            identity_migration::run_before_startup(entry, false);
            std::process::exit(lunport_lib::cli::run_connect(&args[2..]));
        }
        Entry::Mcp => {
            identity_migration::run_before_startup(entry, false);
            lunport_lib::mcp::run_stdio();
        }
        Entry::Desktop => {
            eprintln!("Launch the Lunport desktop to open the workspace.");
            std::process::exit(2);
        }
    }
}
