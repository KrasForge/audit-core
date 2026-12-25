//! Keyless, network-isolated `aristoteles-mev-runner` CLI (`MEV-110`).
//!
//! Usage:
//!   `aristoteles-mev-runner --spec <alpha_spec.json> --archive <archive.json> --out <sim_scorecard.json>`

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

use aristoteles_mev_runner::runner::{run_historical_replay, ArchiveDataset};
use aristoteles_mev_runner::spec::{AlphaSpec, ALLOY_VERSION, REVM_VERSION};

fn print_usage() {
    eprintln!(
        "aristoteles-mev-runner (keyless, network-isolated, revm={REVM_VERSION}, alloy={ALLOY_VERSION})\n\
         Usage:\n\
           aristoteles-mev-runner --spec <path> --archive <path> --out <path>\n\
           aristoteles-mev-runner --version"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        process::exit(if args.is_empty() { 2 } else { 0 });
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "aristoteles-mev-runner 0.1.0 (revm={REVM_VERSION}, alloy={ALLOY_VERSION}, keyless=true, network_isolated=true)"
        );
        process::exit(0);
    }

    let mut spec_path: Option<PathBuf> = None;
    let mut archive_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" if i + 1 < args.len() => {
                spec_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--archive" if i + 1 < args.len() => {
                archive_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                eprintln!("unknown or incomplete argument: {other}");
                print_usage();
                process::exit(2);
            }
        }
    }

    let (Some(spec_path), Some(archive_path), Some(out_path)) = (spec_path, archive_path, out_path)
    else {
        eprintln!("error: --spec, --archive, and --out are all required");
        print_usage();
        process::exit(2);
    };

    let spec_raw = match fs::read_to_string(&spec_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading spec {}: {e}", spec_path.display());
            process::exit(1);
        }
    };

    let spec = match AlphaSpec::from_json_str(&spec_raw) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("FAIL_CLOSED_SPEC_REJECTED: {e}");
            process::exit(3);
        }
    };

    let archive_raw = match fs::read_to_string(&archive_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading archive {}: {e}", archive_path.display());
            process::exit(1);
        }
    };

    let archive = match ArchiveDataset::from_json_str(&archive_raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ARCHIVE_PARSE_ERROR: {e}");
            process::exit(4);
        }
    };

    let scorecard = run_historical_replay(&spec, &archive);
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Err(e) = fs::create_dir_all(parent) {
                eprintln!("error creating output dir {}: {e}", parent.display());
                process::exit(1);
            }
        }
    }
    if let Err(e) = fs::write(&out_path, scorecard.to_pretty_json()) {
        eprintln!("error writing scorecard {}: {e}", out_path.display());
        process::exit(1);
    }
}
