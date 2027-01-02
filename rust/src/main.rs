// SPDX-License-Identifier: MPL-2.0

use std::path::PathBuf;

#[cfg(feature = "windows-native-deps-probe")]
mod native_dependency_probe;

use anyhow::Result;
use clap::{Parser, Subcommand};
use rustle_sync::arguments::{Direct, Hub, Migration, StorageProtection};
#[cfg(unix)]
use rustle_sync::daemon::{migrate_state, serve_with_storage_protection, Options};
use rustle_sync::startup_config::{print_config, SAMPLE_CONFIG};
#[cfg(unix)]
use rustle_sync::{cli, decrypt, hub};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Subcommand)]
enum Command {
    #[cfg(feature = "windows-native-deps-probe")]
    #[command(hide = true)]
    NativeDependencyProbe,
    /// Run a one-shot command against a peer.
    Cli(Direct),
    /// Host Tracker, relay, and configuration services.
    Hub(Hub),
    /// Import a stopped client's signed share state.
    Migrate(Migration),
    /// Run a synchronization peer and its local management API.
    Serve {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        storage: Option<PathBuf>,
        /// Choose local storage protection independently of management authentication.
        #[arg(long, value_enum, default_value = "auto")]
        storage_protection: StorageProtection,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long, visible_alias = "webui.listen")]
        http: Option<String>,
        #[arg(long, visible_alias = "link-domain")]
        link_url: Option<String>,
        #[arg(long)]
        interval: Option<f64>,
        /// Maximum concurrent outgoing peers per share (1-16; default: 10).
        #[arg(long)]
        max_parallel_peers: Option<usize>,
        /// Print a commented sample configuration JSONC file and exit.
        #[arg(long)]
        dump_sample_config: bool,
        /// Parse and validate --config (stripping JSONC comments), print standard JSON, and exit.
        #[arg(long)]
        print_config: bool,
        #[arg(long)]
        verbose: bool,
    },
    /// Restore plaintext from a stopped ciphertext replica.
    Decrypt {
        #[arg(long)]
        key_file: PathBuf,
        /// Hex Ed25519 signing public key (required for E-key split replicas).
        #[arg(long)]
        public_key_file: Option<PathBuf>,
        /// V1 daemon state directory, SQLite database, or replica .sync/Recovery directory.
        database: PathBuf,
        encrypted_folder: PathBuf,
        output: PathBuf,
    },
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn configure_allocator() {
    // Peer sessions run on short-lived threads; glibc's default arena cap
    // (8 * nproc) can otherwise retain many sparse per-thread arenas.
    if std::env::var_os("MALLOC_ARENA_MAX").is_none() {
        const M_ARENA_MAX: libc::c_int = -8;
        extern "C" {
            fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
        }
        // SAFETY: mallopt(M_ARENA_MAX, 2) is a standard glibc tuning call.
        unsafe {
            let _ = mallopt(M_ARENA_MAX, 2);
        }
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn configure_allocator() {}

fn main() -> Result<()> {
    configure_allocator();
    run(Cli::parse().command)
}

#[cfg(unix)]
fn run(command: Command) -> Result<()> {
    match command {
        #[cfg(feature = "windows-native-deps-probe")]
        Command::NativeDependencyProbe => native_dependency_probe::run(),
        Command::Cli(options) => cli::run(options),
        Command::Hub(options) => hub::serve(options),
        Command::Migrate(options) => {
            let dry_run = options.is_dry_run();
            let mut report = serde_json::to_value(migrate_state(options)?)?;
            report["dry_run"] = serde_json::Value::Bool(dry_run);
            println!("{report}");
            Ok(())
        }
        Command::Serve {
            config,
            storage,
            storage_protection,
            listen,
            http,
            link_url,
            interval,
            max_parallel_peers,
            dump_sample_config,
            print_config: should_print_config,
            verbose,
        } => {
            if dump_sample_config {
                print!("{SAMPLE_CONFIG}");
                Ok(())
            } else if should_print_config {
                let value = print_config(config.as_deref())?;
                println!("{value}");
                Ok(())
            } else {
                serve_with_storage_protection(
                    Options {
                        config,
                        storage,
                        listen,
                        http,
                        link_url,
                        interval,
                        max_parallel_peers,
                        verbose,
                    },
                    storage_protection,
                )
            }
        }
        Command::Decrypt {
            key_file,
            public_key_file,
            database,
            encrypted_folder,
            output,
        } => {
            let report = decrypt::offline_with_public_key(
                &key_file,
                public_key_file.as_deref(),
                &database,
                &encrypted_folder,
                &output,
            )?;
            println!(
                "Restored {} file(s), {} directory entries, and {} symbolic link(s).",
                report.files, report.directories, report.symlinks
            );
            if report.portable {
                println!(
                    "Portable F recovery cannot establish inventory completeness or freshness."
                );
            }
            if report.skipped_xattrs > 0 {
                println!("Skipped {} extended attribute(s).", report.skipped_xattrs);
            }
            Ok(())
        }
    }
}

#[cfg(not(unix))]
fn run(command: Command) -> Result<()> {
    match command {
        #[cfg(feature = "windows-native-deps-probe")]
        Command::NativeDependencyProbe => native_dependency_probe::run(),
        Command::Serve { dump_sample_config: true, .. } => {
            print!("{SAMPLE_CONFIG}");
            Ok(())
        }
        Command::Serve { config, print_config: true, .. } => {
            println!("{}", print_config(config.as_deref())?);
            Ok(())
        }
        _ => anyhow::bail!(
            "Native Windows sync operations are not supported yet; only help, version, and startup configuration inspection are available."
        ),
    }
}
