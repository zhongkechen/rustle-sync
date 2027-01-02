// SPDX-License-Identifier: MPL-2.0

//! Shared CLI argument definitions; parsing does not require a runtime backend.
#![cfg_attr(not(unix), allow(dead_code))]

use std::path::PathBuf;

use clap::{Args, Subcommand};

/// Requested local storage policy, independent of management authentication.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, clap::ValueEnum)]
pub enum StorageProtection {
    #[default]
    Auto,
    Plain,
    Encrypted,
}

/// Arguments for the direct peer CLI.
#[derive(Args)]
pub struct Direct {
    #[arg(long)]
    pub(crate) peer: String,
    #[arg(long)]
    pub(crate) key_file: PathBuf,
    #[arg(long)]
    pub(crate) peer_id_file: Option<PathBuf>,
    #[arg(long)]
    pub(crate) docker_network: Option<String>,
    #[command(subcommand)]
    pub(crate) command: Operation,
}

#[derive(Subcommand)]
pub(crate) enum Operation {
    /// List the peer's signed directory snapshot.
    List {
        #[arg(long)]
        all: bool,
    },
    /// Download the peer's live directory snapshot.
    Pull {
        output: PathBuf,
        #[arg(long)]
        delete: bool,
        #[arg(long)]
        cache: Option<PathBuf>,
    },
    /// Download one file, reusing verified pieces from previous attempts.
    Resume {
        name: String,
        output: PathBuf,
        cache: PathBuf,
        #[arg(long = "fallback-peer")]
        fallback: Vec<String>,
    },
    /// Publish a regular file, symlink, or directory.
    Publish {
        source: PathBuf,
        #[arg(long)]
        remote_path: Option<String>,
        #[arg(long)]
        replace: bool,
    },
    /// Send signed deletion records.
    Delete {
        path: String,
        #[arg(long)]
        recursive: bool,
    },
}

/// Options for a self-hosted Rustle Sync hub.
#[derive(Args)]
pub struct Hub {
    #[arg(long, default_value = "0.0.0.0:3000")]
    pub(crate) tracker: String,
    #[arg(long, default_value = "0.0.0.0:3001")]
    pub(crate) relay: String,
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub(crate) conf: String,
    #[arg(long)]
    pub(crate) dht: Option<String>,
    #[arg(long)]
    pub(crate) public_host: Option<String>,
    #[arg(long)]
    pub(crate) public_host6: Option<String>,
    #[arg(long, default_value_t = 3600)]
    pub(crate) refresh: u64,
    #[arg(long, default_value_t = 600.0)]
    pub(crate) peer_ttl: f64,
    #[arg(long)]
    pub(crate) no_tracker: bool,
    #[arg(long)]
    pub(crate) no_relay: bool,
    #[arg(long)]
    pub(crate) no_conf: bool,
    #[arg(long, default_value = "/link")]
    pub(crate) link_path: String,
    #[arg(long)]
    pub(crate) no_link: bool,
    #[arg(long)]
    pub(crate) verbose: bool,
}

/// Import a stopped client's supported standard shares into a separate state directory.
#[derive(Args)]
pub struct Migration {
    pub(crate) source: PathBuf,
    pub(crate) output: PathBuf,
    #[arg(long)]
    pub(crate) config: Option<PathBuf>,
    #[arg(long = "map", value_name = "OLD=NEW")]
    pub(crate) maps: Vec<String>,
    #[arg(long)]
    pub(crate) dry_run: bool,
}

impl Migration {
    /// Whether the migration only previews the import without publishing it.
    pub fn is_dry_run(&self) -> bool {
        self.dry_run
    }
}
