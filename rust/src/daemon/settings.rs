// SPDX-License-Identifier: MPL-2.0

use std::path::PathBuf;

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{Config, Node};

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Settings {
    pub(super) name: String,
    pub(super) download: u64,
    pub(super) upload: u64,
    pub(super) archive_days: u64,
    pub(super) directory: PathBuf,
    pub(super) file_directory: PathBuf,
    #[serde(default = "show_file_directory")]
    pub(super) show_file_directory: bool,
    pub(super) default_sync: u8,
    pub(super) job_ttl: u64,
    #[serde(default)]
    pub(super) schedule: Schedule,
}

fn show_file_directory() -> bool {
    true
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub(super) struct Schedule {
    pub(super) enabled: bool,
    pub(super) rules: Vec<Rule>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rule {
    day: u8,
    start: u8,
    end: u8,
    down_limit: i64,
    up_limit: i64,
}

impl Schedule {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(self.rules.len() <= 168, "too many weekly transfer rules");
        let mut hours = [[false; 24]; 7];
        for rule in &self.rules {
            ensure!(
                rule.day < 7
                    && rule.start < rule.end
                    && rule.end <= 24
                    && (-1..=i32::MAX as i64).contains(&rule.down_limit)
                    && (-1..=i32::MAX as i64).contains(&rule.up_limit),
                "invalid weekly transfer rule"
            );
            for hour in &mut hours[rule.day as usize][rule.start as usize..rule.end as usize] {
                ensure!(!*hour, "weekly transfer rules overlap");
                *hour = true;
            }
        }
        Ok(())
    }

    fn current(&self) -> Option<&Rule> {
        if !self.enabled || self.rules.is_empty() {
            return None;
        }
        let now: libc::time_t = crate::folder::now().try_into().ok()?;
        let mut local = std::mem::MaybeUninit::<libc::tm>::uninit();
        // localtime_r initializes the caller-owned structure on success.
        let local = unsafe { libc::localtime_r(&now, local.as_mut_ptr()).as_ref()? };
        let day = (local.tm_wday + 6) % 7;
        self.rules.iter().find(|rule| {
            i32::from(rule.day) == day
                && (i32::from(rule.start)..i32::from(rule.end)).contains(&local.tm_hour)
        })
    }
}

impl Settings {
    pub(super) fn startup(config: &Config) -> Result<Self> {
        let directory = config
            .folders_storage_path
            .clone()
            .unwrap_or(std::env::current_dir()?);
        Ok(Self {
            name: config.device_name.clone().unwrap_or_else(|| {
                std::env::var("HOSTNAME").unwrap_or_else(|_| "Rustle Sync".into())
            }),
            download: config.download_limit.unwrap_or_default(),
            upload: config.upload_limit.unwrap_or_default(),
            archive_days: config.sync_trash_ttl.unwrap_or(30),
            file_directory: config
                .files_default_path
                .clone()
                .unwrap_or_else(|| directory.clone()),
            show_file_directory: true,
            directory,
            default_sync: 0,
            job_ttl: config.share_file_ttl.unwrap_or(3 * 86400),
            schedule: Schedule::default(),
        })
    }

    pub(super) fn effective_rates(&self) -> (i64, i64) {
        self.schedule
            .current()
            .map_or((show_rate(self.download), show_rate(self.upload)), |rule| {
                (rule.down_limit, rule.up_limit)
            })
    }

    pub(super) fn apply_policy(&self, node: &Node, manual: bool) {
        let (download, upload) = self.effective_rates();
        node.rates.download.update(download);
        node.rates.upload.update(upload);
        node.paused.store(
            manual || download == 0 && upload == 0,
            std::sync::atomic::Ordering::Release,
        );
    }

    pub(super) fn view(&self, node: &Node) -> Value {
        let mut value = json!({
            "devicename": self.name, "dlrate": show_rate(self.download), "ulrate": show_rate(self.upload),
            "sync_trash_ttl": self.archive_days, "listeningport": node.peer_endpoint.port(),
            "webui_port": node.http_endpoint.port(), "webui_localhost": node.http_endpoint.ip().is_loopback(),
            "folders_storage_path": self.directory, "files_default_path": self.file_directory,
            "files_default_show_always": self.show_file_directory,
            "defaultsynclevel": self.default_sync, "share_file_ttl": self.job_ttl,
            "dht_port": node.dht_port,
            "dht_nodes_count": node.dht_size.load(std::sync::atomic::Ordering::Relaxed),
            "udp_port": node.utp.as_ref().and_then(|endpoint| endpoint.address().ok()).map_or(0, |address| address.port()),
            "tunnel_compress_stream": node.compression.enabled,
            "tunnel_compress_delay_size": node.compression.threshold,
            "tunnel_compress_delay_time": node.compression.delay_micros,
            "transfer_job_verify_downloaded_files": node.verify_job_downloads,
            "network_reloads": node.network_reloads.load(std::sync::atomic::Ordering::Relaxed),
            "dht_bootstrap_nodes": node.dht_bootstrap, "use_upnp": node.mapping_enabled,
        });
        if let Some(mapping) = node.mapping.lock().unwrap().as_ref() {
            value["external_ip"] = json!(mapping.ip);
            value["external_port"] = json!(mapping.port);
            value["nat_protocol"] = json!(mapping.protocol());
        } else if node.external_port != 0 {
            value["external_port"] = json!(node.external_port);
        }
        value
    }

    pub(super) fn update(&mut self, node: &Node, input: &Value) -> Result<()> {
        for (name, value) in input
            .as_object()
            .context("settings must be a JSON object")?
        {
            match name.as_str() {
                "devicename" => {
                    let name = value.as_str().context("invalid device name")?.trim();
                    ensure!(
                        !name.is_empty() && name.chars().count() <= 255,
                        "invalid device name"
                    );
                    self.name = name.to_owned();
                }
                "dlrate" => self.download = rate(value)?,
                "ulrate" => self.upload = rate(value)?,
                "sync_trash_ttl" => {
                    self.archive_days = value
                        .as_u64()
                        .filter(|&days| days < (1 << 31))
                        .context("invalid archive retention")?;
                }
                "folders_storage_path" | "files_default_path" => {
                    let path =
                        PathBuf::from(value.as_str().context("folder path must be a string")?)
                            .canonicalize()?;
                    ensure!(
                        path.is_dir() && path.starts_with(&node.directory),
                        "directory is outside the configured root"
                    );
                    if name == "folders_storage_path" {
                        self.directory = path;
                    } else {
                        self.file_directory = path;
                    }
                }
                "files_default_show_always" => {
                    self.show_file_directory =
                        value.as_bool().context("show_always must be a boolean")?;
                }
                "defaultsynclevel" => {
                    self.default_sync = value
                        .as_u64()
                        .filter(|mode| *mode <= 2)
                        .context("invalid default sync level")?
                        as u8;
                }
                "share_file_ttl" => {
                    self.job_ttl = value
                        .as_u64()
                        .filter(|&ttl| ttl <= super::jobs::MAX_TTL)
                        .context("invalid transfer lifetime")?;
                }
                _ => {}
            }
        }
        Ok(())
    }
}

fn rate(value: &Value) -> Result<u64> {
    match value.as_i64() {
        Some(-1 | 0) => Ok(0),
        Some(value) if (1..=i32::MAX as i64).contains(&value) => Ok(value as u64),
        _ => bail!("invalid bandwidth limit"),
    }
}

fn show_rate(value: u64) -> i64 {
    if value == 0 {
        -1
    } else {
        value.min(i64::MAX as u64) as i64
    }
}
