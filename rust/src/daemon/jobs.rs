// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{atomic::Ordering, Arc};

use crate::management_http::Method;
use anyhow::{bail, ensure, Context, Result};
use rustix::fs::{renameat_with, RenameFlags, CWD};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::form_urlencoded;

use crate::crypto::{random, read_path, ShareKey};
use crate::folder::{
    display_path, now, open_share_file, read_marker_file, stamp, visible_name, Folder,
    OpenDirectory, Preferences, Stamp,
};
use crate::links;
use crate::transfer::{content_hash, make_info};

use super::{file_views, KnownHost, Node, NotFound, Registered, Registration, RequestError};

const DRAFT: u8 = 1;
const WORKING: u8 = 3;
const SEEDING: u8 = 7;
const FINISHED: u8 = 10;
const EXPIRED: u8 = 11;
const ERROR: u8 = 12;
pub(super) const MAX_TTL: u64 = 365 * 86400;

#[derive(Clone, Serialize, Deserialize)]
struct StoredSource {
    src_path: PathBuf,
    tree_path: String,
    is_dir: bool,
    size: u64,
    files: Vec<StoredSourceFile>,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredSourceFile {
    path: PathBuf,
    tree_path: String,
    size: u64,
    mtime_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ino: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Job {
    id: String,
    key: String,
    name: String,
    master: bool,
    state: u8,
    from: Vec<PathBuf>,
    destination: PathBuf,
    ttl: u64,
    expiration: i64,
    size: u64,
    files: usize,
    hosts: Vec<String>,
    advertised: Vec<String>,
    prefs: Preferences,
    link: String,
    created: i64,
    finished: i64,
    error: String,
    delivered: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    stored_sources: Vec<StoredSource>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tree_hash: String,
}

impl Job {
    fn view(&self) -> Value {
        json!({
            "id": self.id, "name": self.name, "master": self.master,
            "type": if self.master {4} else {5}, "state": self.state, "state_version": 13,
            "path": self.destination, "ttl": self.ttl, "expiration": self.expiration,
            "expired": self.expired(), "created_at": self.created, "finish_time": self.finished,
            "size": self.size, "downloaded": if self.state == FINISHED {self.size} else {0},
            "files_count": self.files, "progress": if matches!(self.state, FINISHED | SEEDING) {100} else {0},
            "link": self.link, "known_hosts": self.hosts, "usehosts": self.prefs.usehosts,
            "searchlan": self.prefs.searchlan, "searchdht": self.prefs.searchdht,
            "usetracker": self.prefs.usetracker, "relay": self.prefs.relay,
            "peers_online": 0, "delivered_files": self.delivered, "error": self.error,
        })
    }

    fn expired(&self) -> bool {
        self.state == EXPIRED || self.expiration > 0 && now() > self.expiration
    }

    pub(super) fn identifier(&self) -> Result<String> {
        Ok(hex::encode(ShareKey::parse(&self.key)?.share))
    }

    pub(super) fn disk_key(&self) -> &str {
        &self.key
    }

    pub(super) fn active_on_disk(&self) -> bool {
        matches!(self.state, WORKING | SEEDING)
    }

    pub(super) fn disk_stage(&self, storage: &Path) -> PathBuf {
        storage
            .join(".TransferJobs")
            .join(&self.id)
            .join(if self.master { "staging" } else { "recv" })
    }

    pub(super) fn from_disk_state(storage: &Path, id: &str, raw: &Value) -> Result<Self> {
        ensure!(
            super::sqlite_store::valid_folder_id(id) && id.len() <= 120,
            "invalid transfer job identifier"
        );
        ensure!(
            raw["id"].as_str() == Some(id),
            "stored transfer job ID mismatch"
        );
        let mut job = Self::new(&Preferences::default());
        job.id = id.to_owned();
        job.master = raw["master"]
            .as_bool()
            .context("missing transfer job direction")?;
        ensure!(
            raw["job_type"].as_u64() == Some(if job.master { 4 } else { 5 }),
            "unsupported transfer job type"
        );
        job.state = raw["state"]
            .as_u64()
            .context("missing transfer state")?
            .try_into()?;
        ensure!(
            matches!(
                (job.master, job.state),
                (true, DRAFT | SEEDING | EXPIRED | ERROR)
                    | (false, WORKING | FINISHED | EXPIRED | ERROR)
            ),
            "unsupported transfer job state"
        );
        let raw_key = raw["key"].as_str().context("missing transfer share key")?;
        job.key = ShareKey::parse(raw_key)?.text;
        ensure!(job.key == raw_key, "noncanonical transfer share key");
        ensure!(
            raw["staging_path"]
                .as_str()
                .is_some_and(|path| { job.disk_stage(storage).as_os_str() == OsStr::new(path) }),
            "unexpected transfer staging directory"
        );
        job.name = raw["name"]
            .as_str()
            .context("missing transfer job name")?
            .to_owned();
        job.destination = raw["dest_path"]
            .as_str()
            .context("missing transfer destination")?
            .into();
        ensure!(
            job.master || job.destination.is_absolute(),
            "invalid transfer destination"
        );
        job.created = raw["created_at"]
            .as_i64()
            .context("missing transfer creation timestamp")?;
        // Defaults apply only to absent fields. Invalid expiry must never become unlimited.
        for field in ["finish_time", "expiration"] {
            ensure!(
                raw.get(field).is_none_or(Value::is_i64),
                "invalid transfer {field}"
            );
        }
        for field in ["ttl", "total_size", "total_files"] {
            ensure!(
                raw.get(field).is_none_or(Value::is_u64),
                "invalid transfer {field}"
            );
        }
        for field in ["usehosts", "searchlan", "searchdht", "usetracker", "relay"] {
            ensure!(
                raw.get(field).is_none_or(Value::is_boolean),
                "invalid transfer {field}"
            );
        }
        for field in ["tree_hash", "link", "error"] {
            ensure!(
                raw.get(field).is_none_or(Value::is_string),
                "invalid transfer {field}"
            );
        }
        job.finished = raw["finish_time"].as_i64().unwrap_or_default();
        job.expiration = raw["expiration"].as_i64().unwrap_or_default();
        job.ttl = raw["ttl"].as_u64().unwrap_or(3 * 86400);
        ensure!(
            !job.master || job.ttl <= MAX_TTL,
            "invalid transfer lifetime"
        );
        job.size = raw["total_size"].as_u64().unwrap_or_default();
        job.files = raw["total_files"].as_u64().unwrap_or_default().try_into()?;
        job.link = raw["link"].as_str().unwrap_or_default().to_owned();
        job.error = raw["error"].as_str().unwrap_or_default().to_owned();
        job.tree_hash = raw["tree_hash"].as_str().unwrap_or_default().to_owned();
        ensure!(
            raw.get("hosts").is_none_or(Value::is_array),
            "invalid transfer hosts"
        );
        job.hosts = raw
            .get("hosts")
            .map(host_list)
            .transpose()?
            .unwrap_or_default();
        job.advertised = if job.link.is_empty() {
            Vec::new()
        } else {
            Invitation::parse(&job.link)?.hosts
        };
        job.prefs.usehosts = raw["usehosts"].as_bool().unwrap_or(true);
        job.prefs.searchlan = raw["searchlan"].as_bool().unwrap_or(true);
        job.prefs.searchdht = raw["searchdht"].as_bool().unwrap_or(false);
        job.prefs.usetracker = raw["usetracker"].as_bool().unwrap_or(false);
        job.prefs.relay = raw["relay"].as_bool().unwrap_or(false);
        job.stored_sources = raw
            .get("sources")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default();
        job.from = job
            .stored_sources
            .iter()
            .map(|entry| entry.src_path.clone())
            .collect();
        if let Some(files) = raw.get("delivered_files") {
            for entry in files.as_array().context("invalid delivered files")? {
                ensure!(
                    entry["tree_path"].is_string()
                        && entry["dest_path"].is_string()
                        && entry["size"].is_u64(),
                    "invalid delivered file"
                );
                job.delivered.push(json!({"name":entry["tree_path"], "path":entry["dest_path"], "size":entry["size"]}));
            }
        }
        for (items, field) in [("sources", "src_path"), ("delivered_files", "dest_path")] {
            let mut paths = BTreeSet::new();
            for item in raw[items].as_array().into_iter().flatten() {
                ensure!(
                    paths.insert(item[field].as_str().context("invalid transfer path")?),
                    "duplicate transfer path"
                );
                let mut files = BTreeSet::new();
                if items == "sources" {
                    for file in item["files"].as_array().into_iter().flatten() {
                        ensure!(
                            files.insert(
                                file["path"]
                                    .as_str()
                                    .context("invalid transfer file path")?
                            ),
                            "duplicate transfer file path"
                        );
                    }
                }
            }
        }
        Ok(job)
    }

    pub(super) fn to_disk_state(&self, storage: &Path) -> Result<Value> {
        let sources = if self.state == DRAFT {
            self.from
                .iter()
                .map(|path| -> Result<_> {
                    let file = fs::symlink_metadata(path).ok();
                    Ok(StoredSource {
                        src_path: path.clone(),
                        tree_path: path
                            .file_name()
                            .and_then(OsStr::to_str)
                            .context("transfer source name is not UTF-8")?
                            .to_owned(),
                        is_dir: file.as_ref().is_some_and(|m| m.is_dir()),
                        size: file.filter(|m| m.is_file()).map_or(0, |m| m.len()),
                        files: Vec::new(),
                    })
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            self.stored_sources.clone()
        };
        let delivered = self.delivered.iter().map(|file|
            json!({"tree_path": file["name"], "dest_path": file["path"], "size": file["size"]})
        ).collect::<Vec<_>>();
        Ok(json!({
            "id": self.id, "master": self.master, "job_type": if self.master { 4 } else { 5 },
            "state": self.state, "name": self.name, "key": self.key,
            "dest_path": self.destination, "staging_path": self.disk_stage(storage), "created_at": self.created,
            "ttl": self.ttl, "expiration": self.expiration, "finish_time": self.finished,
            "total_size": self.size, "total_files": self.files, "tree_hash": self.tree_hash,
            "sources": sources, "delivered_files": delivered, "hosts": self.hosts,
            "usehosts": self.prefs.usehosts, "searchlan": self.prefs.searchlan, "searchdht": self.prefs.searchdht,
            "usetracker": self.prefs.usetracker, "relay": self.prefs.relay, "link": self.link, "error": self.error,
        }))
    }

    fn set_ttl(&mut self, ttl: u64) -> Result<()> {
        ensure!(ttl <= MAX_TTL, "invalid file transfer lifetime");
        self.ttl = ttl;
        self.expiration = if ttl == 0 { 0 } else { now() + ttl as i64 };
        Ok(())
    }

    fn link(
        &self,
        base: Option<&url::Url>,
        name: Option<&str>,
        hosts: &[String],
    ) -> Result<String> {
        let key = ShareKey::parse(&self.key)?.read_key();
        let size = self.size.to_string();
        let expiration = self.expiration.to_string();
        let count = self.files.to_string();
        let hosts = hosts.join(",");
        let mut fields = vec![
            ("f", name.unwrap_or(&self.name)),
            ("s", &key),
            ("t", "4"),
            ("i", &self.id),
            ("fc", &count),
            ("sz", &size),
        ];
        if self.expiration > 0 {
            fields.push(("e", expiration.as_str()));
        }
        if !hosts.is_empty() {
            fields.push(("h", hosts.as_str()));
        }
        if let Some(url) = base {
            links::create(url, "job", &fields)
        } else {
            let fragment = form_urlencoded::Serializer::new(String::new())
                .extend_pairs(fields)
                .finish();
            ensure!(fragment.len() <= 8180, "transfer link exceeds size limit");
            Ok(format!("rslsync://{fragment}"))
        }
    }

    fn new(preferences: &Preferences) -> Self {
        Self {
            id: hex::encode(random::<16>()),
            key: String::new(),
            name: String::new(),
            master: false,
            state: DRAFT,
            from: Vec::new(),
            destination: PathBuf::new(),
            ttl: 0,
            expiration: 0,
            size: 0,
            files: 0,
            hosts: Vec::new(),
            advertised: Vec::new(),
            prefs: Preferences {
                deletetotrash: false,
                overwrite: true,
                ..preferences.clone()
            },
            link: String::new(),
            created: now(),
            finished: 0,
            error: String::new(),
            delivered: Vec::new(),
            stored_sources: Vec::new(),
            tree_hash: String::new(),
        }
    }
}

struct Invitation {
    key: ShareKey,
    name: String,
    id: String,
    size: u64,
    files: usize,
    expiration: i64,
    hosts: Vec<String>,
}

impl Invitation {
    fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        ensure!(
            !value.is_empty() && value.len() <= 8192,
            "invalid file transfer link length"
        );
        let query = if let Some(rest) = value
            .strip_prefix("rslsync://")
            .or_else(|| value.strip_prefix("btsync://"))
        {
            rest.split_once('#')
                .or_else(|| rest.split_once('?'))
                .map_or(rest.trim_start_matches('/'), |(_, fragment)| fragment)
        } else if value.starts_with("http://") || value.starts_with("https://") {
            value
                .split_once('#')
                .or_else(|| value.split_once('?'))
                .context("missing file transfer fields")?
                .1
        } else {
            value.trim_start_matches(['#', '?'])
        };
        ensure!(query.split('&').count() <= 64, "too many transfer fields");
        let mut fields = std::collections::BTreeMap::new();
        for (name, value) in form_urlencoded::parse(query.as_bytes()).take(65) {
            ensure!(
                fields.insert(name, value).is_none(),
                "duplicate file transfer field"
            );
        }
        ensure!(
            fields.len() <= 64 && fields.get("r").is_none_or(|kind| kind == "job"),
            "invalid file transfer link"
        );
        let key = ShareKey::parse(fields.get("s").context("missing file transfer key")?)?;
        ensure!(
            !matches!(key.kind, b'F' | b'M'),
            "this key cannot receive files"
        );
        let number = |field: &str| -> Result<u64> {
            Ok(fields
                .get(field)
                .filter(|value| !value.is_empty())
                .map(|value| -> Result<u64> {
                    ensure!(
                        value.bytes().all(|b| b.is_ascii_digit()),
                        "invalid transfer field {field}"
                    );
                    Ok(value.parse::<i64>()? as u64)
                })
                .transpose()?
                .unwrap_or_default())
        };
        number("t")?;
        if let Some(hosts) = fields.get("h") {
            for host in hosts.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                ensure!(
                    host.rsplit_once(':')
                        .is_some_and(|(_, port)| port.bytes().all(|c| c.is_ascii_digit())),
                    "invalid transfer port"
                );
            }
        }
        Ok(Self {
            key,
            name: fields
                .get("f")
                .filter(|name| !name.is_empty())
                .map_or("Shared Files".into(), |name| name.to_string()),
            id: fields.get("i").map_or(String::new(), |id| id.to_string()),
            size: number("sz")?,
            files: usize::try_from(number("fc")?)?,
            expiration: i64::try_from(number("e")?)?,
            hosts: links::valid_hosts(
                fields
                    .get("h")
                    .into_iter()
                    .flat_map(|hosts| hosts.split(','))
                    .map(str::to_owned),
            )?,
        })
    }

    fn view(&self) -> Value {
        json!({"secret": self.key.text, "name": self.name, "type": 4, "key_type": char::from(self.key.kind).to_string(),
            "job_id": self.id, "size": self.size, "expiration": self.expiration,
            "expired": self.expiration > 0 && now() > self.expiration, "files_count": self.files, "hosts": self.hosts})
    }
}

impl Node {
    fn job_stage(&self, job: &Job) -> PathBuf {
        job.disk_stage(&self.storage)
    }

    fn open_job(&self, job: &Job) -> Result<(String, Registration, Arc<Folder>)> {
        let key = ShareKey::parse(&job.key)?;
        let id = hex::encode(&key.share);
        let path = self.job_stage(job);
        fs::create_dir_all(&path)?;
        let entry = Registration {
            native_pending: false,
            native_link: None,
            local_id: Some(format!("__job_{}", job.id)),
            path,
            secret: job.key.clone(),
            name: job.name.clone(),
            disconnected: false,
            prefs: job.prefs.clone(),
            job: Some(job.id.clone()),
            master: false,
            hosts: job
                .hosts
                .iter()
                .map(|host| KnownHost::parse(host))
                .collect::<Result<_>>()?,
        };
        let folder = Arc::new(super::open_registration(
            &self.storage,
            &entry,
            key,
            self.peer,
            false,
            job.prefs.clone(),
            0,
        )?);
        Ok((id, entry, folder))
    }

    fn register_job(&self, job: &Job) -> Result<Arc<Folder>> {
        let (id, entry, folder) = self.open_job(job)?;
        let mut registered = self.registered.lock().unwrap();
        ensure!(
            !registered.persisted.folders.contains_key(&id),
            "a matching service share is already registered"
        );
        let mut next = registered.persisted.clone();
        next.folders.insert(id.clone(), entry);
        next.jobs.insert(job.id.clone(), job.clone());
        self.persist(&next)?;
        registered.persisted = next;
        registered.folders.insert(id, Arc::clone(&folder));
        Ok(folder)
    }

    fn commit_job(&self, job: &mut Job, hosts: Vec<String>) -> Result<()> {
        ensure!(
            job.master && job.state == DRAFT && !job.from.is_empty(),
            "job is not ready to send"
        );
        let stage = self.job_stage(job);
        let parent = stage.parent().context("invalid staging path")?;
        fs::create_dir_all(parent)?;
        let scratch = tempfile::Builder::new()
            .prefix(".rustle-seed-")
            .tempdir_in(parent)?;
        let mut seen = BTreeSet::new();
        for path in &job.from {
            let name = path.file_name().context("source path has no name")?;
            ensure!(
                visible_name(name.as_bytes()),
                "source name is not eligible for transfer"
            );
            let top_name = unique_name(&mut seen, name);
            ensure!(
                visible_name(top_name.as_bytes()),
                "source name is not eligible for transfer"
            );
            let target = scratch.path().join(&top_name);
            let mut files = Vec::new();
            stage_path(path, &target, scratch.path(), &mut files)?;
            {
                let tree_path = top_name
                    .to_str()
                    .context("transfer source name is not UTF-8")?
                    .to_owned();
                let size = files.iter().map(|file| file.size).sum();
                job.stored_sources.push(StoredSource {
                    src_path: path.clone(),
                    tree_path,
                    is_dir: path.is_dir(),
                    size,
                    files,
                });
            }
        }
        {
            let mut hash = Sha256::new();
            for source in &mut job.stored_sources {
                source.files.sort_by(|a, b| {
                    let split = |file: &str| {
                        file.rsplit_once('/')
                            .map(|(parent, _)| parent.to_owned())
                            .unwrap_or_default()
                    };
                    (split(&a.tree_path), &a.tree_path).cmp(&(split(&b.tree_path), &b.tree_path))
                });
                for file in &source.files {
                    hash.update(format!(
                        "F:{}:{}:{}\n",
                        file.tree_path, file.size, file.mtime_ns
                    ));
                }
            }
            job.tree_hash = data_encoding::BASE32_NOPAD.encode(&hash.finalize()[..20]);
        }
        job.files = job
            .stored_sources
            .iter()
            .map(|source| source.files.len())
            .sum();
        ensure!(job.files > 0, "transfer has no regular files");
        job.size = job
            .stored_sources
            .iter()
            .flat_map(|source| &source.files)
            .try_fold(0_u64, |total, source| {
                total
                    .checked_add(source.size)
                    .context("transfer size overflow")
            })?;
        job.state = SEEDING;
        job.set_ttl(job.ttl)?;
        job.advertised = hosts;
        job.link = job.link(self.link_url.as_ref(), None, &job.advertised)?;
        let folder = promote_job_stage(scratch.path(), &stage, || self.register_job(job))?;
        // The job is durable now. A later scan can retry an indexing error;
        // it must not be reported as a failed or rollback-worthy commit.
        self.log(folder.scan());
        self.wake_sync();
        Ok(())
    }

    fn accessible_job_path(&self, path: &Path, create: bool) -> Result<PathBuf> {
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()?.join(path)
        };
        let root = if create && !absolute.exists() {
            let (mut current, mut missing) = (absolute.as_path(), Vec::new());
            while !current.exists() {
                missing.push(current.file_name().context("invalid destination path")?);
                current = current.parent().context("invalid destination path")?;
            }
            let mut part = current.canonicalize()?;
            for name in missing.into_iter().rev() {
                part.push(name);
            }
            part
        } else {
            absolute.canonicalize()?
        };
        ensure!(
            root.starts_with(&self.directory)
                && !root.starts_with(&self.storage)
                && !self.storage.starts_with(&root),
            "job path is outside the configured root or overlaps daemon storage"
        );
        if create {
            fs::create_dir_all(&root)?;
        }
        Ok(root)
    }

    pub(super) fn jobs(&self, method: &Method, route: &[&str], body: Value) -> Result<Value> {
        // Serialise job mutations without holding the shared registration lock
        // while copying, hashing or delivering potentially large files.
        let _operation = (*method != Method::Get && !matches!(route, ["parse"] | [_, "link"]))
            .then(|| self.job_operations.lock().unwrap());
        let mut registered = self.registered.lock().unwrap();
        let configuration = registered
            .persisted
            .settings
            .as_ref()
            .expect("settings initialized");
        match (method, route) {
            (Method::Get, []) => {
                return Ok(
                    json!({"jobs": registered.persisted.jobs.values().map(Job::view).collect::<Vec<_>>(),
                "path": configuration.file_directory, "show_always": configuration.show_file_directory,
                "share_file_ttl": configuration.job_ttl}),
                )
            }
            (Method::Post, ["parse"]) => {
                let mut invitation =
                    Invitation::parse(body["link"].as_str().context("missing job link")?)?.view();
                invitation["default_path"] = json!(configuration.file_directory);
                invitation["show_always"] = json!(configuration.show_file_directory);
                return Ok(invitation);
            }
            (Method::Post, ["send"]) => {
                let mut job = Job::new(&self.folder_defaults);
                job.master = true;
                let version = body
                    .get("version")
                    .map(|value| value.as_u64().context("invalid share version"))
                    .transpose()?
                    .unwrap_or(4);
                job.key = ShareKey::generate(Some(u8::try_from(version)?), None)?.text;
                job.name = body["name"].as_str().unwrap_or_default().to_owned();
                job.prefs = job.prefs.update(&body)?;
                job.set_ttl(body["ttl"].as_u64().unwrap_or(configuration.job_ttl))?;
                job.hosts = request_hosts(&body, false)?;
                job.from = self.job_paths(&body)?;
                if job.name.is_empty() {
                    job.name = job
                        .from
                        .first()
                        .and_then(|path| path.file_name())
                        .map_or(String::new(), |name| name.to_string_lossy().into_owned());
                }
                if !job.from.is_empty() && body["commit"].as_bool().unwrap_or(true) {
                    let hosts = body
                        .get("advertise_hosts")
                        .map(host_list)
                        .transpose()?
                        .unwrap_or_else(|| job.hosts.clone());
                    drop(registered);
                    self.commit_job(&mut job, hosts)?;
                } else {
                    self.save_job(&mut registered, job.clone())?;
                }
                return Ok(job.view());
            }
            (Method::Post, ["receive"]) => {
                let link = body["link"].as_str().context("missing job link")?;
                let invitation = Invitation::parse(link)?;
                if invitation.expiration != 0 && invitation.expiration < now() {
                    return Err(RequestError(410, "Transfer link has expired").into());
                }
                if invitation.files == 0 {
                    return Err(RequestError(
                        400,
                        "Transfer link must include a positive file count ('fc')",
                    )
                    .into());
                }
                let mut job = Job::new(&self.folder_defaults);
                job.state = WORKING;
                job.key = invitation.key.read_key();
                job.name = invitation.name;
                job.destination = self.accessible_job_path(
                    body["path"]
                        .as_str()
                        .map(Path::new)
                        .unwrap_or(&configuration.file_directory),
                    true,
                )?;
                job.expiration = invitation.expiration;
                job.ttl = invitation.expiration.saturating_sub(now()).max(0) as u64;
                job.size = invitation.size;
                job.files = invitation.files;
                job.hosts = links::valid_hosts(
                    invitation
                        .hosts
                        .into_iter()
                        .chain(request_hosts(&body, false)?),
                )?;
                job.link = link.to_owned();
                job.prefs = job.prefs.update(&body)?;
                drop(registered);
                self.register_job(&job)?;
                self.wake_sync();
                return Ok(job.view());
            }
            _ => {}
        }
        let (id, action) = route.split_first().ok_or(NotFound)?;
        let mut job = registered
            .persisted
            .jobs
            .get(*id)
            .cloned()
            .ok_or(NotFound)?;
        match (method, action) {
            (Method::Get, []) => return Ok(job.view()),
            (Method::Delete, []) => {
                self.detach_job(&mut registered, &job, true)?;
                drop(registered);
                self.cleanup_job_stage(&job);
                return Ok(json!({}));
            }
            (Method::Post, ["paths"]) => {
                ensure!(job.master && job.state == DRAFT, "job is already committed");
                for path in self.job_paths(&body)? {
                    if !job.from.contains(&path) {
                        job.from.push(path);
                    }
                }
                if job.name.is_empty() {
                    job.name = job
                        .from
                        .first()
                        .and_then(|path| path.file_name())
                        .map_or(String::new(), |name| name.to_string_lossy().into_owned());
                }
                self.save_job(&mut registered, job.clone())?;
                return Ok(json!({"id": job.id, "result": true, "files_count": job.from.len()}));
            }
            (Method::Post, ["commit"]) => {
                if job.state == DRAFT {
                    let hosts = body
                        .get("advertise_hosts")
                        .or(body.get("hosts"))
                        .map(host_list)
                        .transpose()?
                        .unwrap_or_else(|| job.hosts.clone());
                    drop(registered);
                    self.commit_job(&mut job, hosts)?;
                }
                return Ok(job.view());
            }
            (Method::Patch | Method::Put, ["ttl"]) => {
                ensure!(job.master, "only the sender can set job lifetime");
                job.set_ttl(body["ttl"].as_u64().context("invalid transfer lifetime")?)?;
                if job.state == SEEDING {
                    job.link = job.link(self.link_url.as_ref(), None, &job.advertised)?;
                }
            }
            (Method::Get | Method::Post, ["link"]) => {
                ensure!(
                    job.master && job.state == SEEDING,
                    "job link is unavailable"
                );
                let hosts = body
                    .get("advertise_hosts")
                    .or(body.get("hosts"))
                    .map(host_list)
                    .transpose()?
                    .unwrap_or_else(|| job.advertised.clone());
                let name = body["name"].as_str();
                return Ok(json!({"id": job.id, "name": name.unwrap_or(&job.name),
                    "link": job.link(self.link_url.as_ref(), name, &hosts)?}));
            }
            (Method::Get, ["prefs"]) => return Ok(serde_json::to_value(&job.prefs)?),
            (Method::Patch | Method::Put, ["prefs"]) => {
                job.prefs = job.prefs.update(&body)?;
                let result = serde_json::to_value(&job.prefs)?;
                self.save_job(&mut registered, job)?;
                return Ok(result);
            }
            (Method::Get, ["files"]) => {
                let mut files = job.delivered;
                if let Some(folder) = registered
                    .folders
                    .get(&hex::encode(ShareKey::parse(&job.key)?.share))
                {
                    files = file_views(folder)?
                        .into_iter()
                        .filter(|row| row["type"] == 1)
                        .collect();
                }
                return Ok(json!({"files": files}));
            }
            (Method::Get | Method::Patch | Method::Put, ["knownhosts"]) => {
                if method != &Method::Get {
                    job.hosts = request_hosts(&body, false)?;
                    self.save_job(&mut registered, job.clone())?;
                }
                let hosts = job
                    .hosts
                    .iter()
                    .map(|host| Ok(KnownHost::parse(host)?.view()))
                    .collect::<Result<Vec<_>>>()?;
                return Ok(json!({"knownhosts": hosts}));
            }
            _ => return Err(NotFound.into()),
        }
        self.save_job(&mut registered, job.clone())?;
        Ok(job.view())
    }

    fn job_paths(&self, body: &Value) -> Result<Vec<PathBuf>> {
        let Some(paths) = body.get("paths").or(body.get("path")) else {
            return Ok(Vec::new());
        };
        let paths: Vec<PathBuf> = if let Some(path) = paths.as_str() {
            vec![PathBuf::from(path)]
        } else {
            serde_json::from_value(paths.clone())?
        };
        paths
            .iter()
            .map(|path| self.accessible_job_path(path, false))
            .collect()
    }

    fn save_job(&self, registered: &mut Registered, job: Job) -> Result<()> {
        let mut next = registered.persisted.clone();
        let share = job.identifier()?;
        if let Some(details) = next
            .folders
            .get_mut(&share)
            .filter(|details| details.job.as_ref() == Some(&job.id))
        {
            details.prefs = job.prefs.clone();
            details.hosts = job
                .hosts
                .iter()
                .map(|host| KnownHost::parse(host))
                .collect::<Result<_>>()?;
        }
        next.jobs.insert(job.id.clone(), job.clone());
        self.persist(&next)?;
        registered.persisted = next;
        if let Some(folder) = registered.folders.get(&share) {
            folder.set_preferences(job.prefs);
        }
        Ok(())
    }

    fn detach_job(&self, registered: &mut Registered, job: &Job, remove: bool) -> Result<()> {
        let share = job.identifier()?;
        let mut next = registered.persisted.clone();
        let mounted = next
            .folders
            .get(&share)
            .is_some_and(|folder| folder.job.as_ref() == Some(&job.id));
        if mounted {
            next.folders.remove(&share);
        }
        if remove {
            next.jobs.remove(&job.id);
        } else {
            next.jobs.insert(job.id.clone(), job.clone());
        }
        self.persist(&next)?;
        registered.persisted = next;
        if mounted {
            if let Some(folder) = registered.folders.remove(&share) {
                folder.active.store(false, Ordering::Release);
            }
        }
        Ok(())
    }

    fn cleanup_job_stage(&self, job: &Job) {
        if let Some(directory) = self.job_stage(job).parent() {
            let _ = fs::remove_dir_all(directory);
        }
    }

    pub(super) fn check_jobs(&self) -> Result<()> {
        let ids: Vec<_> = self
            .registered
            .lock()
            .unwrap()
            .persisted
            .jobs
            .values()
            .filter(|job| matches!(job.state, WORKING | SEEDING))
            .map(|job| job.id.clone())
            .collect();
        for id in ids {
            let Ok(_operation) = self.job_operations.try_lock() else {
                // A job mutation is already in progress. Leave the scheduler
                // free to service unrelated shares until the next sweep.
                break;
            };
            let (mut job, folder) = {
                let registered = self.registered.lock().unwrap();
                let Some(job) = registered.persisted.jobs.get(&id).cloned() else {
                    continue;
                };
                if !matches!(job.state, WORKING | SEEDING) {
                    continue;
                }
                let folder = registered.folders.get(&job.identifier()?).cloned();
                (job, folder)
            };
            if job.expired()
                || job.master
                    && job
                        .stored_sources
                        .iter()
                        .flat_map(|source| &source.files)
                        .any(|source| {
                            fs::symlink_metadata(&source.path)
                                .ok()
                                .filter(|m| m.is_file())
                                .is_none_or(|m| {
                                    m.len() != source.size
                                        || m.mtime()
                                            .saturating_mul(1_000_000_000)
                                            .saturating_add(m.mtime_nsec())
                                            != source.mtime_ns
                                        || source.ino.is_some_and(|ino| ino != m.ino())
                                })
                        })
            {
                job.state = EXPIRED;
                job.error = "Transfer expired or a source file changed".to_owned();
                self.detach_job(&mut self.registered.lock().unwrap(), &job, false)?;
                self.cleanup_job_stage(&job);
                continue;
            }
            if job.master {
                continue;
            }
            let Some(folder) = folder else {
                continue;
            };
            if job.files == 0 {
                // Preserve legacy staging, but an undeclared file count can
                // never establish completeness. A new, complete link is needed.
                job.state = ERROR;
                job.error = "Transfer link must include a positive file count ('fc')".to_owned();
                self.detach_job(&mut self.registered.lock().unwrap(), &job, false)?;
                continue;
            }
            let tree = folder.tree()?;
            let root = tree.root().to_vec();
            let declared_size = (job.size > 0).then_some(job.size);
            let mut files = Vec::new();
            let mut complete = true;
            let mut size = 0_u64;
            for (wire, entry) in &tree.entries {
                let logical = folder.key.logical(entry.field("main")?)?;
                if logical.num("state")? != 1 || logical.num("type")? != 1 {
                    continue;
                }
                if !folder.materialized(wire, entry.data("sig")?)? {
                    complete = false;
                    break;
                }
                let path = read_path(logical.field("path")?)?;
                let file_size: u64 = logical.number_or("size", 0)?.try_into()?;
                let expected = logical
                    .get("hash")
                    .map(crate::bencode::Value::bytes)
                    .transpose()?;
                let file = open_share_file(&folder.root, &path)?;
                let observed = stamp(&file.metadata()?);
                if observed.size != file_size {
                    complete = false;
                    break;
                }
                if let Some(expected) = expected.filter(|_| {
                    self.verify_job_downloads && !folder.key.encrypted() && file_size > 0
                }) {
                    let info = make_info(&file, observed, &folder.key)?;
                    if content_hash(&info, &folder.key)? != expected {
                        complete = false;
                        break;
                    }
                }
                size = size
                    .checked_add(file_size)
                    .context("transfer size overflow")?;
                files.push((path, observed));
            }
            if !complete || files.len() < job.files {
                continue;
            }
            if !declared_complete(job.files, declared_size, files.len(), size) {
                job.state = ERROR;
                job.error = "Transfer files do not match the advertised file count or total size"
                    .to_owned();
                self.detach_job(&mut self.registered.lock().unwrap(), &job, false)?;
                continue;
            }
            for (path, verified) in &files {
                match self.deliver_job_file(&folder.root, &job.destination, path, *verified) {
                    Ok(file) => job.delivered.push(file),
                    Err(error) => {
                        job.state = ERROR;
                        job.error = error.to_string();
                        break;
                    }
                }
            }
            if job.state != ERROR {
                match folder.tree() {
                    Ok(current) if current.root() == root => {
                        job.state = FINISHED;
                        job.finished = now();
                        job.size = size;
                    }
                    _ => {
                        job.state = ERROR;
                        job.error = "Transfer manifest changed during delivery".to_owned();
                    }
                }
            }
            self.detach_job(&mut self.registered.lock().unwrap(), &job, false)?;
            // Copies already delivered stay visible. A failed job retains its
            // complete staging tree for recovery until an explicit deletion.
            if job.state == FINISHED {
                self.cleanup_job_stage(&job);
            }
        }
        Ok(())
    }

    fn deliver_job_file(
        &self,
        source: &Path,
        destination: &Path,
        relative: &[Vec<u8>],
        verified: Stamp,
    ) -> Result<Value> {
        let mut file = open_share_file(source, relative)?;
        let size = file.metadata()?.len();
        let (name, parents) = relative
            .split_last()
            .context("missing transfer file path")?;
        let mut parent = destination.to_path_buf();
        let mut pinned = OpenDirectory::root(destination)?;
        for name in parents {
            ensure!(visible_name(name), "invalid transfer directory");
            parent.push(OsStr::from_bytes(name));
            pinned = pinned.child(name, true)?;
        }
        let mut temp = pinned.create_temp(".rustle-transfer-")?;
        let before = stamp(&file.metadata()?);
        ensure!(
            verified == before,
            "transfer file changed after verification"
        );
        io::copy(&mut file, temp.as_file_mut())?;
        ensure!(
            stamp(&file.metadata()?) == before,
            "transfer file changed during delivery"
        );
        temp.as_file().sync_all()?;
        let mut seen = BTreeSet::new();
        let absolute = loop {
            ensure!(
                seen.len() < 10000,
                "too many destination filename conflicts"
            );
            let name = unique_name(&mut seen, OsStr::from_bytes(name));
            match temp.persist_noclobber(&pinned, name.as_bytes()) {
                Ok(_) => break parent.join(name),
                Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                    temp = error.file
                }
                Err(error) => return Err(error.into()),
            }
        };
        Ok(json!({"name": display_path(relative.to_vec()), "path": absolute, "size": size}))
    }
}

fn declared_complete(
    files: usize,
    size: Option<u64>,
    actual_files: usize,
    actual_size: u64,
) -> bool {
    files > 0 && files == actual_files && size.is_none_or(|size| size == actual_size)
}

fn promote_job_stage<T>(
    scratch: &Path,
    stage: &Path,
    commit: impl FnOnce() -> Result<T>,
) -> Result<T> {
    renameat_with(CWD, scratch, CWD, stage, RenameFlags::NOREPLACE)?;
    match commit() {
        Ok(committed) => Ok(committed),
        Err(error) => match renameat_with(CWD, stage, CWD, scratch, RenameFlags::NOREPLACE) {
            Ok(()) => Err(error),
            Err(restore) => Err(error.context(format!(
                "transfer registration failed and staging could not be restored: {restore}"
            ))),
        },
    }
}

fn host_list(value: &Value) -> Result<Vec<String>> {
    let hosts: Vec<String> = if let Some(value) = value.as_str() {
        value.split(',').map(str::to_owned).collect()
    } else {
        serde_json::from_value(value.clone())?
    };
    links::valid_hosts(hosts)
}

fn request_hosts(value: &Value, advertised: bool) -> Result<Vec<String>> {
    let name = if advertised {
        "advertise_hosts"
    } else {
        "known_hosts"
    };
    value
        .get(name)
        .or(value.get("hosts"))
        .map(host_list)
        .transpose()
        .map(Option::unwrap_or_default)
}

fn unique_name(names: &mut BTreeSet<OsString>, name: &OsStr) -> OsString {
    let mut candidate = name.to_owned();
    let path = Path::new(name);
    let mut i = 1;
    while !names.insert(candidate.clone()) {
        candidate = path.file_stem().unwrap_or(name).to_owned();
        candidate.push(format!(" ({i})"));
        if let Some(extension) = path.extension() {
            candidate.push(".");
            candidate.push(extension);
        }
        i += 1;
    }
    candidate
}

fn stage_path(
    source: &Path,
    target: &Path,
    root: &Path,
    files: &mut Vec<StoredSourceFile>,
) -> Result<()> {
    let depth = target.strip_prefix(root)?.components().count();
    let status = fs::symlink_metadata(source)?;
    if status.is_dir() {
        fs::create_dir(target)?;
        if depth < 32 {
            for child in fs::read_dir(source)? {
                let child = child?;
                let name = child.file_name();
                if visible_name(name.as_bytes()) {
                    stage_path(&child.path(), &target.join(name), root, files)?;
                }
            }
        }
    } else if status.is_file() {
        let before = stamp(&status);
        let mut input = File::from(rustix::fs::open(
            source,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )?);
        ensure!(
            stamp(&input.metadata()?) == before,
            "source changed before staging"
        );
        let name = source.file_name().context("source path has no name")?;
        if read_marker_file(&input, name.as_bytes()).is_some() {
            ensure!(
                depth != 1,
                "Download the file before sending its placeholder"
            );
            return Ok(());
        }
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(status.mode() & 0o777)
            .open(target)?;
        io::copy(&mut input, &mut output)?;
        ensure!(
            stamp(&input.metadata()?) == before,
            "source changed during staging"
        );
        output.sync_all()?;
        {
            let tree_path = target
                .strip_prefix(root)?
                .to_str()
                .context("transfer file name is not UTF-8")?;
            files.push(StoredSourceFile {
                path: source.to_owned(),
                tree_path: tree_path.to_owned(),
                size: before.size,
                mtime_ns: status
                    .mtime()
                    .checked_mul(1_000_000_000)
                    .and_then(|n| n.checked_add(status.mtime_nsec()))
                    .context("transfer source timestamp overflow")?,
                ino: Some(status.ino()),
            });
        }
    } else {
        bail!("only regular files and directories can be staged");
    }
    Ok(())
}

#[cfg(test)]
mod transfer_job_safety_tests {
    use super::*;

    #[test]
    fn sender_can_retry_after_a_registration_io_failure() -> Result<()> {
        let root = tempfile::tempdir()?;
        let scratch = root.path().join("scratch");
        let stage = root.path().join("stage");
        fs::create_dir(&scratch)?;
        fs::write(scratch.join("note.txt"), b"ordinary draft")?;
        let failed = promote_job_stage(&scratch, &stage, || -> Result<()> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied).into())
        });
        assert!(failed.is_err());
        assert!(!stage.exists());
        assert_eq!(fs::read(scratch.join("note.txt"))?, b"ordinary draft");
        promote_job_stage(&scratch, &stage, || Ok(()))?;
        assert_eq!(fs::read(stage.join("note.txt"))?, b"ordinary draft");
        assert!(!scratch.exists());
        Ok(())
    }

    #[test]
    fn completion_requires_exact_positive_declared_count() {
        assert!(!declared_complete(0, None, 1, 12));
        assert!(!declared_complete(2, Some(12), 1, 12));
        assert!(!declared_complete(2, Some(12), 3, 12));
        assert!(!declared_complete(2, Some(12), 2, 13));
        assert!(declared_complete(2, None, 2, 0));
        assert!(declared_complete(2, None, 2, 12));
        assert!(declared_complete(2, Some(12), 2, 12));
    }
}
