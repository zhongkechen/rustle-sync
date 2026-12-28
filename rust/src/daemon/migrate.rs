// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::{ffi::OsStrExt, fs::DirBuilderExt};
use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use clap::Args;
use ed25519_dalek::VerifyingKey;
use rusqlite::Connection;
use serde_json::Value as Json;

use crate::bencode::{bytes, decode, dict, encode, int, Value, MAX_RECORD};
use crate::crypto::{
    crypt_piece, decrypt_piece_hashes, encrypt_main, generate_peer_id, read_path, safe_component,
    safe_link, sha1, RelativePath, ShareKey,
};
use crate::decrypt::database::{
    ensure_stopped, fields, has_table, index_main, number, open, value_bytes, Field,
};
use crate::folder::{
    entry_path, next_partial_data, open_share_file, stage_name, stamp, visible_name, Folder,
    ImportedRecord, Preferences, Stamp,
};
use crate::transfer::{content_hash, validate_info};

use super::{sqlite_store::SqliteStore, Config, Registration, Settings, State};

type Report = BTreeMap<&'static str, usize>;
type IndexFields<'a> = BTreeMap<u8, Field<'a>>;

/// Import a stopped client's supported standard shares into a separate state directory.
#[derive(Args)]
pub struct Migration {
    source: PathBuf,
    output: PathBuf,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long = "map", value_name = "OLD=NEW")]
    maps: Vec<String>,
    #[arg(long)]
    dry_run: bool,
}

impl Migration {
    /// Whether the migration only previews the import without publishing it.
    pub fn is_dry_run(&self) -> bool {
        self.dry_run
    }
}

/// Validate source state and persist a new, paused Rust daemon state directory.
pub fn migrate_state(options: Migration) -> Result<Report> {
    let source = options.source.canonicalize()?;
    let output = absolute_output(&options.output)?;
    ensure!(
        !output.starts_with(&source) && !source.starts_with(&output),
        "output must be separate from original state"
    );
    check_output(&output)?;
    let original = guarded(&source, "sync.dat", false)?;
    let settings = guarded(&source, "settings.dat", true)?;
    let boot: Json = match options.config {
        Some(path) => super::read_config(&path)?,
        None => serde_json::json!({}),
    };
    let defaults: Config = serde_json::from_value(boot.clone())?;
    let mut mappings = BTreeMap::new();
    for pair in &options.maps {
        let (before, after) = pair.split_once('=').context("invalid path mapping")?;
        ensure!(
            Path::new(before).is_absolute()
                && Path::new(after).is_absolute()
                && mappings.insert(before, Path::new(after)).is_none(),
            "each --map must be a unique absolute OLD=NEW pair"
        );
    }
    let peer = settings
        .data("peer_id")
        .ok()
        .and_then(|value| value.try_into().ok())
        .unwrap_or_else(generate_peer_id);
    let mut destination_settings = Settings::startup(&defaults)?;
    if let Some(name) = original
        .data("device")
        .ok()
        .and_then(|name| std::str::from_utf8(name).ok())
    {
        destination_settings.name = name.to_owned();
    }
    if let Some(days) = settings
        .get("sync_trash_ttl")
        .and_then(|value| value.size().ok())
        .filter(|days| *days <= 36500)
    {
        destination_settings.archive_days = days as u64;
    }
    let mut next = State {
        peer,
        paused: true,
        settings: Some(destination_settings),
        folders: BTreeMap::new(),
        jobs: BTreeMap::new(),
        master: None,
    };
    let parent = output.parent().context("missing migration output parent")?;
    let temporary = tempfile::Builder::new()
        .prefix(".rustle-import-")
        .tempdir_in(parent)?;
    let work = temporary.path().join("state");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&work)?;
    let mut store = SqliteStore::initialize(&work, Some(peer))?;
    let mut old_paths = BTreeSet::new();
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut folder_ids = BTreeSet::new();
    let mut report = Report::new();
    for folder in original.field("folders")?.list()? {
        let old = folder
            .data("path")
            .ok()
            .and_then(|path| std::str::from_utf8(path).ok())
            .unwrap_or_default();
        old_paths.insert(old);
        let key_fields = folder.field("key").ok();
        let secret = key_fields
            .and_then(|key| key.data("secret").ok())
            .unwrap_or_default();
        if !secret.first().is_some_and(|kind| b"ABDEFGH".contains(kind))
            || folder.number_or("folder_type", 0)? != 0
        {
            count(&mut report, "unsupported_folders");
            continue;
        }
        if !Path::new(old).is_absolute() {
            count(&mut report, "disconnected_folders");
            continue;
        }
        let secret = std::str::from_utf8(secret)?;
        let key = ShareKey::parse(secret)?;
        let share_id = hex::encode(&key.share);
        let root = mappings
            .get(old)
            .copied()
            .unwrap_or_else(|| Path::new(old))
            .canonicalize()?;
        let overlaps = |other: &Path| root.starts_with(other) || other.starts_with(&root);
        ensure!(
            root.is_dir()
                && !overlaps(&output)
                && roots.iter().all(|other| !overlaps(other))
                && !next.folders.contains_key(&share_id),
            "choose separate, unique, non-overlapping share and output paths"
        );
        let source_id = folder.num("folder_id")?;
        ensure!(folder_ids.insert(source_id), "duplicate original folder ID");
        let startup = boot["shared_folders"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|value| value["dir"] == old)
            .cloned()
            .unwrap_or_default();
        let startup_key = startup["secret"]
            .as_str()
            .filter(|secret| !secret.is_empty())
            .map(ShareKey::parse)
            .transpose()?;
        ensure!(
            startup_key
                .as_ref()
                .is_none_or(|startup| startup.share == key.share),
            "startup config and stopped state disagree on a share"
        );
        let source_selective = flag(folder, "selective_sync", false);
        if source_selective && key.kind == b'F' {
            count(&mut report, "ciphertext_selective_folders_unsupported");
        }
        let prefs = Preferences {
            selective: source_selective && key.kind != b'F',
            legacy_placeholders: true,
            usehosts: flag(folder, "use_known_hosts", true),
            deletetotrash: folder
                .get("fc")
                .is_none_or(|value| flag(value, "delete_to_trash", true)),
            overwrite: key.kind == b'F'
                || folder
                    .get("sett")
                    .is_some_and(|value| flag(value, "overwrite_changes", false)),
            paused: flag(folder, "paused", false) || flag(folder, "stopped", false),
            searchlan: startup["search_lan"].as_bool().unwrap_or_default(),
            usetracker: discovery_preference(
                &startup,
                folder,
                "use_tracker",
                "folder_defaults.use_tracker",
                source_id,
            )?,
            relay: discovery_preference(
                &startup,
                folder,
                "use_relay_server",
                "folder_defaults.use_relay",
                source_id,
            )?,
            ..Preferences::default()
        };
        if prefs.selective {
            count(&mut report, "selective_folders_need_review");
        }
        let database = index_location(&source, &root, folder, &key, source_id)?;
        let hosts = startup
            .get("known_hosts")
            .map(super::master::known_hosts)
            .transpose()?
            .unwrap_or_default();
        let name = folder
            .data("ui_name")
            .ok()
            .map(String::from_utf8_lossy)
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| root.file_name().unwrap_or_default().to_string_lossy())
            .into_owned();
        let public = key
            .signer
            .as_ref()
            .map(|signer| signer.verifying_key())
            .or_else(|| startup_key.and_then(|key| key.signer.map(|signer| signer.verifying_key())))
            .or_else(|| {
                key_fields
                    .and_then(|fields| fields.data("pub_key").ok())
                    .and_then(|value| key.verify_public(value))
            });
        let registration = Registration {
            native_pending: false,
            native_link: None,
            local_id: Some(source_id.to_string()),
            path: root.clone(),
            secret: secret.to_owned(),
            hosts,
            name,
            disconnected: false,
            job: None,
            master: false,
            prefs,
        };
        next.folders.insert(share_id, registration.clone());
        store.save_v1(&next)?;
        if let Some(public) = public {
            let folder = super::open_registration(
                &work,
                &registration,
                key,
                peer,
                false,
                registration.prefs.clone(),
                0,
            )?;
            import_index(&folder, &database, public, &mut report)?;
        } else {
            count(&mut report, "folders_without_verification_key");
        }
        roots.push(root);
        count(&mut report, "folders");
    }
    ensure!(
        !next.folders.is_empty(),
        "no supported connected shares were found"
    );
    ensure!(
        mappings.keys().all(|source| old_paths.contains(source)),
        "a --map source path is not present in the stopped state"
    );
    drop(store);
    if !options.dry_run {
        check_output(&output)?;
        fs::rename(&work, &output)?;
        File::open(parent)?.sync_all()?;
    }
    Ok(report)
}

fn absolute_output(path: &Path) -> Result<PathBuf> {
    ensure!(!path.is_symlink(), "output must not be a symbolic link");
    let name = path
        .file_name()
        .context("output must name a new state directory")?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent.canonicalize()?.join(name))
}

fn check_output(path: &Path) -> Result<()> {
    ensure!(
        !path.is_symlink()
            && (!path.exists() || path.is_dir() && fs::read_dir(path)?.next().is_none()),
        "output must be a new or empty directory"
    );
    Ok(())
}

fn count(report: &mut Report, field: &'static str) {
    *report.entry(field).or_default() += 1;
}

fn missing(error: &anyhow::Error) -> bool {
    error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT)
        || error
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::NotFound)
}

fn guarded(root: &Path, name: &str, optional: bool) -> Result<Value> {
    let mut found = false;
    for candidate in [format!("{name}.new"), name.to_owned()] {
        let file = match open_share_file(root, &[candidate.into_bytes()]) {
            Ok(file) => file,
            Err(error) if missing(&error) => continue,
            Err(error) => return Err(error),
        };
        found = true;
        let mut data = Vec::new();
        file.take((MAX_RECORD + 1) as u64).read_to_end(&mut data)?;
        let Some((digest, rest)) = data
            .strip_prefix(b"d10:.fileguard40:")
            .and_then(|tail| tail.split_at_checked(40))
        else {
            continue;
        };
        if data.len() <= MAX_RECORD
            && hex::encode(sha1(&[b"d", rest]))
                .as_bytes()
                .eq_ignore_ascii_case(digest)
        {
            if let Ok(data) = decode(&data) {
                if data.map().is_ok() {
                    return Ok(data);
                }
            }
        }
    }
    ensure!(optional && !found, "No valid stopped state file: {name}");
    Ok(dict([]))
}

fn flag(value: &Value, field: &str, default: bool) -> bool {
    value
        .get(field)
        .and_then(|value| value.int().ok())
        .map_or(default, |value| value != 0)
}

fn discovery_preference(
    startup: &Json,
    folder: &Value,
    config_key: &str,
    state_key: &str,
    folder_id: i64,
) -> Result<bool> {
    if let Some(value) = startup.get(config_key) {
        return value.as_bool().with_context(|| {
            format!("Folder {folder_id}: invalid discovery preference {config_key}")
        });
    }
    if let Some(value) = folder.get("sett").and_then(|prefs| prefs.get(state_key)) {
        return match value.int() {
            Ok(0) => Ok(false),
            Ok(1) => Ok(true),
            _ => anyhow::bail!("Folder {folder_id}: invalid discovery preference {state_key}"),
        };
    }
    Ok(false)
}

fn index_location(
    source: &Path,
    root: &Path,
    folder: &Value,
    key: &ShareKey,
    id: i64,
) -> Result<PathBuf> {
    let mut marker = Vec::new();
    open_share_file(root, &[b".sync".to_vec(), b"ID".to_vec()])?
        .take(41)
        .read_to_end(&mut marker)?;
    ensure!(
        marker
            .strip_prefix(&*key.share)
            .is_some_and(|suffix| suffix.is_empty() || suffix == id.to_le_bytes()),
        "share directory does not match its source configuration"
    );
    let config = folder.field("fc")?;
    let name = if let Some(name) = config
        .get("db_name")
        .map(Value::bytes)
        .transpose()?
        .filter(|name| !name.is_empty())
    {
        OsStr::from_bytes(name)
    } else {
        Path::new(OsStr::from_bytes(config.data("db_path")?))
            .file_name()
            .context("missing database name")?
    };
    ensure!(
        safe_component(name.as_bytes())
            && name.as_bytes().ends_with(b".db")
            && !name.as_bytes().ends_with(b".files.db"),
        "invalid share database name"
    );
    let base = if flag(config, "db_locate_in_prefs_folder", false) {
        root.join(".sync")
    } else {
        source.to_owned()
    };
    let path = base.join(name);
    ensure!(
        !base.is_symlink() && !path.is_symlink() && !path.with_extension("files.db").is_symlink(),
        "refusing a symbolic-link database path"
    );
    Ok(path)
}

fn import_index(
    folder: &Folder,
    path: &Path,
    public: VerifyingKey,
    report: &mut Report,
) -> Result<()> {
    let db = open(path)?;
    let companion = path.with_extension("files.db");
    let index = companion.is_file().then(|| open(&companion)).transpose()?;
    let entries = index.as_ref().unwrap_or(&db);
    ensure!(
        has_table(entries, "files")? && has_table(&db, "meta")?,
        "share database lacks the file index or piece metadata"
    );
    let mut query = entries.prepare("SELECT CAST(path AS BLOB), data FROM files")?;
    let mut rows = query.query([])?;
    let mut records = Vec::new();
    let mut baselines = BTreeMap::new();
    let mut selected = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let sql_path: Vec<u8> = row.get(0)?;
        let raw: Vec<u8> = row.get(1)?;
        let Ok((fields, entry, logical)) = verified_entry(&raw, &sql_path, &folder.key, &public)
        else {
            count(report, "unverified_index_rows");
            continue;
        };
        let local = read_path(logical.field("path")?)?;
        if local.iter().any(|part| part.ends_with(b".rsls")) || logical.num("type")? == 5 {
            count(report, "unsupported_index_rows");
            continue;
        }
        if logical.num("state")? == 2 {
            records.push(ImportedRecord {
                entry,
                stamp: None,
                info: None,
            });
            count(report, "tombstones");
            continue;
        }
        match import_entry(folder, &db, &fields, entry, &logical, &local, report) {
            Ok((record, baseline, select)) => {
                if let Some(record) = record {
                    records.push(record);
                }
                if let Some(baseline) = baseline {
                    baselines.insert(folder.key.wire_path(&local), baseline);
                }
                if select && folder.preferences().selective {
                    selected.insert(local);
                }
            }
            Err(_) => count(report, "unavailable_or_changed_rows"),
        }
    }
    ensure_stopped(path)?;
    if index.is_some() {
        ensure_stopped(&companion)?;
    }
    folder.import_index(public, records, baselines, selected)
}

fn verified_entry<'a>(
    raw: &'a [u8],
    sql_path: &[u8],
    key: &ShareKey,
    public: &VerifyingKey,
) -> Result<(IndexFields<'a>, Value, Value)> {
    let row: IndexFields<'a> = fields(raw)?.into_iter().collect();
    let path = fields(value_bytes(&row, 0x20)?)?
        .into_iter()
        .filter(|(tag, _)| *tag == 1)
        .map(|(_, field)| {
            let Field::Bytes(part) = field else {
                anyhow::bail!("invalid index path component")
            };
            ensure!(visible_name(part), "invalid index path component");
            Ok(part.to_vec())
        })
        .collect::<Result<RelativePath>>()?;
    ensure!(
        path.join(&b'/') == sql_path,
        "index path differs from its database location"
    );
    let main = index_main(&row, &path, key.kind == b'F')?;
    let wire = match key.encryption {
        Some(encryption) => encrypt_main(main.clone(), &encryption)?,
        None => main.clone(),
    };
    if let Ok(digest) = value_bytes(&row, if key.encryption.is_some() { 0x1e } else { 0x1d }) {
        ensure!(
            key.hash(&encode(&wire)) == digest,
            "index cannot reproduce its signed digest"
        );
    }
    let entry = dict([("main", wire), ("sig", bytes(value_bytes(&row, 0x0d)?))]);
    entry_path(&entry, key)?;
    key.verify(public, &entry)?;
    Ok((row, entry, main))
}

fn import_entry(
    folder: &Folder,
    db: &Connection,
    row: &IndexFields<'_>,
    mut entry: Value,
    main: &Value,
    path: &RelativePath,
    report: &mut Report,
) -> Result<(Option<ImportedRecord>, Option<Stamp>, bool)> {
    let kind = main.num("type")?;
    let local = folder.inspect_import_path(path)?;
    let before = local.as_ref().map(|(status, _)| stamp(status));
    if kind != 1 || main.number_or("size", 0)? == 0 {
        let valid = local.as_ref().is_some_and(|(status, link)| match kind {
            1 => status.is_file() && status.len() == 0,
            2 => status.is_dir(),
            3 => main
                .data("link")
                .is_ok_and(|target| safe_link(target) && link.as_deref() == Some(target)),
            _ => false,
        });
        count(report, "indexed_entries");
        return Ok((
            Some(ImportedRecord {
                entry,
                stamp: before.filter(|_| valid),
                info: None,
            }),
            None,
            valid && kind == 1,
        ));
    }
    let info = metadata(db, entry.field("main")?.data("hash")?, &folder.key)?;
    let (size, length) = validate_info(&info, &entry, &folder.key)?;
    if file_matches(folder, path, &info, before)? {
        entry.put("have", int(size.div_ceil(length)));
        count(report, "indexed_files");
        return Ok((
            Some(ImportedRecord {
                entry,
                stamp: before,
                info: Some(info),
            }),
            None,
            true,
        ));
    }
    if before.is_some() {
        let prior = metadata(db, value_bytes(row, 0x13)?, &folder.key)?;
        ensure!(
            file_matches(folder, path, &prior, before)?,
            "existing file differs from the indexed predecessor"
        );
    }
    let reported_pieces = number(row, 0x0e, Some(0))?;
    let verified = import_pieces(
        folder,
        path,
        row,
        &entry,
        &info,
        (size, length),
        before,
        report,
    )?;
    let selected = reported_pieces != 0 || verified != 0;
    if folder.preferences().selective && selected && verified == 0 {
        count(report, "selective_pending_without_verified_pieces");
    }
    if verified == 0 && before.is_none() {
        // No local observation and nothing to resume: retain the signed
        // remote entry in the regular index, not a zero-progress partial
        // which is omitted by the live Rust tree.
        count(report, "indexed_unhydrated_files");
        return Ok((
            Some(ImportedRecord {
                entry,
                stamp: None,
                info: Some(info),
            }),
            None,
            selected,
        ));
    }
    count(report, "partial_files");
    Ok((None, before, selected))
}

fn metadata(db: &Connection, digest: &[u8], key: &ShareKey) -> Result<Value> {
    ensure!(digest.len() == key.digest_size(), "invalid metadata digest");
    let raw: Vec<u8> = db.query_row("SELECT data FROM meta WHERE hash=?", [digest], |row| {
        row.get(0)
    })?;
    let info = decode(&raw)?.field("info")?.clone();
    let (size, length) = metadata_sizes(&info)?;
    ensure!(
        size.div_ceil(length).checked_mul(key.digest_size()) == Some(info.data("pieces")?.len())
            && content_hash(&info, key)? == digest,
        "invalid piece metadata"
    );
    Ok(info)
}

fn metadata_sizes(info: &Value) -> Result<(usize, usize)> {
    let length = info.field("piece length")?.size()?;
    let size = info.field("length")?.size()?;
    ensure!(
        (1..=MAX_RECORD).contains(&length) && size > 0,
        "invalid file or piece length"
    );
    Ok((size, length))
}

fn file_matches(
    folder: &Folder,
    path: &RelativePath,
    info: &Value,
    before: Option<Stamp>,
) -> Result<bool> {
    let (size, length) = metadata_sizes(info)?;
    if before.is_none_or(|before| before.size != size as u64) {
        return Ok(false);
    }
    let mut file = match open_share_file(&folder.root, path) {
        Ok(file) => file,
        Err(error) if missing(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    if Some(stamp(&file.metadata()?)) != before {
        return Ok(false);
    }
    let key = &folder.key;
    let hashes = if let Some(encryption) = &key.encryption {
        decrypt_piece_hashes(info, encryption)?
    } else {
        info.data("pieces")?.to_vec()
    };
    ensure!(
        hashes.len() == size.div_ceil(length) * key.digest_size(),
        "invalid piece metadata length"
    );
    let mut piece = vec![0; length.min(size)];
    for (index, digest) in hashes.chunks_exact(key.digest_size()).enumerate() {
        let part = &mut piece[..length.min(size - index * length)];
        if file.read_exact(part).is_err() || key.hash(part) != digest {
            return Ok(false);
        }
    }
    Ok(Some(stamp(&file.metadata()?)) == before)
}

fn import_pieces(
    folder: &Folder,
    path: &RelativePath,
    row: &IndexFields<'_>,
    entry: &Value,
    info: &Value,
    (size, length): (usize, usize),
    predecessor: Option<Stamp>,
    report: &mut Report,
) -> Result<usize> {
    let bitmap = row
        .contains_key(&0x0f)
        .then(|| value_bytes(row, 0x0f))
        .transpose()?;
    let legacy = stage_name(path);
    let mut candidates = vec![(vec![b".sync".to_vec(), legacy.into_bytes()], true)];
    if number(row, 0x26, Some(0))? & 0x100 != 0 {
        let mut marker = path.clone();
        marker
            .last_mut()
            .context("missing partial filename")?
            .extend(b".rsls");
        candidates.push((marker, false));
    }
    let mut partial = None;
    for (candidate, recover_unmarked) in candidates {
        match open_share_file(&folder.root, &candidate) {
            Ok(file) => {
                partial = Some((file, recover_unmarked));
                break;
            }
            Err(error) if missing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    let Some((mut partial, recover_unmarked)) = partial else {
        if predecessor.is_some() {
            folder.import_piece_progress(entry, info, predecessor, &[])?;
        }
        return Ok(0);
    };
    let key = &folder.key;
    let encrypted = info.data("pieces")?;
    let plain = key
        .encryption
        .as_ref()
        .map(|key| decrypt_piece_hashes(info, key))
        .transpose()?;
    let cap = usize::try_from(partial.metadata()?.len())?.min(size);
    let width = key.digest_size();
    let mut piece = vec![0; length.min(size)];
    let mut ranges = Vec::new();
    let mut next_data = Some(0);
    for index in 0..cap.div_ceil(length) {
        let unmarked = bitmap.is_some_and(|bitmap| {
            bitmap
                .get(index / 8)
                .is_none_or(|byte| byte & (1 << (index % 8)) == 0)
        });
        let offset = index * length;
        let part = &mut piece[..length.min(size - offset)];
        let end = offset + part.len();
        if unmarked {
            if !recover_unmarked || end > cap {
                continue;
            }
            // Resilio can leave the bit clear after writing the complete piece.
            // Skip ranges known to be entirely sparse, then verify the digest.
            if next_data.is_some_and(|data| data <= offset as u64) {
                next_data = next_partial_data(&partial, offset as u64)?;
            }
            if next_data.is_some_and(|data| data >= end as u64) {
                continue;
            }
        }
        let expected = &encrypted[index * width..(index + 1) * width];
        partial.seek(SeekFrom::Start(offset as u64))?;
        if end > cap || partial.read_exact(part).is_err() {
            if !unmarked {
                count(report, "rejected_pieces");
            }
            continue;
        }
        let mut actual = key.hash(part);
        if actual != expected {
            if let (Some(encryption), Some(hashes)) = (&key.encryption, &plain) {
                let digest = &hashes[index * width..(index + 1) * width];
                if actual == digest {
                    crypt_piece(part, encryption, digest, offset as u64, 0);
                    actual = key.hash(part);
                }
            }
        }
        if actual == expected {
            ranges.push((index, part.len()));
            count(report, "verified_pieces");
            if unmarked {
                count(report, "recovered_unmarked_pieces");
            }
        } else if !unmarked {
            count(report, "rejected_pieces");
        }
    }
    if !ranges.is_empty() || predecessor.is_some() {
        folder.import_piece_progress(entry, info, predecessor, &ranges)?;
    }
    Ok(ranges.len())
}
