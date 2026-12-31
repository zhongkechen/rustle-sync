// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{atomic::Ordering, Arc};

use crate::management_http::Method;
use anyhow::{ensure, Context, Result};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::SigningKey;
use openssl::rsa::Rsa;
use serde_json::{json, Value as Json};

use crate::bencode::{bytes, decode, dict, encode, int, Value};
use crate::crypto::{random, ShareKey};
use crate::folder::{now, visible_name, OpenDirectory, Preferences};

use super::native_master_records::{
    publish_native_record, read_native_inventory, remove_native_record, NativeDeviceFolderRecord,
    NativeFolderRecord,
};
use super::{folder_view, KnownHost, Node, NotFound, Registered, Registration, RequestError};

impl Node {
    pub(super) fn master(&self, method: &Method, route: &[&str], body: Json) -> Result<Json> {
        let mut registered = self.registered.lock().unwrap();
        match (method, route) {
            (Method::Get, []) => self.master_status(&registered),
            (Method::Post, []) => self.create_master(&mut registered, &body),
            (Method::Patch | Method::Put, []) => {
                let mut next = registered.persisted.clone();
                let id = next.master.as_deref().ok_or(NotFound)?;
                let registration = next.folders.get_mut(id).ok_or(NotFound)?;
                let prefs = registration.prefs.update(&body)?;
                let updated_name = body["identity_name"]
                    .as_str()
                    .or(body["name"].as_str())
                    .map(valid_name)
                    .transpose()?;
                let mut identity = None;
                if let Some(name) = updated_name {
                    registration.name = name.to_owned();
                    let directory = OpenDirectory::root(&registration.path)?;
                    if let Some(mut current) = read(&directory, b"identity.dat")? {
                        current.put("name", bytes(name));
                        identity = Some((directory, current));
                    }
                }
                registration.prefs = prefs.clone();
                if let Some(hosts) = body.get("known_hosts").or(body.get("hosts")) {
                    registration.hosts = known_hosts(hosts)?;
                }
                if let Some(level) = body.get("defaultsynclevel") {
                    next.settings
                        .as_mut()
                        .expect("settings initialized")
                        .default_sync = default_level(level)?;
                }
                let folder = registered.folders.get(id).cloned().ok_or(NotFound)?;
                self.persist(&next)?;
                if let Some((directory, identity)) = identity {
                    write(&directory, b"identity.dat", &identity, &[])?;
                }
                registered.persisted = next;
                folder.set_preferences(prefs);
                self.publish_device(&registered)?;
                self.master_status(&registered)
            }
            (Method::Delete, []) => {
                let mut next = registered.persisted.clone();
                if let Some(id) = next.master.take() {
                    next.folders.remove(&id);
                    self.persist(&next)?;
                    if let Some(folder) = registered.folders.remove(&id) {
                        folder.active.store(false, Ordering::Release);
                    }
                    registered.persisted = next;
                }
                self.master_status(&registered)
            }
            (Method::Get, ["devices"]) => Ok(json!({"devices": self.devices(&registered)?})),
            (Method::Patch | Method::Put, ["devices", target]) => {
                let name = valid_name(body["name"].as_str().context("missing device name")?)?;
                let target = parse_device_id(target)?;
                let own = BASE32_NOPAD.encode(&self.peer);
                if own == target {
                    let mut next = registered.persisted.clone();
                    next.settings.as_mut().expect("settings initialized").name = name.to_owned();
                    self.persist(&next)?;
                    registered.persisted = next;
                    self.publish_device(&registered)?;
                } else {
                    let root = master_root(&registered)?.ok_or(NotFound)?;
                    let directory = root
                        .child(b"devices", false)?
                        .child(target.as_bytes(), false)?;
                    let mut info = read(&directory, b"info.dat")?.ok_or(NotFound)?;
                    info.put("name", bytes(name));
                    write(&directory, b"info.dat", &info, &[])?;
                }
                self.devices(&registered)?
                    .into_iter()
                    .find(|item| item["id"] == target)
                    .ok_or_else(|| NotFound.into())
            }
            _ => Err(NotFound.into()),
        }
    }

    fn create_master(&self, registered: &mut Registered, body: &Json) -> Result<Json> {
        let supplied = body["secret"]
            .as_str()
            .filter(|secret| !secret.trim().is_empty());
        let key = if let Some(secret) = supplied {
            ShareKey::parse(secret)?
        } else {
            ShareKey::generate_master()?
        };
        ensure!(key.kind == b'M', "master identity requires an M key");
        let id = hex::encode(&key.share);
        if registered.persisted.master.as_ref() == Some(&id) {
            return self.master_status(registered);
        }
        let mut next = registered.persisted.clone();
        let settings = next.settings.as_mut().expect("settings initialized");
        let name = valid_name(
            body["name"]
                .as_str()
                .or(body["identity_name"].as_str())
                .or(body["username"].as_str())
                .unwrap_or(&settings.name),
        )?
        .to_owned();
        if let Some(level) = body.get("defaultsynclevel") {
            settings.default_sync = default_level(level)?;
        }
        let path = self
            .storage
            .join(format!(".SyncUser{}_{}", now(), hex::encode(random::<6>())));
        fs::create_dir(&path)?;
        if supplied.is_none() {
            write(
                &OpenDirectory::root(&path)?,
                b"identity.dat",
                &new_identity(&name)?,
                &[],
            )?;
        }
        let prefs = Preferences {
            deletetotrash: false,
            ..self.folder_defaults.clone()
        }
        .update(body)?;
        let old = next.master.replace(id.clone());
        if let Some(previous) = &old {
            next.folders.remove(previous);
        }
        let hosts = body
            .get("known_hosts")
            .or(body.get("hosts"))
            .map(known_hosts)
            .transpose()?
            .unwrap_or_default();
        let entry = Registration {
            native_pending: false,
            native_link: None,
            local_id: Some(super::sqlite_store::MASTER_ID.into()),
            path,
            name,
            secret: key.text.clone(),
            hosts,
            prefs: prefs.clone(),
            disconnected: false,
            job: None,
            master: true,
        };
        next.folders.insert(id.clone(), entry.clone());
        self.persist(&next)?;
        let folder = Arc::new(super::open_registration(
            &self.storage,
            &entry,
            key,
            self.peer,
            false,
            prefs,
            0,
        )?);
        registered.persisted = next;
        if let Some(previous) = old {
            if let Some(folder) = registered.folders.remove(&previous) {
                folder.active.store(false, Ordering::Release);
            }
        }
        registered.folders.insert(id, folder);
        self.publish_device(registered)?;
        self.master_status(registered)
    }

    fn master_status(&self, registered: &Registered) -> Result<Json> {
        let settings = registered
            .persisted
            .settings
            .as_ref()
            .expect("settings initialized");
        let Some(id) = &registered.persisted.master else {
            return Ok(
                json!({"active": false, "status": -1, "isconnectedmodeinitialized": false,
                "defaultsynclevel": settings.default_sync, "devices_count": 0, "peers_online": 0}),
            );
        };
        let registration = registered.persisted.folders.get(id).ok_or(NotFound)?;
        let folder = registered.folders.get(id).ok_or(NotFound)?;
        let mut result = folder_view(self, &folder.key, registration, Some(folder), true);
        let root = OpenDirectory::root(&registration.path)?;
        let identity = read(&root, b"identity.dat")?;
        result["active"] = json!(true);
        result["status"] = json!(if identity.is_some() { 2 } else { 0 });
        result["isconnectedmodeinitialized"] = json!(identity.is_some());
        result["identity_name"] = json!(identity
            .as_ref()
            .and_then(|value| value.data("name").ok())
            .map(String::from_utf8_lossy)
            .unwrap_or_default());
        result["defaultsynclevel"] = json!(settings.default_sync);
        result["devices_count"] = json!(self.devices(registered)?.len());
        result["peers_online"] = json!(0);
        result["known_hosts"] = json!(registration
            .hosts
            .iter()
            .map(KnownHost::format)
            .collect::<Vec<_>>());
        result["searchlan"] = json!(registration.prefs.searchlan);
        result["searchdht"] = json!(registration.prefs.searchdht);
        result["usetracker"] = json!(registration.prefs.usetracker);
        result["relay"] = json!(registration.prefs.relay);
        Ok(result)
    }

    fn publish_device(&self, registered: &Registered) -> Result<()> {
        let Some(root) = master_root(registered)? else {
            return Ok(());
        };
        let settings = registered
            .persisted
            .settings
            .as_ref()
            .expect("settings initialized");
        let device_id = BASE32_NOPAD.encode(&self.peer);
        let device = root
            .child(b"devices", true)?
            .child(device_id.as_bytes(), true)?;
        let info = dict([
            ("aod", int(0)),
            ("cur_version", int(0x03010003)),
            ("min_version", int(0x02000000)),
            ("def_mode", int(settings.default_sync.into())),
            ("disconnected", int(0)),
            ("free_space", int(0)),
            ("total_space", int(0)),
            ("used_by_sync", int(0)),
            ("ip", bytes(b"::")),
            ("mac", bytes(b"00:00:00:00:00:00")),
            ("last_seen", Value::Int(now())),
            ("name", bytes(&settings.name)),
            ("peerid", bytes(&device_id)),
            ("type", int(2)),
        ]);
        write(&device, b"info.dat", &info, &["last_seen"])?;
        let folders = device.child(b"folders", true)?;
        let (_, remote_legacy) = master_advertisements(registered, &device_id)?;
        for (id, registration) in registered
            .persisted
            .folders
            .iter()
            .filter(|(_, entry)| entry.user_share() && !entry.disconnected)
        {
            let file = format!("{id}.dat");
            if registration.native_link.is_none() && !remote_legacy.contains_key(id) {
                // The refresh transaction publishes its authoritative native
                // record first; legacy-only incoming shares remain compatible.
                continue;
            }
            if read(&folders, file.as_bytes())?
                .is_some_and(|ad| ad.number_or("deleted", 0).ok() == Some(1))
            {
                continue;
            }
            write(
                &folders,
                file.as_bytes(),
                &folder_advertisement(registration, false),
                &["time"],
            )?;
        }
        Ok(())
    }

    pub(super) fn master_share_removed(&self, registered: &Registered, id: &str) -> Result<bool> {
        let own = BASE32_NOPAD.encode(&self.peer);
        Ok(master_advertisements(registered, &own)?.0.contains(id))
    }

    pub(super) fn remove_linked_folder(
        &self,
        registered: &mut Registered,
        id: &str,
    ) -> Result<Json> {
        let root = master_root(registered)?.ok_or(RequestError(409, "My Devices is not linked"))?;
        let registration = registered
            .persisted
            .folders
            .get(id)
            .filter(|entry| entry.user_share())
            .ok_or(NotFound)?;
        let own = BASE32_NOPAD.encode(&self.peer);
        let group = registered
            .persisted
            .master
            .as_ref()
            .context("missing master share")?;
        let inventory = read_native_inventory(&root, &own)
            .map_err(|_| RequestError(409, "Cannot verify linked folder mapping"))?;
        let mut matching = Vec::new();
        for (record, _) in inventory.values() {
            let key = ShareKey::parse(std::str::from_utf8(&record.secret)?)?;
            if hex::encode(&key.share) == id {
                matching.push(record);
            }
        }
        if let Some((mapped_group, native_id)) = &registration.native_link {
            if mapped_group == group {
                if matching.is_empty()
                    && registration.native_pending
                    && !inventory.contains_key(native_id)
                {
                    // Cancel an initial publication that never existed.
                } else if matching.len() == 1
                    && matching[0].ident == *native_id
                    && matching[0].secret == registration.secret.as_bytes()
                {
                    remove_native_record(&root, matching[0])
                        .map_err(|_| RequestError(409, "Cannot publish linked folder removal"))?;
                } else {
                    return Err(RequestError(
                        409,
                        "Cannot verify linked folder ID for global removal",
                    )
                    .into());
                }
            } else if !matching.is_empty() {
                return Err(RequestError(409, "Conflicting linked folder mapping").into());
            }
        } else if !matching.is_empty() {
            return Err(RequestError(409, "Ambiguous linked folder mapping").into());
        }
        write_legacy_removal(&root, &own, id, registration)?;
        let local_id = registration
            .local_id
            .clone()
            .context("missing v1 folder ID")?;
        let mut next = registered.persisted.clone();
        next.folders.remove(id);
        self.persist(&next)?;
        registered.persisted = next;
        self.stop_removed_folder(registered, id);
        self.wake_sync();
        Ok(json!({"id": local_id, "removed": true}))
    }

    fn stop_removed_folder(&self, registered: &mut Registered, id: &str) {
        if let Some(folder) = registered.folders.remove(id) {
            folder.active.store(false, Ordering::Release);
            self.log(folder.refresh_markers(true));
        }
    }

    fn devices(&self, registered: &Registered) -> Result<Vec<Json>> {
        let Some(root) = master_root(registered)? else {
            return Ok(Vec::new());
        };
        let devices = match root.child(b"devices", false) {
            Ok(devices) => devices,
            Err(_) => return Ok(Vec::new()),
        };
        let own = BASE32_NOPAD.encode(&self.peer);
        let mut results = Vec::new();
        for name in devices.read_dir()? {
            let Some(id) = std::str::from_utf8(&name)
                .ok()
                .filter(|id| parse_device_id(id).is_ok())
            else {
                continue;
            };
            let Ok(directory) = devices.child(id.as_bytes(), false) else {
                continue;
            };
            let Some(info) = read(&directory, b"info.dat")? else {
                continue;
            };
            ensure!(
                info.data("peerid")? == id.as_bytes(),
                "linked device record has a mismatched ID"
            );
            results.push(json!({
                "id": id, "name": String::from_utf8_lossy(info.data("name")?),
                "defaultsynclevel": info.number_or("def_mode", 0)?, "devicetype": info.number_or("type", 2)?,
                "syncversion": info.number_or("cur_version", 0)?, "self": id == own, "online": id == own,
                "lastseen": info.number_or("last_seen", 0)?, "totalspace": info.number_or("total_space", 0)?,
                "freespace": info.number_or("free_space", 0)?, "usedbysync": info.number_or("used_by_sync", 0)?,
                "disconnected": info.number_or("disconnected", 0)? != 0,
            }));
        }
        results.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        Ok(results)
    }

    fn publish_native_master(
        &self,
        registered: &mut Registered,
        master: &str,
        own: &str,
    ) -> Result<()> {
        let Some(root) = master_root(registered)? else {
            return Ok(());
        };
        if read(&root, b"identity.dat")?.is_none() {
            return Ok(());
        }
        let inventory = read_native_inventory(&root, own)?;
        let (_, legacy) = master_advertisements(registered, own)?;
        let mut by_share = BTreeSet::new();
        for (record, _) in inventory.values() {
            let key = ShareKey::parse(std::str::from_utf8(&record.secret)?)?;
            by_share.insert(hex::encode(&key.share));
        }
        let mut next = registered.persisted.clone();
        let mut changed = false;
        for (share, entry) in next
            .folders
            .iter_mut()
            .filter(|(_, entry)| entry.user_share())
        {
            if entry.native_link.is_some()
                || entry.disconnected
                || by_share.contains(share)
                || legacy.contains_key(share)
            {
                continue;
            }
            let Some(id) = entry
                .local_id
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|id| entry.local_id.as_deref() == Some(id.to_string().as_str()))
            else {
                continue;
            };
            if inventory.contains_key(&id) {
                continue;
            }
            entry.native_link = Some((master.to_owned(), id));
            entry.native_pending = true;
            changed = true;
        }
        if changed {
            self.persist(&next)?;
            registered.persisted = next.clone();
        }
        changed = false;
        for entry in next.folders.values_mut().filter(|entry| entry.user_share()) {
            let Some((group, id)) = &entry.native_link else {
                continue;
            };
            if group != master {
                continue;
            }
            let provisional;
            let (record, create) = if let Some((record, _)) = inventory.get(id) {
                if record.removed || record.secret != entry.secret.as_bytes() {
                    continue;
                }
                (record, false)
            } else if entry.native_pending && !entry.disconnected {
                provisional = NativeFolderRecord {
                    ident: *id,
                    create_time: now(),
                    name: entry.name.as_bytes().to_vec(),
                    secret: entry.secret.as_bytes().to_vec(),
                    removed: false,
                };
                (&provisional, true)
            } else {
                continue;
            };
            let old = inventory.get(&record.ident).and_then(|(_, m)| m.as_ref());
            if entry.disconnected && old.is_none() && !entry.native_pending {
                continue;
            }
            let mode = if entry.disconnected {
                old.map_or(2, |m| m.mode)
            } else if entry.prefs.selective {
                1
            } else {
                2
            };
            let device = NativeDeviceFolderRecord {
                ident: record.ident,
                added: !entry.disconnected,
                mode,
            };
            publish_native_record(&root, own, record, &device, create)?;
            if entry.native_pending {
                entry.native_pending = false;
                changed = true;
            }
        }
        if changed {
            self.persist(&next)?;
            registered.persisted = next;
        }
        Ok(())
    }

    pub(super) fn refresh_master(&self) -> Result<()> {
        let mut registered = self.registered.lock().unwrap();
        let Some(master) = registered.persisted.master.clone() else {
            return Ok(());
        };
        let mut new_folders = BTreeMap::new();
        let mut next = registered.persisted.clone();
        let settings = next.settings.clone().context("missing client settings")?;
        let master_id = master;
        let master = next.folders[&master_id].clone();
        let own = BASE32_NOPAD.encode(&self.peer);
        let (removed, mut advertisements) = master_advertisements(&registered, &own)?;
        let mut native_removed = BTreeSet::new();
        if let Some(root) = master_root(&registered)? {
            if read(&root, b"identity.dat")?.is_some() {
                let inventory = read_native_inventory(&root, &own)?;
                let mut groups: BTreeMap<String, Vec<_>> = BTreeMap::new();
                for (record, device) in inventory.into_values() {
                    let key = ShareKey::parse(std::str::from_utf8(&record.secret)?)?;
                    groups
                        .entry(hex::encode(&key.share))
                        .or_default()
                        .push((record, device, key));
                }
                for (share, mut records) in groups {
                    if let Some(entry) = next.folders.get(&share) {
                        if let Some((group, id)) = &entry.native_link {
                            if group == &master_id
                                && records.iter().any(|(record, _, _)| {
                                    record.ident == *id
                                        && record.removed
                                        && record.secret == entry.secret.as_bytes()
                                })
                            {
                                if records.len() == 1 {
                                    write_legacy_removal(&root, &own, &share, entry)?;
                                }
                                native_removed.insert(share.clone());
                            }
                        }
                    }
                    advertisements.remove(&share);
                    if records.len() != 1 {
                        continue;
                    }
                    let (record, device, key) = records.pop().expect("one record");
                    if record.removed || device.as_ref().is_some_and(|d| !d.added) {
                        continue;
                    }
                    let name = safe_folder_label(&record.name, &share);
                    let mode = device
                        .as_ref()
                        .map_or(settings.default_sync, |d| d.mode as u8);
                    advertisements.insert(
                        share,
                        FolderAdvertisement {
                            key,
                            name,
                            updated: record.create_time,
                            native_link: Some((master_id.clone(), record.ident)),
                            native_mode: Some(mode),
                        },
                    );
                }
            }
        }
        next.folders.retain(|id, entry| {
            !entry.user_share()
                || (!native_removed.contains(id)
                    && (!removed.contains(id)
                        || entry
                            .native_link
                            .as_ref()
                            .is_some_and(|(group, _)| group == &master_id)))
        });
        for (share, advertisement) in advertisements {
            if next.folders.len() >= super::MAX_FOLDERS {
                break;
            }
            if removed.contains(&share)
                || native_removed.contains(&share)
                || next.folders.contains_key(&share)
            {
                continue;
            }
            let FolderAdvertisement {
                name,
                key,
                native_link,
                native_mode,
                ..
            } = advertisement;
            let mode = native_mode.unwrap_or(settings.default_sync);
            let path = if mode == 0 {
                None
            } else {
                match available_folder_path(self, &next.folders, &settings.directory, &name, true) {
                    Ok(path) => path,
                    Err(error) => {
                        self.log(Err(error));
                        None
                    }
                }
            };
            let disconnected = path.is_none();
            let mut prefs = master.prefs.clone();
            prefs.selective = !disconnected && mode == 1 && key.kind != b'F';
            prefs.deletetotrash = true;
            let mut entry = Registration {
                native_pending: false,
                native_link,
                local_id: Some((u64::from_le_bytes(random()) >> 1).to_string()),
                path: path.unwrap_or_default(),
                name,
                secret: key.text.clone(),
                hosts: master.hosts.clone(),
                prefs: prefs.clone(),
                disconnected,
                job: None,
                master: false,
            };
            if !disconnected {
                let result = (|| {
                    let directory = OpenDirectory::root(&entry.path)?;
                    ensure!(
                        directory.read_dir()?.is_empty(),
                        "The reserved linked folder is not empty"
                    );
                    super::open_registration(
                        &self.storage,
                        &entry,
                        key,
                        self.peer,
                        self.extended_attributes,
                        prefs,
                        self.posix_fs_acl_mode,
                    )
                })();
                match result {
                    Ok(folder) => {
                        new_folders.insert(share.clone(), Arc::new(folder));
                    }
                    Err(error) => {
                        self.log(Err(error));
                        entry.path = PathBuf::new();
                        entry.disconnected = true;
                        entry.prefs.selective = false;
                    }
                }
            }
            next.folders.insert(share, entry);
        }
        if next.folders.keys().ne(registered.persisted.folders.keys()) {
            let stopped: Vec<_> = registered
                .persisted
                .folders
                .keys()
                .filter(|id| !next.folders.contains_key(*id))
                .cloned()
                .collect();
            self.persist(&next)?;
            registered.persisted = next;
            for id in stopped {
                self.stop_removed_folder(&mut registered, &id);
            }
            registered.folders.extend(new_folders);
        }
        self.publish_native_master(&mut registered, &master_id, &own)?;
        self.publish_device(&registered)?;
        Ok(())
    }
}

struct FolderAdvertisement {
    key: ShareKey,
    name: String,
    updated: i64,
    native_link: Option<(String, i64)>,
    native_mode: Option<u8>,
}

fn write_legacy_removal(
    root: &OpenDirectory,
    peer: &str,
    id: &str,
    registration: &Registration,
) -> Result<()> {
    let folders = root
        .child(b"devices", true)?
        .child(peer.as_bytes(), true)?
        .child(b"folders", true)?;
    write(
        &folders,
        format!("{id}.dat").as_bytes(),
        &folder_advertisement(registration, true),
        &["time"],
    )
}

fn folder_advertisement(folder: &Registration, deleted: bool) -> Value {
    let mut value = dict([
        ("deleted", int(usize::from(deleted))),
        ("name", bytes(&folder.name)),
        ("secret", bytes(&folder.secret)),
        ("time", Value::Int(now())),
    ]);
    if let Some((_, id)) = &folder.native_link {
        value.put("native_id", Value::Int(*id));
    }
    value
}

fn master_advertisements(
    registered: &Registered,
    own: &str,
) -> Result<(BTreeSet<String>, BTreeMap<String, FolderAdvertisement>)> {
    let mut removed = BTreeSet::new();
    let mut active = BTreeMap::<String, FolderAdvertisement>::new();
    let Some(root) = master_root(registered)? else {
        return Ok((removed, active));
    };
    let Ok(devices) = root.child(b"devices", false) else {
        return Ok((removed, active));
    };
    for peer in devices.read_dir()?.into_iter().take(256) {
        let Some(id) = std::str::from_utf8(&peer)
            .ok()
            .filter(|id| parse_device_id(id).is_ok())
        else {
            continue;
        };
        let Ok(folders) = devices
            .child(id.as_bytes(), false)
            .and_then(|dev| dev.child(b"folders", false))
        else {
            continue;
        };
        for file in folders.read_dir()?.into_iter().take(super::MAX_FOLDERS * 4) {
            let Some(share) = std::str::from_utf8(&file)
                .ok()
                .and_then(|file| file.strip_suffix(".dat"))
            else {
                continue;
            };
            let Ok(Some(ad)) = read(&folders, &file) else {
                continue;
            };
            let Some(key) = ad
                .data("secret")
                .ok()
                .and_then(|secret| std::str::from_utf8(secret).ok())
                .and_then(|secret| ShareKey::parse(secret).ok())
                .filter(|key| key.kind != b'M' && hex::encode(&key.share) == share)
            else {
                continue;
            };
            if ad.number_or("deleted", 0).ok() == Some(1) {
                removed.insert(share.to_owned());
            } else if id != own && ad.field("native_id").is_err() {
                let updated = ad.number_or("time", 0).unwrap_or_default();
                if active
                    .get(share)
                    .is_none_or(|record| updated > record.updated)
                {
                    let name = safe_folder_label(ad.data("name").unwrap_or_default(), share);
                    active.insert(
                        share.to_owned(),
                        FolderAdvertisement {
                            key,
                            name,
                            updated,
                            native_link: None,
                            native_mode: None,
                        },
                    );
                }
            }
        }
    }
    Ok((removed, active))
}

pub(super) fn available_folder_path(
    node: &Node,
    folders: &BTreeMap<String, Registration>,
    base: &Path,
    name: &str,
    create: bool,
) -> Result<Option<PathBuf>> {
    ensure!(
        local_folder_label(name) == Some(name),
        "Invalid folder name"
    );
    #[cfg(windows)]
    if !crate::folder::windows_paths::valid_windows_directory_component(name) {
        // A linked share may have a valid protocol label with no local
        // Windows directory representation. Leave it disconnected.
        return Ok(None);
    }
    let base = base.canonicalize()?;
    let advanced = node.advanced.lock().unwrap();
    if !base.starts_with(&node.directory)
        || base.starts_with(&node.storage)
        || advanced.contains(&base)
        || folders
            .values()
            .any(|folder| !folder.disconnected && base.starts_with(&folder.path))
    {
        return Ok(None);
    }
    let directory = OpenDirectory::root(&base)?;
    for suffix in 0..10000 {
        let label = if suffix == 0 {
            name.to_owned()
        } else {
            format!("{name}-{suffix}")
        };
        let target = base.join(&label);
        if node.storage.starts_with(&target)
            || advanced.overlaps(&target)
            || folders.values().any(|folder| {
                !folder.disconnected
                    && (target.starts_with(&folder.path) || folder.path.starts_with(&target))
            })
        {
            continue;
        }
        // Use the pinned base descriptor, including for the exclusive mkdir.
        // A dangling symlink also occupies its name and must not be reused.
        if directory.status(label.as_bytes())?.is_some() {
            continue;
        }
        if create && !directory.reserve_private_child(label.as_bytes())? {
            continue;
        }
        return Ok(Some(target));
    }
    Ok(None)
}

/// Suggest an existing, ordinary child for an explicit user reconnect.
pub(super) fn existing_folder_path(
    node: &Node,
    folders: &BTreeMap<String, Registration>,
    base: &Path,
    name: &str,
) -> Result<Option<PathBuf>> {
    ensure!(
        local_folder_label(name) == Some(name),
        "Invalid folder name"
    );
    #[cfg(windows)]
    if !crate::folder::windows_paths::valid_windows_directory_component(name) {
        return Ok(None);
    }
    let base = base.canonicalize()?;
    let target = base.join(name);
    if !target.starts_with(&node.directory)
        || target.starts_with(&node.storage)
        || node.storage.starts_with(&target)
        || node.advanced.lock().unwrap().overlaps(&target)
        || folders.values().any(|folder| {
            !folder.disconnected
                && (target.starts_with(&folder.path) || folder.path.starts_with(&target))
        })
    {
        return Ok(None);
    }
    match fs::symlink_metadata(&target) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => (),
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    if target.canonicalize()? != target {
        return Ok(None);
    }
    Ok(Some(target))
}

pub(super) fn local_folder_label(name: &str) -> Option<&str> {
    let trimmed = name.trim();
    (!name.chars().any(char::is_control)
        && trimmed.len() <= 240
        && visible_name(trimmed.as_bytes()))
    .then_some(trimmed)
}

fn safe_folder_label(raw: &[u8], share: &str) -> String {
    std::str::from_utf8(raw)
        .ok()
        .and_then(local_folder_label)
        .unwrap_or(&share[..12])
        .to_owned()
}

fn master_root(registered: &Registered) -> Result<Option<OpenDirectory>> {
    registered
        .persisted
        .master
        .as_ref()
        .map(|id| OpenDirectory::root(&registered.persisted.folders[id].path))
        .transpose()
}

pub(super) fn known_hosts(value: &Json) -> Result<Vec<KnownHost>> {
    let raw: Vec<String> = if let Some(value) = value.as_str() {
        value.split(',').map(str::to_owned).collect()
    } else {
        serde_json::from_value(value.clone())?
    };
    crate::links::valid_hosts(raw)?
        .iter()
        .map(|host| KnownHost::parse(host))
        .collect()
}

fn valid_name(name: &str) -> Result<&str> {
    let name = name.trim();
    ensure!(
        !name.is_empty() && name.chars().count() <= 255,
        "invalid device or identity name"
    );
    Ok(name)
}

fn default_level(level: &Json) -> Result<u8> {
    Ok(level
        .as_u64()
        .filter(|mode| *mode <= 2)
        .context("invalid default sync level")? as u8)
}

fn parse_device_id(id: &str) -> Result<String> {
    let id = id.to_ascii_uppercase();
    ensure!(
        BASE32_NOPAD.decode(id.as_bytes())?.len() == 20,
        "invalid linked device ID"
    );
    Ok(id)
}

fn new_identity(name: &str) -> Result<Value> {
    let access = Rsa::generate(2048)?;
    let authority = Rsa::generate(2048)?;
    let access_public = access.public_key_to_der_pkcs1()?;
    let authority_public = authority.public_key_to_der_pkcs1()?;
    let seed = random::<32>();
    let file = SigningKey::from_bytes(&seed).verifying_key();
    Ok(dict([
        ("name", bytes(name)),
        (
            "public_keys",
            dict([
                ("access", bytes(access_public)),
                ("authority", bytes(authority_public)),
                ("file", bytes(file.to_bytes())),
            ]),
        ),
        (
            "private_keys",
            dict([
                ("access", bytes(access.private_key_to_der()?)),
                ("authority", bytes(authority.private_key_to_der()?)),
                ("file", bytes(seed)),
            ]),
        ),
    ]))
}

fn read(directory: &OpenDirectory, name: &[u8]) -> Result<Option<Value>> {
    let mut data = Vec::new();
    let file = match directory.open_file(name) {
        Ok(file) => file,
        Err(error)
            if error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error),
    };
    file.take(65537).read_to_end(&mut data)?;
    ensure!(
        data.len() <= 65536,
        "linked device record exceeds size limit"
    );
    Ok(Some(decode_device_record(&data)?))
}

fn decode_device_record(data: &[u8]) -> Result<Value> {
    let value = decode(data)?;
    value.map().context("invalid linked device record")?;
    Ok(value)
}

fn write(directory: &OpenDirectory, name: &[u8], value: &Value, ignore: &[&str]) -> Result<()> {
    fn fields(value: &Value, ignore: &[&str]) -> Result<crate::bencode::Dict> {
        let mut fields = value.map()?.clone();
        for name in ignore {
            fields.remove(name.as_bytes());
        }
        Ok(fields)
    }
    if let Some(previous) = read(directory, name)? {
        if fields(&previous, ignore)? == fields(value, ignore)? {
            return Ok(());
        }
    }
    let mut temporary = directory.create_temp(".rustle-sync-")?;
    temporary.write_all(&encode(value))?;
    temporary.as_file().sync_all()?;
    temporary.persist(directory, name)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_rsa_public_keys_use_pkcs1() -> Result<()> {
        let identity = new_identity("DER fixture")?;
        let public = identity.field("public_keys")?;
        let private = identity.field("private_keys")?;
        for field in ["access", "authority"] {
            let key = Rsa::private_key_from_der(private.data(field)?)?;
            let observed = public.data(field)?;
            let decoded = Rsa::public_key_from_der_pkcs1(observed)?;
            assert_eq!(decoded.n(), key.n());
            assert_eq!(decoded.e(), key.e());
            assert_eq!(observed, key.public_key_to_der_pkcs1()?);
            assert_ne!(observed, key.public_key_to_der()?);
        }
        Ok(())
    }

    #[test]
    fn linked_device_records_must_be_dictionaries() -> Result<()> {
        let record = dict([("name", bytes(b"Test device"))]);
        assert_eq!(decode_device_record(&encode(&record))?, record);
        for value in [int(1), bytes(b"text"), Value::List(vec![])] {
            assert!(decode_device_record(&encode(&value)).is_err());
        }
        Ok(())
    }

    #[test]
    fn local_folder_labels_are_safe_components() {
        for invalid in ["", ".", "..", "a/b", "a\\b", "a\0b", "a\nb", ".sync"] {
            assert_eq!(local_folder_label(invalid), None);
        }
        assert_eq!(local_folder_label("a".repeat(241).as_str()), None);
        assert_eq!(local_folder_label(" Résumés "), Some("Résumés"));
    }
}
