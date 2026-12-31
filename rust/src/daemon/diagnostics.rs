// SPDX-License-Identifier: MPL-2.0

//! Local, bounded diagnostic history. Management payloads and share keys are never recorded.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Condvar, Mutex,
};
use std::time::{Duration, Instant};

use crate::management_http::Method;
use anyhow::{ensure, Context, Result};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use serde_json::{json, Value};

use super::{
    claim_slot,
    sqlite_store::{SqliteStore, SCHEMA},
    DirectOutcome, Node, NotFound, RequestError,
};
use crate::folder::now;

const RETENTION: i64 = 7 * 86400;
const LIMIT: usize = 4096;
const EVENT_WAITERS: usize = 8;
const ALERT_LAST_SEEN_FLUSH_INTERVAL: i64 = 60;

struct EventWaiter<'a>(&'a AtomicUsize);

impl<'a> EventWaiter<'a> {
    fn claim(waiters: &'a AtomicUsize) -> Result<Self> {
        if !claim_slot(waiters, EVENT_WAITERS) {
            return Err(RequestError(429, "too many event waiters").into());
        }
        Ok(Self(waiters))
    }
}

impl Drop for EventWaiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Serialize, Clone)]
struct Event {
    id: u64,
    time: i64,
    kind: String,
    level: String,
    folder: Option<String>,
    message: String,
    unread: bool,
}

#[derive(Serialize)]
struct Alert {
    id: String,
    folder: String,
    message: String,
    first_seen: i64,
    last_seen: i64,
    acknowledged: bool,
    severity: &'static str,
}

#[derive(Default)]
struct Journal {
    sequence: u64,
    events: VecDeque<Event>,
    alerts: BTreeMap<String, AlertRecord>,
}

#[derive(Serialize, Clone)]
struct AlertRecord {
    message: String,
    first_seen: i64,
    last_seen: i64,
    acknowledged: bool,
    #[serde(skip)]
    persisted_last_seen: i64,
}

#[derive(Default)]
struct PendingJournal {
    persisted_event_id: u64,
    deleted_events: BTreeSet<u64>,
    read_events: BTreeSet<u64>,
    upserted_alerts: BTreeSet<String>,
    deleted_alerts: BTreeSet<String>,
    sequence_dirty: bool,
}

impl PendingJournal {
    fn has_pending(&self, journal: &Journal) -> bool {
        journal
            .events
            .back()
            .is_some_and(|event| event.id > self.persisted_event_id)
            || !self.deleted_events.is_empty()
            || !self.read_events.is_empty()
            || !self.upserted_alerts.is_empty()
            || !self.deleted_alerts.is_empty()
            || self.sequence_dirty
    }

    fn note_event_deleted(&mut self, id: u64) {
        if id <= self.persisted_event_id {
            self.deleted_events.insert(id);
            self.read_events.remove(&id);
        }
    }

    fn note_event_read(&mut self, id: u64) {
        if id <= self.persisted_event_id {
            self.read_events.insert(id);
        }
    }

    fn note_alert_upserted(&mut self, folder: String) {
        self.deleted_alerts.remove(&folder);
        self.upserted_alerts.insert(folder);
    }

    fn note_alert_deleted(&mut self, folder: String) {
        self.upserted_alerts.remove(&folder);
        self.deleted_alerts.insert(folder);
    }

    fn mark_flushed(&mut self, journal: &mut Journal) {
        for folder in &self.upserted_alerts {
            if let Some(alert) = journal.alerts.get_mut(folder) {
                alert.persisted_last_seen = alert.last_seen;
            }
        }
        self.persisted_event_id = self.persisted_event_id.max(journal.sequence);
        self.deleted_events.clear();
        self.read_events.clear();
        self.upserted_alerts.clear();
        self.deleted_alerts.clear();
        self.sequence_dirty = false;
    }
}

// Process-local session counters, with no addresses or peer identifiers.
// A direct attempt is one completed route trial (TCP and/or uTP), not a SYN.
#[derive(Default, Serialize)]
struct OutboundContacts {
    direct_attempts: u64,
    direct_failures: u64,
    direct_reconciled: u64,
    direct_skipped: u64,
    relay_attempts: u64,
    relay_deferrals: u64,
    worker_threads: u64,
}

#[derive(Default)]
struct Data {
    journal: Journal,
    pending: PendingJournal,
    since: i64,
    completed: u64,
    completed_outbound: u64,
    outbound_contacts: OutboundContacts,
    compressed_tx_raw_bytes: u64,
    compressed_tx_wire_bytes: u64,
    samples: VecDeque<Value>,
    previous: Option<(Instant, f64, Option<u64>, Option<u64>, u64, u64)>,
}

pub(super) struct Diagnostics {
    storage: PathBuf,
    state: Mutex<Data>,
    changed: Condvar,
    waiters: AtomicUsize,
}

impl Diagnostics {
    pub(super) fn new(storage: &Path) -> Result<Self> {
        let mut store = SqliteStore::open(storage)?;
        let db = store.diagnostics_connection();
        let tables = SCHEMA
            .split_once("-- BEGIN diagnostic tables")
            .context("missing diagnostics DDL")?
            .1
            .split_once("-- END diagnostic tables")
            .context("missing diagnostics DDL terminator")?
            .0;
        db.execute_batch(tables)?;
        let sequence = db
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name='diagnostic_events'",
                [],
                |row| {
                    let seq: i64 = row.get(0)?;
                    u64::try_from(seq).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            0,
                            rusqlite::types::Type::Integer,
                            Box::new(e),
                        )
                    })
                },
            )
            .optional()?
            .unwrap_or_default();
        let events = {
            let mut query = db.prepare("SELECT id,time,kind,level,folder,message,unread FROM diagnostic_events ORDER BY id")?;
            let rows = query
                .query_map([], |row| {
                    let id: i64 = row.get(0)?;
                    Ok(Event {
                        id: u64::try_from(id).map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                0,
                                rusqlite::types::Type::Integer,
                                Box::new(e),
                            )
                        })?,
                        time: row.get(1)?,
                        kind: row.get(2)?,
                        level: row.get(3)?,
                        folder: row.get(4)?,
                        message: row.get(5)?,
                        unread: row.get(6)?,
                    })
                })?
                .collect::<rusqlite::Result<VecDeque<_>>>()?;
            rows
        };
        let alerts = {
            let mut query = db.prepare(
                "SELECT folder,message,first_seen,last_seen,acknowledged FROM diagnostic_alerts",
            )?;
            let rows = query
                .query_map([], |row| {
                    let last_seen: i64 = row.get(3)?;
                    Ok((
                        row.get(0)?,
                        AlertRecord {
                            message: row.get(1)?,
                            first_seen: row.get(2)?,
                            last_seen,
                            acknowledged: row.get(4)?,
                            persisted_last_seen: last_seen,
                        },
                    ))
                })?
                .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
            rows
        };
        let sequence = sequence.max(events.back().map_or(0, |event| event.id));
        Ok(Self {
            storage: storage.to_path_buf(),
            state: Mutex::new(Data {
                journal: Journal {
                    sequence,
                    events,
                    alerts,
                },
                pending: PendingJournal {
                    persisted_event_id: sequence,
                    ..PendingJournal::default()
                },
                since: now(),
                ..Data::default()
            }),
            changed: Condvar::new(),
            waiters: AtomicUsize::new(0),
        })
    }

    fn trim(state: &mut Data) {
        let cutoff = now() - RETENTION;
        while state
            .journal
            .events
            .front()
            .is_some_and(|event| event.time < cutoff)
            || state.journal.events.len() > LIMIT
        {
            if let Some(removed) = state.journal.events.pop_front() {
                state.pending.note_event_deleted(removed.id);
            }
        }
    }

    fn insert(
        state: &mut Data,
        kind: &str,
        event: &str,
        folder: Option<String>,
        level: &str,
        unread: bool,
    ) {
        state.journal.sequence += 1;
        let id = state.journal.sequence;
        state.journal.events.push_back(Event {
            id,
            time: now(),
            kind: kind.into(),
            level: level.into(),
            folder,
            message: event.chars().take(512).collect(),
            unread,
        });
        state.pending.sequence_dirty = true;
        Self::trim(state);
    }

    pub(super) fn record(&self, kind: &str, event: &str, folder: Option<String>) {
        Self::insert(
            &mut self.state.lock().unwrap(),
            kind,
            event,
            folder,
            "info",
            false,
        );
        self.changed.notify_all();
    }

    pub(super) fn count_completed(&self, (raw, wire): (u64, u64), incoming: bool) {
        let mut state = self.state.lock().unwrap();
        state.completed = state.completed.saturating_add(1);
        if !incoming {
            state.completed_outbound = state.completed_outbound.saturating_add(1);
        }
        state.compressed_tx_raw_bytes = state.compressed_tx_raw_bytes.saturating_add(raw);
        state.compressed_tx_wire_bytes = state.compressed_tx_wire_bytes.saturating_add(wire);
    }

    pub(super) fn count_direct(&self, outcome: DirectOutcome) {
        let mut state = self.state.lock().unwrap();
        let counts = &mut state.outbound_contacts;
        if outcome != DirectOutcome::Skipped {
            counts.direct_attempts = counts.direct_attempts.saturating_add(1);
        }
        let counter = match outcome {
            DirectOutcome::Skipped => &mut counts.direct_skipped,
            DirectOutcome::Failed => &mut counts.direct_failures,
            DirectOutcome::Reconciled { .. } => &mut counts.direct_reconciled,
        };
        *counter = counter.saturating_add(1);
    }

    pub(super) fn count_relay(&self, attempted: bool) {
        let mut state = self.state.lock().unwrap();
        let counts = &mut state.outbound_contacts;
        let counter = if attempted {
            &mut counts.relay_attempts
        } else {
            &mut counts.relay_deferrals
        };
        *counter = counter.saturating_add(1);
    }

    pub(super) fn count_outbound_worker(&self) {
        let mut state = self.state.lock().unwrap();
        state.outbound_contacts.worker_threads =
            state.outbound_contacts.worker_threads.saturating_add(1);
    }

    pub(super) fn folder_error(&self, id: &str) -> Value {
        self.state
            .lock()
            .unwrap()
            .journal
            .alerts
            .get(id)
            .map_or(json!(0), |alert| json!(alert.message))
    }

    pub(super) fn observe_folder_error(&self, folder: String, error: Option<&anyhow::Error>) {
        let mut state = self.state.lock().unwrap();
        if let Some(error) = error {
            // Clean disconnects are not actionable alerts.
            if is_clean_disconnect(error) {
                return;
            }
            let message: String = error.to_string().chars().take(512).collect();
            let timestamp = now();
            if let Some(current) = state.journal.alerts.get_mut(&folder) {
                if current.message == message {
                    current.last_seen = timestamp;
                    if timestamp.saturating_sub(current.persisted_last_seen)
                        >= ALERT_LAST_SEEN_FLUSH_INTERVAL
                    {
                        state.pending.note_alert_upserted(folder);
                    }
                    return;
                }
            }
            if state.journal.alerts.len() >= 256 && !state.journal.alerts.contains_key(&folder) {
                if let Some((evicted, _)) = state.journal.alerts.pop_first() {
                    state.pending.note_alert_deleted(evicted);
                }
            }
            state.journal.alerts.insert(
                folder.clone(),
                AlertRecord {
                    message: message.clone(),
                    first_seen: timestamp,
                    last_seen: timestamp,
                    acknowledged: false,
                    persisted_last_seen: timestamp,
                },
            );
            state.pending.note_alert_upserted(folder.clone());
            Self::insert(&mut state, "alert", &message, Some(folder), "error", true);
        } else if state.journal.alerts.remove(&folder).is_some() {
            state.pending.note_alert_deleted(folder.clone());
            Self::insert(
                &mut state,
                "alert",
                "Folder alert cleared",
                Some(folder),
                "info",
                true,
            );
        } else {
            return;
        }
        self.changed.notify_all();
    }

    pub(super) fn clear_folder(&self, id: &str) {
        let mut state = self.state.lock().unwrap();
        if state.journal.alerts.remove(id).is_some() {
            state.pending.note_alert_deleted(id.to_owned());
        }
    }

    pub(super) fn flush(&self) {
        self.flush_inner(false);
    }

    pub(super) fn flush_shutdown(&self) {
        self.flush_inner(true);
    }

    fn flush_inner(&self, flush_alert_timestamps: bool) {
        let mut state = self.state.lock().unwrap();
        Self::trim(&mut state);
        if flush_alert_timestamps {
            let stale: Vec<String> = state
                .journal
                .alerts
                .iter()
                .filter(|(_, alert)| alert.last_seen != alert.persisted_last_seen)
                .map(|(folder, _)| folder.clone())
                .collect();
            for folder in stale {
                state.pending.note_alert_upserted(folder);
            }
        }
        if state.pending.has_pending(&state.journal)
            && self.write_journal(&state.journal, &state.pending).is_ok()
        {
            let Data {
                journal, pending, ..
            } = &mut *state;
            pending.mark_flushed(journal);
        }
    }

    fn write_journal(&self, journal: &Journal, pending: &PendingJournal) -> Result<()> {
        let mut store = SqliteStore::open(&self.storage)?;
        let tx = store
            .diagnostics_connection()
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut inserted_max = 0u64;
        {
            if !pending.deleted_events.is_empty() {
                let mut delete_event = tx.prepare("DELETE FROM diagnostic_events WHERE id = ?1")?;
                for &id in &pending.deleted_events {
                    let id =
                        i64::try_from(id).context("diagnostic event id exceeds SQLite range")?;
                    delete_event.execute([id])?;
                }
            }
            let first_new = journal
                .events
                .partition_point(|event| event.id <= pending.persisted_event_id);
            if first_new < journal.events.len() {
                let mut event =
                    tx.prepare("INSERT INTO diagnostic_events VALUES (?1,?2,?3,?4,?5,?6,?7)")?;
                for index in first_new..journal.events.len() {
                    let e = &journal.events[index];
                    let id =
                        i64::try_from(e.id).context("diagnostic event id exceeds SQLite range")?;
                    event.execute(params![
                        id, e.time, e.kind, e.level, e.folder, e.message, e.unread
                    ])?;
                    inserted_max = inserted_max.max(e.id);
                }
            }
            if !pending.read_events.is_empty() {
                let mut mark_read =
                    tx.prepare("UPDATE diagnostic_events SET unread = 0 WHERE id = ?1")?;
                for &id in &pending.read_events {
                    let id =
                        i64::try_from(id).context("diagnostic event id exceeds SQLite range")?;
                    mark_read.execute([id])?;
                }
            }
            if !pending.deleted_alerts.is_empty() {
                let mut delete_alert =
                    tx.prepare("DELETE FROM diagnostic_alerts WHERE folder = ?1")?;
                for folder in &pending.deleted_alerts {
                    delete_alert.execute([folder])?;
                }
            }
            if !pending.upserted_alerts.is_empty() {
                let mut upsert_alert = tx.prepare(
                    "INSERT INTO diagnostic_alerts(folder,message,first_seen,last_seen,acknowledged) \
                     VALUES (?1,?2,?3,?4,?5) \
                     ON CONFLICT(folder) DO UPDATE SET \
                         message = excluded.message, \
                         first_seen = excluded.first_seen, \
                         last_seen = excluded.last_seen, \
                         acknowledged = excluded.acknowledged",
                )?;
                for folder in &pending.upserted_alerts {
                    if let Some(a) = journal.alerts.get(folder) {
                        upsert_alert.execute(params![
                            folder,
                            a.message,
                            a.first_seen,
                            a.last_seen,
                            a.acknowledged
                        ])?;
                    }
                }
            }
        }
        if pending.sequence_dirty && journal.sequence > 0 && inserted_max < journal.sequence {
            let sequence = i64::try_from(journal.sequence)
                .context("diagnostic sequence exceeds SQLite range")?;
            let n = tx.execute(
                "UPDATE sqlite_sequence SET seq = MAX(seq, ?1) WHERE name='diagnostic_events'",
                [sequence],
            )?;
            if n == 0 {
                tx.execute(
                    "INSERT INTO sqlite_sequence(name,seq) VALUES ('diagnostic_events', ?1)",
                    [sequence],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn sample(&self, node: &Node) {
        let storage = &node.storage;
        let up = node.rates.upload.statistics(false).2;
        let down = node.rates.download.statistics(false).2;
        let mut state = self.state.lock().unwrap();
        let stamp = Instant::now();
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        let cpu = if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } == 0 {
            let seconds = |time: libc::timeval| time.tv_sec as f64 + time.tv_usec as f64 / 1e6;
            Some(seconds(usage.ru_utime) + seconds(usage.ru_stime))
        } else {
            None
        };
        let mut fs: libc::statvfs = unsafe { std::mem::zeroed() };
        let disk = CString::new(storage.as_os_str().as_bytes())
            .ok()
            .and_then(|path| {
                (unsafe { libc::statvfs(path.as_ptr(), &mut fs) } == 0).then(|| {
                    let blocks = fs.f_blocks as u64;
                    let free = fs.f_bfree as u64;
                    let frsize = fs.f_frsize as u64;
                    (
                        blocks.saturating_sub(free).saturating_mul(frsize),
                        blocks.saturating_mul(frsize),
                    )
                })
            });
        let (read, write) = process_disk_io();
        let mut point = json!({
            "time": now(), "cpu_percent": null, "disk_read_bps": null, "disk_write_bps": null,
            "disk_used_bytes": disk.map(|pair| pair.0), "disk_total_bytes": disk.map(|pair| pair.1),
            "download_bps": null, "upload_bps": null,
        });
        if let Some(cpu) = cpu {
            if let Some((previous, old_cpu, old_read, old_write, old_up, old_down)) = state.previous
            {
                let elapsed = stamp.duration_since(previous).as_secs_f64().max(0.001);
                let speed = |new: Option<u64>, old: Option<u64>| {
                    new.zip(old)
                        .map(|(new, old)| new.saturating_sub(old) as f64 / elapsed)
                };
                point["upload_bps"] = json!((up.saturating_sub(old_up) as f64 / elapsed) as u64);
                point["download_bps"] =
                    json!((down.saturating_sub(old_down) as f64 / elapsed) as u64);
                point["cpu_percent"] = json!(100.0 * (cpu - old_cpu).max(0.0) / elapsed);
                point["disk_read_bps"] = json!(speed(read, old_read));
                point["disk_write_bps"] = json!(speed(write, old_write));
            }
            state.previous = Some((stamp, cpu, read, write, up, down));
        }
        if state.samples.len() >= 180 {
            state.samples.pop_front();
        }
        state.samples.push_back(point);
    }

    pub(super) fn traffic_statistics(&self, node: &Node, reset: bool) -> Value {
        let _state = self.state.lock().unwrap();
        let up = node.rates.upload.statistics(reset);
        let down = node.rates.download.statistics(reset);
        json!({
            "max_speed": {"up": up.0, "down": down.0},
            "transferred": {"up": up.1, "down": down.1},
            "total_transferred": {"up": up.2, "down": down.2},
        })
    }

    pub(super) fn chart(&self, params: &BTreeMap<String, String>) -> Result<Value> {
        let kind = number(params, "type", u64::MAX, 0, 2)?;
        let start = number(params, "from", u64::MAX, 0, i64::MAX as u64)? as i64;
        let end = number(params, "to", u64::MAX, start as u64, i64::MAX as u64)? as i64;
        let field = ["cpu_percent", "download_bps", "upload_bps"][kind as usize];
        let state = self.state.lock().unwrap();
        Ok(json!(state
            .samples
            .iter()
            .filter_map(|point| {
                let time = point["time"].as_i64()?;
                (time >= start && time <= end && !point[field].is_null())
                    .then(|| json!({"time": time, "value": point[field]}))
            })
            .collect::<Vec<_>>()))
    }

    pub(super) fn disks(&self, node: &Node) -> Vec<Value> {
        let mut paths: Vec<_> = node
            .registered
            .lock()
            .unwrap()
            .folders
            .values()
            .map(|folder| folder.root.clone())
            .collect();
        paths.extend(
            node.advanced
                .lock()
                .unwrap()
                .mounted()
                .map(|folder| folder.root.clone()),
        );
        paths.sort();
        paths.insert(0, self.storage.clone());
        let mut rows = BTreeMap::new();
        for path in paths {
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            let Ok(name) = CString::new(path.as_os_str().as_bytes()) else {
                continue;
            };
            let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statvfs(name.as_ptr(), &mut stats) } != 0 {
                continue;
            }
            let size = stats.f_frsize as u64;
            let total = (stats.f_blocks as u64).saturating_mul(size);
            let used = (stats.f_blocks as u64)
                .saturating_sub(stats.f_bfree as u64)
                .saturating_mul(size);
            let free = (stats.f_bavail as u64).saturating_mul(size);
            rows.entry(meta.dev())
                .or_insert(json!({"id": meta.dev().to_string(), "path": path,
                "total": total, "used": used, "free": free}));
        }
        rows.into_values().collect()
    }

    fn events(&self, node: &Node, params: &BTreeMap<String, String>, mode: &str) -> Result<Value> {
        let limit = number(params, "limit", 100, 1, 1000)? as usize;
        let requested = number(params, "after", 0, 0, u64::MAX)?;
        let timeout = if mode == "events" {
            number(params, "timeout", 0, 0, 25)?
        } else {
            0
        };
        let since = number(params, "since", 0, 0, i64::MAX as u64)? as i64;
        let until = number(
            params,
            "until",
            i64::MAX as u64,
            since as u64,
            i64::MAX as u64,
        )? as i64;
        let kind = filter(params, "kind");
        let level = filter(params, "level");
        let folder = filter(params, "folder");
        let search = filter(params, "q").unwrap_or("").to_lowercase();
        ensure!(
            search.chars().count() <= 128,
            "search must be at most 128 characters"
        );
        ensure!(
            kind.is_none_or(|k| matches!(k, "management" | "folder" | "file" | "alert" | "system")),
            "unknown event kind"
        );
        ensure!(
            level.is_none_or(|l| matches!(l, "info" | "warning" | "error")),
            "unknown event level"
        );
        // Both REST and legacy event routes reach this decoded-parameter
        // handler. Reserve at most half the application pool for waiters.
        let _waiter = (timeout != 0)
            .then(|| EventWaiter::claim(&self.waiters))
            .transpose()?;
        let deadline = Instant::now() + Duration::from_secs(timeout);
        let mut state = self.state.lock().unwrap();
        loop {
            let latest = state.journal.sequence;
            let after = if requested > latest { 0 } else { requested };
            let floor = state
                .journal
                .events
                .front()
                .map_or(latest + 1, |event| event.id);
            let mut matches: Vec<_> = state
                .journal
                .events
                .iter()
                .filter(|event| {
                    event.id > after
                        && (since..=until).contains(&event.time)
                        && kind.is_none_or(|k| k == event.kind)
                        && level.is_none_or(|l| l == event.level)
                        && folder.is_none_or(|f| Some(f) == event.folder.as_deref())
                        && (search.is_empty() || event.message.to_lowercase().contains(&search))
                        && (mode != "notifications" || event.unread)
                })
                .collect();
            let truncated =
                requested > latest || requested != 0 && requested < floor.saturating_sub(1);
            if !matches.is_empty()
                || truncated
                || Instant::now() >= deadline
                || node.stopping.load(std::sync::atomic::Ordering::Acquire)
            {
                let more = matches.len() > limit;
                if mode != "events" && filter(params, "order") != Some("1") {
                    matches.reverse();
                }
                matches.truncate(limit);
                if mode == "events" {
                    let next = if more {
                        matches.last().map_or(latest, |event| event.id)
                    } else {
                        latest
                    };
                    return Ok(
                        json!({"events": matches, "next": next, "has_more": more, "truncated": truncated}),
                    );
                }
                if mode == "notifications" {
                    return Ok(json!({"notifications": matches, "has_more": more}));
                }
                return Ok(json!({"history": matches, "has_more": more}));
            }
            drop(matches);
            state = self
                .changed
                .wait_timeout(state, Duration::from_millis(400))
                .unwrap()
                .0;
        }
    }

    pub(super) fn route(
        &self,
        node: &Node,
        method: &Method,
        path: &[&str],
        body: &Value,
        params: &BTreeMap<String, String>,
    ) -> Result<Value> {
        match (method, path) {
            (Method::Get, ["events"]) => self.events(node, params, "events"),
            (Method::Get, ["client", "history"]) => self.events(node, params, "history"),
            (Method::Get, ["notifications"]) => self.events(node, params, "notifications"),
            (Method::Delete, ["notifications", id]) => {
                let id: u64 = id.parse()?;
                let mut s = self.state.lock().unwrap();
                let event = s
                    .journal
                    .events
                    .iter_mut()
                    .find(|event| event.id == id)
                    .ok_or(NotFound)?;
                if event.unread {
                    event.unread = false;
                    s.pending.note_event_read(id);
                }
                Ok(json!({"read": true}))
            }
            (Method::Get, ["alerts"]) => {
                let state = self.state.lock().unwrap();
                let alerts: Vec<_> = state
                    .journal
                    .alerts
                    .iter()
                    .map(|(id, raw)| alert(id, raw))
                    .collect();
                Ok(json!({"alerts": alerts}))
            }
            (Method::Get | Method::Patch, ["alerts", id]) => {
                let mut s = self.state.lock().unwrap();
                let current = s.journal.alerts.get_mut(*id).ok_or(NotFound)?;
                let mut updated = false;
                if method == &Method::Patch {
                    ensure!(body["acknowledged"] == true, "set acknowledged to true");
                    if !current.acknowledged {
                        current.acknowledged = true;
                        updated = true;
                    }
                }
                let value = alert(id, current);
                if updated {
                    s.pending.note_alert_upserted((*id).to_owned());
                }
                Ok(json!(value))
            }
            (Method::Get, ["client", "session"]) => {
                let state = self.state.lock().unwrap();
                let up = node.rates.upload.statistics(false);
                let down = node.rates.download.statistics(false);
                Ok(json!({
                    "max_speed": {"up": up.0, "down": down.0},
                    "transferred": {"up": up.1, "down": down.1},
                    "total_transferred": {"up": up.2, "down": down.2},
                    "since": state.since,
                    "completed_tunnels": state.completed,
                    "completed_outbound_tunnels": state.completed_outbound,
                    "outbound_contacts": state.outbound_contacts,
                    "compressed_tx_raw_bytes": state.compressed_tx_raw_bytes,
                    "compressed_tx_wire_bytes": state.compressed_tx_wire_bytes,
                }))
            }
            (Method::Post, ["client", "session", "reset"]) => {
                {
                    let mut state = self.state.lock().unwrap();
                    node.rates.upload.statistics(true);
                    node.rates.download.statistics(true);
                    state.completed = 0;
                    state.completed_outbound = 0;
                    state.outbound_contacts = OutboundContacts::default();
                    state.compressed_tx_raw_bytes = 0;
                    state.compressed_tx_wire_bytes = 0;
                    state.since = now();
                }
                self.record("management", "Session counters reset", None);
                self.route(node, &Method::Get, &["client", "session"], body, params)
            }
            (Method::Get, ["debug", "metrics"]) => {
                let state = self.state.lock().unwrap();
                Ok(json!({"interval_seconds": 5, "samples": state.samples}))
            }
            (Method::Get, ["debug", "log" | "log.json"]) => {
                Ok(json!({"lines": self.events(node, params, "history")?["history"]}))
            }
            (Method::Delete, ["debug", "log"]) => {
                let before = number(params, "before", 0, 1, (now() + 1) as u64)? as i64;
                let mut state = self.state.lock().unwrap();
                let previous = state.journal.events.len();
                let removed_ids: Vec<u64> = state
                    .journal
                    .events
                    .iter()
                    .filter(|event| event.time < before)
                    .map(|event| event.id)
                    .collect();
                if !removed_ids.is_empty() {
                    state.journal.events.retain(|event| event.time >= before);
                    for id in removed_ids {
                        state.pending.note_event_deleted(id);
                    }
                    self.changed.notify_all();
                }
                Ok(json!({"removed": previous - state.journal.events.len()}))
            }
            (Method::Get, ["client", "preferences"])
            | (Method::Post, ["client", "preferences", "reset"]) => {
                let options = [
                    (
                        "dlrate",
                        "integer",
                        -1,
                        "Download limit in KiB/s; -1 is unlimited",
                    ),
                    (
                        "ulrate",
                        "integer",
                        -1,
                        "Upload limit in KiB/s; -1 is unlimited",
                    ),
                    (
                        "sync_trash_ttl",
                        "integer",
                        30,
                        "Days to retain folder archives",
                    ),
                    (
                        "defaultsynclevel",
                        "enum",
                        0,
                        "Default My Devices sync mode",
                    ),
                    (
                        "share_file_ttl",
                        "integer",
                        259200,
                        "Default one-time transfer expiry in seconds",
                    ),
                ];
                let resetting = method == &Method::Post;
                let selected = body["name"].as_str();
                if resetting {
                    let (name, _, default, _) = options
                        .iter()
                        .find(|item| Some(item.0) == selected)
                        .ok_or(NotFound)?;
                    let mut registered = node.registered.lock().unwrap();
                    let mut next = registered.persisted.clone();
                    next.settings
                        .as_mut()
                        .expect("settings initialized")
                        .update(node, &json!({(*name): default}))?;
                    node.persist(&next)?;
                    registered.persisted = next;
                    node.apply_policy(&registered.persisted);
                    node.wake_sync();
                    drop(registered);
                    self.record("management", &format!("Preference reset: {name}"), None);
                }
                let current = node
                    .registered
                    .lock()
                    .unwrap()
                    .persisted
                    .settings
                    .as_ref()
                    .expect("settings initialized")
                    .view(node);
                let q = filter(params, "q").unwrap_or("").to_lowercase();
                let mut rows: Vec<_> = options.into_iter().filter(|item| {
                    if resetting { Some(item.0) == selected } else { format!("{} {}", item.0, item.3).to_lowercase().contains(&q) }
                }).map(|(name, kind, default, description)| {
                    let mut row = json!({"name": name, "type": kind, "default": default, "value": current[name], "description": description});
                    if kind == "enum" { row["choices"] = json!([0, 1, 2]); }
                    row
                }).collect();
                if resetting {
                    return rows.pop().ok_or_else(|| NotFound.into());
                }
                Ok(json!({"preferences": rows}))
            }
            _ => Err(NotFound.into()),
        }
    }
}

fn is_clean_disconnect(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                )
            })
            || cause
                .downcast_ref::<openssl::ssl::Error>()
                .is_some_and(crate::wire::is_tls_eof)
    })
}

fn alert(id: &str, raw: &AlertRecord) -> Alert {
    Alert {
        id: id.into(),
        folder: id.into(),
        message: raw.message.clone(),
        first_seen: raw.first_seen,
        last_seen: raw.last_seen,
        acknowledged: raw.acknowledged,
        severity: "error",
    }
}

fn filter<'a>(params: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

fn number(
    params: &BTreeMap<String, String>,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64> {
    let value = params
        .get(key)
        .map_or(Ok(default), |raw| raw.parse())
        .with_context(|| format!("invalid {key}"))?;
    ensure!(
        (min..=max).contains(&value),
        "{key} is outside the allowed range"
    );
    Ok(value)
}

#[cfg(target_os = "linux")]
fn process_disk_io() -> (Option<u64>, Option<u64>) {
    let io = fs::read_to_string("/proc/self/io").unwrap_or_default();
    let read_io = |name: &str| -> Option<u64> {
        io.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key == name).then(|| value.trim().parse().ok()).flatten()
        })
    };
    (read_io("read_bytes"), read_io("write_bytes"))
}

#[cfg(target_os = "macos")]
fn process_disk_io() -> (Option<u64>, Option<u64>) {
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v2>::uninit();
    // SAFETY: proc_pid_rusage initializes info when it returns 0 for the current process.
    let status = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V2,
            info.as_mut_ptr() as *mut libc::rusage_info_t,
        )
    };
    if status == 0 {
        let info = unsafe { info.assume_init() };
        (
            Some(info.ri_diskio_bytesread),
            Some(info.ri_diskio_byteswritten),
        )
    } else {
        (None, None)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn process_disk_io() -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::fmt;

    #[derive(Debug)]
    struct WrappedIoError(std::io::Error);

    impl fmt::Display for WrappedIoError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "wrapped transport error: {}", self.0)
        }
    }

    impl std::error::Error for WrappedIoError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    fn open_test_diagnostics() -> Result<(tempfile::TempDir, Diagnostics)> {
        let dir = tempfile::tempdir()?;
        let _store = SqliteStore::initialize(dir.path(), None)?;
        let diagnostics = Diagnostics::new(dir.path())?;
        Ok((dir, diagnostics))
    }

    fn install_audit_triggers(storage: &Path) -> Result<()> {
        let db = Connection::open(storage.join("rustle-sync.sqlite3"))?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS _audit_counts (op TEXT PRIMARY KEY, count INTEGER NOT NULL);
             INSERT OR IGNORE INTO _audit_counts VALUES
                 ('event_insert', 0), ('event_update', 0), ('event_delete', 0),
                 ('alert_insert', 0), ('alert_update', 0), ('alert_delete', 0);
             CREATE TRIGGER IF NOT EXISTS _audit_event_ins AFTER INSERT ON diagnostic_events BEGIN
                 UPDATE _audit_counts SET count = count + 1 WHERE op = 'event_insert';
             END;
             CREATE TRIGGER IF NOT EXISTS _audit_event_upd AFTER UPDATE ON diagnostic_events BEGIN
                 UPDATE _audit_counts SET count = count + 1 WHERE op = 'event_update';
             END;
             CREATE TRIGGER IF NOT EXISTS _audit_event_del AFTER DELETE ON diagnostic_events BEGIN
                 UPDATE _audit_counts SET count = count + 1 WHERE op = 'event_delete';
             END;
             CREATE TRIGGER IF NOT EXISTS _audit_alert_ins AFTER INSERT ON diagnostic_alerts BEGIN
                 UPDATE _audit_counts SET count = count + 1 WHERE op = 'alert_insert';
             END;
             CREATE TRIGGER IF NOT EXISTS _audit_alert_upd AFTER UPDATE ON diagnostic_alerts BEGIN
                 UPDATE _audit_counts SET count = count + 1 WHERE op = 'alert_update';
             END;
             CREATE TRIGGER IF NOT EXISTS _audit_alert_del AFTER DELETE ON diagnostic_alerts BEGIN
                 UPDATE _audit_counts SET count = count + 1 WHERE op = 'alert_delete';
             END;",
        )?;
        Ok(())
    }

    fn reset_audit_counts(storage: &Path) -> Result<()> {
        let db = Connection::open(storage.join("rustle-sync.sqlite3"))?;
        db.execute("UPDATE _audit_counts SET count = 0", [])?;
        Ok(())
    }

    fn audit_counts(storage: &Path) -> Result<BTreeMap<String, i64>> {
        let db = Connection::open(storage.join("rustle-sync.sqlite3"))?;
        let mut stmt = db.prepare("SELECT op, count FROM _audit_counts")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        Ok(rows)
    }

    #[test]
    fn incremental_flush_avoids_rewriting_unchanged_events() -> Result<()> {
        let (dir, diagnostics) = open_test_diagnostics()?;
        install_audit_triggers(dir.path())?;

        for i in 0..50 {
            diagnostics.record("folder", &format!("event {i}"), Some("f1".into()));
        }
        diagnostics.flush();
        let counts = audit_counts(dir.path())?;
        assert_eq!(counts["event_insert"], 50);
        assert_eq!(counts["event_delete"], 0);
        assert_eq!(counts["event_update"], 0);

        // Idle flush must perform zero SQLite writes.
        reset_audit_counts(dir.path())?;
        diagnostics.flush();
        let counts = audit_counts(dir.path())?;
        assert!(counts.values().all(|&count| count == 0), "{counts:?}");

        // Appending one event inserts only that single row without touching the existing 50 rows.
        diagnostics.record("folder", "event 50", Some("f1".into()));
        diagnostics.flush();
        let counts = audit_counts(dir.path())?;
        assert_eq!(counts["event_insert"], 1);
        assert_eq!(counts["event_delete"], 0);
        assert_eq!(counts["event_update"], 0);

        // Recording a folder alert inserts one alert and one alert event without rewriting events.
        reset_audit_counts(dir.path())?;
        let err = anyhow::anyhow!("peer handshake rejected");
        diagnostics.observe_folder_error("f1".into(), Some(&err));
        diagnostics.flush();
        let counts = audit_counts(dir.path())?;
        assert_eq!(counts["event_insert"], 1);
        assert_eq!(counts["event_delete"], 0);
        assert_eq!(counts["alert_insert"], 1);
        assert_eq!(counts["alert_update"], 0);
        assert_eq!(counts["alert_delete"], 0);

        // Repeating the identical alert within the throttle interval updates in-memory last_seen
        // without triggering any SQLite write on periodic flush.
        reset_audit_counts(dir.path())?;
        {
            let mut state = diagnostics.state.lock().unwrap();
            let alert = state.journal.alerts.get_mut("f1").unwrap();
            alert.persisted_last_seen = now() - (ALERT_LAST_SEEN_FLUSH_INTERVAL - 5);
            alert.last_seen = alert.persisted_last_seen;
        }
        diagnostics.observe_folder_error("f1".into(), Some(&err));
        diagnostics.flush();
        let counts = audit_counts(dir.path())?;
        assert!(
            counts.values().all(|&count| count == 0),
            "throttled last_seen update must not write SQLite: {counts:?}"
        );
        {
            let state = diagnostics.state.lock().unwrap();
            let alert = state.journal.alerts.get("f1").unwrap();
            assert!(alert.last_seen > alert.persisted_last_seen);
        }

        // Clean shutdown flushes the buffered alert last_seen without touching diagnostic_events.
        diagnostics.flush_shutdown();
        let counts = audit_counts(dir.path())?;
        assert_eq!(counts["event_insert"], 0);
        assert_eq!(counts["event_delete"], 0);
        assert_eq!(counts["event_update"], 0);
        assert_eq!(counts["alert_insert"], 0);
        assert_eq!(counts["alert_update"], 1);
        assert_eq!(counts["alert_delete"], 0);

        // Once ALERT_LAST_SEEN_FLUSH_INTERVAL has elapsed, a repeated alert updates only that
        // alert row on periodic flush and still leaves diagnostic_events untouched.
        reset_audit_counts(dir.path())?;
        {
            let mut state = diagnostics.state.lock().unwrap();
            let alert = state.journal.alerts.get_mut("f1").unwrap();
            alert.persisted_last_seen = now() - ALERT_LAST_SEEN_FLUSH_INTERVAL;
            alert.last_seen = alert.persisted_last_seen;
        }
        diagnostics.observe_folder_error("f1".into(), Some(&err));
        diagnostics.flush();
        let counts = audit_counts(dir.path())?;
        assert_eq!(counts["event_insert"], 0);
        assert_eq!(counts["event_delete"], 0);
        assert_eq!(counts["alert_update"], 1);
        assert_eq!(counts["alert_delete"], 0);

        // Clearing the alert deletes only that alert row and appends the single clear event.
        reset_audit_counts(dir.path())?;
        diagnostics.observe_folder_error("f1".into(), None);
        diagnostics.flush();
        let counts = audit_counts(dir.path())?;
        assert_eq!(counts["event_insert"], 1);
        assert_eq!(counts["event_delete"], 0);
        assert_eq!(counts["alert_delete"], 1);

        // Reloading from SQLite reproduces the exact in-memory journal.
        let reloaded = Diagnostics::new(dir.path())?;
        let orig = diagnostics.state.lock().unwrap();
        let next = reloaded.state.lock().unwrap();
        assert_eq!(next.journal.sequence, orig.journal.sequence);
        assert_eq!(next.journal.events.len(), orig.journal.events.len());
        assert_eq!(next.journal.alerts.len(), orig.journal.alerts.len());
        Ok(())
    }

    #[test]
    fn incremental_flush_handles_trim_read_and_sequence_persistence() -> Result<()> {
        let (dir, diagnostics) = open_test_diagnostics()?;
        install_audit_triggers(dir.path())?;

        for i in 0..LIMIT {
            diagnostics.record("folder", &format!("event {i}"), None);
        }
        diagnostics.flush();
        reset_audit_counts(dir.path())?;

        // Adding 3 more events trims only the 3 oldest persisted rows and inserts only the 3 new rows.
        for i in 0..3 {
            diagnostics.record("folder", &format!("overflow {i}"), None);
        }
        diagnostics.flush();
        let counts = audit_counts(dir.path())?;
        assert_eq!(counts["event_insert"], 3);
        assert_eq!(counts["event_delete"], 3);
        assert_eq!(counts["event_update"], 0);

        // Marking a persisted notification read updates only that single row.
        reset_audit_counts(dir.path())?;
        let err = anyhow::anyhow!("disk quota exceeded");
        diagnostics.observe_folder_error("f2".into(), Some(&err));
        diagnostics.flush();
        let alert_event_id = diagnostics.state.lock().unwrap().journal.sequence;
        reset_audit_counts(dir.path())?;
        {
            let mut state = diagnostics.state.lock().unwrap();
            let event = state
                .journal
                .events
                .iter_mut()
                .find(|event| event.id == alert_event_id)
                .unwrap();
            event.unread = false;
            state.pending.note_event_read(alert_event_id);
        }
        diagnostics.flush();
        let counts = audit_counts(dir.path())?;
        assert_eq!(counts["event_insert"], 0);
        assert_eq!(counts["event_delete"], 0);
        assert_eq!(counts["event_update"], 1);

        // Verify reloaded state matches SQLite including unread=false and sqlite_sequence.
        let reloaded = Diagnostics::new(dir.path())?;
        let state = reloaded.state.lock().unwrap();
        assert_eq!(state.journal.events.len(), LIMIT);
        assert_eq!(state.journal.sequence, (LIMIT + 4) as u64);
        assert_eq!(state.journal.events.front().unwrap().id, 5);
        assert!(!state.journal.events.back().unwrap().unread);
        Ok(())
    }

    #[test]
    fn observe_folder_error_ignores_direct_and_wrapped_clean_disconnects() -> Result<()> {
        let (_dir, diagnostics) = open_test_diagnostics()?;

        let direct_eof: anyhow::Error =
            std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into();
        let context_eof =
            anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::UnexpectedEof))
                .context("reading peer frame");
        let nested_eof = anyhow::Error::new(WrappedIoError(std::io::Error::from(
            std::io::ErrorKind::UnexpectedEof,
        )));
        let nested_reset = anyhow::Error::new(WrappedIoError(std::io::Error::from(
            std::io::ErrorKind::ConnectionReset,
        )))
        .context("peer stream closed");

        for err in [direct_eof, context_eof, nested_eof, nested_reset] {
            diagnostics.observe_folder_error("f1".into(), Some(&err));
        }

        let state = diagnostics.state.lock().unwrap();
        assert!(state.journal.alerts.is_empty());
        assert!(state.journal.events.is_empty());
        assert!(!state.pending.has_pending(&state.journal));
        Ok(())
    }

    #[test]
    fn sequence_persists_when_unflushed_events_are_pruned_before_flush() -> Result<()> {
        let (dir, diagnostics) = open_test_diagnostics()?;
        install_audit_triggers(dir.path())?;

        diagnostics.record("folder", "persisted event", None);
        diagnostics.flush();
        reset_audit_counts(dir.path())?;

        diagnostics.record("folder", "unflushed event", None);
        {
            let mut state = diagnostics.state.lock().unwrap();
            let removed: Vec<u64> = state.journal.events.iter().map(|event| event.id).collect();
            state.journal.events.clear();
            for id in removed {
                state.pending.note_event_deleted(id);
            }
        }
        diagnostics.flush();
        let counts = audit_counts(dir.path())?;
        assert_eq!(counts["event_insert"], 0);
        assert_eq!(counts["event_delete"], 1);

        let reloaded = Diagnostics::new(dir.path())?;
        let state = reloaded.state.lock().unwrap();
        assert!(state.journal.events.is_empty());
        assert_eq!(state.journal.sequence, 2);
        Ok(())
    }
}
