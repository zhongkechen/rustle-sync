// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io;
use std::ops::Bound::{Excluded, Included, Unbounded};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};

use crate::bencode::{bytes, decode, dict, encode, frame, int, Dict, Value, MAX_RECORD};
use crate::crypto::{decrypt_main, encrypt_main, random, read_path, safe_component, RelativePath};
use crate::folder::{entry_path, newer, now, visible_name, Folder, Stamp, Tree};
use crate::rate::Rates;
use crate::transfer::{self, read_u32, Upload, V2, V3};
use crate::wire::{
    decode_record, decode_record_sized, ChannelId, MuxFrame, Tunnel, OPERATION_TIMEOUT, VERSION,
};

// Only a positively verified unchanged reconcile may extend a poll.
pub(crate) const MAX_IDLE_POLL: Duration = Duration::from_secs(12);
// Keep the public roster's pre-existing recent-contact window. Route
// fallback needs a separate grace across intentional idle polling.
pub(crate) const PEER_RECENT_SECONDS: i64 = 5;
pub(crate) const DIRECT_ROUTE_RECENT_SECONDS: u64 = 15;
pub(crate) fn idle_poll(streak: u8) -> Duration {
    Duration::from_secs(3 * (1u64 << streak.min(2))).min(MAX_IDLE_POLL)
}

const MAX_CHANNELS: usize = 32;
const MAX_SUBSTREAM_BUFFER: usize = MAX_RECORD + 64;
const SESSION_BUFFER_BUDGET: usize = 2 * MAX_SUBSTREAM_BUFFER;
const MAX_PACKETS_PER_DISPATCH: usize = 128;
const FILE_PAGE: usize = 256;
const MAX_PAGES: usize = 4096;
const MAX_QUERY_PATHS: usize = 1000;
const MAX_NODE_CHILDREN: usize = 1000;
const MAX_NODE_OFFSET: usize = FILE_PAGE * MAX_PAGES;
const OFFER_PAGE: usize = 128;
const OFFER_POLL_INTERVAL: Duration = Duration::from_millis(100);
const OFFER_WINDOW: usize = OFFER_PAGE * 2;
const MAX_PENDING_OFFERS: usize = FILE_PAGE * 8;
const MAX_PENDING_OFFER_BYTES: usize = MAX_RECORD * 8;

#[derive(Default)]
struct PendingOffers {
    batches: VecDeque<(Vec<Value>, usize)>,
    entries: usize,
    bytes: usize,
}

impl PendingOffers {
    fn check_capacity(&self, entries: usize, bytes: usize) -> Result<()> {
        ensure!(
            entries <= MAX_PENDING_OFFERS - self.entries
                && bytes <= MAX_PENDING_OFFER_BYTES - self.bytes,
            "too many pending offer entries or bytes"
        );
        Ok(())
    }

    fn push(&mut self, entries: &[Value], bytes: usize) -> Result<()> {
        self.check_capacity(entries.len(), bytes)?;
        if !entries.is_empty() {
            self.entries += entries.len();
            self.bytes += bytes;
            self.batches.push_back((entries.to_vec(), bytes));
        }
        Ok(())
    }

    fn pop(&mut self) -> Option<Vec<Value>> {
        let (entries, bytes) = self.batches.pop_front()?;
        self.entries -= entries.len();
        self.bytes -= bytes;
        Some(entries)
    }
}

// The sender's preferred page size is not a wire limit. Bound the whole pull.
const MAX_MANIFEST_ENTRIES: usize = 2_097_152;
const MAX_MANIFEST_BYTES: usize = 256 * 1024 * 1024;
const MAX_DIFF_NODE_PAGES: usize = 128;

#[derive(Default)]
struct DiffBudget {
    pages: usize,
    children: usize,
    bytes: usize,
}

/// Decode one digest-associated v4 entry. The caller checks complete
/// bitlist consumption. Unlike signed metadata, this is a source hint.
/// The low nibble is the base state; extra bits 0x10/0x20/0x40 do not
/// change record length. 0x08 means the peer is not advertising pieces.
fn read_availability_count(main: &Value, bits: &[u8], offset: &mut usize) -> Result<i64> {
    let count = main.number_or("npieces", 0)?;
    let state = main.num("state")?;
    ensure!(count >= 0, "invalid manifest piece count");
    let flag = *bits
        .get(*offset)
        .context("truncated availability bitlist")?;
    *offset += 1;
    Ok(match flag & 0x0f {
        1 if state == 1 => count,
        2 => 0,
        8 => 0,
        4 if state == 1 && bits.len().saturating_sub(*offset) >= 8 => {
            let have = i64::from(u32::from_le_bytes(bits[*offset..*offset + 4].try_into()?));
            *offset += 8;
            ensure!(0 < have && have < count, "invalid partial piece count");
            have
        }
        _ => bail!("invalid availability flag"),
    })
}

fn availability_summary_reason(
    tree: &Tree,
    key: &crate::crypto::ShareKey,
    hash: &[u8],
    bits: &[u8],
) -> &'static str {
    if bits.is_empty() || hash.len() != key.digest_size() {
        return "bitlist_missing_no_cache";
    }
    if key.hash(&[tree.root(), bits].concat()) != hash {
        return "bitlist_hash_mismatch";
    }
    "bitlist_decode_error"
}

/// Check the complete compact summary against the authenticated, same-root
/// local snapshot. This authenticates the *association*, not possession.
fn same_root_counts(
    tree: &Tree,
    key: &crate::crypto::ShareKey,
    hash: &[u8],
    bits: &[u8],
) -> Result<Vec<i64>> {
    ensure!(
        !bits.is_empty()
            && hash.len() == key.digest_size()
            && key.hash(&[tree.root(), bits].concat()) == hash,
        "availability summary differs from the advertised snapshot"
    );
    check_manifest_budget(tree.entries.len(), bits.len())?;
    let mut offset = 0;
    let counts = tree
        .entries
        .values()
        .map(|entry| read_availability_count(entry.field("main")?, bits, &mut offset))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        offset == bits.len(),
        "availability bitlist does not match manifest"
    );
    Ok(counts)
}

type DiagnosticCallback = Box<dyn Fn(&str) + Send>;
type PeerNameCallback = Box<dyn Fn(&str) + Send>;

fn peer_display_name(raw: &[u8]) -> Option<&str> {
    if raw.len() > 256 {
        return None;
    }
    let name = std::str::from_utf8(raw).ok()?.trim();
    (!name.is_empty() && !name.chars().any(char::is_control)).then_some(name)
}

pub(crate) struct Session {
    tunnel: Tunnel,
    folder: Arc<Folder>,
    paused: Arc<AtomicBool>,
    rates: Arc<Rates>,
    published: Option<BTreeMap<RelativePath, Published>>,
    strict: bool,
    idle_backoff: bool,
    verbose: bool,
    incoming: bool,
    reconciling: bool,
    reconcile_deferred: bool,
    outbound: HashMap<ChannelId, Outbound>,
    inbound: HashMap<ChannelId, Inbound>,
    offered: PendingOffers,
    served: HashSet<RelativePath>,
    // What the peer actually supplied on this authenticated tunnel. The
    // folder cache is a data hint, not a receipt on a newly opened tunnel.
    seen_remote_availability: Option<(Vec<u8>, Vec<u8>)>,
    device_name: String,
    time_limit: u64,
    diagnostic: Option<DiagnosticCallback>,
    peer_name: Option<PeerNameCallback>,
    reconciled: Option<Box<dyn Fn() + Send>>,
    #[cfg(test)]
    manifest_requests: usize,
    #[cfg(test)]
    manifest_paths: Vec<Vec<u8>>,
    #[cfg(test)]
    availability_requests: Vec<Vec<u8>>,
    #[cfg(test)]
    offered_entries: usize,
    #[cfg(test)]
    omit_availability_bitlist: bool,
    #[cfg(test)]
    availability_flag_or: u8,
    #[cfg(test)]
    availability_only_streams: bool,
}

pub(crate) struct Published {
    pub(crate) entry: Value,
    pub(crate) source: Option<(File, Stamp, Value)>,
}

#[derive(Default)]
struct Outbound {
    accepted: bool,
    closed: bool,
    buffer: ReceiveBuffer,
}

#[derive(Default)]
struct Inbound {
    buffer: ReceiveBuffer,
    state: Option<State>,
    source: Option<Upload>,
    served: Option<RelativePath>,
}

#[derive(Default)]
struct State {
    seen_identity: bool,
    same_root: bool,
    tree: Option<Arc<Tree>>,
    files: Option<ManifestCursor>,
    #[cfg(test)]
    availability_exchanged: bool,
}

/// A cursor pins the immutable tree advertised for this query. Keep only
/// nonoverlapping requested prefixes and the last returned path, not a clone
/// of every matching signed record. Repeated or nested requests must yield
/// each record once, in component order, as the former full-tree scan did.
struct ManifestCursor {
    tree: Arc<Tree>,
    prefixes: VecDeque<RelativePath>,
    after: Option<RelativePath>,
    remaining: usize,
}

impl ManifestCursor {
    fn new(tree: Arc<Tree>, mut paths: Vec<RelativePath>) -> Self {
        paths.sort_unstable();
        let mut prefixes: VecDeque<RelativePath> = VecDeque::new();
        for path in paths {
            if !prefixes
                .back()
                .is_some_and(|parent| path.starts_with(parent))
            {
                prefixes.push_back(path);
            }
        }
        // The wire response includes an exact remaining count. Counting
        // ranges needs no record copies and does not visit unrelated paths.
        let remaining = prefixes
            .iter()
            .map(|prefix| {
                if prefix.is_empty() {
                    tree.entries.len()
                } else {
                    tree.entries_under(prefix).count()
                }
            })
            .sum();
        Self {
            tree,
            prefixes,
            after: None,
            remaining,
        }
    }

    fn page(&mut self, limit: usize) -> Vec<Value> {
        let count = limit.min(self.remaining);
        let mut result = Vec::with_capacity(count);
        while result.len() < count {
            let Some(prefix) = self.prefixes.front() else {
                break;
            };
            let lower = self.after.as_ref().map_or(Included(prefix), Excluded);
            let room = count - result.len();
            let mut last = None;
            let mut returned = 0;
            for (path, entry) in self
                .tree
                .entries
                .range::<RelativePath, _>((lower, Unbounded))
                .take_while(|(path, _)| path.starts_with(prefix))
                .take(room)
            {
                result.push(entry.clone());
                last = Some(path);
                returned += 1;
            }
            if returned < room {
                self.prefixes.pop_front();
                self.after = None;
            } else {
                self.after = last.cloned();
            }
        }
        debug_assert_eq!(result.len(), count);
        self.remaining -= result.len();
        result
    }
}

impl Session {
    pub(crate) fn new(
        tunnel: Tunnel,
        folder: Arc<Folder>,
        paused: Arc<AtomicBool>,
        rates: Arc<Rates>,
    ) -> Self {
        Self {
            tunnel,
            folder,
            paused,
            rates,
            published: None,
            strict: false,
            idle_backoff: true,
            verbose: false,
            incoming: false,
            reconciling: false,
            reconcile_deferred: false,
            outbound: HashMap::new(),
            inbound: HashMap::new(),
            offered: PendingOffers::default(),
            served: HashSet::new(),
            seen_remote_availability: None,
            device_name: "Rustle Sync".into(),
            time_limit: 0,
            diagnostic: None,
            peer_name: None,
            reconciled: None,
            #[cfg(test)]
            manifest_requests: 0,
            #[cfg(test)]
            manifest_paths: Vec::new(),
            #[cfg(test)]
            availability_requests: Vec::new(),
            #[cfg(test)]
            offered_entries: 0,
            #[cfg(test)]
            omit_availability_bitlist: false,
            #[cfg(test)]
            availability_flag_or: 0,
            #[cfg(test)]
            availability_only_streams: false,
        }
    }

    pub(crate) fn diagnostics(&mut self, diagnostic: DiagnosticCallback) {
        self.diagnostic = Some(diagnostic);
    }

    pub(crate) fn on_peer_name(&mut self, callback: PeerNameCallback) {
        self.peer_name = Some(callback);
    }

    pub(crate) fn policy(&mut self, name: String, max_time_diff: u64) {
        self.device_name = name;
        self.time_limit = max_time_diff;
    }

    pub(crate) fn idle_backoff(&mut self, enabled: bool) {
        self.idle_backoff = enabled;
    }

    pub(crate) fn verbose(&mut self, enabled: bool) {
        self.verbose = enabled;
    }

    fn clock_acceptable(&self, response: &Value) -> bool {
        self.time_limit == 0
            || response
                .num("time")
                .map_or(true, |time| time.abs_diff(now()) <= self.time_limit)
    }

    pub(crate) fn download_chunk_size(&self, max: usize) -> usize {
        self.rates.download.chunk_size(max)
    }

    pub(crate) fn wait_download(&self, size: usize) -> Result<()> {
        self.rates.download.record(size);
        self.rates
            .download
            .wait(size, || self.check_peer_authorized().is_ok())
    }

    /// Guard the local durable portion only, never while waiting for a peer.
    pub(crate) fn download_commit(&self) -> Result<std::sync::RwLockReadGuard<'_, ()>> {
        let guard = self.rates.download_commit(&self.paused)?;
        self.check_peer_authorized()?;
        Ok(guard)
    }

    fn upload_bytes(&mut self, channel: ChannelId, data: &[u8]) -> Result<()> {
        for part in data.chunks(self.rates.upload.chunk_size(MAX_RECORD)) {
            self.rates
                .upload
                .wait(part.len(), || self.check_peer_authorized().is_ok())?;
            self.send(channel, part)?;
        }
        Ok(())
    }

    fn check_active(&self) -> Result<()> {
        ensure!(
            self.folder.running() && !self.paused.load(Ordering::Acquire),
            "folder is unavailable"
        );
        if let Some(advanced) = &self.folder.key.advanced {
            ensure!(
                advanced.active(&advanced.identity.user),
                "local advanced membership is revoked"
            );
        }
        Ok(())
    }

    fn check_peer_authorized(&self) -> Result<()> {
        self.check_active()?;
        if let Some(advanced) = &self.folder.key.advanced {
            ensure!(
                self.tunnel
                    .remote_user
                    .is_some_and(|user| advanced.active(&user)),
                "advanced peer access is revoked"
            );
        }
        Ok(())
    }

    pub(crate) fn on_reconciled(&mut self, callback: Box<dyn Fn() + Send>) {
        self.reconciled = Some(callback);
    }

    pub(crate) fn compressed_tx_bytes(&self) -> (u64, u64) {
        self.tunnel.compressed_tx_bytes()
    }

    pub(crate) fn run(&mut self, incoming: bool) -> Result<bool> {
        self.incoming = incoming;
        if !incoming {
            return self.reconcile();
        }
        let mut next_poll = Instant::now() + Duration::from_secs(1);
        let mut streak = 0u8;
        let mut last_poll = Instant::now();
        let mut observed = self.folder.sync_revision();
        loop {
            self.check_active()?;
            let revision = self.folder.sync_revision();
            if revision != observed {
                observed = revision;
                streak = 0;
                next_poll = Instant::now().max(last_poll + Duration::from_millis(500));
            }
            let wait = next_poll.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                last_poll = Instant::now();
                let idle = self.reconcile()?;
                let after = self.folder.sync_revision();
                streak = if idle && revision == after {
                    streak.saturating_add(1)
                } else {
                    0
                };
                observed = after;
                next_poll = Instant::now() + idle_poll(streak);
            } else if self.tunnel.ready(wait.min(Duration::from_millis(500)))? {
                self.dispatch()?;
                self.apply_offers()?;
            }
        }
    }

    pub(crate) fn open(&mut self) -> Result<ChannelId> {
        let id = loop {
            let id = random::<4>();
            if !self.outbound.contains_key(&id) && !self.inbound.contains_key(&id) {
                break id;
            }
        };
        ensure!(
            self.outbound.len() < MAX_CHANNELS,
            "too many outgoing channels"
        );
        self.outbound.insert(id, Outbound::default());
        self.tunnel.mux(1, id, &[])?;
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        for _ in 0..256 {
            let channel = self.outbound.get(&id).context("unknown substream")?;
            ensure!(!channel.closed, "peer closed substream during open");
            if channel.accepted {
                return Ok(id);
            }
            self.dispatch_before(deadline)?;
        }
        bail!("peer did not accept substream")
    }

    pub(crate) fn close(&mut self, id: ChannelId) -> Result<()> {
        self.outbound.remove(&id);
        self.tunnel.mux(4, id, &[])
    }

    pub(crate) fn send(&mut self, id: ChannelId, payload: &[u8]) -> Result<()> {
        self.tunnel.mux(3, id, payload)
    }

    pub(crate) fn start_file_login(
        &mut self,
        channel: &mut ChannelId,
        request: &[u8],
    ) -> Result<()> {
        self.send(*channel, request)?;
        let mut header = self.read_channel(*channel, V2.len());
        // A peer can retire a previous transfer by closing just this
        // channel. Retry an unanswered one-shot login once, never a
        // partial reply, a tunnel failure or an operation that writes data.
        if self.strict
            && header.is_err()
            && self
                .outbound
                .get(channel)
                .is_some_and(|c| c.closed && c.buffer.is_empty())
        {
            self.outbound.remove(channel);
            std::thread::sleep(Duration::from_secs(1));
            *channel = self.open()?;
            self.send(*channel, request)?;
            header = self.read_channel(*channel, V2.len());
        }
        ensure!(header? == V2, "v2 login did not verify");
        Ok(())
    }

    pub(crate) fn read_channel(&mut self, id: ChannelId, size: usize) -> Result<Vec<u8>> {
        self.read_channel_before(id, size, Instant::now() + OPERATION_TIMEOUT)
    }

    fn read_channel_before(
        &mut self,
        id: ChannelId,
        size: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        ensure!(size <= MAX_RECORD, "substream packet exceeds wire limit");
        loop {
            self.check_active()?;
            let channel = self.outbound.get_mut(&id).context("unknown substream")?;
            if let Some(bytes) = channel.buffer.take(size) {
                return Ok(bytes);
            }
            if channel.closed {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            self.dispatch_before(deadline)?;
        }
    }

    pub(crate) fn packet(&mut self, id: ChannelId) -> Result<Vec<u8>> {
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        let length = read_u32(&self.read_channel_before(id, 4, deadline)?);
        self.read_channel_before(id, length, deadline)
    }

    fn expect(&mut self, id: ChannelId, kind: &[u8]) -> Result<Value> {
        for _ in 0..32 {
            let msg = decode_record(&self.packet(id)?)?;
            let message = msg.data("m")?;
            if message == kind {
                return Ok(msg);
            }
            ensure!(message != b"error", "peer returned a state error");
        }
        bail!("expected state response did not arrive")
    }

    fn dispatch(&mut self) -> Result<()> {
        self.check_active()?;
        // Return to the idle reconciliation loop after a complete heartbeat.
        let frame = self.tunnel.receive_idle()?;
        self.dispatch_frame(frame)
    }

    fn dispatch_before(&mut self, deadline: Instant) -> Result<()> {
        self.check_active()?;
        let frame = self.tunnel.receive_before(deadline)?;
        self.dispatch_frame(frame)
    }

    fn dispatch_frame(&mut self, frame: MuxFrame) -> Result<()> {
        let MuxFrame {
            op,
            channel: id,
            payload,
        } = frame;
        if op == 5 {
            return Ok(());
        }
        let allocated = self
            .outbound
            .values()
            .map(|channel| channel.buffer.capacity())
            .chain(
                self.inbound
                    .values()
                    .map(|channel| channel.buffer.capacity()),
            )
            .sum();
        if let Some(channel) = self.outbound.get_mut(&id) {
            match op {
                2 => channel.accepted = true,
                3 => channel.buffer.append_budgeted(&payload, allocated)?,
                4 => channel.closed = true,
                _ => {}
            }
            return Ok(());
        }
        if op == 1 {
            if self.inbound.len() >= MAX_CHANNELS || self.inbound.contains_key(&id) {
                self.tunnel.mux(4, id, &[])?;
            } else {
                self.inbound.insert(id, Inbound::default());
                self.tunnel.mux(2, id, &[])?;
            }
        } else if let Some(mut channel) = self.inbound.remove(&id) {
            if op == 3 {
                channel.buffer.append_budgeted(&payload, allocated)?;
                if self.process(id, &mut channel)? {
                    self.inbound.insert(id, channel);
                }
            } else if op == 4 {
                if let Some(path) = channel.served {
                    self.served.insert(path);
                }
            } else {
                self.inbound.insert(id, channel);
            }
        }
        Ok(())
    }

    fn process(&mut self, id: ChannelId, channel: &mut Inbound) -> Result<bool> {
        if channel.state.is_none() && channel.source.is_none() && channel.served.is_none() {
            if channel.buffer.as_slice().first() == Some(&19) {
                if channel.buffer.len() < V2.len() + 4 {
                    return Ok(true);
                }
                let version = channel.buffer.as_slice()[..V2.len()].to_vec();
                ensure!(
                    version == V2 || version == V3,
                    "unknown file substream protocol"
                );
                let size = read_u32(&channel.buffer.as_slice()[V2.len()..V2.len() + 4]);
                ensure!((1..=4096).contains(&size), "invalid file login length");
                let end = V2.len() + 4 + size;
                if channel.buffer.len() < end {
                    return Ok(true);
                }
                let login = decode(&channel.buffer.as_slice()[V2.len() + 4..end])?;
                channel.buffer.consume(end);
                match self.upload(&login, &version) {
                    Ok((path, upload)) => {
                        channel.served = Some(path);
                        let plain_encrypted = self.plain_manifest();
                        if version == V3 {
                            let reply = if plain_encrypted {
                                upload.v3_reply_plain()?
                            } else {
                                upload.v3_reply()?
                            };
                            self.upload_bytes(id, &frame(&reply)?)?;
                            self.rates.upload.record(reply.data("data")?.len());
                        } else {
                            let upload = upload.with_plain_pieces(plain_encrypted);
                            for payload in upload.v2_greeting(&login)? {
                                self.send(id, &payload)?;
                            }
                            channel.source = Some(upload);
                        }
                    }
                    Err(_) => {
                        self.tunnel.mux(4, id, &[])?;
                        return Ok(false);
                    }
                }
            } else if !channel.buffer.is_empty() {
                channel.state = Some(State::default());
            }
        }
        // Mux may coalesce substream writes. Check cancellation for every
        // packet and bound synchronous work before returning to the dispatcher.
        for _ in 0..MAX_PACKETS_PER_DISPATCH {
            self.check_active()?;
            let Some(data) = channel.buffer.pop_packet()? else {
                return Ok(true);
            };
            if let Some(state) = &mut channel.state {
                let (message, record_size) = decode_record_sized(&data)?;
                if !self.state_sized(id, state, message, record_size)? {
                    return Ok(false);
                }
            } else if let Some(upload) = &mut channel.source {
                if let Some(reply) = upload.handle(&data)? {
                    if reply.get(4) == Some(&7) {
                        self.upload_bytes(id, &reply)?;
                        self.rates.upload.record(reply.len() - 13);
                    } else {
                        self.send(id, &reply)?;
                    }
                }
            }
        }
        ensure!(
            channel.buffer.packet_length()?.is_none(),
            "too many packets in one dispatch"
        );
        Ok(true)
    }

    fn upload(&self, login: &Value, version: &[u8]) -> Result<(RelativePath, Upload)> {
        ensure!(
            self.rates.upload.enabled(),
            "uploads are paused by the weekly schedule"
        );
        // On verified 36-byte sessions both peers prove enc_key via SRP and
        // exchange plaintext paths/payloads on both v2 and v3. type=4
        // ciphertext sessions keep encrypted v2 paths/pieces and refuse v3 so
        // F-key isolation is preserved.
        let plain_encrypted = self.plain_manifest();
        ensure!(
            !(version == V3 && self.folder.key.encrypted() && !plain_encrypted),
            "encrypted sessions do not support direct torrents"
        );
        let requested: RelativePath = login
            .data("f")?
            .split(|&byte| byte == b'/')
            .map(<[u8]>::to_vec)
            .collect();
        ensure!(
            (1..=32).contains(&requested.len()) && requested.iter().all(|part| visible_name(part)),
            "invalid upload path"
        );
        let path = if plain_encrypted {
            self.folder.key.wire_path(&requested)
        } else {
            requested.clone()
        };
        let tree = self.wire_tree()?;
        let entry = tree.entries.get(&path).context("unknown file version")?;
        let peer = if version == V2 && login.get("p").is_none() && login.get("s").is_none() {
            None
        } else {
            Some(self.tunnel.remote)
        };
        let mut expected = transfer::login(entry, &self.folder.key, peer)?;
        if plain_encrypted {
            expected.put("f", bytes(requested.join(&b'/')));
        }
        ensure!(
            *login == expected,
            "file login does not match the signed version"
        );
        let upload = if let Some(published) = &self.published {
            let (file, snapshot, info) = published
                .get(&path)
                .and_then(|item| item.source.as_ref())
                .context("publication has no such content")?;
            Upload::new(
                file.try_clone()?,
                *snapshot,
                info.clone(),
                entry,
                &self.folder.key,
            )?
        } else {
            self.folder.upload(&path, entry.data("sig")?)?
        };
        Ok((path, upload))
    }

    fn identity(&self) -> Value {
        let pk = self
            .folder
            .public()
            .map(|key| key.to_bytes())
            .unwrap_or([0; 32]);
        dict([
            ("m", bytes(b"id")),
            ("name", bytes(&self.device_name)),
            ("peer", bytes(self.tunnel.local)),
            ("share", bytes(&self.tunnel.share)),
            ("pk", bytes(pk)),
            ("tags", Value::List(vec![])),
            ("v", bytes(VERSION)),
        ])
    }

    fn check_identity(&self, msg: &Value) -> Result<Option<ed25519_dalek::VerifyingKey>> {
        ensure!(
            msg.data("peer")? == self.tunnel.remote && msg.data("share")? == self.tunnel.share,
            "state identity differs from authenticated tunnel"
        );
        // Advanced manifests use the signer's ACL entry, not an id.pk.
        let public = if self.folder.key.advanced.is_some() {
            None
        } else if msg.get("pk").is_some() {
            self.folder.remember_public(msg.data("pk")?)?
        } else {
            // A new reader can request the first root before it has learned the writer's key.
            let public = self.folder.public().context("missing share public key")?;
            Some(
                self.folder
                    .key
                    .verify_public(public.as_bytes())
                    .context("invalid local share public key")?,
            )
        };
        if let Some((name, callback)) = msg
            .get("name")
            .and_then(|value| value.bytes().ok())
            .and_then(peer_display_name)
            .zip(self.peer_name.as_ref())
        {
            callback(name);
        }
        Ok(public)
    }

    #[cfg(test)]
    fn state(&mut self, id: ChannelId, state: &mut State, message: Value) -> Result<bool> {
        self.state_sized(id, state, message, 0)
    }

    fn state_sized(
        &mut self,
        id: ChannelId,
        state: &mut State,
        message: Value,
        record_size: usize,
    ) -> Result<bool> {
        let kind = message.data("m")?;
        #[cfg(test)]
        if self.availability_only_streams {
            if state.availability_exchanged {
                assert!(
                    !matches!(
                        kind,
                        b"get_nodes" | b"get_files" | b"get_files_next" | b"files"
                    ),
                    "metadata reused the completed availability substream"
                );
            }
            if kind == b"get_have_pieces" && state.same_root {
                state.availability_exchanged = true;
            }
        }
        // A separate notification stream can precede the merge stream.
        // Periodic reconciliation handles the hint. It grants no access.
        if kind == b"state_notify" {
            if !self.reconciling && !self.unchanged_selective_notice(&message).unwrap_or(false) {
                self.folder.notify_sync();
            }
            return Ok(true);
        }
        let response = if kind == b"id" {
            self.check_identity(&message)?;
            state.seen_identity = true;
            self.identity()
        } else {
            ensure!(state.seen_identity, "state request preceded peer identity");
            match kind {
                b"get_root" => {
                    if !self.clock_acceptable(&message) {
                        self.tunnel.message(
                            id,
                            &dict([
                                ("m", bytes(b"error")),
                                ("code", int(300)),
                                ("message", bytes(b"Clock skew exceeds sync_max_time_diff")),
                            ]),
                        )?;
                        bail!("peer clock skew exceeds sync_max_time_diff");
                    }
                    if !self.strict {
                        self.folder.scan()?;
                    }
                    let tree = self.state_tree()?;
                    let root = bytes(tree.root());
                    state.same_root = message.data("hash").is_ok_and(|hash| hash == tree.root());
                    state.tree = Some(tree);
                    state.files = None;
                    let mut response = dict([
                        ("m", bytes(b"root")),
                        ("hash", root),
                        ("time", Value::Int(now())),
                        ("your_time", Value::Int(message.number_or("time", 0)?)),
                        ("extra", dict([])),
                    ]);
                    if let Some(key) = &self.folder.key.advanced {
                        response.put("acl_hash", bytes(key.hash()));
                    }
                    response
                }
                b"get_acl_nodes" => {
                    let key = self
                        .folder
                        .key
                        .advanced
                        .as_ref()
                        .context("not an advanced share")?;
                    let nodes = key
                        .hashes()
                        .into_iter()
                        .map(|(id, hash)| dict([("id", bytes(id)), ("hash", bytes(hash))]))
                        .collect();
                    dict([("m", bytes(b"acl_nodes")), ("list", Value::List(nodes))])
                }
                b"get_acl_entries" => {
                    let key = self
                        .folder
                        .key
                        .advanced
                        .as_ref()
                        .context("not an advanced share")?;
                    let ids = message.field("list")?.list()?;
                    ensure!(ids.len() <= 4096, "too many requested ACL records");
                    let records = key.entries(ids)?;
                    ensure!(
                        encode(&dict([
                            ("m", bytes(b"acl_entries")),
                            ("list", Value::List(records.clone())),
                        ]))
                        .len()
                            <= MAX_RECORD,
                        "advanced ACL exceeds the wire record limit"
                    );
                    dict([("m", bytes(b"acl_entries")), ("list", Value::List(records))])
                }
                b"acl_entries" => {
                    self.folder
                        .accept_acl(message.field("list")?.list()?, None)?;
                    dict([("m", bytes(b"acl_entries_accepted"))])
                }
                b"get_nodes" => {
                    self.check_peer_authorized()?;
                    let paths = message.field("paths")?.list()?;
                    ensure!(
                        !paths.is_empty() && paths.len() <= MAX_QUERY_PATHS,
                        "invalid directory query count"
                    );
                    let tree = state
                        .tree
                        .as_ref()
                        .context("directory request preceded root request")?;
                    let mut queries = Vec::new();
                    let mut seen = HashSet::new();
                    for query in paths {
                        let (path, offset) = if matches!(query, Value::Dict(_)) {
                            (query.data("path")?, query.number_or("from", 0)?.try_into()?)
                        } else {
                            (query.bytes()?, 0)
                        };
                        ensure!(offset <= MAX_NODE_OFFSET, "directory offset exceeds limit");
                        ensure!(seen.insert(path), "duplicate directory query");
                        let components = query_path(path);
                        let available = tree.remaining_children(&components, offset);
                        queries.push((path, components, offset, available));
                    }
                    // Reserve a child for each nonempty page, so every
                    // continuing path advances. Empty pages cost nothing.
                    let mut pending = queries.iter().filter(|(_, _, _, count)| *count > 0).count();
                    let mut remaining = MAX_NODE_CHILDREN;
                    let mut nodes = Dict::new();
                    for (path, components, offset, available) in queries {
                        if available > 0 {
                            pending -= 1;
                        }
                        let limit = available.min(remaining - pending);
                        nodes.insert(path.to_vec(), tree.node(&components, offset, limit));
                        // The chosen limit is at most the number of remaining
                        // children in the immutable tree, so all slots are used.
                        remaining -= limit;
                    }
                    dict([("m", bytes(b"nodes")), ("nodes", Value::Dict(nodes))])
                }
                b"get_files" | b"get_files_next" => {
                    self.check_peer_authorized()?;
                    if kind == b"get_files" {
                        #[cfg(test)]
                        {
                            self.manifest_requests += 1;
                        }
                        let paths = message.field("paths")?.list()?;
                        #[cfg(test)]
                        self.manifest_paths.extend(
                            paths
                                .iter()
                                .map(|path| path.bytes().unwrap_or_default().to_vec()),
                        );
                        ensure!(
                            paths.len() <= MAX_QUERY_PATHS,
                            "invalid manifest query count"
                        );
                        let paths: Vec<_> = paths
                            .iter()
                            .map(|path| Ok(query_path(path.bytes()?)))
                            .collect::<Result<_>>()?;
                        let tree = state
                            .tree
                            .as_ref()
                            .context("manifest request preceded root request")?;
                        state.files = Some(ManifestCursor::new(Arc::clone(tree), paths));
                    }
                    let (entries, remaining) = if let Some(cursor) = &mut state.files {
                        let page = cursor.page(FILE_PAGE);
                        (page, cursor.remaining)
                    } else {
                        (Vec::new(), 0)
                    };
                    if remaining == 0 {
                        state.files = None;
                    }
                    dict([
                        ("m", bytes(b"files")),
                        ("files", Value::List(entries)),
                        ("more", int(remaining)),
                    ])
                }
                b"get_have_pieces" => {
                    self.check_peer_authorized()?;
                    let tree = state
                        .tree
                        .as_ref()
                        .context("availability request preceded root request")?;
                    let (hash, bits) = tree.availability(&self.folder.key)?;
                    #[cfg(test)]
                    let (hash, bits) = if self.availability_flag_or == 0 {
                        (hash.to_vec(), bits.to_vec())
                    } else {
                        let mut mutated = bits.to_vec();
                        let mut offset = 0;
                        while offset < mutated.len() {
                            let base = mutated[offset] & 0x0f;
                            mutated[offset] |= self.availability_flag_or;
                            offset += if base == 4 { 9 } else { 1 };
                        }
                        let digest = self.folder.key.hash(&[tree.root(), &mutated].concat());
                        (digest, mutated)
                    };
                    #[cfg(not(test))]
                    let (hash, bits) = (hash.to_vec(), bits.to_vec());
                    let previous = message
                        .get("prev_hash")
                        .cloned()
                        .unwrap_or(bytes(vec![0; self.folder.key.digest_size()]));
                    #[cfg(test)]
                    self.availability_requests.push(previous.bytes()?.to_vec());
                    let reverse = if matches!(self.folder.key.kind, b'A' | b'B') && state.same_root
                    {
                        self.seen_remote_availability
                            .as_ref()
                            .filter(|(root, _)| root == tree.root())
                            .map_or_else(
                                || bytes(vec![0; self.folder.key.digest_size()]),
                                |(_, hash)| bytes(hash),
                            )
                    } else {
                        previous.clone()
                    };
                    #[cfg(test)]
                    if self.availability_only_streams
                        && self.availability_requests.len() == 1
                        && state.same_root
                        && self.seen_remote_availability.is_none()
                    {
                        assert_eq!(reverse.bytes()?, vec![0; self.folder.key.digest_size()]);
                    }
                    let mut result = dict([
                        ("m", bytes(b"have_pieces")),
                        ("hash", bytes(&hash)),
                        ("prev_hash", reverse),
                    ]);
                    if !bits.is_empty() && previous.bytes()? != hash.as_slice() {
                        #[cfg(test)]
                        if self.omit_availability_bitlist {
                            self.tunnel.message(id, &result)?;
                            return Ok(true);
                        }
                        result.put("bitlist", bytes(&bits));
                    }
                    result
                }
                b"have_pieces" => {
                    // Reverse availability is only a source hint. Never
                    // replace a cache from a hash-only/malformed update or
                    // a different root; normal file requests remain verified.
                    if matches!(self.folder.key.kind, b'A' | b'B') && state.same_root {
                        if let (Some(tree), Ok(hash), Ok(bits)) =
                            (&state.tree, message.data("hash"), message.data("bitlist"))
                        {
                            if same_root_counts(tree, &self.folder.key, hash, bits).is_ok() {
                                self.seen_remote_availability =
                                    Some((tree.root().to_vec(), hash.to_vec()));
                                self.folder.remember_peer_bitlist(
                                    self.tunnel.remote,
                                    tree.root(),
                                    hash,
                                    Arc::from(bits),
                                );
                            }
                        }
                    }
                    return Ok(true);
                }
                b"files" => {
                    let items = message.field("files")?.list()?;
                    ensure!(items.len() <= FILE_PAGE * 2, "oversized offer page");
                    self.offered.check_capacity(items.len(), record_size)?;
                    let public = self.folder.public();
                    let mut verified = Vec::with_capacity(items.len());
                    for entry in items {
                        if let Some(advanced) = &self.folder.key.advanced {
                            if !advanced.verify_allow_unauthorized(entry)? {
                                continue;
                            }
                            verified.push(entry.clone());
                        } else {
                            verified.push(self.verify_session_entry(public.as_ref(), entry)?);
                        }
                    }
                    #[cfg(test)]
                    {
                        self.offered_entries += verified.len();
                    }
                    if self.verbose {
                        eprintln!(
                            "Peer offer received: transport={} dir={} entries={} bytes={} more={}",
                            self.tunnel.transport(),
                            if self.incoming { "in" } else { "out" },
                            verified.len(),
                            record_size,
                            message.number_or("more", 0)?
                        );
                    }
                    if !verified.is_empty() {
                        self.offered.push(&verified, record_size)?;
                    }
                    if message.number_or("more", 0)? == 0 {
                        // Native 3.1.3 can leave an outgoing merge channel open (holding
                        // FolderController busy) after sending its final `files` batch;
                        // closing the completed substream unblocks subsequent merges.
                        self.tunnel.mux(4, id, &[])?;
                        return Ok(false);
                    }
                    return Ok(true);
                }
                _ => bail!("unsupported state request"),
            }
        };
        self.tunnel.message(id, &response)?;
        // The responder in a one-shot outbound reconcile usually never
        // reaches its own reconcile poll before the initiator disconnects,
        // so serving state is its evidence of a completed sync exchange.
        if matches!(
            kind,
            b"get_root" | b"get_nodes" | b"get_files" | b"get_files_next" | b"get_have_pieces"
        ) {
            self.folder.last_sync.store(now(), Ordering::Relaxed);
        }
        Ok(true)
    }

    // The authenticated notification is only a scheduling hint. Suppress
    // one only when both the signed root and validated remote availability
    // match our settled local selection; all unknown/changed hints wake sync.
    fn unchanged_selective_notice(&self, message: &Value) -> Result<bool> {
        if self.folder.key.kind != b'B' || !self.folder.preferences().selective {
            return Ok(false);
        }
        let root = message.data("tree_hash")?;
        let hash = message.data("have_pieces_hash")?;
        let Some(cached) = self.folder.peer_bitlist(self.tunnel.remote, root) else {
            return Ok(false);
        };
        if cached.hash != hash {
            return Ok(false);
        }
        let tree = self.wire_tree()?;
        if tree.root() != root {
            return Ok(false);
        }
        let (local, _) = tree.availability(&self.folder.key)?;
        Ok(self
            .folder
            .availability_checkpoint(self.tunnel.remote, root)
            .is_some_and(|state| state.remote == hash && state.settled.as_deref() == Some(local))
            && self.folder.selective_idle(&tree)?)
    }

    fn apply_offers(&mut self) -> Result<()> {
        while let Some(entries) = self.offered.pop() {
            self.apply(entries)?;
        }
        Ok(())
    }

    pub(crate) fn apply(&mut self, entries: impl IntoIterator<Item = Value>) -> Result<()> {
        self.folder.scan()?;
        let folder = Arc::clone(&self.folder);
        let priority = folder.preferences().transferpriority;
        let mut sorted = Vec::new();
        let mut remote_live = BTreeSet::new();
        let mut entry_count = 0usize;
        for entry in entries {
            entry_count += 1;
            let logical = folder.key.logical(entry.field("main")?)?;
            let path = read_path(logical.field("path")?)?;
            let kind = logical.num("type")?;
            let state = logical.num("state")?;
            if state == 1 {
                remote_live.insert(path.clone());
            }
            let order = if state == 2 {
                (if kind == 5 { 3 } else { 4 }, -(path.len() as i32))
            } else if kind == 2 {
                (0, path.len() as i32)
            } else if kind == 5 {
                (2, path.len() as i32)
            } else {
                (1, path.len() as i32)
            };
            let size = logical.number_or("size", 0)?;
            let time = logical.num("time")?;
            let order = (
                order.0,
                if order.0 == 1 {
                    [0, size, -size, time, -time][priority as usize]
                } else {
                    0
                },
                order.1,
            );
            sorted.push((order, path, entry, logical));
        }
        let remote_live = Arc::new(remote_live);
        sorted.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        let split = sorted.partition_point(|(order, ..)| order.0 == 0);
        let rest = sorted.split_off(split);
        let mut directories = Vec::new();
        for (_, path, entry, logical) in sorted {
            self.check_peer_authorized()?;
            match folder.apply_without_data_deferred(&entry, &remote_live) {
                Ok(()) => {
                    if let Err(error) = folder.restore_indexed_parent_mtime(&path) {
                        self.file_error(error)?;
                    }
                    if logical.get("mtime").is_some() {
                        directories.push(entry);
                    }
                }
                // A local type conflict or a concurrent edit can block one
                // path without making the rest of this snapshot unusable.
                Err(error) => self.file_error(error)?,
            }
        }
        let mut unselected_handled = vec![false; rest.len()];
        if folder.preferences().selective {
            self.check_peer_authorized()?;
            let candidates: Vec<(usize, &Value)> = rest
                .iter()
                .enumerate()
                .filter(|(_, (order, _, _, logical))| {
                    order.0 == 1
                        && logical.num("type").ok() == Some(1)
                        && logical.num("state").ok() != Some(2)
                })
                .map(|(idx, (_, _, entry, _))| (idx, entry))
                .collect();
            if !candidates.is_empty() {
                let entries: Vec<&Value> = candidates.iter().map(|(_, entry)| *entry).collect();
                let results = folder.index_unselected_batch_with_remote_live(
                    &entries,
                    false,
                    Some(&remote_live),
                )?;
                for ((slot, _), handled) in candidates.into_iter().zip(results) {
                    unselected_handled[slot] = handled;
                }
            }
        }
        let mut pending = rest.into_iter();
        let mut handled = unselected_handled.into_iter();
        while !pending.as_slice().is_empty() {
            self.check_peer_authorized()?;
            if !self.strict && matches!(pending.as_slice().first(), Some(((4, _, _), ..))) {
                let consumed = folder.apply_absent_tombstones(
                    pending.as_slice().iter().map(|(_, _, entry, _)| entry),
                )?;
                if consumed != 0 {
                    pending.nth(consumed - 1);
                    handled.nth(consumed - 1);
                    continue;
                }
            }
            let (_, path, entry, logical) = pending.next().expect("pending entry");
            if handled.next() == Some(true) {
                continue;
            }
            let main = entry.field("main")?;
            let deleted = logical.num("state")? == 2;
            let kind = logical.num("type")?;
            let size = logical.number_or("size", 0)?;
            if !deleted && size > 0 && !self.rates.download.enabled() {
                continue;
            }
            if kind == 5 {
                if folder.key.kind == b'F' {
                    if !folder.begin_ciphertext_stream(&entry)? {
                        continue;
                    }
                    let payload = if deleted {
                        None
                    } else if (1..=65536).contains(&size)
                        && entry.number_or("have", 0)? == main.num("npieces")?
                    {
                        let mut bytes = Vec::with_capacity(size as usize);
                        let info = transfer::download(self, &entry, &folder.key, &mut bytes)?;
                        Some((bytes, info))
                    } else {
                        continue;
                    };
                    if let Err(error) = folder.finish_ciphertext_stream(&entry, payload) {
                        self.file_error(error)?;
                    }
                    continue;
                }
                let Some(attribute) = folder.begin_attribute(&entry)? else {
                    continue;
                };
                let payload = if deleted {
                    None
                } else if (1..=65536).contains(&size)
                    && entry.number_or("have", 0)? == main.num("npieces")?
                {
                    let mut bytes = Vec::with_capacity(size as usize);
                    let info = transfer::download(self, &entry, &folder.key, &mut bytes)?;
                    Some((bytes, info))
                } else {
                    continue;
                };
                if let Err(error) = folder.finish_attribute(attribute, payload) {
                    self.file_error(error)?;
                }
                continue;
            }
            let no_data = kind != 1 || size == 0;
            if deleted || no_data {
                match folder.apply_without_data_deferred(&entry, &remote_live) {
                    Ok(()) => {
                        if let Err(error) = folder.restore_indexed_parent_mtime(&path) {
                            self.file_error(error)?;
                        }
                    }
                    // A local type conflict or a concurrent edit can block one
                    // path without making the rest of this snapshot unusable.
                    Err(error) => self.file_error(error)?,
                }
            } else if entry.number_or("have", 0)? > 0 {
                let Some(incoming) =
                    folder.begin_with_remote_live(&entry, Some(Arc::clone(&remote_live)))?
                else {
                    continue;
                };
                let Some(cache) = folder.piece_store(&entry, incoming.baseline())? else {
                    continue;
                };
                let Some(info) = transfer::download_cached(self, &entry, &folder.key, &cache)?
                else {
                    continue;
                };
                match folder.finish(incoming, info, &cache, || self.download_commit()) {
                    Ok(true) => {
                        cache.clear()?;
                        if let Err(error) = folder.restore_indexed_parent_mtime(&path) {
                            self.file_error(error)?;
                        }
                        if let Some(diagnostic) = &self.diagnostic {
                            diagnostic(&format!(
                                "File received: {}",
                                String::from_utf8_lossy(&path.join(&b'/'))
                            ));
                        }
                    }
                    Ok(false) => {}
                    Err(error) => self.file_error(error)?,
                }
            }
        }
        folder.refresh_markers_if_needed()?;
        for directory in directories.iter().rev() {
            if let Err(error) = folder.reset_directory_time(directory) {
                self.file_error(error)?;
            }
        }
        if entry_count > 0 {
            folder.last_sync.store(now(), Ordering::Relaxed);
        }
        Ok(())
    }

    fn reconcile(&mut self) -> Result<bool> {
        self.reconciling = true;
        self.reconcile_deferred = false;
        let result = self.reconcile_inner();
        self.reconciling = false;
        if result.is_ok() && !self.reconcile_deferred {
            self.folder.last_sync.store(now(), Ordering::Relaxed);
            if let Some(callback) = &self.reconciled {
                callback();
            }
        }
        result
    }

    fn reconcile_inner(&mut self) -> Result<bool> {
        let started = Instant::now();
        self.check_active()?;
        self.folder.scan_for_reconcile()?;
        let wire_tree = self.wire_tree()?;
        let tree = self.state_tree_from(&wire_tree)?;
        let local_entries = tree.entries.len();
        let (mut channel, mut public, mut root) = self.open_state(tree.root())?;
        let mut root_match = root == tree.root();
        let checkpoint_enabled = self.folder.preferences().selective
            && matches!(self.folder.key.kind, b'B' | b'E' | b'H');
        let peer = self.tunnel.remote;
        let checkpoint = if checkpoint_enabled {
            self.folder.availability_checkpoint(peer, &root)
        } else {
            None
        };
        let mut observed = None;
        let mut avail_match = "na";
        let mut selective_idle = "na";
        let mut full_reason = if root_match {
            "same_root_counts_unavailable"
        } else {
            "root_mismatch"
        };
        if root_match {
            let (hash, local_bits) = tree.availability(&self.folder.key)?;
            let compact_enabled = matches!(self.folder.key.kind, b'A' | b'B');
            let cached = if matches!(self.folder.key.kind, b'A' | b'B') {
                self.folder.peer_bitlist(peer, &root)
            } else {
                None
            };
            let previous = if let Some(ref cached) = cached {
                cached.hash.clone()
            } else if let Some(state) = checkpoint.as_ref() {
                // Compare against this peer's previously observed digest,
                // not against our own local availability.
                state.remote.clone()
            } else if compact_enabled || checkpoint_enabled {
                vec![0; self.folder.key.digest_size()]
            } else {
                hash.to_vec()
            };
            self.tunnel.message(
                channel,
                &dict([
                    ("m", bytes(b"get_have_pieces")),
                    ("prev_hash", bytes(&previous)),
                ]),
            )?;
            let response = self.expect(channel, b"have_pieces")?;
            let remote_hash = response.data("hash")?;
            avail_match = if remote_hash == hash { "true" } else { "false" };
            if checkpoint_enabled && remote_hash.len() == self.folder.key.digest_size() {
                observed = Some(remote_hash.to_vec());
            }
            // Both directions have independent availability digests.
            // On a matching root send our summary only when the other end
            // has not observed it, even if its response omits its own bits.
            if matches!(self.folder.key.kind, b'A' | b'B')
                && response
                    .data("prev_hash")
                    .is_ok_and(|prev| prev.len() == hash.len() && prev != hash)
                && !local_bits.is_empty()
            {
                self.tunnel.message(
                    channel,
                    &dict([
                        ("m", bytes(b"have_pieces")),
                        ("hash", bytes(hash)),
                        ("bitlist", bytes(local_bits)),
                    ]),
                )?;
            }
            let supplied = response.data("bitlist").ok();
            let validated = if matches!(self.folder.key.kind, b'A' | b'B') {
                supplied.and_then(|bits| {
                    match same_root_counts(&tree, &self.folder.key, remote_hash, bits) {
                        Ok(counts) => {
                            self.seen_remote_availability =
                                Some((root.clone(), remote_hash.to_vec()));
                            self.folder.remember_peer_bitlist(
                                peer,
                                &root,
                                remote_hash,
                                Arc::from(bits),
                            );
                            Some(counts)
                        }
                        Err(_) => {
                            full_reason = availability_summary_reason(
                                &tree,
                                &self.folder.key,
                                remote_hash,
                                bits,
                            );
                            None
                        }
                    }
                })
            } else {
                None
            };
            if supplied.is_none() && validated.is_none() && compact_enabled {
                full_reason = if cached.as_ref().is_some_and(|hint| hint.hash == remote_hash)
                    || checkpoint
                        .as_ref()
                        .is_some_and(|state| state.remote == remote_hash)
                {
                    "bitlist_missing_no_cache"
                } else if checkpoint.is_none() && cached.is_none() {
                    "no_checkpoint"
                } else {
                    "bitlist_missing_no_cache"
                };
            }
            // A digest-only observation is a scheduling hint, not a source of
            // piece counts. A previously verified settlement can skip work
            // while the local selection is idle. Compact counts still drive
            // offers even when this peer has no local download demand.
            let known_remote = cached.as_ref().is_some_and(|hint| hint.hash == remote_hash)
                || checkpoint
                    .as_ref()
                    .is_some_and(|state| state.remote == remote_hash);
            let same_settled_state = observed.is_some()
                && checkpoint.as_ref().is_some_and(|state| {
                    state.remote == remote_hash && state.settled.as_deref() == Some(hash)
                });
            let idle_ready = if remote_hash == hash {
                true
            } else if same_settled_state {
                let ok = self.folder.selective_idle(&wire_tree)?;
                selective_idle = if ok { "true" } else { "false" };
                ok
            } else {
                false
            };
            if idle_ready {
                self.close(channel)?;
                self.apply_offers()?;
                let advertised = remote_hash != hash
                    && checkpoint.as_ref().is_some_and(|state| state.advertised);
                if advertised {
                    // With only one known-host direction the other daemon can
                    // initiate its pull on this incoming tunnel, not dial us.
                    // Its demand can change before its availability digest.
                    self.wait_for_availability_pull()?;
                }
                if let Some(observed) = observed {
                    self.folder.remember_availability(
                        peer,
                        root,
                        observed,
                        Some(hash.to_vec()),
                        advertised,
                    );
                }
                if self.verbose && compact_enabled {
                    eprintln!(
                        "Peer reconcile: root_match=true avail_match={} mode=idle fetched=0",
                        avail_match
                    );
                }
                return Ok(self.idle_backoff && self.folder.key.advanced.is_none());
            }
            if compact_enabled {
                let hash_only = response.get("bitlist").is_none();
                let counts = validated.or_else(|| {
                    // Hash-only responses can reuse only a validated bitlist
                    // from this exact peer and root, never local have counts.
                    if hash_only {
                        cached
                            .as_ref()
                            .filter(|hint| hint.hash == remote_hash)
                            .and_then(|hint| {
                                same_root_counts(&tree, &self.folder.key, remote_hash, &hint.bits)
                                    .ok()
                            })
                    } else {
                        None
                    }
                });
                if let Some(counts) = counts {
                    return self.reconcile_same_root(
                        channel,
                        &wire_tree,
                        &root,
                        remote_hash,
                        counts,
                    );
                }
                if hash_only && known_remote {
                    // The peer confirmed the digest we already recorded.
                    // Missing bits are not a compact-decode failure.
                    full_reason = "bitlist_missing_no_cache";
                }
                if checkpoint_enabled && self.folder.selective_idle(&wire_tree)? {
                    // Same root and no local demand: do not download the
                    // file list merely because availability digests differ.
                    self.close(channel)?;
                    self.apply_offers()?;
                    if let Some(observed) = observed {
                        self.folder.remember_availability(
                            peer,
                            root.clone(),
                            observed,
                            Some(hash.to_vec()),
                            false,
                        );
                    }
                    if self.verbose {
                        eprintln!(
                            "Peer reconcile: root_match=true avail_match={} mode=idle fetched=0",
                            avail_match
                        );
                    }
                    return Ok(self.idle_backoff && self.folder.key.advanced.is_none());
                }
                // The availability exchange is complete. A legacy peer may
                // omit a usable bitlist; never query metadata on that same
                // substream. Start a fresh authenticated snapshot instead.
                self.close(channel)?;
                (channel, public, root) = self.open_state(tree.root())?;
                root_match = root == tree.root();
                // Preserve the independently observed digest only for the
                // same signed root. The fallback verifies the manifest and
                // never treats an unvalidated bitlist as piece counts.
                if !root_match {
                    observed = None;
                    full_reason = "root_mismatch";
                }
            }
        }

        // Several authenticated peers may announce the same changed root
        // while an empty-selection reader is importing it. Do not allocate
        // one complete signed manifest per session. A busy session closes
        // this state exchange and keeps its independent normal retry.
        let guarded_folder = Arc::clone(&self.folder);
        let _metadata_import = if !root_match && guarded_folder.metadata_only_reader() {
            let Some(guard) = guarded_folder.try_metadata_import(&root) else {
                self.reconcile_deferred = true;
                self.close(channel)?;
                if self.verbose {
                    eprintln!("Peer reconcile: root_match=false mode=metadata-deferred fetched=0");
                }
                return Ok(false);
            };
            // The root we sent before taking the guard may now be obsolete.
            if guarded_folder.tree()?.root() != wire_tree.root() {
                self.reconcile_deferred = true;
                self.close(channel)?;
                return Ok(false);
            }
            Some(guard)
        } else {
            None
        };
        let mut fetch_mode = "full";
        let mut inc_err = None::<String>;
        let remote_session = if self.folder.key.advanced.is_none()
            && !tree.entries.is_empty()
            && !root_match
            && root.iter().any(|&byte| byte != 0)
        {
            match self.fetch_incremental(channel, public.as_ref(), &root, &tree) {
                Ok(remote) => {
                    fetch_mode = "inc";
                    remote
                }
                Err(error) => {
                    // The optimization may fail for older peers or when the
                    // snapshot changes. Never apply a partial/unverified view.
                    fetch_mode = "fallback";
                    inc_err = Some(error.to_string());
                    self.close(channel)?;
                    (channel, public, root) = self.open_state(tree.root())?;
                    if _metadata_import
                        .as_ref()
                        .is_some_and(|guard| guard.root() != root)
                    {
                        self.reconcile_deferred = true;
                        self.close(channel)?;
                        return Ok(false);
                    }
                    observed = None;
                    self.fetch_tree(channel, public, &root)?
                }
            }
        } else {
            self.fetch_tree(channel, public, &root)?
        };
        let fetched = remote_session.entries.len();
        let remote = self.session_tree_to_wire_tree(remote_session)?;
        self.apply(remote.entries.values().cloned())?;
        drop(_metadata_import);
        self.apply_offers()?;
        let local = self.wire_tree()?;
        let local_session = self.state_tree_from(&local)?;
        self.served.clear();
        let mut offers = Vec::new();
        let mut pending = HashSet::new();
        for (path, entry) in &local.entries {
            let previous = remote.entries.get(path);
            if let Some(previous) = previous {
                let remote = previous.number_or("have", 0)?;
                let local = entry.number_or("have", 0)?;
                let count = entry.field("main")?.number_or("npieces", 0)?;
                let gained_pieces = previous.data("sig")? == entry.data("sig")?
                    && (remote < local || (0 < local && local < count && remote < count));
                if !gained_pieces && !newer(entry, previous, &self.folder.key)? {
                    continue;
                }
            }
            if entry.number_or("have", 0)? > 0 {
                pending.insert(path.clone());
            }
            offers.push(entry.clone());
        }
        // Same signed root: offers are availability advertisements, not
        // new versions to be committed. A selective peer may legitimately
        // decline every advertised piece. Cache the exact attempted snapshot,
        // not an assumption that the remote actually downloaded anything.
        let availability_only = observed.is_some()
            && root == local_session.root()
            && offers.iter().all(|entry| {
                entry_path(entry, &self.folder.key).is_ok_and(|path| {
                    remote
                        .entries
                        .get(&path)
                        .is_some_and(|previous| previous.get("sig") == entry.get("sig"))
                })
            });
        let attempted = self.send_offers(
            channel,
            local_session.root(),
            &offers,
            pending,
            availability_only,
        )?;
        if let Some(observed) = observed.filter(|_| root == local_session.root()) {
            let settled = if attempted && availability_only && self.folder.selective_idle(&local)? {
                Some(local_session.availability(&self.folder.key)?.0.to_vec())
            } else {
                None
            };
            let advertised = settled.is_some() && !offers.is_empty();
            self.folder
                .remember_availability(peer, root, observed, settled, advertised);
        }
        if self.verbose {
            let detail = inc_err
                .as_deref()
                .map(|reason| format!(" inc_err=\"{reason}\""))
                .unwrap_or_default();
            eprintln!(
                "Peer reconcile: transport={} dir={} root_match={} avail_match={} selective_idle={} local={} mode={} fetched={} offers={} avail_only={} attempted={} reason={} ms={}{}",
                self.tunnel.transport(),
                if self.incoming { "in" } else { "out" },
                root_match,
                avail_match,
                selective_idle,
                local_entries,
                fetch_mode,
                fetched,
                offers.len(),
                availability_only,
                attempted,
                full_reason,
                started.elapsed().as_millis(),
                detail
            );
        }
        Ok(false)
    }

    /// Same signed root: no remote directory or file manifest is required.
    /// The compact summary supplies only remote piece counts. For a settled
    /// local selection don't clone, sort or reapply thousands of tombstones.
    fn reconcile_same_root(
        &mut self,
        channel: ChannelId,
        tree: &Arc<Tree>,
        root: &[u8],
        remote_hash: &[u8],
        counts: Vec<i64>,
    ) -> Result<bool> {
        // Finish the availability-only stream before opening file
        // transfers or advertising pieces. Some peers retire this stream
        // as soon as the reverse availability reply is received.
        self.close(channel)?;
        ensure!(
            counts.len() == tree.entries.len(),
            "availability count length changed"
        );
        if !self.folder.selective_idle(tree)? {
            // A real new demand must still pass the ordinary installation,
            // conflict, signature and authorization checks. Preserve the full
            // remote-live context for equivalent-name reconciliation.
            self.apply(tree.entries.values().zip(&counts).map(|(entry, have)| {
                let mut remote = entry.clone();
                remote.put("have", Value::Int(*have));
                remote
            }))?;
        }
        self.apply_offers()?;
        let local = self.wire_tree()?;
        if local.root() != root || !local.entries.keys().eq(tree.entries.keys()) {
            // A concurrent edit changed the signed snapshot. Reconcile again
            // rather than interpreting old counts against a different order.
            return Ok(false);
        }
        self.served.clear();
        let mut offers = Vec::new();
        let mut pending = HashSet::new();
        for ((path, entry), remote) in local.entries.iter().zip(counts) {
            let have = entry.number_or("have", 0)?;
            let count = entry.field("main")?.number_or("npieces", 0)?;
            if have > remote || (0 < have && have < count && remote < count) {
                pending.insert(path.clone());
                offers.push(entry.clone());
            }
        }
        let attempted = if offers.is_empty() {
            true
        } else {
            // Offers use a separate authenticated state channel. Its root
            // must still match the snapshot whose counts we interpreted.
            let (offer_channel, _, advertised_root) = self.open_state(root)?;
            if advertised_root != root {
                self.close(offer_channel)?;
                return Ok(false);
            }
            self.send_offers(offer_channel, root, &offers, pending, true)?
        };
        if self.folder.preferences().selective {
            let current = self.wire_tree()?;
            let settled =
                if attempted && current.root() == root && self.folder.selective_idle(&current)? {
                    Some(current.availability(&self.folder.key)?.0.to_vec())
                } else {
                    None
                };
            let advertised = settled.is_some() && !offers.is_empty();
            self.folder.remember_availability(
                self.tunnel.remote,
                root.to_vec(),
                remote_hash.to_vec(),
                settled,
                advertised,
            );
        }
        if self.verbose {
            eprintln!("Peer reconcile: transport={} dir={} root_match=true avail_match=false mode=availability fetched=0 offers={} attempted={}",
                self.tunnel.transport(), if self.incoming { "in" } else { "out" }, offers.len(), attempted);
        }
        Ok(false)
    }

    fn file_error(&self, error: anyhow::Error) -> Result<()> {
        if self.strict {
            return Err(error);
        }
        report_entry_error(&error);
        Ok(())
    }

    pub(crate) fn plain_manifest(&self) -> bool {
        self.folder.key.encrypted()
            && self.tunnel.full_encryption_auth
            && self.folder.key.encryption.is_some()
    }

    fn wire_to_session_entry(&self, wire: &Value) -> Result<Value> {
        if !self.plain_manifest() {
            return Ok(wire.clone());
        }
        let key = self
            .folder
            .key
            .encryption
            .as_ref()
            .context("missing encryption key")?;
        let plain_main = decrypt_main(wire.field("main")?, key)?;
        let mut plain = wire.clone();
        plain.put("main", plain_main);
        Ok(plain)
    }

    fn session_to_wire_entry(&self, entry: &Value) -> Result<Value> {
        if !self.plain_manifest() {
            return Ok(entry.clone());
        }
        let key = self
            .folder
            .key
            .encryption
            .as_ref()
            .context("missing encryption key")?;
        let main = entry.field("main")?;
        ensure!(
            main.get("epart").is_none(),
            "plaintext D/E session offer must not contain epart"
        );
        let mut wire = entry.clone();
        wire.put("main", encrypt_main(main.clone(), key)?);
        Ok(wire)
    }

    fn session_tree_to_wire_tree(&self, session_tree: Tree) -> Result<Tree> {
        if !self.plain_manifest() {
            return Ok(session_tree);
        }
        let mut entries = BTreeMap::new();
        for entry in session_tree.entries.values() {
            let wire = self.session_to_wire_entry(entry)?;
            let path = entry_path(&wire, &self.folder.key)?;
            entries.insert(path, wire);
        }
        Tree::new(entries, &self.folder.key)
    }

    fn verify_session_entry(
        &self,
        public: Option<&ed25519_dalek::VerifyingKey>,
        entry: &Value,
    ) -> Result<Value> {
        if self.plain_manifest() {
            let wire = self.session_to_wire_entry(entry)?;
            entry_path(&wire, &self.folder.key)?;
            self.folder.key.verify_entry(public, &wire)?;
            return Ok(wire);
        }
        entry_path(entry, &self.folder.key)?;
        self.folder.key.verify_entry(public, entry)?;
        Ok(entry.clone())
    }

    fn wire_tree(&self) -> Result<Arc<Tree>> {
        if let Some(published) = &self.published {
            Ok(Arc::new(Tree::new(
                published
                    .iter()
                    .map(|(path, file)| (path.clone(), file.entry.clone()))
                    .collect(),
                &self.folder.key,
            )?))
        } else if self.strict {
            Ok(Arc::new(Tree::new(BTreeMap::new(), &self.folder.key)?))
        } else {
            self.folder.verify_bound_root()?;
            let tree = self.folder.tree()?;
            if self.rates.upload.enabled() {
                return Ok(tree);
            }
            let mut entries = tree.entries.clone();
            for entry in entries.values_mut() {
                entry.put("have", int(0));
            }
            let mut unavailable = Tree::new(entries, &self.folder.key)?;
            unavailable.unselected = tree.unselected.clone();
            Ok(Arc::new(unavailable))
        }
    }

    fn state_tree_from(&self, wire_tree: &Arc<Tree>) -> Result<Arc<Tree>> {
        if !self.plain_manifest() {
            return Ok(Arc::clone(wire_tree));
        }
        let mut entries = BTreeMap::new();
        let mut partials = BTreeMap::new();
        let mut unselected = BTreeSet::new();
        for (wire_path, entry) in &wire_tree.entries {
            let plain_entry = self.wire_to_session_entry(entry)?;
            let plain_path = read_path(plain_entry.field("main")?.field("path")?)?;
            if let Some(have) = wire_tree.partials.get(wire_path) {
                partials.insert(plain_path.clone(), have.clone());
            }
            if wire_tree.unselected.contains(wire_path) {
                unselected.insert(plain_path.clone());
            }
            entries.insert(plain_path, plain_entry);
        }
        let mut tree = Tree::new(entries, &self.folder.key)?;
        tree.partials = partials;
        tree.unselected = unselected;
        Ok(Arc::new(tree))
    }

    fn state_tree(&self) -> Result<Arc<Tree>> {
        let wire_tree = self.wire_tree()?;
        self.state_tree_from(&wire_tree)
    }

    pub(crate) fn one_shot(&mut self) {
        self.strict = true;
    }

    pub(crate) fn snapshot(&mut self) -> Result<Tree> {
        let local_root = vec![0; self.folder.key.digest_size()];
        let (channel, public, root) = self.open_state(&local_root)?;
        let tree = self.fetch_tree(channel, public, &root)?;
        self.close(channel)?;
        self.session_tree_to_wire_tree(tree)
    }

    pub(crate) fn publish(&mut self, entries: BTreeMap<RelativePath, Published>) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        self.published = Some(entries);
        let wire_tree = self.wire_tree()?;
        let session_tree = self.state_tree_from(&wire_tree)?;
        let (channel, _, _) = self.open_state(session_tree.root())?;
        let pending = wire_tree
            .entries
            .iter()
            .filter(|(_, entry)| {
                entry
                    .get("have")
                    .is_some_and(|have| have.int().unwrap_or(0) > 0)
            })
            .map(|(path, _)| path.clone())
            .collect();
        let offers: Vec<_> = wire_tree.entries.values().cloned().collect();
        self.send_offers(channel, session_tree.root(), &offers, pending, false)?;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let remote = self.snapshot()?;
            let mut confirmed = true;
            for (path, entry) in &wire_tree.entries {
                if !publication_confirmed(entry, remote.entries.get(path))? {
                    confirmed = false;
                    break;
                }
            }
            if confirmed {
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "remote peer did not commit the signed changes"
            );
            std::thread::sleep(OFFER_POLL_INTERVAL);
        }
    }

    fn open_state(
        &mut self,
        local_root: &[u8],
    ) -> Result<(ChannelId, Option<ed25519_dalek::VerifyingKey>, Vec<u8>)> {
        let channel = self.open()?;
        self.tunnel.message(channel, &self.identity())?;
        let mut request = dict([
            ("m", bytes(b"get_root")),
            ("hash", bytes(local_root)),
            ("force_full_merge", int(1)),
            ("extra", dict([])),
            ("time", Value::Int(now())),
        ]);
        if let Some(key) = &self.folder.key.advanced {
            request.put("acl_hash", bytes(key.hash()));
        }
        self.tunnel.message(channel, &request)?;
        let identity = self.expect(channel, b"id")?;
        let public = self.check_identity(&identity)?;
        let mut root_response = self.expect(channel, b"root")?;
        ensure!(
            self.clock_acceptable(&root_response),
            "peer clock skew exceeds sync_max_time_diff"
        );
        if let Some(key) = self.folder.key.advanced.clone() {
            let announced = root_response.data("acl_hash")?;
            if announced != key.hash() {
                root_response = self.reconcile_acl(channel, request, &key, announced)?;
            }
        }
        let root = root_response.data("hash")?.to_vec();
        ensure!(
            root.len() == self.folder.key.digest_size(),
            "invalid remote root digest"
        );
        Ok((channel, public, root))
    }

    fn reconcile_acl(
        &mut self,
        channel: ChannelId,
        mut get_root: Value,
        key: &crate::advanced::Advanced,
        announced: &[u8],
    ) -> Result<Value> {
        use crate::advanced::{entry_digest, entry_id};

        self.tunnel
            .message(channel, &dict([("m", bytes(b"get_acl_nodes"))]))?;
        let snapshot = self.expect(channel, b"acl_nodes")?;
        let rows = snapshot.field("list")?.list()?;
        ensure!(rows.len() <= 4096, "oversized advanced ACL snapshot");
        let mut remote = BTreeMap::new();
        for row in rows {
            let hash = <[u8; 20]>::try_from(row.data("hash")?)?;
            ensure!(
                remote.insert(row.data("id")?.to_vec(), hash).is_none(),
                "duplicate remote ACL record"
            );
        }
        let local = key.hashes();
        if key.identity.user == key.owner {
            let changed = local
                .iter()
                .filter(|(id, hash)| remote.get(*id) != Some(*hash))
                .map(|(id, _)| bytes(id))
                .collect::<Vec<_>>();
            ensure!(
                !changed.is_empty(),
                "peer advertises an inconsistent advanced ACL"
            );
            self.tunnel.message(
                channel,
                &dict([
                    ("m", bytes(b"acl_entries")),
                    ("list", Value::List(key.entries(&changed)?)),
                ]),
            )?;
            self.expect(channel, b"acl_entries_accepted")?;
        } else {
            let missing = remote
                .iter()
                .filter(|(id, hash)| local.get(*id) != Some(*hash))
                .map(|(id, hash)| (id.clone(), *hash))
                .collect::<BTreeMap<_, _>>();
            let mut fetched = BTreeMap::new();
            let ids: Vec<_> = missing.keys().cloned().collect();
            for batch in ids.chunks(32) {
                let request = batch.iter().map(bytes).collect();
                self.tunnel.message(
                    channel,
                    &dict([
                        ("m", bytes(b"get_acl_entries")),
                        ("list", Value::List(request)),
                    ]),
                )?;
                let response = self.expect(channel, b"acl_entries")?;
                let list = response.field("list")?.list()?;
                ensure!(
                    list.len() == batch.len(),
                    "peer omitted requested ACL entries"
                );
                for (id, entry) in batch.iter().zip(list) {
                    ensure!(
                        entry_id(entry)? == *id && missing.get(id) == Some(&entry_digest(entry)?),
                        "ACL entry differs from its advertised digest"
                    );
                    fetched.insert(id.clone(), entry.clone());
                }
            }
            let mut merged = Vec::new();
            let mut push = Vec::new();
            for (id, remote_hash) in &remote {
                if let Some(entry) = fetched.get(id) {
                    if local.get(id) == Some(remote_hash) {
                        merged.push(key.entries(&[bytes(id)])?.remove(0));
                        continue;
                    }
                    if let Some(local_hash) = local.get(id) {
                        let local_entry = key.entries(&[bytes(id)])?.remove(0);
                        let before = local_entry.field("main")?;
                        let after = entry.field("main")?;
                        if (after.num("time")?, after.num("otime")?)
                            > (before.num("time")?, before.num("otime")?)
                        {
                            merged.push(entry.clone());
                        } else if (before.num("time")?, before.num("otime")?)
                            > (after.num("time")?, after.num("otime")?)
                        {
                            push.push(local_entry.clone());
                            merged.push(local_entry);
                        } else {
                            ensure!(
                                local_hash == remote_hash,
                                "advanced ACL update is stale or changes the identity of a grant"
                            );
                            merged.push(local_entry);
                        }
                    } else {
                        merged.push(entry.clone());
                    }
                } else {
                    merged.push(key.entries(&[bytes(id)])?.remove(0));
                }
            }
            for id in local.keys() {
                if !remote.contains_key(id) {
                    let entry = key.entries(&[bytes(id)])?.remove(0);
                    push.push(entry.clone());
                    merged.push(entry);
                }
            }
            if !push.is_empty() {
                self.tunnel.message(
                    channel,
                    &dict([("m", bytes(b"acl_entries")), ("list", Value::List(push))]),
                )?;
                self.expect(channel, b"acl_entries_accepted")?;
            }
            self.folder.accept_acl(&merged, None)?;
        }
        let _ = announced;
        if !key.active(&key.identity.user) {
            key.mark_revoked()?;
            bail!("local advanced membership is revoked");
        }
        self.check_peer_authorized()?;
        let expected = key.hash();
        get_root.put("acl_hash", bytes(expected));
        self.tunnel.message(channel, &get_root)?;
        let root = self.expect(channel, b"root")?;
        ensure!(
            root.data("acl_hash")? == expected,
            "advanced ACL changed during synchronization"
        );
        Ok(root)
    }

    fn wait_for_availability_pull(&mut self) -> Result<()> {
        let hard = Instant::now() + OPERATION_TIMEOUT;
        let idle = Duration::from_secs(2);
        let mut deadline = Instant::now() + idle;
        loop {
            let remaining = deadline.min(hard).saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(());
            }
            let ready = self.tunnel.ready(remaining);
            match ready {
                Ok(false) => return Ok(()),
                Err(error)
                    if self.inbound.is_empty()
                        && error
                            .downcast_ref::<io::Error>()
                            .is_some_and(|error| error.kind() == io::ErrorKind::UnexpectedEof) =>
                {
                    return Ok(())
                }
                Err(error) => return Err(error),
                Ok(true) => {}
            }
            self.dispatch()?;
            self.apply_offers()?;
            if !self.inbound.is_empty() {
                deadline = Instant::now() + idle;
            }
        }
    }

    fn send_offers(
        &mut self,
        mut channel: ChannelId,
        local_root: &[u8],
        offers: &[Value],
        pending: HashSet<RelativePath>,
        availability_only: bool,
    ) -> Result<bool> {
        // Some peers consume only the first files message on a state channel.
        // A one-shot publisher cannot rely on a later reconciliation pass, so
        // confirm each page and open a new channel for the next one.
        let window_size = if self.strict || availability_only {
            OFFER_PAGE
        } else {
            OFFER_WINDOW
        };
        let mut windows = offers.chunks(window_size).peekable();
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        let mut attempted = true;
        while let Some(window) = windows.next() {
            self.check_peer_authorized()?;
            let paths = window
                .iter()
                .map(|entry| entry_path(entry, &self.folder.key))
                .collect::<Result<Vec<_>>>()?;
            for group in window.chunks(OFFER_PAGE) {
                let outbound: Vec<Value> = group
                    .iter()
                    .map(|entry| self.wire_to_session_entry(entry))
                    .collect::<Result<_>>()?;
                self.tunnel.message(
                    channel,
                    &dict([("m", bytes(b"files")), ("files", Value::List(outbound))]),
                )?;
            }
            let offered =
                self.serve_offered(&paths, &pending, availability_only.then_some(deadline))?;
            if availability_only && !offered {
                self.close(channel)?;
                return Ok(false);
            }

            // Peers need not support a new acknowledgement message. Use a
            // signed snapshot as the fence for an intermediate offer window:
            // a control-channel reply alone doesn't prove the receiver has
            // finished processing offers (it can reply during a download).
            if windows.peek().is_none() {
                break;
            }
            if availability_only {
                // The signed metadata is already identical. A missing piece
                // request is not a failed metadata commit, and a full signed
                // snapshot is not useful as an acknowledgement. Still open
                // a fresh channel for peers consuming only one offer page.
                self.close(channel)?;
                if Instant::now() >= deadline {
                    return Ok(false);
                }
                let (next, _, advertised) = self.open_state(local_root)?;
                if advertised != local_root {
                    self.close(next)?;
                    return Ok(false);
                }
                channel = next;
            } else if self.strict {
                self.close(channel)?;
                ensure!(
                    self.confirm_offer_window(window, &paths, &pending)?,
                    "remote peer did not commit the signed changes"
                );
                channel = self.open_state(local_root)?.0;
            } else if !self.confirm_offer_window(window, &paths, &pending)? {
                // Daemon sync can reconcile again on its next pass.
                attempted = false;
                break;
            }
        }
        self.close(channel)?;
        Ok(attempted)
    }

    fn serve_offered(
        &mut self,
        paths: &[RelativePath],
        pending: &HashSet<RelativePath>,
        hard_deadline: Option<Instant>,
    ) -> Result<bool> {
        let hard_deadline = hard_deadline.unwrap_or_else(|| Instant::now() + OPERATION_TIMEOUT);
        let mut deadline = Instant::now() + Duration::from_secs(2);
        while paths
            .iter()
            .any(|path| pending.contains(path) && !self.served.contains(path))
        {
            let remaining = deadline
                .min(hard_deadline)
                .saturating_duration_since(Instant::now());
            if remaining.is_zero() || !self.tunnel.ready(remaining)? {
                break;
            }
            let served = self.served.len();
            self.dispatch_before(hard_deadline)?;
            if !self.strict {
                self.apply_offers()?;
            }
            if self.served.len() != served
                || self
                    .inbound
                    .values()
                    .any(|channel| channel.served.is_some())
            {
                deadline = Instant::now() + Duration::from_secs(2);
            }
        }
        Ok(Instant::now() < hard_deadline
            && !self.inbound.values().any(|channel| {
                channel
                    .served
                    .as_ref()
                    .is_some_and(|path| paths.contains(path) && pending.contains(path))
            }))
    }

    fn confirm_offer_window(
        &mut self,
        window: &[Value],
        paths: &[RelativePath],
        pending: &HashSet<RelativePath>,
    ) -> Result<bool> {
        let wait = if self.strict { 20 } else { 2 };
        let idle = Duration::from_secs(wait);
        let mut deadline = Instant::now() + idle;
        // A metadata-only page has no file request to pace the next query.
        // Some peers close an immediate state probe while applying the page.
        // Count the first poll interval against the existing idle budget.
        if self.strict && paths.iter().all(|path| !pending.contains(path)) {
            std::thread::sleep(OFFER_POLL_INTERVAL);
        }
        let mut best = 0;
        loop {
            self.check_peer_authorized()?;
            let remote = self.snapshot()?;
            let mut confirmed = 0;
            for (entry, path) in window.iter().zip(paths) {
                let Some(other) = remote.entries.get(path) else {
                    continue;
                };
                if self.strict {
                    if !publication_confirmed(entry, Some(other))? {
                        continue;
                    }
                } else if entry.get("sig") != other.get("sig") {
                    if !newer(other, entry, &self.folder.key)? {
                        continue;
                    }
                } else if pending.contains(path)
                    && !self.served.contains(path)
                    && other.number_or("have", 0)? < entry.field("main")?.number_or("npieces", 0)?
                {
                    // The same signature may have been present before this
                    // offer when we advertised additional available pieces.
                    continue;
                }
                confirmed += 1;
            }
            if confirmed == window.len() {
                return Ok(true);
            }
            if confirmed > best {
                best = confirmed;
                deadline = Instant::now() + idle;
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            if !self.strict {
                self.apply_offers()?;
            }
            std::thread::sleep(OFFER_POLL_INTERVAL);
        }
    }

    fn diff_node(
        &mut self,
        channel: ChannelId,
        path: &RelativePath,
        expected: &[u8],
        budget: &mut DiffBudget,
    ) -> Result<(Vec<u8>, BTreeMap<Vec<u8>, Vec<u8>>)> {
        let digest_size = self.folder.key.digest_size();
        ensure!(
            path.len() <= 32 && expected.len() == digest_size,
            "invalid incremental node"
        );
        let empty = vec![0; digest_size];
        let mut name = b"/".to_vec();
        if !path.is_empty() {
            name.extend(path.join(&b'/'));
            name.push(b'/');
        }
        let mut leaf = None::<Vec<u8>>;
        let mut children = BTreeMap::<Vec<u8>, Vec<u8>>::new();
        loop {
            ensure!(
                budget.pages < MAX_DIFF_NODE_PAGES && children.len() <= MAX_NODE_OFFSET,
                "incremental manifest walk exceeds budget"
            );
            let query = if children.is_empty() {
                bytes(&name)
            } else {
                dict([("path", bytes(&name)), ("from", int(children.len()))])
            };
            self.tunnel.message(
                channel,
                &dict([
                    ("m", bytes(b"get_nodes")),
                    ("paths", Value::List(vec![query])),
                ]),
            )?;
            let response = self.expect(channel, b"nodes")?;
            let nodes = response.field("nodes")?.map()?;
            ensure!(
                nodes.len() == 1,
                "unexpected incremental directory response"
            );
            let node = nodes.get(&name).context("missing incremental directory")?;
            let page = node.field("children")?.map()?;
            let summary = node.data("file")?;
            // A terminal directory page may omit the remaining-child count.
            // The complete directory digest below still authenticates it.
            let more = node.number_or("more", 0)?;
            ensure!(
                node.num("offset")? == i64::try_from(children.len())?
                    && summary.len() == digest_size
                    && leaf.as_deref().is_none_or(|previous| previous == summary)
                    && (!path.is_empty() || summary == empty)
                    && more >= 0
                    && page.len() <= MAX_NODE_CHILDREN
                    && (more == 0 || !page.is_empty())
                    && (path.len() < 32 || page.is_empty()),
                "invalid incremental directory page"
            );
            budget.pages += 1;
            budget.children += page.len();
            budget.bytes += encode(&response).len();
            check_manifest_budget(budget.children, budget.bytes)?;
            leaf = Some(summary.to_vec());
            for (name, digest) in page {
                let digest = digest.bytes()?;
                ensure!(
                    safe_component(name)
                        && digest.len() == digest_size
                        && children.insert(name.clone(), digest.to_vec()).is_none(),
                    "invalid or duplicate incremental directory child"
                );
            }
            if more == 0 {
                break;
            }
        }
        let leaf = leaf.context("missing incremental leaf summary")?;
        let key = &self.folder.key;
        let digest = if children.is_empty() {
            leaf.clone()
        } else {
            let hashes = children.values().flatten().copied().collect::<Vec<_>>();
            let hash = key.hash(&hashes);
            if leaf == empty {
                hash
            } else {
                key.hash(&[leaf.as_slice(), hash.as_slice()].concat())
            }
        };
        ensure!(
            digest == expected,
            "incremental directory hashes differ from advertised snapshot"
        );
        Ok((leaf, children))
    }

    fn fetch_incremental(
        &mut self,
        channel: ChannelId,
        public: Option<&ed25519_dalek::VerifyingKey>,
        root: &[u8],
        local: &Tree,
    ) -> Result<Tree> {
        ensure!(
            public.is_some() && local.entries.len() <= MAX_MANIFEST_ENTRIES,
            "incremental manifest requires an authorized standard key and bounded base"
        );
        let empty = vec![0; self.folder.key.digest_size()];
        self.tunnel.message(
            channel,
            &dict([
                ("m", bytes(b"get_have_pieces")),
                ("prev_hash", bytes(&empty)),
            ]),
        )?;
        let availability = self.expect(channel, b"have_pieces")?;
        let bits = availability.data("bitlist")?;
        let digest = availability.data("hash")?;
        let key = &self.folder.key;
        ensure!(
            !bits.is_empty()
                && digest.len() == key.digest_size()
                && key.hash(&[root, bits].concat()) == digest,
            "peer did not provide a verifiable availability bitlist"
        );

        let mut entries = BTreeMap::new();
        let mut prefixes = BTreeSet::new();
        let mut fetched = HashSet::new();
        let mut budget = DiffBudget {
            bytes: encode(&availability).len(),
            ..Default::default()
        };
        let mut pending = vec![(Vec::new(), root.to_vec())];
        while let Some((path, expected)) = pending.pop() {
            let (summary, children) = self.diff_node(channel, &path, &expected, &mut budget)?;
            if !path.is_empty() {
                if summary != local.leaf_hash(&path).unwrap_or(&empty) {
                    // get_files is recursive. Request the changed directory's
                    // own record and its descendants exactly once.
                    prefixes.insert(path);
                    continue;
                }
                if let Some(entry) = local.entries.get(&path) {
                    entries.insert(path.clone(), entry.clone());
                }
            }
            for (name, digest) in children {
                let mut child = path.clone();
                child.push(name);
                if local.subtree_hash(&child) == Some(digest.as_slice()) {
                    entries.extend(
                        local
                            .entries_under(&child)
                            .map(|(p, e)| (p.clone(), e.clone())),
                    );
                } else if local.remaining_children(&child, 0) > 0 {
                    pending.push((child, digest));
                } else {
                    prefixes.insert(child);
                }
            }
            check_manifest_budget(entries.len() + prefixes.len(), 0)?;
        }

        let prefixes: Vec<_> = prefixes.into_iter().collect();
        let mut manifest_bytes = budget.bytes;
        for batch in prefixes.chunks(MAX_QUERY_PATHS) {
            let paths = batch
                .iter()
                .map(|path| {
                    let mut name = b"/".to_vec();
                    name.extend(path.join(&b'/'));
                    name.extend(b"//");
                    bytes(name)
                })
                .collect();
            self.tunnel.message(
                channel,
                &dict([("m", bytes(b"get_files")), ("paths", Value::List(paths))]),
            )?;
            for page in 0..MAX_PAGES {
                let response = self.expect(channel, b"files")?;
                let files = response.field("files")?.list()?;
                let more = response.number_or("more", 0)?;
                ensure!(more >= 0, "invalid incremental manifest page count");
                manifest_bytes += encode(&response).len();
                check_manifest_budget(entries.len() + files.len(), manifest_bytes)?;
                for entry in files {
                    let wire = self.verify_session_entry(public, entry)?;
                    let path = if self.plain_manifest() {
                        read_path(entry.field("main")?.field("path")?)?
                    } else {
                        entry_path(&wire, &self.folder.key)?
                    };
                    ensure!(
                        (1..=path.len()).any(|depth| batch
                            .binary_search_by(|prefix| prefix.as_slice().cmp(&path[..depth]))
                            .is_ok())
                            && !entries.contains_key(&path),
                        "unexpected entry in incremental manifest"
                    );
                    fetched.insert(path.clone());
                    entries.insert(path, entry.clone());
                }
                if more == 0 {
                    break;
                }
                ensure!(
                    !files.is_empty() && page + 1 < MAX_PAGES,
                    "incremental manifest pagination did not complete"
                );
                self.tunnel
                    .message(channel, &dict([("m", bytes(b"get_files_next"))]))?;
            }
        }

        // Merkle hashes authenticate signed main records, not availability.
        // The combined remote tree contains no local-only paths. Reused
        // entries already originate in our authorized standard local index.
        let key = &self.folder.key;
        let mut tree = Tree::new(entries, key)?;
        ensure!(
            tree.root() == root,
            "incremental manifest differs from advertised folder root"
        );
        let mut offset = 0;
        for (path, entry) in &mut tree.entries {
            let have = read_availability_count(entry.field("main")?, bits, &mut offset)?;
            if fetched.contains(path) {
                ensure!(
                    entry.number_or("have", 0)? == have,
                    "manifest and availability page disagree"
                );
            } else if entry.number_or("have", 0)? != have {
                self.verify_session_entry(public, entry)?;
                entry.put("have", Value::Int(have));
            }
        }
        ensure!(
            offset == bits.len(),
            "availability bitlist does not match manifest"
        );
        Ok(tree)
    }

    fn fetch_tree(
        &mut self,
        channel: ChannelId,
        public: Option<ed25519_dalek::VerifyingKey>,
        root: &[u8],
    ) -> Result<Tree> {
        let mut entries = BTreeMap::new();
        let mut unauthorized = BTreeSet::new();
        if root.iter().any(|&byte| byte != 0) {
            ensure!(
                public.is_some() || self.folder.key.advanced.is_some(),
                "the remote peer did not provide the share public key"
            );
            self.tunnel.message(
                channel,
                &dict([
                    ("m", bytes(b"get_files")),
                    ("paths", Value::List(vec![bytes(b"/")])),
                ]),
            )?;
            let mut manifest_bytes = 0;
            for page in 0..MAX_PAGES {
                let response = self.expect(channel, b"files")?;
                let files = response.field("files")?.list()?;
                manifest_bytes += encode(&response).len();
                check_manifest_budget(entries.len() + files.len(), manifest_bytes)?;
                let more = response.number_or("more", 0)?;
                ensure!(more >= 0, "invalid manifest page count");
                for entry in files {
                    let (wire, authorized) = if let Some(advanced) = &self.folder.key.advanced {
                        let authorized = advanced.verify_allow_unauthorized(entry)?;
                        (entry.clone(), authorized)
                    } else {
                        (self.verify_session_entry(public.as_ref(), entry)?, true)
                    };
                    let path = if self.plain_manifest() {
                        read_path(entry.field("main")?.field("path")?)?
                    } else {
                        entry_path(&wire, &self.folder.key)?
                    };
                    if !authorized {
                        unauthorized.insert(path.clone());
                    }
                    ensure!(
                        entries.insert(path, entry.clone()).is_none(),
                        "duplicate path in remote snapshot"
                    );
                }
                if more == 0 {
                    break;
                }
                ensure!(
                    !files.is_empty() && page + 1 < MAX_PAGES,
                    "manifest pagination did not complete"
                );
                self.tunnel
                    .message(channel, &dict([("m", bytes(b"get_files_next"))]))?;
            }
        }
        let tree = Tree::new(entries, &self.folder.key)?;
        ensure!(
            tree.root() == root,
            "signed manifests differ from the advertised folder root"
        );
        if unauthorized.is_empty() {
            return Ok(tree);
        }
        // Keep the full signed snapshot only to authenticate `root`. Drop
        // validly signed entries from active members lacking a write grant so
        // read-only/demoted peers announcing local files do not break sync.
        let filtered = tree
            .entries
            .into_iter()
            .filter(|(path, _)| !unauthorized.contains(path))
            .collect();
        Tree::new(filtered, &self.folder.key)
    }
}

/// A matching signed version alone says nothing about the receiver's
/// availability. A one-shot publisher cannot reconcile again later; require
/// every offered payload to be reported complete, even if a peer opened and
/// closed an upload substream without downloading all of its pieces.
fn publication_confirmed(entry: &Value, remote: Option<&Value>) -> Result<bool> {
    let Some(other) = remote else {
        return Ok(false);
    };
    Ok(entry.get("sig") == other.get("sig")
        && other.number_or("have", 0)? >= entry.number_or("have", 0)?)
}

fn check_manifest_budget(entries: usize, bytes: usize) -> Result<()> {
    ensure!(
        entries <= MAX_MANIFEST_ENTRIES && bytes <= MAX_MANIFEST_BYTES,
        "manifest exceeds snapshot budget"
    );
    Ok(())
}

fn query_path(raw: &[u8]) -> RelativePath {
    raw.split(|&byte| byte == b'/')
        .filter(|part| !part.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

/// Receive buffers account for unread bytes, advancing a cursor instead of
/// moving the remaining data on each read.
#[derive(Default)]
struct ReceiveBuffer {
    data: Vec<u8>,
    start: usize,
}

impl ReceiveBuffer {
    fn as_slice(&self) -> &[u8] {
        &self.data[self.start..]
    }

    fn len(&self) -> usize {
        self.data.len() - self.start
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn capacity(&self) -> usize {
        self.data.capacity()
    }

    fn append_budgeted(&mut self, data: &[u8], allocated: usize) -> Result<()> {
        ensure!(
            data.len() <= MAX_SUBSTREAM_BUFFER - self.len(),
            "substream buffer exceeds wire limit"
        );
        let physical = self.data.len() + data.len();
        let capacity = self.capacity();
        if physical > capacity {
            let limit = capacity + SESSION_BUFFER_BUDGET.saturating_sub(allocated);
            ensure!(
                physical <= limit,
                "session substream buffer budget exceeded"
            );
            let wanted = physical.max(capacity.saturating_mul(2).min(limit));
            self.data.try_reserve_exact(wanted - self.data.len())?;
        }
        self.data.extend_from_slice(data);
        Ok(())
    }

    #[cfg(test)]
    fn append(&mut self, data: &[u8]) -> Result<()> {
        self.append_budgeted(data, self.capacity())
    }

    fn consume(&mut self, size: usize) {
        self.start += size;
        let remaining = self.len();
        if remaining == 0 {
            if self.capacity() > 64 * 1024 {
                self.data = Vec::new();
            } else {
                self.data.clear();
            }
            self.start = 0;
        } else if self.start >= remaining {
            // Only move bytes after consuming at least as many as we move.
            // The physical length never exceeds twice the unread limit.
            self.data.copy_within(self.start.., 0);
            self.data.truncate(remaining);
            self.start = 0;
        }
    }

    fn take(&mut self, size: usize) -> Option<Vec<u8>> {
        let bytes = self.as_slice().get(..size)?.to_vec();
        self.consume(size);
        Some(bytes)
    }

    fn packet_length(&self) -> Result<Option<usize>> {
        let Some(header) = self.as_slice().get(..4) else {
            return Ok(None);
        };
        let size = read_u32(header);
        ensure!(size <= MAX_RECORD, "substream packet exceeds wire limit");
        Ok((self.len() >= size + 4).then_some(size + 4))
    }

    fn pop_packet(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(end) = self.packet_length()? else {
            return Ok(None);
        };
        let packet = self.as_slice()[4..end].to_vec();
        self.consume(end);
        Ok(Some(packet))
    }
}

fn report_entry_error(error: &anyhow::Error) {
    eprintln!("File update deferred: {error:#}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ShareKey;

    #[test]
    fn substream_allocation_counts_other_channels_and_reuses_capacity() -> Result<()> {
        let mut buffer = ReceiveBuffer {
            data: Vec::with_capacity(16),
            start: 0,
        };
        buffer.append_budgeted(&[0; 16], SESSION_BUFFER_BUDGET)?;
        buffer.consume(2);
        assert!(buffer.append_budgeted(b"x", SESSION_BUFFER_BUDGET).is_err());
        buffer.append_budgeted(b"x", SESSION_BUFFER_BUDGET - 1)?;
        assert_eq!(buffer.capacity(), 17);
        assert_eq!(buffer.len(), 15);
        Ok(())
    }

    fn session(path: &std::path::Path, key: ShareKey) -> Result<(Session, Tunnel)> {
        let (tunnel, peer) = crate::wire::test_tunnels(&key.share)?;
        let folder = Folder::new(
            path.into(),
            key,
            path.join("index"),
            tunnel.local,
            false,
            Default::default(),
        )?;
        Ok((
            Session::new(
                tunnel,
                Arc::new(folder),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Rates::new(0, 0)?),
            ),
            peer,
        ))
    }

    fn peer_identity(session: &Session) -> Value {
        dict([
            ("m", bytes(b"id")),
            ("peer", bytes(session.tunnel.remote)),
            ("share", bytes(&session.tunnel.share)),
        ])
    }

    #[test]
    fn one_shot_retries_only_an_unanswered_file_login() -> Result<()> {
        for (one_shot, partial, second_close) in [
            (true, false, false),
            (true, false, true),
            (true, true, false),
            (false, false, false),
        ] {
            let dir = tempfile::tempdir()?;
            let (mut session, mut peer) = session(dir.path(), ShareKey::generate(Some(2), None)?)?;
            if one_shot {
                session.one_shot();
            }
            let retry = one_shot && !partial;
            let responder = std::thread::spawn(move || -> Result<Tunnel> {
                for attempt in 0..=usize::from(retry) {
                    let open = peer.receive()?;
                    assert_eq!(open.op, 1);
                    peer.mux(2, open.channel, &[])?;
                    let request = peer.receive()?;
                    assert_eq!((request.op, request.channel), (3, open.channel));
                    assert_eq!(request.payload, b"same login");
                    if attempt == 1 && !second_close {
                        peer.mux(3, open.channel, V2)?;
                    } else {
                        if partial {
                            peer.mux(3, open.channel, &V2[..3])?;
                        }
                        peer.mux(4, open.channel, &[])?;
                    }
                }
                // Keep the transport alive until the client has consumed the
                // last frame. Only the substream should close in this test.
                Ok(peer)
            });
            let mut channel = session.open()?;
            let first = channel;
            let result = session.start_file_login(&mut channel, b"same login");
            let _peer = responder.join().expect("responder failed")?;
            assert_eq!(result.is_ok(), retry && !second_close, "{result:?}");
            assert_eq!(channel != first, retry);
            assert_eq!(session.outbound.len(), 1);
        }
        Ok(())
    }

    #[test]
    fn manifest_cursor_matches_full_scan_for_overlapping_component_prefixes() -> Result<()> {
        for version in [2, 4] {
            let key = ShareKey::generate(Some(version), None)?;
            let mut entries = BTreeMap::new();
            let mut paths = vec![
                query_path(b"a"),
                query_path(b"a-else"),
                query_path(b"ab"),
                query_path(b"b"),
                query_path(b"b/x"),
                query_path(b"z"),
            ];
            for i in 0..600 {
                paths.push(query_path(format!("a/file-{i:04}").as_bytes()));
            }
            // Signed records, including an ancestor tombstone with children.
            for (index, path) in paths.into_iter().enumerate() {
                let main = dict([
                    ("path", Value::List(path.iter().map(bytes).collect())),
                    ("state", int(if index % 3 == 0 { 1 } else { 2 })),
                    ("type", int(if path.len() == 1 { 2 } else { 1 })),
                    ("owner", bytes([9; 20])),
                    ("time", int(index + 1)),
                    ("otime", int(index + 1)),
                    ("size", int(0)),
                ]);
                entries.insert(path, key.sign(main)?);
            }
            let tree = Arc::new(Tree::new(entries, &key)?);
            for request in [
                vec![],
                vec![query_path(b"missing")],
                vec![
                    query_path(b"//a//file-0002/"),
                    query_path(b"b"),
                    query_path(b"/a/"),
                    query_path(b"a"),
                    query_path(b"ab"),
                    query_path(b"missing"),
                ],
                vec![query_path(b"a"), query_path(b"//"), query_path(b"b/x")],
            ] {
                let expected: Vec<_> = tree
                    .entries
                    .iter()
                    .filter(|(path, _)| request.iter().any(|prefix| path.starts_with(prefix)))
                    .map(|(_, entry)| encode(entry))
                    .collect();
                let mut cursor = ManifestCursor::new(Arc::clone(&tree), request);
                assert_eq!(cursor.remaining, expected.len());
                let mut actual = Vec::new();
                loop {
                    let page = cursor.page(FILE_PAGE);
                    assert!(page.len() <= FILE_PAGE);
                    for entry in &page {
                        key.verify_entry(
                            key.signer.as_ref().map(|s| s.verifying_key()).as_ref(),
                            entry,
                        )?;
                    }
                    actual.extend(page.iter().map(encode));
                    assert_eq!(cursor.remaining, expected.len() - actual.len());
                    if cursor.remaining == 0 {
                        break;
                    }
                    assert!(!page.is_empty());
                }
                assert_eq!(actual, expected);
                assert!(cursor.page(FILE_PAGE).is_empty());
            }
        }
        Ok(())
    }

    #[test]
    fn manifest_budget_checks_both_cumulative_limits() -> Result<()> {
        check_manifest_budget(MAX_MANIFEST_ENTRIES, MAX_MANIFEST_BYTES)?;
        assert!(check_manifest_budget(MAX_MANIFEST_ENTRIES + 1, MAX_MANIFEST_BYTES).is_err());
        assert!(check_manifest_budget(MAX_MANIFEST_ENTRIES, MAX_MANIFEST_BYTES + 1).is_err());
        Ok(())
    }

    #[test]
    fn availability_v4_counts_shared_vectors() -> Result<()> {
        let vectors: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("availability-v4.json"))?;
        for vector in vectors {
            let main = dict([
                ("state", Value::Int(vector["state"].as_i64().unwrap())),
                ("type", Value::Int(vector["type"].as_i64().unwrap())),
                ("npieces", Value::Int(vector["npieces"].as_i64().unwrap())),
            ]);
            let bits = hex::decode(vector["bitlist"].as_str().unwrap())?;
            let mut offset = 0;
            let actual = read_availability_count(&main, &bits, &mut offset);
            let actual = actual.ok().filter(|_| offset == bits.len());
            assert_eq!(actual, vector["have"].as_i64(), "{}", vector["name"]);
        }
        Ok(())
    }

    #[test]
    fn selective_seed_declined_offer_settles_and_remains_pullable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let owner_key = ShareKey::generate(Some(2), None)?;
        let read_key = owner_key.read_key();
        let make = |name: &str, key, peer, selective| -> Result<_> {
            let root = dir.path().join(name);
            std::fs::create_dir(&root)?;
            Ok(Arc::new(Folder::new(
                root,
                key,
                dir.path().join(format!("{name}-index")),
                peer,
                false,
                crate::folder::Preferences {
                    selective,
                    ..Default::default()
                },
            )?))
        };
        let owner = make("owner", owner_key, [3; 20], false)?;
        let seed = make("seed", ShareKey::parse(&read_key)?, [1; 20], true)?;
        let receiver = make("receiver", ShareKey::parse(&read_key)?, [2; 20], true)?;
        let contents = b"read-only selective source still serves explicit pulls";
        std::fs::write(owner.root.join("live.txt"), contents)?;
        for i in 0..12 {
            std::fs::write(owner.root.join(format!("old-{i}")), b"tombstone")?;
        }
        owner.scan()?;
        for i in 0..12 {
            std::fs::remove_file(owner.root.join(format!("old-{i}")))?;
        }
        owner.scan()?;

        let round = |local: &Arc<Folder>, local_id, remote: &Arc<Folder>, remote_id| -> Result<_> {
            let (mut client, mut server) = crate::wire::test_tunnels(&owner.key.share)?;
            client.local = local_id;
            client.remote = remote_id;
            server.local = remote_id;
            server.remote = local_id;
            let paused = Arc::new(AtomicBool::new(false));
            let rates = Arc::new(Rates::new(0, 0)?);
            let mut responder =
                Session::new(server, Arc::clone(remote), paused.clone(), rates.clone());
            let responder = std::thread::spawn(move || -> Result<_> {
                while responder.dispatch().is_ok() {
                    responder.apply_offers()?;
                }
                Ok((responder.manifest_requests, responder.offered_entries))
            });
            let mut session = Session::new(client, Arc::clone(local), paused, rates);
            let result = session.reconcile();
            drop(session);
            let seen = responder.join().expect("peer responder panicked")?;
            result?;
            Ok(seen)
        };

        round(&seed, [1; 20], &owner, [3; 20])?;
        round(&receiver, [2; 20], &owner, [3; 20])?;
        let id = hex::encode(crate::crypto::sha1(&[b"live.txt"]));
        assert!(seed.select(&id, true, false)?);
        round(&seed, [1; 20], &owner, [3; 20])?;
        assert_eq!(std::fs::read(seed.root.join("live.txt"))?, contents);
        assert!(!receiver.root.join("live.txt").exists());
        let root = seed.tree()?.root().to_vec();
        assert_eq!(root, receiver.tree()?.root());
        assert_ne!(
            seed.tree()?.availability(&seed.key)?.0,
            receiver.tree()?.availability(&receiver.key)?.0
        );
        assert_eq!(round(&seed, [1; 20], &receiver, [2; 20])?, (0, 1));
        for _ in 0..2 {
            assert_eq!(round(&seed, [1; 20], &receiver, [2; 20])?, (0, 0));
        }
        assert!(!receiver.root.join("live.txt").exists());

        assert_eq!(round(&receiver, [2; 20], &seed, [1; 20])?.0, 0);
        assert_eq!(round(&receiver, [2; 20], &seed, [1; 20])?, (0, 0));

        // Selection changes availability (08 -> 02) before any pieces arrive.
        let initial = receiver.tree()?;
        let (before, bits) = initial.availability(&receiver.key)?;
        assert_eq!(bits[0], 8);
        assert!(receiver.select(&id, true, false)?);
        let waiting = receiver.tree()?;
        assert_eq!(waiting.availability(&receiver.key)?.1[0], 2);
        assert_ne!(before, waiting.availability(&receiver.key)?.0);
        assert_eq!(waiting.root(), root);
        assert_eq!(round(&receiver, [2; 20], &seed, [1; 20])?.0, 0);
        assert_eq!(std::fs::read(receiver.root.join("live.txt"))?, contents);
        assert_ne!(before, receiver.tree()?.availability(&receiver.key)?.0);
        assert_eq!(round(&seed, [1; 20], &receiver, [2; 20])?, (0, 0));

        // A new remote availability snapshot invalidates the previous hint.
        assert!(receiver.select(&id, false, false)?);
        assert_eq!(receiver.tree()?.root(), root);
        assert_eq!(round(&seed, [1; 20], &receiver, [2; 20])?, (0, 1));
        assert_eq!(round(&seed, [1; 20], &receiver, [2; 20])?, (0, 0));
        assert!(!receiver.root.join("live.txt").exists());

        std::fs::write(owner.root.join("new.txt"), b"owner's new version")?;
        owner.scan()?;
        round(&receiver, [2; 20], &owner, [3; 20])?;
        assert_eq!(round(&seed, [1; 20], &receiver, [2; 20])?.0, 1);
        assert_eq!(seed.tree()?.root(), owner.tree()?.root());
        Ok(())
    }

    #[test]
    fn incremental_directory_accepts_terminal_page_without_more() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut session, mut peer) = session(dir.path(), ShareKey::generate(Some(2), None)?)?;
        let responder = std::thread::spawn(move || -> Result<Tunnel> {
            let open = peer.receive()?;
            peer.mux(2, open.channel, &[])?;
            for (offset, name, digest) in [(0, b"a", [7; 20]), (1, b"b", [8; 20])] {
                let request = peer.receive()?;
                let mut node = dict([
                    ("offset", int(offset)),
                    ("file", bytes([0; 20])),
                    (
                        "children",
                        Value::Dict(BTreeMap::from([(name.to_vec(), bytes(digest))])),
                    ),
                ]);
                if offset == 0 {
                    node.put("more", int(1));
                }
                peer.message(
                    request.channel,
                    &dict([
                        ("m", bytes(b"nodes")),
                        (
                            "nodes",
                            Value::Dict(BTreeMap::from([(b"/".to_vec(), node)])),
                        ),
                    ]),
                )?;
            }
            Ok(peer)
        });
        let channel = session.open()?;
        let expected = crate::crypto::sha1(&[&[7; 20], &[8; 20]]);
        let (leaf, children) =
            session.diff_node(channel, &Vec::new(), &expected, &mut DiffBudget::default())?;
        assert_eq!(leaf, vec![0; 20]);
        assert_eq!(
            children,
            BTreeMap::from([(b"a".to_vec(), vec![7; 20]), (b"b".to_vec(), vec![8; 20])])
        );
        let _peer = responder.join().expect("peer responder panicked")?;
        Ok(())
    }

    #[test]
    fn incremental_directory_rejects_inconsistent_snapshot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (mut session, mut peer) = session(dir.path(), ShareKey::generate(Some(2), None)?)?;
        let responder = std::thread::spawn(move || -> Result<Tunnel> {
            let open = peer.receive()?;
            peer.mux(2, open.channel, &[])?;
            let request = peer.receive()?;
            let mut children = Dict::new();
            children.insert(b"forged".to_vec(), bytes([7; 20]));
            let node = dict([
                ("offset", int(0)),
                ("file", bytes([0; 20])),
                ("children", Value::Dict(children)),
            ]);
            peer.message(
                request.channel,
                &dict([
                    ("m", bytes(b"nodes")),
                    (
                        "nodes",
                        Value::Dict(BTreeMap::from([(b"/".to_vec(), node)])),
                    ),
                ]),
            )?;
            Ok(peer)
        });
        let channel = session.open()?;
        let error = session
            .diff_node(channel, &Vec::new(), &[6; 20], &mut DiffBudget::default())
            .unwrap_err();
        assert!(error.to_string().contains("hashes differ"));
        let _peer = responder.join().expect("peer responder panicked")?;
        Ok(())
    }

    #[test]
    fn incremental_manifest_reconstructs_remote_only_paths_and_piece_counts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("source");
        std::fs::create_dir_all(source.join("wide"))?;
        std::fs::create_dir_all(source.join("nested"))?;
        let key = ShareKey::generate(Some(2), None)?;
        let read = ShareKey::parse(&key.read_key())?;
        let owner = Arc::new(Folder::new(
            source.clone(),
            key,
            dir.path().join("source-index"),
            [2; 20],
            false,
            Default::default(),
        )?);
        for n in 0..1024 {
            std::fs::write(source.join("wide").join(format!("old-{n:04}")), [])?;
        }
        std::fs::write(source.join("nested/modified"), b"old content")?;
        std::fs::write(source.join("nested/deleted"), b"delete this")?;
        std::fs::write(source.join("unselected"), b"another file")?;
        owner.scan()?;
        let original = owner.tree()?;
        let mut entries = original.entries.clone();
        let mut only = entries[&vec![b"wide".to_vec(), b"old-0000".to_vec()]]
            .field("main")?
            .clone();
        let only_path = vec![b"local-only".to_vec()];
        only.put("path", crate::crypto::path_value(&only_path));
        entries.insert(only_path, owner.key.sign(only)?);
        entries
            .get_mut(&vec![b"unselected".to_vec()])
            .unwrap()
            .put("have", int(0));
        let local = Tree::new(entries, &owner.key)?;

        std::fs::write(
            source.join("nested/modified"),
            b"new content, different size",
        )?;
        owner.scan()?;
        let changed = owner.tree()?;
        let receiver_root = dir.path().join("receiver");
        std::fs::create_dir(&receiver_root)?;
        let receiver = Arc::new(Folder::new(
            receiver_root,
            read,
            dir.path().join("receiver-index"),
            [1; 20],
            false,
            Default::default(),
        )?);
        let fetch = |local: &Tree, expected: &Tree| -> Result<Vec<Vec<u8>>> {
            let (mut client, mut server) = crate::wire::test_tunnels(&owner.key.share)?;
            client.remote = [2; 20];
            server.local = [2; 20];
            let paused = Arc::new(AtomicBool::new(false));
            let rates = Arc::new(Rates::new(0, 0)?);
            let mut responder =
                Session::new(server, Arc::clone(&owner), paused.clone(), rates.clone());
            let responder = std::thread::spawn(move || {
                while responder.dispatch().is_ok() {}
                responder.manifest_paths
            });
            let mut session = Session::new(client, Arc::clone(&receiver), paused, rates);
            let (channel, public, root) = session.open_state(local.root())?;
            assert_eq!(root, expected.root());
            let result = session.fetch_incremental(channel, public.as_ref(), &root, local);
            drop(session);
            let requests = responder.join().expect("peer responder panicked");
            let rebuilt = result?;
            assert_eq!(rebuilt.root(), expected.root());
            assert_eq!(rebuilt.entries, expected.entries);
            Ok(requests)
        };
        assert_eq!(fetch(&local, &changed)?, [b"/nested/modified//".to_vec()]);
        std::fs::remove_file(source.join("nested/deleted"))?;
        std::fs::write(source.join("nested/added"), b"added")?;
        owner.scan()?;
        let updated = owner.tree()?;
        let paths = fetch(&changed, &updated)?;
        assert!(!paths.is_empty());
        assert!(paths.iter().all(|path| path.starts_with(b"/nested/")));
        assert_eq!(
            updated.entries[&vec![b"nested".to_vec(), b"deleted".to_vec()]]
                .field("main")?
                .num("state")?,
            2
        );
        Ok(())
    }

    #[test]
    fn selective_idle_reconcile_reuses_remote_availability_across_connections() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("source");
        let dest = dir.path().join("dest");
        std::fs::create_dir(&source)?;
        std::fs::create_dir(&dest)?;

        let key = ShareKey::generate(Some(2), None)?;
        let read = ShareKey::parse(&key.read_key())?;
        let owner = Arc::new(Folder::new(
            source.clone(),
            key,
            dir.path().join("source-index"),
            [2; 20],
            false,
            Default::default(),
        )?);
        std::fs::write(source.join("old.txt"), b"previous contents")?;
        owner.scan()?;
        std::fs::remove_file(source.join("old.txt"))?;
        let contents = b"kept unselected until an explicit request";
        std::fs::write(source.join("live.txt"), contents)?;
        owner.scan()?;
        let full = owner.tree()?;
        assert!(full.entries.values().any(|entry| {
            entry.field("main").and_then(|main| main.num("state")).ok() == Some(2)
        }));
        let remote_hash = full.availability(&owner.key)?.0.to_vec();
        let receiver = Arc::new(Folder::new(
            dest.clone(),
            read,
            dir.path().join("dest-index"),
            [1; 20],
            false,
            crate::folder::Preferences {
                selective: true,
                ..Default::default()
            },
        )?);

        let last_paths = std::cell::RefCell::new(Vec::new());
        let omit_bitlist = std::cell::Cell::new(false);
        let round = |peer_id, uploading: bool| -> Result<(usize, Vec<Vec<u8>>)> {
            let (mut client, mut server) = crate::wire::test_tunnels(&owner.key.share)?;
            client.local = [1; 20];
            client.remote = peer_id;
            server.local = peer_id;
            server.remote = [1; 20];
            let paused = Arc::new(AtomicBool::new(false));
            let rates = Arc::new(Rates::new(0, 0)?);
            let owner_rates = Arc::new(Rates::new(0, 0)?);
            if !uploading {
                owner_rates.upload.update(0);
            }
            let mut responder =
                Session::new(server, Arc::clone(&owner), paused.clone(), owner_rates);
            responder.omit_availability_bitlist = omit_bitlist.get();
            responder.availability_only_streams = true;
            let responder = std::thread::spawn(move || {
                while responder.dispatch().is_ok() {}
                (
                    responder.manifest_requests,
                    responder.availability_requests,
                    responder.manifest_paths,
                )
            });
            let mut session = Session::new(client, Arc::clone(&receiver), paused, rates);
            let result = session.reconcile();
            drop(session);
            let seen = responder.join().expect("peer responder panicked");
            result?;
            *last_paths.borrow_mut() = seen.2;
            Ok((seen.0, seen.1))
        };
        {
            let guard = receiver
                .try_metadata_import(full.root())
                .expect("claim metadata import");
            assert!(receiver.metadata_only_reader());
            assert!(receiver.try_metadata_import(full.root()).is_none());
            assert!(receiver.try_metadata_import(&[7; 20]).is_some());
            assert_eq!(round([2; 20], true)?, (0, vec![]));
            assert_eq!(round([3; 20], true)?, (0, vec![]));
            assert!(receiver.tree()?.entries.is_empty());
            drop(guard);
        }
        assert_eq!(round([2; 20], true)?, (1, vec![]));
        assert_eq!(receiver.tree()?.root(), full.root());
        assert!(!dest.join("live.txt").exists());
        let first = round([2; 20], true)?;
        assert_eq!(round([2; 20], true)?, (0, vec![remote_hash.clone()]));
        assert_eq!(first, (0, vec![vec![0; 20]]));
        assert!(!dest.join("live.txt").exists());
        assert_eq!(round([3; 20], true)?, (0, vec![vec![0; 20]]));

        let idle_hash = receiver.tree()?.availability(&receiver.key)?.0.to_vec();
        assert_ne!(remote_hash, idle_hash);
        assert_eq!(
            owner.peer_bitlist([1; 20], full.root()).unwrap().hash,
            idle_hash
        );
        {
            let (mut client, _server) = crate::wire::test_tunnels(&owner.key.share)?;
            client.remote = [2; 20];
            let mut session = Session::new(
                client,
                Arc::clone(&receiver),
                Arc::new(AtomicBool::new(false)),
                Arc::new(Rates::new(0, 0)?),
            );
            let notice = |hash: &[u8]| {
                dict([
                    ("m", bytes(b"state_notify")),
                    ("tree_hash", bytes(full.root())),
                    ("have_pieces_hash", bytes(hash)),
                ])
            };
            let revision = receiver.sync_revision();
            session.state([1; 4], &mut State::default(), notice(&remote_hash))?;
            assert_eq!(receiver.sync_revision(), revision);
            session.state([1; 4], &mut State::default(), notice(&[9; 20]))?;
            assert_ne!(receiver.sync_revision(), revision);
            let (_, bits) = full.availability(&owner.key)?;
            assert!(same_root_counts(&full, &owner.key, &remote_hash, bits).is_ok());
            assert!(same_root_counts(&full, &owner.key, &[9; 20], bits).is_err());
            let mut invalid = bits.to_vec();
            invalid.push(1);
            let invalid_hash = owner.key.hash(&[full.root(), &invalid].concat());
            assert!(same_root_counts(&full, &owner.key, &invalid_hash, &invalid).is_err());
        }
        // An unknown peer with a hash-only response cannot reuse another
        // peer's compact availability or manufacture a source.
        omit_bitlist.set(true);
        assert_eq!(round([4; 20], true)?, (0, vec![vec![0; 20]]));
        assert!(!dest.join("live.txt").exists());
        // Hash-only replies reuse this peer's observed digest. Repeated
        // connections must not pull the same signed manifest.
        let omitted_hash = full.availability(&owner.key)?.0.to_vec();
        for _ in 0..4 {
            assert_eq!(round([4; 20], true)?, (0, vec![omitted_hash.clone()]));
        }
        assert!(receiver.peer_bitlist([4; 20], full.root()).is_none());
        assert_eq!(round([4; 20], false)?.0, 0);
        assert_eq!(round([4; 20], false)?.0, 0);
        assert_eq!(round([4; 20], true)?.0, 0);
        assert_eq!(round([4; 20], true)?.0, 0);
        omit_bitlist.set(false);
        assert_eq!(round([2; 20], false)?, (0, vec![remote_hash.clone()]));
        let paused_hash = owner.key.hash(&[full.root(), &[2, 2]].concat());
        assert_eq!(round([2; 20], false)?, (0, vec![paused_hash.clone()]));
        assert_eq!(round([2; 20], true)?, (0, vec![paused_hash]));

        let id = hex::encode(crate::crypto::sha1(&[b"live.txt"]));
        assert!(receiver.select(&id, true, false)?);
        omit_bitlist.set(true);
        // A newly selected file must invalidate even a settled legacy
        // checkpoint; a verified fallback must fetch the wanted bytes.
        assert_eq!(round([4; 20], true)?, (1, vec![omitted_hash]));
        assert_eq!(std::fs::read(dest.join("live.txt"))?, contents);
        omit_bitlist.set(false);
        assert_eq!(round([2; 20], true)?, (0, vec![remote_hash]));

        std::fs::write(source.join("new.txt"), b"new signed manifest")?;
        owner.scan()?;
        {
            let _guard = receiver.try_metadata_import(owner.tree()?.root()).unwrap();
            assert!(!receiver.metadata_only_reader());
            assert_eq!(round([2; 20], true)?, (1, vec![vec![0; 20]]));
        }
        assert_eq!(*last_paths.borrow(), [b"/new.txt//".to_vec()]);
        assert_eq!(receiver.tree()?.root(), owner.tree()?.root());

        std::fs::write(source.join("compat.txt"), b"fallback")?;
        owner.scan()?;
        omit_bitlist.set(true);
        assert_eq!(round([2; 20], true)?, (1, vec![vec![0; 20]]));
        assert_eq!(*last_paths.borrow(), [b"/".to_vec()]);
        assert_eq!(receiver.tree()?.root(), owner.tree()?.root());

        // Ordinary demand on the same signed snapshot must download
        // previously unselected data using availability alone.
        omit_bitlist.set(false);
        receiver.set_preferences(crate::folder::Preferences {
            selective: false,
            ..receiver.preferences()
        });
        assert!(!dest.join("compat.txt").exists());
        assert_eq!(round([2; 20], true)?.0, 0);
        assert_eq!(std::fs::read(dest.join("compat.txt"))?, b"fallback");
        assert_eq!(std::fs::read(dest.join("new.txt"))?, b"new signed manifest");
        Ok(())
    }

    #[test]
    fn same_root_flagged_availability_does_not_refetch_manifest() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().canonicalize()?;
        let source = root.join("source");
        let dest = root.join("dest");
        std::fs::create_dir(&source)?;
        std::fs::create_dir(&dest)?;
        std::fs::create_dir(source.join("dir"))?;
        std::fs::write(source.join("dir").join("empty.txt"), b"")?;
        std::fs::write(source.join("live.txt"), b"kept unselected")?;

        let key = ShareKey::generate(Some(2), None)?;
        let read = ShareKey::parse(&key.read_key())?;
        let owner = Arc::new(Folder::new(
            source,
            key,
            root.join("source-index"),
            [2; 20],
            false,
            Default::default(),
        )?);
        owner.scan()?;
        let full = owner.tree()?;
        let receiver = Arc::new(Folder::new(
            dest.clone(),
            read,
            root.join("dest-index"),
            [1; 20],
            false,
            crate::folder::Preferences {
                selective: true,
                ..Default::default()
            },
        )?);

        let round = |flag_or: u8| -> Result<usize> {
            let (mut client, mut server) = crate::wire::test_tunnels(&owner.key.share)?;
            client.local = [1; 20];
            client.remote = [2; 20];
            server.local = [2; 20];
            server.remote = [1; 20];
            let paused = Arc::new(AtomicBool::new(false));
            let mut responder = Session::new(
                server,
                Arc::clone(&owner),
                paused.clone(),
                Arc::new(Rates::new(0, 0)?),
            );
            responder.availability_flag_or = flag_or;
            responder.availability_only_streams = true;
            let responder = std::thread::spawn(move || {
                while responder.dispatch().is_ok() {}
                responder.manifest_requests
            });
            let mut session = Session::new(
                client,
                Arc::clone(&receiver),
                paused,
                Arc::new(Rates::new(0, 0)?),
            );
            let result = session.reconcile();
            drop(session);
            let fetched = responder.join().expect("peer responder panicked");
            result?;
            Ok(fetched)
        };

        assert_eq!(round(0)?, 1);
        assert_eq!(receiver.tree()?.root(), full.root());
        assert_ne!(
            receiver.tree()?.availability(&receiver.key)?.0,
            full.availability(&owner.key)?.0
        );
        for _ in 0..5 {
            assert_eq!(round(0x70)?, 0);
        }
        assert!(!dest.join("live.txt").exists());
        Ok(())
    }

    #[test]
    fn one_shot_publish_does_not_confirm_a_selective_placeholder() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("source");
        let dest = dir.path().join("dest");
        std::fs::create_dir(&source)?;
        std::fs::create_dir(&dest)?;
        let path = vec![b"payload.txt".to_vec()];
        let local_file = source.join("payload.txt");
        std::fs::write(&local_file, b"real publication payload")?;
        let key = ShareKey::generate(Some(2), None)?;
        let read = ShareKey::parse(&key.read_key())?;
        let (client, server) = crate::wire::test_tunnels(&key.share)?;
        let source_folder = Arc::new(Folder::new(
            source,
            key,
            dir.path().join("source-index"),
            client.local,
            false,
            Default::default(),
        )?);
        source_folder.scan()?;
        let entry = source_folder.tree()?.entries[&path].clone();
        let source_file = File::open(local_file)?;
        let observed = crate::folder::stamp(&source_file.metadata()?);
        let info = transfer::make_info(&source_file, observed, &source_folder.key)?;
        let receiver = Arc::new(Folder::new(
            dest.clone(),
            read,
            dir.path().join("dest-index"),
            server.local,
            false,
            crate::folder::Preferences {
                selective: true,
                ..Default::default()
            },
        )?);
        let paused = Arc::new(AtomicBool::new(false));
        let rates = Arc::new(Rates::new(0, 0)?);
        let mut responder =
            Session::new(server, Arc::clone(&receiver), paused.clone(), rates.clone());
        // Keep the real receiving folder in selective mode. Stop the tunnel
        // after the second completed snapshot, so this test need not wait
        // for the whole production deadline to demonstrate a failed publish.
        let responder = std::thread::spawn(move || -> Result<usize> {
            while responder.dispatch().is_ok() {
                responder.apply_offers()?;
                if responder.manifest_requests >= 2 && responder.inbound.is_empty() {
                    break;
                }
            }
            Ok(responder.manifest_requests)
        });
        let mut publisher = Session::new(client, source_folder, paused, rates);
        publisher.one_shot();
        let result = publisher.publish(BTreeMap::from([(
            path.clone(),
            Published {
                entry: entry.clone(),
                source: Some((source_file, observed, info)),
            },
        )]));
        drop(publisher);
        let polls = responder.join().expect("receiver panicked")?;
        let snapshot = receiver.tree()?;
        let partial = &snapshot.entries[&path];
        assert_eq!(partial.get("sig"), entry.get("sig"));
        assert_eq!(partial.number_or("have", 0)?, 0);
        assert!(!dest.join("payload.txt").exists());
        assert_eq!(polls, 2, "publisher returned after only a metadata receipt");
        assert!(
            result.is_err(),
            "metadata receipt is not a completed publication"
        );
        Ok(())
    }

    #[test]
    fn standard_identity_without_pk_requires_a_verified_share_key() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = ShareKey::generate(Some(2), None)?;
        let read = ShareKey::parse(&key.read_key())?;
        let (writer, _peer) = session(dir.path(), key)?;
        let identity = peer_identity(&writer);
        let public = writer.folder.public().context("writer public key")?;
        assert_eq!(writer.check_identity(&identity)?, Some(public));
        for field in ["peer", "share"] {
            let mut changed = identity.clone();
            changed.put(field, bytes(b"mismatch"));
            assert!(writer.check_identity(&changed).is_err());
        }
        let other = tempfile::tempdir()?;
        let (reader, _peer) = session(other.path(), read)?;
        let mut id = peer_identity(&reader);
        assert!(reader.check_identity(&id).is_err());
        id.put("pk", bytes(public.to_bytes()));
        assert_eq!(reader.check_identity(&id)?, Some(public));
        assert_eq!(
            reader.check_identity(&peer_identity(&reader))?,
            Some(public)
        );
        Ok(())
    }

    #[test]
    fn advanced_notification_does_not_replace_merge_identity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = crate::advanced::test_owner(dir.path().into())?;
        let (mut session, _peer) = session(dir.path(), ShareKey::advanced(Arc::new(key)))?;
        let mut state = State::default();
        let before = session.folder.sync_revision();
        session.state([1; 4], &mut state, dict([("m", bytes(b"state_notify"))]))?;
        assert_ne!(before, session.folder.sync_revision());
        assert!(!state.seen_identity);
        assert!(session
            .state([1; 4], &mut state, dict([("m", bytes(b"get_root"))]))
            .is_err());

        let identity = peer_identity(&session);
        session.state([2; 4], &mut state, identity.clone())?;
        assert!(state.seen_identity);
        for field in ["peer", "share"] {
            let mut modified = identity.clone();
            modified.put(field, bytes(vec![0; identity.data(field)?.len()]));
            assert!(session.check_identity(&modified).is_err());
        }
        Ok(())
    }

    #[test]
    fn have_pieces_update_requires_identity_and_is_ignored_after_id() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = ShareKey::generate(Some(2), None)?;
        let (mut session, _peer) = session(dir.path(), key)?;
        let public = session
            .folder
            .public()
            .context("standard write key has public key")?;
        let mut state = State::default();
        let update = dict([
            ("m", bytes(b"have_pieces")),
            ("hash", bytes([1_u8; 20])),
            ("prev_hash", bytes([0_u8; 20])),
        ]);
        assert!(session.state([1; 4], &mut state, update.clone()).is_err());

        let mut identity = peer_identity(&session);
        identity.put("pk", bytes(public.to_bytes()));
        session.state([1; 4], &mut state, identity)?;
        assert!(state.seen_identity);
        session.state([1; 4], &mut state, update)?;
        Ok(())
    }

    #[test]
    fn offered_files_closes_channel_only_when_more_is_zero() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = ShareKey::generate(Some(2), None)?;
        let (mut session, mut peer) = session(dir.path(), key)?;
        let public = session
            .folder
            .public()
            .context("standard write key has public key")?;
        let mut state = State::default();
        let mut identity = peer_identity(&session);
        identity.put("pk", bytes(public.to_bytes()));
        assert!(session.state([1; 4], &mut state, identity)?);
        let id_reply = peer.receive()?;
        assert_eq!((id_reply.op, id_reply.channel), (3, [1; 4]));

        let partial = dict([
            ("m", bytes(b"files")),
            ("files", Value::List(vec![])),
            ("more", int(1)),
        ]);
        assert!(session.state([1; 4], &mut state, partial)?);

        let final_batch = dict([("m", bytes(b"files")), ("files", Value::List(vec![]))]);
        assert!(!session.state([1; 4], &mut state, final_batch)?);
        let close = peer.receive()?;
        assert_eq!((close.op, close.channel), (4, [1; 4]));
        assert!(close.payload.is_empty());
        Ok(())
    }

    #[test]
    fn encrypted_session_rejects_v3_direct_torrent_uploads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let share = dir.path().join("share");
        std::fs::create_dir(&share)?;
        std::fs::write(share.join("small.txt"), b"encrypted small payload")?;
        let key = ShareKey::generate(Some(3), Some(true))?;
        let (tunnel, _peer) = crate::wire::test_tunnels(&key.share)?;
        let folder = Folder::new(
            share,
            key,
            dir.path().join("index"),
            tunnel.local,
            false,
            Default::default(),
        )?;
        folder.scan()?;
        let session = Session::new(
            tunnel,
            Arc::new(folder),
            Arc::new(AtomicBool::new(false)),
            Arc::new(Rates::new(0, 0)?),
        );
        let tree = session.wire_tree()?;
        let entry = tree
            .entries
            .values()
            .next()
            .context("expected encrypted file entry")?;
        let v3_login = transfer::login(entry, &session.folder.key, Some(session.tunnel.remote))?;
        assert!(session.upload(&v3_login, V3).is_err());
        let mut plain_login = v3_login.clone();
        plain_login.put("f", bytes(b"small.txt"));
        assert!(session.upload(&plain_login, V3).is_err());
        let v2_login = transfer::login(entry, &session.folder.key, None)?;
        assert!(session.upload(&v2_login, V2).is_ok());
        Ok(())
    }

    #[test]
    fn verified_36_byte_encrypted_session_serves_plaintext_v3_uploads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let share = dir.path().join("share");
        std::fs::create_dir(&share)?;
        let payload = b"encrypted small payload";
        std::fs::write(share.join("small.txt"), payload)?;
        let key = ShareKey::generate(Some(3), Some(true))?;
        let (mut tunnel, _peer) = crate::wire::test_tunnels(&key.share)?;
        tunnel.full_encryption_auth = true;
        let folder = Folder::new(
            share,
            key,
            dir.path().join("index"),
            tunnel.local,
            false,
            Default::default(),
        )?;
        folder.scan()?;
        let session = Session::new(
            tunnel,
            Arc::new(folder),
            Arc::new(AtomicBool::new(false)),
            Arc::new(Rates::new(0, 0)?),
        );
        let tree = session.wire_tree()?;
        let entry = tree
            .entries
            .values()
            .next()
            .context("expected encrypted file entry")?;
        let cipher_login =
            transfer::login(entry, &session.folder.key, Some(session.tunnel.remote))?;
        assert!(session.upload(&cipher_login, V3).is_err());

        let mut plain_login = cipher_login.clone();
        plain_login.put("f", bytes(b"small.txt"));
        let (_, upload) = session.upload(&plain_login, V3)?;
        let reply = upload.v3_reply_plain()?;
        assert_eq!(reply.data("data")?, payload);

        // Verified 36-byte sessions also use plaintext paths and pieces on v2.
        let mut plain_v2_login = transfer::login(entry, &session.folder.key, None)?;
        assert!(session.upload(&plain_v2_login, V2).is_err());
        plain_v2_login.put("f", bytes(b"small.txt"));
        let (_, v2_upload) = session.upload(&plain_v2_login, V2)?;
        let mut v2_upload = v2_upload.with_plain_pieces(true);
        let mut request = Vec::with_capacity(13);
        request.push(6);
        request.extend(0_u32.to_be_bytes());
        request.extend(0_u32.to_be_bytes());
        request.extend((payload.len() as u32).to_be_bytes());
        let packet = v2_upload.handle(&request)?.context("expected v2 piece")?;
        assert_eq!(&packet[13..], payload);
        Ok(())
    }

    #[test]
    fn verified_36_byte_encrypted_session_uses_plaintext_manifest() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let share = dir.path().join("share");
        std::fs::create_dir(&share)?;
        std::fs::write(share.join("plain.txt"), b"plaintext manifest payload")?;
        let key = ShareKey::generate(Some(3), Some(true))?;
        let public = key.signer.as_ref().unwrap().verifying_key();
        let (mut tunnel, _peer) = crate::wire::test_tunnels(&key.share)?;
        tunnel.full_encryption_auth = true;
        let folder = Folder::new(
            share,
            key,
            dir.path().join("index"),
            tunnel.local,
            false,
            Default::default(),
        )?;
        folder.scan()?;
        let session = Session::new(
            tunnel,
            Arc::new(folder),
            Arc::new(AtomicBool::new(false)),
            Arc::new(Rates::new(0, 0)?),
        );
        let wire_tree = session.wire_tree()?;
        let wire_entry = wire_tree
            .entries
            .values()
            .next()
            .context("expected encrypted file entry")?;
        let plain_tree = session.state_tree()?;
        let (plain_path, plain_entry) = plain_tree
            .entries
            .iter()
            .next()
            .context("expected plaintext manifest entry")?;
        assert_eq!(plain_path, &vec![b"plain.txt".to_vec()]);
        assert!(plain_entry.field("main")?.get("epart").is_none());

        // Plaintext entry round-trips back to the exact signed wire entry.
        assert_eq!(&session.wire_to_session_entry(wire_entry)?, plain_entry);
        let restored = session.verify_session_entry(Some(&public), plain_entry)?;
        assert_eq!(&restored, wire_entry);
        let plain_copy = Tree::new(plain_tree.entries.clone(), &session.folder.key)?;
        let restored_tree = session.session_tree_to_wire_tree(plain_copy)?;
        assert_eq!(restored_tree.root(), wire_tree.root());
        assert_eq!(restored_tree.entries, wire_tree.entries);

        // Ciphertext entry with epart is rejected on a verified 36-byte session.
        assert!(session
            .verify_session_entry(Some(&public), wire_entry)
            .is_err());

        // Symlink plaintext entries omit the disguised outer size=0 field and
        // preserve ACL records inside epart, round-tripping cleanly to the
        // exact signed wire entry.
        let acl = Value::List(vec![dict([
            ("gid", int(1000)),
            ("gn", bytes(b"group")),
            ("perm", int(0o777)),
            ("type", int(0)),
            ("uid", int(1000)),
            ("un", bytes(b"user")),
        ])]);
        let wire_link = session.folder.key.sign(dict([
            ("acl", acl.clone()),
            ("link", bytes(b"plain.txt")),
            ("otime", int(1)),
            ("owner", bytes(session.tunnel.local)),
            ("path", Value::List(vec![bytes(b"link.txt")])),
            ("state", int(1)),
            ("time", int(10)),
            ("type", int(3)),
            ("write_times", int(1)),
        ]))?;
        let plain_link = session.wire_to_session_entry(&wire_link)?;
        assert_eq!(plain_link.field("main")?.num("type")?, 3);
        assert!(plain_link.field("main")?.get("size").is_none());
        assert_eq!(plain_link.field("main")?.field("acl")?, &acl);
        let restored_link = session.verify_session_entry(Some(&public), &plain_link)?;
        assert_eq!(restored_link, wire_link);

        // Tampered plaintext entry fails signature verification.
        let mut tampered = plain_entry.clone();
        let mut tampered_main = plain_entry.field("main")?.clone();
        tampered_main.put("size", int(1));
        tampered.put("main", tampered_main);
        assert!(session
            .verify_session_entry(Some(&public), &tampered)
            .is_err());
        Ok(())
    }
}

#[cfg(test)]
mod receive_buffer_tests {
    use super::*;

    #[test]
    fn receive_buffer_reads_small_frames_and_compacts_consumed_prefix() -> Result<()> {
        let value = dict([("m", bytes(b"id"))]);
        let packet = frame(&value)?;
        let mut buffer = ReceiveBuffer::default();
        buffer.append(&packet)?;
        buffer.append(&packet)?;
        buffer.append(&packet[..packet.len() - 1])?;

        assert_eq!(decode_record(&buffer.pop_packet()?.unwrap())?, value);
        assert_eq!(buffer.start, packet.len());
        assert_eq!(decode_record(&buffer.pop_packet()?.unwrap())?, value);
        assert_eq!(buffer.start, 0);
        assert!(buffer.pop_packet()?.is_none());

        buffer.append(&packet[packet.len() - 1..])?;
        assert_eq!(decode_record(&buffer.pop_packet()?.unwrap())?, value);
        assert!(buffer.is_empty());
        assert!(buffer.data.is_empty());
        Ok(())
    }

    #[test]
    fn receive_buffer_handles_segmented_exact_reads() -> Result<()> {
        let mut buffer = ReceiveBuffer::default();
        buffer.append(b"ab")?;
        assert_eq!(buffer.take(3), None);
        buffer.append(b"cdef")?;
        assert_eq!(buffer.take(3).as_deref(), Some(b"abc".as_slice()));
        assert_eq!(buffer.take(2).as_deref(), Some(b"de".as_slice()));
        assert_eq!(buffer.take(1).as_deref(), Some(b"f".as_slice()));
        assert!(buffer.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod offer_window_tests {
    use super::*;

    #[test]
    fn publication_requires_matching_version_and_complete_payload() -> Result<()> {
        let offered = dict([("sig", bytes(b"new version")), ("have", int(3))]);
        let mut remote = dict([("sig", bytes(b"new version")), ("have", int(2))]);
        assert!(!publication_confirmed(&offered, Some(&remote))?);
        remote.put("have", int(3));
        assert!(publication_confirmed(&offered, Some(&remote))?);
        remote.put("sig", bytes(b"old version"));
        assert!(!publication_confirmed(&offered, Some(&remote))?);
        assert!(!publication_confirmed(&offered, None)?);
        let metadata = dict([("sig", bytes(b"new version"))]);
        assert!(publication_confirmed(&metadata, Some(&metadata))?);
        assert!(!publication_confirmed(&offered, Some(&metadata))?);
        Ok(())
    }

    #[test]
    fn pending_offer_accounting_tracks_entries_and_decoded_size() -> Result<()> {
        let first = dict([("path", bytes(b"first.txt"))]);
        let second = dict([("path", bytes(b"second.txt"))]);
        let third = dict([("path", bytes(b"third.txt"))]);
        let mut pending = PendingOffers::default();
        pending.push(std::slice::from_ref(&first), 20)?;
        pending.push(&[second.clone(), third.clone()], 45)?;
        assert_eq!((pending.entries, pending.bytes), (3, 65));
        assert_eq!(pending.pop(), Some(vec![first]));
        assert_eq!((pending.entries, pending.bytes), (2, 45));
        assert_eq!(pending.pop(), Some(vec![second, third]));
        assert_eq!((pending.entries, pending.bytes), (0, 0));
        assert!(pending.pop().is_none());
        Ok(())
    }
}
